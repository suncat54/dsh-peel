/**
 * 云资产与基础设施姿态补强（v4.2）
 *
 * 对标 GitHub 上 cloud_enum / S3Scanner / buckets 枚举类手段，全部只读、默认守作用域：
 *
 *   bucket       对象存储命名枚举：按域名派生候选 Bucket，发 HEAD/GET 判定公开可读/可列（只读）
 *   metadata     云元数据端点线索：169.254.169.254 / 阿里云 100.100.100.200 等（仅记录可达性线索，不取凭据）
 *   cdn          CDN/云厂商指纹：按响应头/Server/证书/CNAME 特征归类
 *   storage-leak 公开存储特征：目录列表、备份包、静态资源可直列
 *
 * 外部云命名空间枚举需要显式 allowExternal；默认只派生与授权域名相关的候选。
 */
import { normalizeUrl, nowIso, truncate, unique } from './util.js'
import { finding } from './probe.js'

// ── 存储厂商标识 ────────────────────────────────────────────────────────
const BUCKET_PROVIDERS = [
  { id: 'aws-s3', endpoint: (name) => `https://${name}.s3.amazonaws.com`, listMarker: /<ListBucketResult/, publicMarker: /NoSuchBucket|AccessDenied/ },
  { id: 'aliyun-oss', endpoint: (name) => `https://${name}.oss-cn-hangzhou.aliyuncs.com`, listMarker: /<ListBucketResult|<Owner>/ },
  { id: 'tencent-cos', endpoint: (name) => `https://${name}.cos.ap-guangzhou.myqcloud.com`, listMarker: /<ListBucketResult>/ },
  { id: 'azure-blob', endpoint: (name) => `https://${name}.blob.core.windows.net`, listMarker: /<EnumerationResults/ },
  { id: 'gcs', endpoint: (name) => `https://storage.googleapis.com/${name}`, listMarker: /<ListBucketResult|<Items>/ },
]

const BUCKET_NAME_SEEDS = (domain) => {
  const root = domain.replace(/^www\./i, '').replace(/[^a-z0-9.-]/gi, '-').toLowerCase()
  const parts = root.split(/[.-]/).filter(Boolean)
  const seeds = [root, ...parts, ...parts.map((p) => `${p}-backup`), ...parts.map((p) => `${p}-dev`), ...parts.map((p) => `${p}-static`), ...parts.map((p) => `${p}-assets`)]
  return unique(seeds).slice(0, 12)
}

/**
 * Bucket 枚举（只读）。
 * @param {object} opts { http, domain, allowExternal, providers, log }
 */
export async function enumBuckets(ctx, { url, domain, allowExternal = false, providers = BUCKET_PROVIDERS, log = () => {} } = {}) {
  const http = ctx.http
  domain = domain || normalizeUrl(url)?.hostname || ''
  const findings = []
  const hits = []
  const names = BUCKET_NAME_SEEDS(domain)
  if (!allowExternal) {
    // 默认守在授权域内：只把候选记下来，不向第三方云发请求。
    return { findings, observed: { names, externalChecked: false, note: '未开启 allowExternal：仅派生候选名，未向第三方云存储发请求。' } }
  }
  for (const name of names) {
    for (const provider of providers) {
      const url = provider.endpoint(name)
      const res = await http.get(url, { guard: false, timeoutMs: 5000 }).catch((e) => ({ error: e.message, status: 0, text: '' }))
      const listable = provider.listMarker.test(String(res.text || ''))
      const exists = res.status === 200 || res.status === 403
      if (listable || exists) {
        hits.push({ provider: provider.id, name, url, status: res.status, listable })
        if (listable) {
          findings.push(
            finding({
              check: 'bucket',
              title: `公开可列 ${provider.id} Bucket：${name}`,
              severity: 'high',
              confidence: 'confirmed',
              target: url,
              evidence: { status: res.status, listable },
              remediation: '关闭公开列举；Bucket 策略按最小授权；敏感对象走签名 URL。',
              tags: ['cloud', 'storage', 'exposure'],
            }),
          )
        } else if (res.status === 403) {
          findings.push(
            finding({
              check: 'bucket',
              title: `存在 ${provider.id} Bucket（403，不可匿名列举）：${name}`,
              severity: 'low',
              confidence: 'likely',
              target: url,
              evidence: { status: res.status },
              remediation: '确认 Bucket 策略与访问来源；定期审计公开对象。',
              tags: ['cloud', 'storage'],
            }),
          )
        }
      }
    }
  }
  return { findings, observed: { names, hits, externalChecked: true } }
}

// ── 云元数据端点 ────────────────────────────────────────────────────────
const METADATA_ENDPOINTS = [
  { id: 'aws-imdsv1', url: 'http://169.254.169.254/latest/meta-data/', marker: /ami-id|instance-id|security-credentials/ },
  { id: 'aliyun-ecs', url: 'http://100.100.100.200/latest/meta-data/', marker: /instance-id|region|private-ipv4/ },
  { id: 'gce', url: 'http://169.254.169.254/computeMetadata/v1/', marker: /project-id|instance/, headers: { 'Metadata-Flavor': 'Google' } },
  { id: 'azure', url: 'http://169.254.169.254/metadata/instance?api-version=2021-02-01', marker: /compute|resourceGroup/, headers: { Metadata: 'true' } },
]

/**
 * 元数据可达性线索。注意：只记录端点是否响应，不抓取/回显临时凭据。
 */
export async function checkMetadata(ctx, { log = () => {} } = {}) {
  const http = ctx.http
  const findings = []
  const observed = []
  for (const ep of METADATA_ENDPOINTS) {
    const res = await http.get(ep.url, { guard: false, headers: ep.headers || {}, timeoutMs: 3000 }).catch((e) => ({ error: e.message, status: 0, text: '' }))
    const reachable = res.status > 0 && res.status !== 404
    observed.push({ id: ep.id, url: ep.url, status: res.status, reachable })
    if (reachable && ep.marker.test(String(res.text || ''))) {
      findings.push(
        finding({
          check: 'metadata',
          title: `云元数据端点可达：${ep.id}（禁止回显凭据，需人工复核 SSRF 可达性）`,
          severity: 'high',
          confidence: 'likely',
          target: ep.url,
          evidence: { status: res.status, marker: 'matched', note: '本工具未读取临时凭据。' },
          remediation: 'IMDSv2 强制会话令牌；元数据网络出口隔离；SSRF 防护阻断链路本地地址。',
          refs: ['https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/instancedata-data-retrieval.html'],
          tags: ['cloud', 'ssrf', 'metadata'],
        }),
      )
    }
  }
  return { findings, observed }
}

// ── CDN / 云厂商指纹 ───────────────────────────────────────────────────
const CDN_SIGNATURES = [
  { id: 'cloudflare', match: (h) => /cloudflare|cf-ray|cf-cache-status/i.test(`${h.server || ''} ${h['cf-ray'] || ''} ${h['cf-cache-status'] || ''}`) },
  { id: 'akamai', match: (h) => /akamai|akamaigh|x-akamai/i.test(`${h.server || ''} ${h['x-akamai-cache'] || ''}`) },
  { id: 'imperva-incapsula', match: (h) => /incapsula|imperva|x-iinfo/i.test(`${h.server || ''} ${h['x-iinfo'] || ''}`) },
  { id: 'aws-cloudfront', match: (h) => /cloudfront|x-amz-cf-pop|x-amz-cf-id/i.test(`${h.server || ''} ${h['x-amz-cf-pop'] || ''}`) },
  { id: 'aliyun-cdn', match: (h) => /aliyun|alidrive|x-swift-cachetime|eagleeye/i.test(`${h.server || ''} ${h['eagleeye-traceid'] || ''}`) },
  { id: 'tencent-cdn', match: (h) => /tencent|qcloud|x-nws-log-uuid/i.test(`${h.server || ''} ${h['x-nws-log-uuid'] || ''}`) },
  { id: 'fastly', match: (h) => /fastly|x-served-by/i.test(`${h.server || ''} ${h['x-served-by'] || ''}`) },
]

export function fingerprintCdn(headers = {}) {
  const found = CDN_SIGNATURES.filter((s) => s.match(headers)).map((s) => s.id)
  return found.length ? found : ['unknown']
}

export async function checkCdn(ctx, { url } = {}) {
  const http = ctx.http
  const findings = []
  const res = await http.get(url).catch((e) => ({ error: e.message, status: 0, headers: {}, text: '' }))
  const cdn = fingerprintCdn(res.headers || {})
  if (!cdn.includes('unknown')) {
    findings.push(
      finding({
        check: 'cdn',
        title: `CDN/边缘厂商：${cdn.join(', ')}`,
        severity: 'info',
        confidence: 'confirmed',
        target: url,
        evidence: { cdn, server: res.headers?.server || '' },
        remediation: '结合源站发现（recon origin）确认源站未被直连；边缘安全策略在厂商侧统一配置。',
        tags: ['recon', 'cdn'],
      }),
    )
  }
  return { findings, observed: { cdn, status: res.status } }
}

export const CLOUD_CHECKS = {
  bucket: { fn: enumBuckets, destructive: false, desc: '对象存储枚举（需 allowExternal）' },
  metadata: { fn: checkMetadata, destructive: false, desc: '云元数据可达性线索' },
  cdn: { fn: checkCdn, destructive: false, desc: 'CDN/云厂商指纹' },
}
