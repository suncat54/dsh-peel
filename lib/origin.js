/**
 * 源站发现（v2.2）
 *
 * 思路：CDN 只代理域名，不代理 IP。找到没套 CDN 的 IP，再用 Host 头验证它是同一套站。
 *
 * 流程：
 *   1. 收集候选：主域 A 记录、crt.sh 子域里的 origin/direct/internal/backend 前缀、用户给的候选、常见源站前缀
 *   2. 分类：解析 IP，落在已知 CDN 段或 CNAME 指向 CDN 的 → 标记为 cdn，只留直连 IP
 *   3. 验证：对每个直连 IP 的常见端口发请求，带 Host: 目标域，比对标题/正文相似度/favicon 哈希
 *   4. 输出：verified 列表（score 降序），以及被排除的 CDN 证据
 *
 * CDN 段是快照，可用 cdnRanges 覆盖；CNAME 后缀判断对国内 CDN 更准。
 */
import { cidrContains, createLimiter, isIp, normalizeUrl, sha256, truncate } from './util.js'
import { resolveHost, extractTitle, faviconHash } from './recon.js'

export const CDN_RANGES = {
  cloudflare: [
    '104.16.0.0/12', '172.64.0.0/13', '162.158.0.0/15', '198.41.128.0/17', '173.245.48.0/20',
    '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22', '141.101.64.0/18', '108.162.192.0/18',
    '190.93.240.0/20', '188.114.96.0/20', '197.234.240.0/22', '131.0.72.0/22',
  ],
  fastly: ['151.101.0.0/16', '199.232.0.0/16', '23.235.32.0/20', '43.249.72.0/22', '146.75.0.0/16', '167.82.0.0/17', '172.111.64.0/18'],
  cloudfront: ['13.32.0.0/15', '13.224.0.0/14', '13.249.0.0/16', '52.84.0.0/15', '54.182.0.0/16', '54.192.0.0/16', '54.230.0.0/16', '99.84.0.0/16', '143.204.0.0/16', '204.246.164.0/22', '205.251.192.0/19'],
  akamai: ['23.32.0.0/11', '23.192.0.0/11', '104.64.0.0/10', '184.24.0.0/13', '2.16.0.0/13', '95.100.0.0/15'],
}

/** 常见 CDN 的 CNAME 后缀（比 IP 段更可靠，尤其是国内厂商）。 */
export const CDN_CNAME_SUFFIXES = [
  '.cloudflare.net', '.cdn.cloudflare.net', '.fastly.net', '.cloudfront.net', '.akamaiedge.net', '.akamai.net',
  '.cdn.aliyuncs.com', '.alicdn.com', '.kunlun.com', '.kunlungslb.com', '.cdn.dnsv1.com', '.dnsv1.com',
  '.cdngslb.com', '.wscdns.com', '.wscloudcdn.com', '.qiniucdn.com', '.qbox.me', '.upyun.com', '.cachecn.com',
  '.txcdn.com', '.tencentcs.com', '.azureedge.net', '.edgekey.net', '.edgesuite.net', '.incapdns.net',
  '.hwcdn.net', '.cdnsun.net', '.b-cdn.net', '.stackpathdns.com', '.llnwd.net', '.sucuri.net',
]

export const ORIGIN_PREFIXES = ['origin', 'origin-www', 'direct', 'internal', 'backend', 'src', 'real', 'host', 'api-origin']

export function isCdnIp(ip, ranges = CDN_RANGES) {
  for (const list of Object.values(ranges)) {
    for (const cidr of list) if (cidrContains(cidr, ip)) return true
  }
  return false
}

export function isCdnCname(cname, suffixes = CDN_CNAME_SUFFIXES) {
  const value = String(cname || '').toLowerCase().replace(/\.$/, '')
  return suffixes.some((suffix) => value.endsWith(suffix))
}

export function classifyHost(host, { a = [], cname = [], ranges = CDN_RANGES } = {}) {
  const cdnCname = (cname || []).find((c) => isCdnCname(c))
  const cdnIps = (a || []).filter((ip) => isCdnIp(ip, ranges))
  return {
    host,
    ips: a,
    cname,
    cdn: Boolean(cdnCname) || (a.length > 0 && cdnIps.length === a.length),
    reason: cdnCname ? `cname:${cdnCname}` : cdnIps.length ? `ip:${cdnIps[0]}` : 'direct',
  }
}

function normalizeTitle(title) {
  return String(title || '').toLowerCase().replace(/\s+/g, ' ').trim()
}

function tokenSet(text) {
  return new Set(String(text || '').toLowerCase().replace(/<[^>]+>/g, ' ').split(/[^a-z0-9\u4e00-\u9fa5]+/).filter(Boolean))
}

export function bodySimilarity(a, b) {
  const ta = tokenSet(a)
  const tb = tokenSet(b)
  if (!ta.size && !tb.size) return 1
  let inter = 0
  for (const token of ta) if (tb.has(token)) inter += 1
  return inter / (ta.size + tb.size - inter)
}

/** 取基准页指纹（标题/正文 token/长度/favicon）。 */
export async function baselineOf(http, url) {
  const res = await http.get(url)
  const icon = faviconHash(res.text, res.url)
  let favicon = ''
  if (icon) {
    try {
      const iconRes = await http.get(icon, { maxBodyBytes: 64 * 1024 })
      favicon = sha256(iconRes.body).slice(0, 16)
    } catch {
      favicon = ''
    }
  }
  return {
    url: res.url,
    status: res.status,
    title: extractTitle(res.text),
    text: truncate(res.text, 20000),
    length: res.length,
    favicon,
  }
}

/** 用 Host 头打 IP，和基准页比对，返回匹配分。 */
export function scoreAgainstBaseline(res, baseline) {
  const title = extractTitle(res.text)
  const titleMatch = title && normalizeTitle(title) === normalizeTitle(baseline.title) ? 1 : 0
  const sim = bodySimilarity(res.text, baseline.text)
  const score = Number((titleMatch * 0.4 + sim * 0.6).toFixed(3))
  return { score, title, titleMatch: Boolean(titleMatch), similarity: Number(sim.toFixed(3)), length: res.length }
}

/**
 * 找源站。
 * @param {object} opts {domain, http, ports, candidates, useCrt, threads, insecureTLS}
 */
export async function discoverOrigins({
  domain,
  http,
  ports = [80, 443, 8080, 8443, 8000, 9000, 3000],
  candidates = [],
  useCrt = true,
  threads = 12,
  timeoutMs = 8000,
  resolver = resolveHost,
} = {}) {
  const root = String(domain || '').replace(/^https?:\/\//i, '').replace(/\/.*$/, '')
  if (!root) throw new Error('需要 domain')
  const baselineUrl = `https://${root}`
  let baseline
  try {
    baseline = await baselineOf(http, baselineUrl)
  } catch {
    baseline = await baselineOf(http, `http://${root}`)
  }

  // 候选主机
  const hosts = new Set([root])
  for (const prefix of ORIGIN_PREFIXES) hosts.add(`${prefix}.${root}`)
  for (const c of candidates) hosts.add(String(c).replace(/^https?:\/\//i, '').replace(/\/.*$/, ''))
  if (useCrt) {
    try {
      const { crtshSubdomains } = await import('./recon.js')
      const crt = await crtshSubdomains(root, { http })
      for (const h of crt.hosts || []) {
        if (/^(origin|direct|internal|backend|src|real|host|www\d*)[.-]/i.test(h) || !isCdnCname(h)) hosts.add(h)
      }
    } catch {
      /* crt.sh 不可用不影响主流程 */
    }
  }

  const limit = createLimiter(threads)
  const candidatesOut = []
  const origins = []

  await Promise.all(
    [...hosts].map((host) =>
      limit(async () => {
        let resolved
        try {
          resolved = await resolver(host)
        } catch {
          return
        }
        const info = classifyHost(host, resolved)
        candidatesOut.push(info)
        if (info.cdn) return
        const ips = [...new Set([...resolved.a, ...resolved.aaaa])]
        if (!ips.length) return

        for (const ip of ips) {
          for (const port of ports) {
            const scheme = port === 443 || port === 8443 ? 'https' : 'http'
            const url = `${scheme}://${ip}:${port}/`
            let res
            try {
              res = await http.request(url, {
                headers: { Host: root },
                redirect: false,
                timeoutMs,
                guard: false,
              })
            } catch {
              continue
            }
            const scored = scoreAgainstBaseline(res, baseline)
            if (scored.score >= 0.55 || (scored.titleMatch && res.status < 400)) {
              origins.push({
                host,
                ip,
                port,
                url,
                status: res.status,
                score: scored.score,
                title: scored.title,
                similarity: scored.similarity,
                server: res.headers.server || '',
              })
            }
          }
        }
      }),
    ),
  )

  origins.sort((a, b) => b.score - a.score || a.ip.localeCompare(b.ip))
  return {
    domain: root,
    baseline: { url: baseline.url, status: baseline.status, title: baseline.title, favicon: baseline.favicon },
    candidates: candidatesOut.sort((a, b) => a.host.localeCompare(b.host)),
    origins,
    cdnCount: candidatesOut.filter((c) => c.cdn).length,
  }
}

export function summarizeOrigins(result) {
  const lines = [
    `origin scan ${result.domain}`,
    `baseline    : ${result.baseline.status} ${result.baseline.title || '(no title)'} favicon=${result.baseline.favicon || '-'}`,
    `candidates  : ${result.candidates.length}  (cdn=${result.cdnCount})`,
    `origins     : ${result.origins.length}`,
  ]
  for (const o of result.origins.slice(0, 20)) {
    lines.push(`  ${o.score.toFixed(2)}  ${o.ip}:${o.port}  ${o.status}  ${truncate(o.title || '', 40)}  via ${o.host}`)
  }
  return lines.join('\n')
}