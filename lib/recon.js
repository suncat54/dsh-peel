/**
 * 侦察（recon）
 *
 * 全部是"公开信息 + 被动/主动探测"的组合：
 *   - DNS 解析、子域枚举（字典 + crt.sh 证书透明日志）
 *   - 指纹：标题、Server、X-Powered-By、常见框架/中间件特征、favicon 摘要
 *   - 目录/文件探测：先用随机路径建立 404 基线，再按长度/状态偏离筛结果
 *   - 页面资产：链接、JS 里的接口路径、参数名、疑似密钥（输出前脱敏）
 *   - 端口：仅对 scope 里显式列出的端口做 TCP 连接测试
 *
 * 所有网络动作都走 HttpClient，因此天然受 ScopeGuard 约束。
 */
import dns from 'node:dns'
import { promises as dnsPromises } from 'node:dns'
import { matchHost, unique, createLimiter, normalizeUrl, truncate, redact, sha256 } from './util.js'

export const TECH_SIGNATURES = [
  { name: 'nginx', test: (r) => /nginx/i.test(r.headers.server || '') },
  { name: 'Apache', test: (r) => /apache/i.test(r.headers.server || '') },
  { name: 'IIS', test: (r) => /iis|microsoft-httpapi/i.test(r.headers.server || '') },
  { name: 'Cloudflare', test: (r) => /cloudflare/i.test(r.headers.server || '') || Boolean(r.headers['cf-ray']) },
  { name: 'PHP', test: (r) => /php/i.test(r.headers['x-powered-by'] || '') || Boolean(r.headers['x-powered-by']) },
  { name: 'ASP.NET', test: (r) => /asp\.net/i.test(r.headers['x-powered-by'] || '') || Boolean(r.headers['x-aspnet-version']) },
  { name: 'Express', test: (r) => /express/i.test(r.headers['x-powered-by'] || '') },
  { name: 'WordPress', test: (r, text) => /wp-content|wp-includes/i.test(text) },
  { name: 'Spring Boot', test: (r, text) => /whitelabel error page|spring/i.test(text) },
  { name: 'Swagger UI', test: (r, text) => /swagger-ui|openapi/i.test(text) },
  { name: 'Jenkins', test: (r, text) => /jenkins/i.test(text) || Boolean(r.headers['x-jenkins']) },
  { name: 'GitLab', test: (r, text) => /gitlab/i.test(text) || Boolean(r.headers['x-gitlab-mirror']) },
  { name: 'Vue', test: (r, text) => /__vue__|data-v-[0-9a-f]{6}/i.test(text) },
  { name: 'React', test: (r, text) => /data-reactroot|__REACT_DEVTOOLS/i.test(text) },
  { name: 'Next.js', test: (r, text) => /__NEXT_DATA__/i.test(text) },
]

export function extractTitle(html = '') {
  const m = String(html).match(/<title[^>]*>([\s\S]{0,300}?)<\/title>/i)
  return m ? m[1].replace(/\s+/g, ' ').trim() : ''
}

export function fingerprintResponse(res) {
  const text = res?.text || ''
  const techs = TECH_SIGNATURES.filter((s) => {
    try {
      return s.test(res || {}, text)
    } catch {
      return false
    }
  }).map((s) => s.name)
  return {
    status: res?.status || 0,
    title: extractTitle(text),
    server: res?.headers?.server || '',
    poweredBy: res?.headers?.['x-powered-by'] || '',
    contentType: res?.headers?.['content-type'] || '',
    techs: unique(techs),
    length: res?.length || 0,
    favicon: '',
  }
}

export function faviconHash(html = '', baseUrl = '') {
  const m = String(html).match(/<link[^>]+rel=["']?(?:shortcut )?icon["']?[^>]*href=["']([^"']+)["']/i)
  const href = m ? normalizeUrl(m[1], baseUrl) : null
  return href ? href.href : ''
}

export async function resolveHost(host, { dnsServers = [], timeoutMs = 5000 } = {}) {
  try {
    const resolver = dnsServers.length ? new dnsPromises.Resolver({ timeout: timeoutMs, tries: 2 }) : dnsPromises
    if (dnsServers.length) resolver.setServers(dnsServers)
    const [a, aaaa, cname] = await Promise.all([
      resolver.resolve4(host).catch(() => []),
      resolver.resolve6(host).catch(() => []),
      resolver.resolveCname(host).catch(() => []),
    ])
    return { host, a, aaaa, cname: Array.isArray(cname) ? cname : cname ? [cname] : [] }
  } catch (error) {
    return { host, a: [], aaaa: [], cname: [], error: error.message }
  }
}

/** 字典枚举子域：只做 DNS 查询，不发 HTTP，噪音最小。 */
export async function enumerateSubdomains({ domain, wordlist = [], concurrency = 16, dnsServers = [], max = 2000, http = null } = {}) {
  const limit = createLimiter(concurrency)
  const names = unique((wordlist || []).map((w) => String(w).trim()).filter(Boolean)).slice(0, max)
  const found = []
  await Promise.all(
    names.map((word) =>
      limit(async () => {
        const fqdn = word.includes('.') ? word : `${word}.${domain}`
        const r = await resolveHost(fqdn, { dnsServers })
        if (r.a.length || r.aaaa.length || r.cname.length) {
          found.push({ host: fqdn, a: r.a, cname: r.cname })
        }
      }),
    ),
  )
  const wildcard = await detectWildcard(domain, { dnsServers })
  const filtered = wildcard ? found.filter((f) => !wildcard.ips.includes(f.a[0])) : found
  return {
    domain,
    total: filtered.length,
    wildcard,
    hosts: filtered.sort((a, b) => a.host.localeCompare(b.host)),
  }
}

/** 检测泛解析：随机子域也能解析时，说明字典结果不可信。 */
export async function detectWildcard(domain, { dnsServers = [] } = {}) {
  const probe = `peel-wildcard-${Date.now().toString(36)}.${domain}`
  const r = await resolveHost(probe, { dnsServers })
  if (!r.a.length) return null
  return { sample: probe, ips: unique([...r.a, ...r.aaaa]) }
}

/** crt.sh 证书透明日志查子域（被动，不碰目标）。 */
export async function crtshSubdomains(domain, { http, timeoutMs = 20000 } = {}) {
  if (!http) throw new Error('需要 HttpClient')
  const url = `https://crt.sh/?q=${encodeURIComponent(`%.${domain}`)}&output=json`
  try {
    const res = await http.get(url, { timeoutMs, guard: false, maxBodyBytes: 4 * 1024 * 1024 })
    if (res.status !== 200) return { domain, source: 'crt.sh', hosts: [], status: res.status }
    const rows = JSON.parse(res.text)
    const hosts = unique(
      rows
        .flatMap((r) => String(r.name_value || '').split('\n'))
        .map((h) => h.trim().toLowerCase().replace(/^\*\./, ''))
        .filter((h) => h && h.endsWith(domain) && !h.includes(' ')),
    )
    return { domain, source: 'crt.sh', hosts, total: hosts.length }
  } catch (error) {
    return { domain, source: 'crt.sh', hosts: [], error: error.message }
  }
}

/** 目录/文件探测：以随机路径作为 404 基线，按状态码与长度偏离判定。 */
export async function dirBrute({ base, http, words = [], extensions = [], concurrency = 8, extraPaths = [] } = {}) {
  const root = normalizeUrl(base)
  if (!root) throw new Error(`非法 base：${base}`)
  const baselinePath = `peel-missing-${Date.now().toString(36)}`
  let baseline
  try {
    baseline = await http.get(`${root.origin}/${baselinePath}`, { redirect: false })
  } catch (error) {
    baseline = { status: 0, length: 0, error: error.message }
  }
  const paths = unique([
    ...words.map((w) => String(w).replace(/^\//, '')),
    ...words.flatMap((w) => (extensions.length ? extensions.map((e) => `${String(w).replace(/^\//, '')}${e}`) : [])),
    ...extraPaths.map((p) => String(p).replace(/^\//, '')),
  ]).slice(0, 4000)

  const limit = createLimiter(concurrency)
  const hits = []
  await Promise.all(
    paths.map((p) =>
      limit(async () => {
        const url = `${root.origin}/${p}`
        try {
          const res = await http.get(url, { redirect: false })
          const suspicious =
            res.status !== baseline.status ||
            (res.status < 400 && Math.abs((res.length || 0) - (baseline.length || 0)) > 24)
          if (suspicious && res.status !== 404) {
            hits.push({
              path: `/${p}`,
              url,
              status: res.status,
              length: res.length,
              title: extractTitle(res.text),
              contentType: res.headers['content-type'] || '',
            })
          } else if (res.status === 404 && Math.abs((res.length || 0) - (baseline.length || 0)) > 64) {
            hits.push({ path: `/${p}`, url, status: 404, length: res.length, note: '非标准 404（软 404 差异）' })
          }
        } catch (error) {
          if (!/SCOPE_DENIED/.test(error.message)) {
            hits.push({ path: `/${p}`, url, error: error.message })
          }
        }
      }),
    ),
  )
  return {
    base: root.href,
    baseline: { status: baseline.status, length: baseline.length },
    tested: paths.length,
    hits: hits.sort((a, b) => (a.path > b.path ? 1 : -1)),
  }
}

const ENDPOINT_RE = /["'`]((?:\/|https?:\/\/)[\w./?=&%:{}@!$'()*+,;~-]{2,200})["'`]/g
const PARAM_RE = /[?&]([a-zA-Z_][\w-]{0,40})=/g
const SECRET_RES = [
  { name: 'aws-key', re: /AKIA[0-9A-Z]{16}/ },
  { name: 'google-api-key', re: /AIza[0-9A-Za-z_-]{35}/ },
  { name: 'slack-token', re: /xox[baprs]-[0-9A-Za-z-]{10,}/ },
  { name: 'github-token', re: /gh[pousr]_[A-Za-z0-9]{20,}/ },
  { name: 'jwt', re: /eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}/ },
  { name: 'private-key', re: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/ },
]

/** 从 JS/HTML 文本里挖接口、参数与疑似密钥（密钥只报类型 + 位置，不回显原文）。 */
export function extractEndpoints(text = '', { base = '', max = 500 } = {}) {
  const src = String(text)
  const endpoints = new Set()
  const params = new Set()
  for (const m of src.matchAll(ENDPOINT_RE)) {
    const raw = m[1]
    if (raw.length < 3) continue
    const u = base ? normalizeUrl(raw, base) : normalizeUrl(raw)
    if (u) endpoints.add(`${u.origin}${u.pathname}`)
    else endpoints.add(raw)
    if (endpoints.size >= max) break
  }
  for (const m of src.matchAll(PARAM_RE)) params.add(m[1])
  const secrets = []
  for (const { name, re } of SECRET_RES) {
    const hit = src.match(re)
    if (hit) secrets.push({ type: name, offset: hit.index, preview: redact(hit[0]).slice(0, 24) })
  }
  return {
    endpoints: [...endpoints],
    params: [...params].slice(0, 200),
    secrets,
    bytes: src.length,
  }
}

export function extractLinks(html = '', base = '') {
  const out = new Set()
  for (const m of String(html).matchAll(/<a\s[^>]*href=["']([^"']+)["']/gi)) {
    const u = normalizeUrl(m[1], base)
    if (u && /^https?:$/.test(u.protocol)) {
      u.hash = ''
      out.add(u.href)
    }
  }
  return [...out]
}

export function extractForms(html = '', base = '') {
  const forms = []
  for (const m of String(html).matchAll(/<form[\s\S]*?<\/form>/gi)) {
    const block = m[0]
    const action = (block.match(/action=["']([^"']*)["']/i) || [])[1] || ''
    const method = ((block.match(/method=["']([^"']*)["']/i) || [])[1] || 'GET').toUpperCase()
    const inputs = [...block.matchAll(/<(?:input|textarea|select)\s[^>]*name=["']([^"']+)["']/gi)].map((x) => x[1])
    forms.push({ action: action ? normalizeUrl(action, base)?.href || action : base, method, inputs })
  }
  return forms
}

/** 端口探测：只测 scope/配置里列出的端口。 */
export async function portScan({ host, ports = [], timeoutMs = 3000, concurrency = 16, tcpCheck }) {
  if (!tcpCheck) throw new Error('需要 tcpCheck')
  const limit = createLimiter(concurrency)
  const results = await Promise.all(
    ports.map((port) => limit(() => tcpCheck(host, Number(port), timeoutMs))),
  )
  const open = results.filter((r) => r.open).map((r) => r.port)
  return { host, scanned: ports.length, open, closed: results.filter((r) => !r.open).map((r) => r.port) }
}

/** 主侦察流程：一次拿到"活着的主机 + 指纹 + 页面资产"。 */
export async function reconHost({ url, http, cfg, log = () => {} } = {}) {
  const started = Date.now()
  const res = await http.get(url)
  const fp = fingerprintResponse(res)
  const icon = faviconHash(res.text, res.url)
  if (icon) {
    try {
      const iconRes = await http.get(icon, { maxBodyBytes: 64 * 1024 })
      fp.favicon = sha256(iconRes.body).slice(0, 16)
    } catch {
      fp.favicon = ''
    }
  }
  const assets = extractEndpoints(res.text, { base: res.url })
  const links = extractLinks(res.text, res.url)
  const forms = extractForms(res.text, res.url)
  log(`recon ${url} → ${res.status} ${fp.title}`)
  return {
    url,
    finalUrl: res.url,
    fingerprint: fp,
    headers: pickSecurityHeaders(res.headers),
    links: links.slice(0, 200),
    forms,
    endpoints: assets.endpoints.slice(0, 200),
    params: assets.params,
    secrets: assets.secrets,
    elapsedMs: Date.now() - started,
    excerpt: truncate(res.text.replace(/\s+/g, ' '), 400),
  }
}

export function pickSecurityHeaders(headers = {}) {
  const keys = [
    'strict-transport-security',
    'content-security-policy',
    'x-frame-options',
    'x-content-type-options',
    'referrer-policy',
    'permissions-policy',
    'access-control-allow-origin',
    'access-control-allow-credentials',
    'server',
    'set-cookie',
  ]
  const out = {}
  for (const k of keys) if (headers[k]) out[k] = Array.isArray(headers[k]) ? headers[k].join(' | ') : String(headers[k])
  return out
}

/** 判断主机是否落在 scope 的 host 列表里（给 CLI 的离线校验用）。 */
export function inScopeHosts(host, targets = []) {
  return targets.some((t) => matchHost(t.host, host) || (t.include || []).some((i) => matchHost(i, host)))
}

export { dns }