/**
 * 子域接管检测（can-i-take-over-xyz / subjack 思路）
 *
 * 判定链：
 *   1. CNAME 指向第三方托管服务（指纹库）
 *   2. 该服务返回"未认领"页面 / NXDOMAIN / 特定状态码
 *   3. 两者同时成立 → 高置信；只有 CNAME → 低置信线索
 *
 * 只做 GET，不创建资源、不注册账号。DNS 解析失败时仍保留线索。
 */
import dns from 'node:dns'
import { finding } from './probe.js'
import { createLimiter, nowIso, truncate } from './util.js'

/**
 * 指纹库：cname 用后缀匹配（不带结尾点），body 用正则。
 * 参考 can-i-take-over-xyz 与各厂商 404 页面文案（2024 版）。
 */
export const TAKEOVER_FINGERPRINTS = [
  { service: 'GitHub Pages', cname: ['github.io', 'github.com'], body: [/There isn't a GitHub Pages site here/i, /For root URLs \(like https:\/\/example\.com\/\) you must provide an index\.html file/i], severity: 'high' },
  { service: 'Heroku', cname: ['herokuapp.com', 'herokudns.com'], body: [/No such app/i, /no application named/i], severity: 'high' },
  { service: 'AWS S3', cname: ['s3.amazonaws.com', 's3-website', 's3.dualstack'], body: [/NoSuchBucket/i, /The specified bucket does not exist/i], severity: 'high' },
  { service: 'AWS Elastic Beanstalk', cname: ['elasticbeanstalk.com'], body: [/NXDOMAIN/i], severity: 'high' },
  { service: 'Azure Web Apps', cname: ['azurewebsites.net', 'cloudapp.azure.com', 'trafficmanager.net', 'azurestaticapps.net'], body: [/404 Web Site not found/i, /Error 404 - Web app not found/i], severity: 'high' },
  { service: 'Azure Blob', cname: ['blob.core.windows.net'], body: [/BlobNotFound/i, /The specified container does not exist/i], severity: 'high' },
  { service: 'Netlify', cname: ['netlify.app', 'netlify.com'], body: [/Not found - Request ID/i, /Site not found/i], severity: 'high' },
  { service: 'Vercel', cname: ['vercel.app', 'now.sh'], body: [/The deployment could not be found/i, /DEPLOYMENT_NOT_FOUND/i], severity: 'high' },
  { service: 'Surge.sh', cname: ['surge.sh'], body: [/project not found/i, /Surge - static web publishing/i], severity: 'high' },
  { service: 'Bitbucket', cname: ['bitbucket.io', 'bitbucket.org'], body: [/Repository not found/i], severity: 'high' },
  { service: 'Cloudflare Pages', cname: ['pages.dev'], body: [/could not find the requested page/i, /Project not found/i], severity: 'high' },
  { service: 'Cloudflare Workers', cname: ['workers.dev'], body: [/could not find the requested page/i, /There is nothing here yet/i], severity: 'high' },
  { service: 'Firebase Hosting', cname: ['web.app', 'firebaseapp.com'], body: [/Site Not Found/i, /Firebase Hosting Setup Complete/i], severity: 'high' },
  { service: 'Google App Engine', cname: ['appspot.com'], body: [/The requested URL was not found on this server/i, /404\. That’s an error/i], severity: 'medium' },
  { service: 'Shopify', cname: ['myshopify.com'], body: [/Sorry, this shop is currently unavailable/i, /Only one step left/i], severity: 'high' },
  { service: 'Fastly', cname: ['fastly.net', 'fastlylb.net'], body: [/Fastly error: unknown domain/i], severity: 'high' },
  { service: 'Ghost', cname: ['ghost.io'], body: [/The thing you were looking for is no longer here/i, /Domain error/i], severity: 'high' },
  { service: 'Read the Docs', cname: ['readthedocs.io', 'readthedocs.org'], body: [/The project you are looking for is not publicly available/i], severity: 'medium' },
  { service: 'Tumblr', cname: ['tumblr.com'], body: [/There's nothing here/i, /Whatever you were looking for doesn't currently exist/i], severity: 'medium' },
  { service: 'WordPress.com', cname: ['wordpress.com'], body: [/Do you want to register/i, /doesn’t exist/i], severity: 'medium' },
  { service: 'Webflow', cname: ['webflow.io'], body: [/The page you are looking for doesn't exist/i, /This site is not published/i], severity: 'high' },
  { service: 'Cargo', cname: ['cargo.site'], body: [/404 Not Found/i], severity: 'medium' },
  { service: 'Pantheon', cname: ['pantheonsite.io'], body: [/The gods are wise/i, /404 error unknown site/i], severity: 'high' },
  { service: 'Statuspage', cname: ['statuspage.io'], body: [/Better status page/i, /This page is not available/i], severity: 'medium' },
  { service: 'Zendesk', cname: ['zendesk.com'], body: [/Help Center Closed/i, /this help center no longer exists/i], severity: 'medium' },
  { service: 'Freshdesk', cname: ['freshdesk.com'], body: [/Page Not Found/i, /no longer available/i], severity: 'medium' },
  { service: 'Unbounce', cname: ['unbounce.com', 'unbouncepages.com'], body: [/The requested URL was not found/i], severity: 'medium' },
  { service: 'Tilda', cname: ['tilda.ws'], body: [/Please use your personal link/i, /This page is not published/i], severity: 'medium' },
  { service: 'Wix', cname: ['wixsite.com'], body: [/This site is not available/i, /Looks like this site is no longer available/i], severity: 'medium' },
  { service: 'Squarespace', cname: ['squarespace.com'], body: [/This site is not available/i], severity: 'medium' },
  { service: 'Notion', cname: ['notion.site'], body: [/This page could not be found/i, /This site is not published/i], severity: 'medium' },
  { service: 'GitBook', cname: ['gitbook.io'], body: [/This space does not exist/i, /Page not found/i], severity: 'medium' },
  { service: 'Discourse', cname: ['discourse.org'], body: [/The page you requested doesn't exist/i], severity: 'low' },
  { service: 'UserVoice', cname: ['uservoice.com'], body: [/This UserVoice subdomain is currently available/i], severity: 'high' },
  { service: 'Teamtailor', cname: ['teamtailor.com'], body: [/This career site is unavailable/i], severity: 'medium' },
  { service: 'Help Scout', cname: ['helpscoutdocs.com'], body: [/No settings were found for this company/i], severity: 'medium' },
  { service: 'Agile CRM', cname: ['agilecrm.com'], body: [/Sorry, this page is not available/i], severity: 'low' },
  { service: 'Canny', cname: ['canny.io'], body: [/Company Not Found/i], severity: 'medium' },
  { service: 'Smartling', cname: ['smartling.com'], body: [/Domain is not configured/i], severity: 'medium' },
  { service: 'Ngrok', cname: ['ngrok.io', 'ngrok-free.app'], body: [/Tunnel .* not found/i, /ngrok\.com/i], severity: 'high' },
]

const normalizeCname = (c) => String(c || '').replace(/\.$/, '').toLowerCase()

export function matchTakeover({ cnameChain = [], body = '', status = 0 } = {}) {
  const chain = cnameChain.map(normalizeCname)
  const text = String(body || '')
  const matches = []
  for (const fp of TAKEOVER_FINGERPRINTS) {
    const cnameHit = fp.cname.some((suffix) => chain.some((c) => c === suffix || c.endsWith(`.${suffix}`) || c.includes(suffix)))
    if (!cnameHit) continue
    const bodyHit = (fp.body || []).some((re) => re.test(text))
    matches.push({ service: fp.service, severity: fp.severity, cnameHit, bodyHit, status })
  }
  return matches
}

export function classifyChain(chain, body, status) {
  const matches = matchTakeover({ cnameChain: chain, body, status })
  if (matches.some((m) => m.bodyHit)) return { verdict: 'takeover-likely', matches }
  if (matches.length) return { verdict: 'cname-only', matches }
  return { verdict: 'none', matches }
}

/** 解析 CNAME 链（最多 6 跳），返回链与最终 A。 */
export async function resolveCnameChain(host, { servers = [], timeoutMs = 4000 } = {}) {
  const resolver = new dns.promises.Resolver({ timeout: timeoutMs, tries: 1 })
  if (servers.length) resolver.setServers(servers)
  const chain = []
  let current = host
  for (let i = 0; i < 6; i += 1) {
    try {
      const records = await resolver.resolveCname(current)
      const next = Array.isArray(records) ? records[0] : records
      if (!next) break
      chain.push(normalizeCname(next))
      current = next
    } catch {
      break
    }
  }
  let addresses = []
  try {
    addresses = await resolver.resolve4(current)
  } catch {
    addresses = []
  }
  let nxdomain = false
  if (!chain.length) {
    try {
      await resolver.resolve4(host)
    } catch (error) {
      nxdomain = error.code === 'ENOTFOUND' || error.code === 'ENODATA'
    }
  }
  return { chain, final: current, addresses, nxdomain }
}

export async function checkTakeover({ host, http = null, dnsServers = [], timeoutMs = 8000 } = {}) {
  const resolved = await resolveCnameChain(host, { servers: dnsServers, timeoutMs: Math.min(timeoutMs, 5000) })
  let body = ''
  let status = 0
  let url = ''
  let httpError = ''
  if (http) {
    for (const scheme of ['https', 'http']) {
      try {
        const res = await http.get(`${scheme}://${host}/`, { timeoutMs, redirect: true })
        body = res.text || ''
        status = res.status
        url = res.url
        break
      } catch (error) {
        httpError = error.code || error.message
      }
    }
  }
  const classified = classifyChain(resolved.chain, body, status)
  const findings = []
  if (classified.verdict === 'takeover-likely') {
    const service = classified.matches.filter((m) => m.bodyHit).map((m) => m.service).join(',')
    findings.push(
      finding({
        check: 'takeover',
        title: `子域可被接管：${host} → ${service}`,
        severity: 'high',
        confidence: 'likely',
        target: url || `https://${host}/`,
        evidence: { cnameChain: resolved.chain, addresses: resolved.addresses, status, service, excerpt: truncate(body.replace(/\s+/g, ' '), 200) },
        remediation: '删除悬空 CNAME，或在该服务上认领域名；建立子域下线流程与定期扫描。',
        refs: ['https://github.com/EdOverflow/can-i-take-over-xyz'],
        tags: ['takeover', 'dns'],
      }),
    )
  } else if (classified.verdict === 'cname-only') {
    findings.push(
      finding({
        check: 'takeover',
        title: `子域 CNAME 指向第三方服务（待确认）：${host}`,
        severity: 'low',
        confidence: 'tentative',
        target: url || `https://${host}/`,
        evidence: { cnameChain: resolved.chain, services: classified.matches.map((m) => m.service), status, httpError },
        remediation: '确认该托管资源仍归组织所有；不再使用时删除解析记录。',
        tags: ['takeover', 'dns'],
      }),
    )
  } else if (resolved.nxdomain) {
    findings.push(
      finding({
        check: 'takeover',
        title: `子域无解析（悬空线索）：${host}`,
        severity: 'info',
        confidence: 'confirmed',
        target: host,
        evidence: { cnameChain: resolved.chain, nxdomain: true },
        remediation: '若该名称曾指向第三方，请删除遗留 CNAME。',
        tags: ['takeover', 'dns'],
      }),
    )
  }
  return { host, ...resolved, url, status, matched: classified.matches, verdict: classified.verdict, findings, httpError }
}

export async function sweepTakeover({ hosts = [], http, threads = 12, dnsServers = [], timeoutMs = 8000, log = () => {} } = {}) {
  const limit = createLimiter(Math.max(1, Math.min(threads, 32)))
  const results = []
  for (const host of [...new Set(hosts)]) {
    const res = await limit(() => checkTakeover({ host, http, dnsServers, timeoutMs }).catch((error) => ({ host, error: error.message, findings: [] })))
    results.push(res)
  }
  const findings = results.flatMap((r) => r.findings || [])
  log(`takeover sweep: hosts=${results.length} findings=${findings.length}`)
  return { hosts: results.length, results, findings, at: nowIso() }
}

export function summarizeTakeover(result = {}) {
  const rows = result.results || (result.host ? [result] : [])
  const hits = rows.filter((r) => r.verdict === 'takeover-likely')
  const cnames = rows.filter((r) => r.verdict === 'cname-only')
  return [
    `takeover: hosts=${result.hosts ?? rows.length} likely=${hits.length} cname-only=${cnames.length}`,
    ...hits.map((r) => `[high] ${r.host} → ${r.matched.filter((m) => m.bodyHit).map((m) => m.service).join(',')}`),
    ...cnames.slice(0, 30).map((r) => `[low] ${r.host} → ${r.matched.map((m) => m.service).join(',')} (${r.cnameChain.join(' → ')})`),
  ].join('\n')
}