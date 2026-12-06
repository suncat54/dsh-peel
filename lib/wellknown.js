/**
 * .well-known 与站点声明文件审计
 *
 * 覆盖：security.txt（RFC 9116）、OpenID 配置、JWKS、assetlinks、
 *       apple-app-site-association、change-password、host-meta、mta-sts、
 *       robots.txt、sitemap.xml、crossdomain.xml。
 *
 * 这些文件不是漏洞，但决定了应急联系方式、认证信任链与抓取边界，是白帽评估的"低成本高价值"面。
 */
import { finding } from './probe.js'
import { createLimiter, nowIso, safeJsonParse, truncate } from './util.js'

export const WELL_KNOWN_PATHS = [
  { path: '/.well-known/security.txt', name: 'security.txt', kind: 'security-txt' },
  { path: '/security.txt', name: 'security.txt（根目录）', kind: 'security-txt' },
  { path: '/.well-known/openid-configuration', name: 'OpenID Provider 配置', kind: 'openid' },
  { path: '/.well-known/jwks.json', name: 'JWKS 公钥集', kind: 'jwks' },
  { path: '/.well-known/assetlinks.json', name: 'Android assetlinks', kind: 'assetlinks' },
  { path: '/.well-known/apple-app-site-association', name: 'Apple 应用关联', kind: 'apple' },
  { path: '/.well-known/change-password', name: '改密入口', kind: 'change-password' },
  { path: '/.well-known/host-meta', name: 'host-meta', kind: 'host-meta' },
  { path: '/.well-known/mta-sts.txt', name: 'MTA-STS 策略', kind: 'mta-sts' },
  { path: '/.well-known/gpc.json', name: 'GPC 声明', kind: 'gpc' },
  { path: '/robots.txt', name: 'robots.txt', kind: 'robots' },
  { path: '/sitemap.xml', name: 'sitemap.xml', kind: 'sitemap' },
  { path: '/crossdomain.xml', name: 'crossdomain.xml', kind: 'crossdomain' },
  { path: '/clientaccesspolicy.xml', name: 'clientaccesspolicy.xml', kind: 'clientaccess' },
]

export function parseSecurityTxt(text) {
  const fields = {}
  for (const line of String(text || '').split(/\r?\n/)) {
    if (!line.trim() || line.trim().startsWith('#')) continue
    const idx = line.indexOf(':')
    if (idx <= 0) continue
    const key = line.slice(0, idx).trim().toLowerCase()
    const value = line.slice(idx + 1).trim()
    if (!fields[key]) fields[key] = []
    fields[key].push(value)
  }
  const expires = fields.expires?.[0] || ''
  const expiresAt = expires ? new Date(expires) : null
  const expired = expiresAt ? Number.isFinite(expiresAt.getTime()) && expiresAt.getTime() < Date.now() : false
  return {
    present: true,
    fields,
    contact: fields.contact || [],
    expires,
    expired,
    canonical: fields.canonical || [],
    policy: fields.policy || [],
    invalidDate: Boolean(expires && !Number.isFinite(expiresAt.getTime())),
  }
}

const SENSITIVE_HINTS = /(admin|backup|internal|private|config|secret|db|database|staging|test|\.git|\.env|actuator|swagger|api\/v\d)/i

export async function scanWellKnown({ http, base, paths = WELL_KNOWN_PATHS, threads = 6, timeoutMs = 8000 } = {}) {
  const limit = createLimiter(threads)
  const results = []
  const findings = []
  for (const item of paths) {
    const res = await limit(async () => {
      try {
        return await http.get(new URL(item.path, base).href, { timeoutMs })
      } catch (error) {
        if (error.code === 'SCOPE_DENIED' || error.code === 'SCOPE_BUDGET') throw error
        return { error: error.code || error.message, status: 0, url: new URL(item.path, base).href, text: '', headers: {} }
      }
    })
    const entry = { ...item, url: res.url, status: res.status, type: res.headers?.['content-type'] || '', bytes: res.length || 0 }
    results.push(entry)
    if (res.status !== 200 || res.error) continue
    const text = res.text || ''

    if (item.kind === 'security-txt') {
      const parsed = parseSecurityTxt(text)
      entry.parsed = parsed
      if (parsed.expired) {
        findings.push(finding({ check: 'security-txt', title: 'security.txt 已过期', severity: 'medium', confidence: 'confirmed', target: res.url, evidence: { expires: parsed.expires, contact: parsed.contact }, remediation: '更新 Expires（建议不超过一年）并复核联系人。', refs: ['https://www.rfc-editor.org/rfc/rfc9116'], tags: ['well-known', 'security-txt'] }))
      }
      if (!parsed.contact.length) {
        findings.push(finding({ check: 'security-txt', title: 'security.txt 缺少 Contact', severity: 'low', confidence: 'confirmed', target: res.url, evidence: { fields: parsed.fields }, remediation: '按 RFC 9116 至少提供一个 Contact。', tags: ['well-known', 'security-txt'] }))
      }
      if (parsed.invalidDate) {
        findings.push(finding({ check: 'security-txt', title: 'security.txt 的 Expires 不是合法时间', severity: 'low', confidence: 'confirmed', target: res.url, evidence: { expires: parsed.expires }, remediation: '使用 ISO 8601 UTC 时间。', tags: ['well-known', 'security-txt'] }))
      }
    }

    if (item.kind === 'openid') {
      const json = safeJsonParse(text, null)
      if (json) {
        entry.parsed = { issuer: json.issuer, authorization_endpoint: json.authorization_endpoint, token_endpoint: json.token_endpoint, scopes: json.scopes_supported }
        try {
          const issuerHost = json.issuer ? new URL(json.issuer).host : ''
          if (issuerHost && issuerHost !== new URL(base).host) {
            findings.push(finding({ check: 'well-known', title: 'OpenID issuer 与站点域名不一致', severity: 'low', confidence: 'likely', target: res.url, evidence: entry.parsed, remediation: '确认 issuer 是否为独立 IdP；若为多租户配置需在校验侧固定。', tags: ['well-known', 'oidc'] }))
          }
        } catch {
          /* issuer 不是合法 URL 时忽略 */
        }
      }
    }

    if (item.kind === 'crossdomain' || item.kind === 'clientaccess') {
      if (/allow-access-from\s+domain\s*=\s*["']\*["']/i.test(text) || /<domain\s+uri\s*=\s*["']\*["']/i.test(text)) {
        findings.push(finding({ check: 'well-known', title: '跨域策略允许任意来源（*）', severity: 'medium', confidence: 'confirmed', target: res.url, evidence: { excerpt: truncate(text.replace(/\s+/g, ' '), 300) }, remediation: '改为显式域名白名单。', tags: ['well-known', 'cors'] }))
      }
    }

    if (item.kind === 'robots') {
      const disallow = [...String(text).matchAll(/^\s*Disallow:\s*(\S+)/gim)].map((m) => m[1])
      const sensitive = disallow.filter((d) => SENSITIVE_HINTS.test(d))
      entry.parsed = { disallow: disallow.slice(0, 50), sensitive }
      if (sensitive.length) {
        findings.push(finding({ check: 'well-known', title: 'robots.txt 暴露敏感路径线索', severity: 'info', confidence: 'confirmed', target: res.url, evidence: { paths: sensitive.slice(0, 20) }, remediation: 'robots 不是访问控制；这些路径也应做鉴权，且不必在 robots 里列出。', tags: ['well-known', 'recon'] }))
      }
    }

    if (item.kind === 'mta-sts') {
      entry.parsed = { mode: (String(text).match(/mode:\s*(\w+)/) || [])[1] || '' }
      if (!/mode:\s*(enforce|testing)/i.test(text)) {
        findings.push(finding({ check: 'well-known', title: 'MTA-STS 策略未启用', severity: 'low', confidence: 'confirmed', target: res.url, evidence: { excerpt: truncate(text.replace(/\s+/g, ' '), 200) }, remediation: '发布 mode: enforce（先 testing 观察）。', tags: ['well-known', 'email'] }))
      }
    }
  }

  const hasSecurityTxt = results.some((r) => r.kind === 'security-txt' && r.status === 200)
  if (!hasSecurityTxt) {
    findings.push(finding({ check: 'security-txt', title: '未发布 security.txt', severity: 'info', confidence: 'confirmed', target: base, evidence: { tried: results.filter((r) => r.kind === 'security-txt').map((r) => r.url) }, remediation: '发布 /.well-known/security.txt，写明联系人与有效期。', refs: ['https://www.rfc-editor.org/rfc/rfc9116'], tags: ['well-known', 'security-txt'] }))
  }

  return { base, results, findings, at: nowIso() }
}

export function summarizeWellKnown(result = {}) {
  const present = (result.results || []).filter((r) => r.status === 200)
  return [
    `well-known ${result.base}  present=${present.length}/${(result.results || []).length}`,
    ...present.map((r) => `200 ${r.path}  ${r.bytes}B  ${r.type}`),
    ...(result.findings || []).map((f) => `[${f.severity}] ${f.title}`),
  ].join('\n')
}