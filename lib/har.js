/**
 * HAR 导入（v3）
 *
 * 把 Burp / Chrome DevTools / mitmproxy 导出的 HAR 读成"真实流量清单"：
 *   - 请求方法、URL、状态、MIME、响应大小
 *   - 去重后的 host / URL / 参数
 *   - 从响应体里抽接口与疑似密钥（脱敏后只报类型）
 *
 * 这样就能"Burp 手动点一遍 → HAR 丢进来 → peel 只测真实存在的入口"，
 * 不必拿字典去猜。只读文件，不发任何请求。
 */
import { extractEndpoints, extractTitle } from './recon.js'
import { redact, truncate, unique } from './util.js'

function headerValue(headers, name) {
  const hit = (headers || []).find((h) => String(h.name).toLowerCase() === name.toLowerCase())
  return hit ? hit.value : ''
}

/**
 * @param {object} har 解析后的 HAR JSON
 */
export function parseHar(har) {
  const entries = Array.isArray(har?.log?.entries) ? har.log.entries : []
  const rows = []
  const hosts = new Set()
  const urls = new Set()
  const params = new Set()
  const endpoints = new Set()
  const secrets = []

  for (const entry of entries) {
    const req = entry.request || {}
    const res = entry.response || {}
    let host = ''
    try {
      const u = new URL(req.url)
      host = u.host
      hosts.add(host)
      for (const key of u.searchParams.keys()) params.add(key)
    } catch {
      continue
    }
    urls.add(req.url.split('#')[0])
    const mime = (res.content?.mimeType || headerValue(res.headers, 'content-type') || '').split(';')[0]
    const body = res.content?.text || ''
    rows.push({
      method: req.method || 'GET',
      url: req.url,
      status: res.status || 0,
      mime,
      size: Number(res.content?.size ?? body.length ?? 0),
      startedAt: entry.startedDateTime || '',
    })
    if (body && /json|html|javascript|xml/i.test(mime)) {
      const found = extractEndpoints(body, { base: req.url })
      for (const endpoint of found.endpoints) endpoints.add(endpoint)
      for (const secret of found.secrets || []) secrets.push({ ...secret, url: req.url, preview: redact(secret.preview) })
    }
  }

  return {
    entries: rows,
    total: rows.length,
    hosts: [...hosts].sort(),
    urls: [...urls],
    params: [...params].sort(),
    endpoints: [...endpoints].slice(0, 500),
    secrets: secrets.slice(0, 50),
    statuses: rows.reduce((acc, r) => ((acc[r.status] = (acc[r.status] || 0) + 1), acc), {}),
  }
}

export function summarizeHar(result, limit = 20) {
  const lines = [
    `har entries=${result.total} hosts=${result.hosts.length} urls=${result.urls.length} params=${result.params.length} endpoints=${result.endpoints.length}`,
    `hosts: ${result.hosts.slice(0, 20).join(', ')}`,
    `statuses: ${Object.entries(result.statuses).map(([k, v]) => `${k}:${v}`).join(' ')}`,
  ]
  for (const row of result.entries.slice(0, limit)) lines.push(`  ${row.status}  ${row.method.padEnd(6)} ${truncate(row.url, 100)}`)
  if (result.secrets.length) lines.push(`secrets: ${unique(result.secrets.map((s) => s.type)).join(', ')} (${result.secrets.length})`)
  return lines.join('\n')
}

export { extractTitle }