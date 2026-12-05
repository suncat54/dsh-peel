/**
 * 证据层（v3）
 *
 * 每个 Finding 除了"结论"，还要能回答：**怎么复现、看到了什么**。
 * 这里给每条发现补三样东西：
 *   request  方法/URL/头/体（Cookie、Authorization 打码）
 *   response 状态/长度/响应头/正文摘要/sha256
 *   repro    可直接粘贴的 curl
 *
 * 原文不落盘（除显式 --save-evidence），报告里只放摘要 + 哈希，既能核对又不搬数据。
 */
import { sha256, truncate, redact } from './util.js'
import { promises as fsp } from 'node:fs'
import path from 'node:path'

const SENSITIVE = /^(authorization|cookie|set-cookie|x-api-key|api-key|x-auth-token|proxy-authorization)$/i

export function sanitizeHeaders(headers = {}) {
  const out = {}
  for (const [k, v] of Object.entries(headers || {})) {
    out[k] = SENSITIVE.test(k) ? '***' : Array.isArray(v) ? v.join(' | ') : String(v)
  }
  return out
}

function shellQuote(value) {
  return `'${String(value).replace(/'/g, "'\\''")}'`
}

/** 生成可重放的 curl；敏感头用占位符，复制时自己填。 */
export function curlFor({ url, method = 'GET', headers = {}, body = '' } = {}) {
  const parts = ['curl', '-i', '-sS', '-X', method.toUpperCase(), shellQuote(url)]
  for (const [k, v] of Object.entries(headers || {})) {
    if (SENSITIVE.test(k)) parts.push('-H', shellQuote(`${k}: <REDACTED>`))
    else parts.push('-H', shellQuote(`${k}: ${v}`))
  }
  if (body) parts.push('--data-raw', shellQuote(truncate(body, 2000)))
  return parts.join(' ')
}

export function requestRecord({ url, method = 'GET', headers = {}, body = '' } = {}) {
  const safeBody = body ? truncate(redact(String(body)), 1000) : ''
  return { method: String(method).toUpperCase(), url, headers: sanitizeHeaders(headers), body: safeBody }
}

export function responseRecord(res, { excerpt = 400 } = {}) {
  if (!res) return null
  const text = String(res.text || '')
  return {
    status: res.status,
    length: res.length ?? text.length,
    elapsedMs: res.elapsedMs,
    contentType: res.headers?.['content-type'] || '',
    server: res.headers?.server || '',
    sha256: sha256(res.body || text),
    excerpt: truncate(text.replace(/\s+/g, ' '), excerpt),
  }
}

/**
 * 给 Finding 补 request/response/repro。
 * @returns {object} 同一个 finding（便于链式）
 */
export function attachEvidence(finding, { request, response, note = '' } = {}) {
  if (!finding) return finding
  const evidence = { ...(finding.evidence || {}) }
  if (request) {
    evidence.request = requestRecord(request)
    evidence.repro = curlFor(request)
  }
  if (response) evidence.response = responseRecord(response, { excerpt: 400 })
  if (note) evidence.note = note
  finding.evidence = evidence
  return finding
}

export function attachFromResponse(finding, { url, method = 'GET', headers = {}, body = '', res, note } = {}) {
  return attachEvidence(finding, { request: { url, method, headers, body }, response: res, note })
}

/** 证据可复核性评分：有没有请求、响应、重放命令、哈希。 */
export function evidenceScore(finding) {
  const e = finding?.evidence || {}
  let score = 0
  if (e.request?.url) score += 1
  if (e.response?.status !== undefined) score += 1
  if (e.response?.sha256) score += 1
  if (e.repro) score += 1
  return score
}

/**
 * 把请求/响应写成可归档的文本（脱敏头 + 截断正文），并记到 evidence.artifact。
 * 交付包里 evidence/ 目录就是这些文件。
 */
export async function saveExchange(dir, finding, { bodyLimit = 2000 } = {}) {
  const e = finding?.evidence || {}
  if (!e.request?.url) return ''
  await fsp.mkdir(dir, { recursive: true })
  const file = path.join(dir, `${finding.id || sha256(e.request.url).slice(0, 16)}.txt`)
  const headerLines = Object.entries(e.request.headers || {}).map(([k, v]) => `${k}: ${v}`)
  const res = e.response || {}
  const text = [
    `# ${finding.title || finding.check}`,
    `# target: ${finding.target || e.request.url}`,
    `# captured: ${finding.at || ''}`,
    '',
    `> ${e.request.method} ${e.request.url}`,
    ...headerLines,
    '',
    e.request.body ? truncate(e.request.body, 1000) : '',
    '',
    '--- response ---',
    `status: ${res.status ?? ''}`,
    `length: ${res.length ?? ''}`,
    `sha256: ${res.sha256 || ''}`,
    `content-type: ${res.contentType || ''}`,
    `server: ${res.server || ''}`,
    '',
    truncate(res.excerpt || '', bodyLimit),
    '',
  ].join('\n')
  await fsp.writeFile(file, text)
  finding.evidence = { ...e, artifact: file }
  return file
}

/** 给 finding 挂截图（Scrapling 可用时）。 */
export async function attachScreenshot(finding, bridge, dir, { timeoutMs = 60000 } = {}) {
  if (!bridge || !finding?.target) return ''
  try {
    await fsp.mkdir(dir, { recursive: true })
    const outPath = path.join(dir, `${finding.id || sha256(finding.target).slice(0, 16)}.png`)
    const res = await bridge.screenshot(finding.target, { outPath, timeoutMs })
    if (res.ok === false) {
      finding.evidence = { ...(finding.evidence || {}), screenshotNote: `${res.code || 'ERROR'}: ${res.error}` }
      return ''
    }
    finding.evidence = { ...(finding.evidence || {}), screenshot: outPath }
    return outPath
  } catch (error) {
    finding.evidence = { ...(finding.evidence || {}), screenshotNote: error.message }
    return ''
  }
}