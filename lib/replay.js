/**
 * 请求重放与差分复测（v4.2）
 *
 * 对标 Burp Repeater 与 peel 自带的 ledger 差分：
 *   - 从审计账本捞出指定 action/target 的请求记录，重建请求并重放；
 *   - 从 HAR 批量重放；
 *   - 两次（或多份）响应做差分：状态码、长度、正文相似度、关键标记是否还在。
 *
 * 只读重放：默认沿用记录里的方法与参数；不补写新的利用动作。
 */
import { normalizeUrl, safeJsonParse, sha256, truncate, unique } from './util.js'
import { diceSimilarity } from './diff.js'

/** 从账本记录里还原请求描述。 */
export function requestFromLedgerRecord(rec = {}) {
  const detail = rec.detail || rec
  const url = detail.target || detail.url
  if (!url) return null
  return {
    method: String(detail.method || 'GET').toUpperCase(),
    url,
    headers: detail.headers || {},
    body: detail.body || '',
    at: rec.ts || '',
    seq: rec.seq,
    action: rec.action,
  }
}

/** 解析 HAR 为可重放请求列表。 */
export function requestsFromHar(har) {
  const entries = Array.isArray(har?.log?.entries) ? har.log.entries : []
  return entries.map((e) => {
    const req = e.request || {}
    const headers = Object.fromEntries((req.headers || []).map((h) => [h.name, h.value]))
    const body = req.postData?.text || ''
    return { method: req.method || 'GET', url: req.url, headers, body, startedAt: e.startedDateTime || '' }
  })
}

/** 重放单条请求。 */
export async function replayOne(http, req, { timeoutMs } = {}) {
  const res = await http
    .request(req.url, { method: req.method, body: req.body, headers: req.headers, timeoutMs })
    .catch((e) => ({ error: e.message, status: 0, text: '', headers: {}, length: 0, elapsedMs: 0 }))
  return {
    ...req,
    status: res.status,
    length: res.length ?? String(res.text || '').length,
    elapsedMs: res.elapsedMs || 0,
    text: String(res.text || ''),
    headers: res.headers || {},
    sha256: sha256(res.body || res.text || ''),
    error: res.error || '',
  }
}

/**
 * 差分对比两份重放结果。
 * @returns {{statusChanged, lengthDelta, similarity, markerPresent, summary}}
 */
export function diffReplay(before, after, { marker = '' } = {}) {
  const similarity = diceSimilarity(String(before?.text || ''), String(after?.text || ''))
  const statusChanged = before?.status !== after?.status
  const lengthDelta = (after?.length || 0) - (before?.length || 0)
  const markerPresent = marker ? String(after?.text || '').includes(marker) : null
  const summary = [
    `status ${before?.status ?? '?'} → ${after?.status ?? '?'}`,
    `length ${before?.length ?? '?'} → ${after?.length ?? '?'} (Δ${lengthDelta})`,
    `similarity ${similarity.toFixed(3)}`,
  ]
  if (marker) summary.push(`marker ${markerPresent ? 'present' : 'absent'}`)
  return { statusChanged, lengthDelta, similarity, markerPresent, summary: summary.join('；') }
}

/**
 * 批量重放账本记录，按 target 分组做前后差分（复测场景：修复后重跑）。
 * @param {object} opts { http, records, filter, marker, timeoutMs }
 */
export async function replayLedger(http, { records = [], filter = {}, marker = '', timeoutMs } = {}) {
  const reqs = records.map(requestFromLedgerRecord).filter(Boolean)
  const picked = reqs.filter((r) => {
    if (filter.action && r.action !== filter.action) return false
    if (filter.target && !r.url.includes(filter.target)) return false
    return true
  })
  const results = []
  for (const req of picked) {
    const after = await replayOne(http, req, { timeoutMs })
    results.push({ request: req, replay: after })
  }
  return { total: results.length, results }
}

/**
 * 从账本文本解析记录（供 CLI/测试直接读 audit.jsonl）。
 */
export function parseLedgerText(text = '') {
  return String(text)
    .split('\n')
    .filter(Boolean)
    .map((line) => safeJsonParse(line))
    .filter(Boolean)
}

export function summarizeReplay(result = {}) {
  return [
    `replayed=${result.total}`,
    ...(result.results || []).slice(0, 20).map((r) => `  ${r.replay.status} ${r.request.method} ${truncate(r.request.url, 90)}`),
  ].join('\n')
}
