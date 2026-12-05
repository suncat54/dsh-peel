/**
 * OAST —— 本地带外回调收集器
 *
 * SSRF / 盲注 / XXE 类漏洞没有回显，需要目标主动回连。这里起一个只监听回环地址的
 * HTTP 服务，给每条测试发一个唯一 token 的 URL，命中即证明"目标替我们发了请求"。
 *
 * 若配置了 probe.oastDomain（自建公网回调域名 / interactsh 之类），URL 用外部域名，
 * 但命中仍只能从本地服务读到 —— 外部命中需要用户自己把日志导回来，工具不伪造结论。
 */
import http from 'node:http'
import { randomBytes } from 'node:crypto'
import { nowIso, truncate } from './util.js'

export class OastServer {
  constructor({ host = '127.0.0.1', port = 0, domain = '' } = {}) {
    this.host = host
    this.port = port
    this.domain = domain
    this.tokens = new Map()
    this.hits = []
    this.server = null
    this.startedAt = null
  }

  static async start(opts = {}) {
    const oast = new OastServer(opts)
    await oast.listen()
    return oast
  }

  async listen() {
    this.server = http.createServer((req, res) => {
      try {
        const u = new URL(req.url, `http://${this.host}:${this.port}`)
        const token = u.pathname.split('/').filter(Boolean).pop() || 'unknown'
        const record = {
          token,
          method: req.method,
          path: u.pathname,
          query: u.search,
          headers: req.headers,
          ip: req.socket.remoteAddress,
          at: nowIso(),
          bodyPreview: '',
        }
        const entry = this.tokens.get(token)
        if (entry) {
          entry.hits += 1
          entry.lastHitAt = record.at
        }
        this.hits.push(record)
        res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' })
        res.end('ok')
      } catch {
        res.writeHead(400)
        res.end('bad')
      }
    })
    await new Promise((resolve, reject) => {
      this.server.once('error', reject)
      this.server.listen(this.port, this.host, () => {
        this.port = this.server.address().port
        this.startedAt = nowIso()
        resolve()
      })
    })
    return this
  }

  /** 生成一次性 token 与其回调 URL。 */
  newToken(label = 'probe') {
    const token = `${label}-${randomBytes(6).toString('hex')}`
    this.tokens.set(token, { label, hits: 0, createdAt: nowIso(), lastHitAt: null })
    const hostPart = this.domain || `${this.host}:${this.port}`
    const scheme = this.domain ? 'http' : 'http'
    return { token, url: `${scheme}://${hostPart}/o/${token}` }
  }

  hitCount(token) {
    return this.hits.filter((h) => h.token === token).length
  }

  /** 轮询等待回调（默认等到超时）。 */
  async waitFor(token, timeoutMs = 6000, intervalMs = 250) {
    const deadline = Date.now() + timeoutMs
    while (Date.now() < deadline) {
      if (this.hitCount(token) > 0) return true
      await new Promise((r) => setTimeout(r, intervalMs))
    }
    return false
  }

  summary(limit = 20) {
    return {
      startedAt: this.startedAt,
      listening: this.server ? `${this.host}:${this.port}` : null,
      domain: this.domain || null,
      tokens: this.tokens.size,
      hits: this.hits.length,
      recent: this.hits.slice(-limit).map((h) => ({
        token: h.token,
        method: h.method,
        path: truncate(h.path, 200),
        ip: h.ip,
        at: h.at,
      })),
    }
  }

  async close() {
    if (!this.server) return
    await new Promise((resolve) => this.server.close(resolve))
    this.server = null
  }
}

/** 无 OAST 时的占位：返回不可用原因，调用方据此降级为"仅回显检测"。 */
export function disabledOast(reason = 'oast-disabled') {
  return {
    available: false,
    reason,
    newToken: (label) => ({ token: `${label}-local`, url: `http://127.0.0.1:1/${label}` }),
    hitCount: () => 0,
    waitFor: async () => false,
    summary: () => ({ available: false, reason }),
    close: async () => {},
  }
}