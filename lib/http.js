/**
 * HTTP 客户端
 *
 * 只用 node:http / node:https / node:tls，自带：
 *   - 作用域闸门（每个请求、每次重定向都过 ScopeGuard）
 *   - 速率 / 并发 / 重试 / 抖动
 *   - Cookie 罐（登录态复用）
 *   - gzip / deflate / br 自动解压
 *   - HTTP(S) 代理（http 直连 + https CONNECT 隧道）
 *   - 响应体截断（默认 512KB）
 *
 * 刻意不做：跟随 meta refresh、执行 JS（那是 scrapling 的活）。
 */
import http from 'node:http'
import https from 'node:https'
import net from 'node:net'
import tls from 'node:tls'
import zlib from 'node:zlib'
import { URL } from 'node:url'
import { createLimiter, nowIso, RateLimiter, sleep, truncate, normalizeUrl } from './util.js'
import { pickProfile, rotateProfile, jitterMs, Pacer } from './evade.js'

export class HttpError extends Error {
  constructor(message, code, detail = {}) {
    super(message)
    this.name = 'HttpError'
    this.code = code
    this.detail = detail
  }
}

const DEFAULT_PORTS = { 'http:': 80, 'https:': 443 }

function parseProxy(proxy) {
  if (!proxy) return null
  try {
    const u = new URL(proxy)
    return {
      protocol: u.protocol,
      host: u.hostname,
      port: Number(u.port || (u.protocol === 'https:' ? 443 : 8080)),
      auth: u.username ? `${decodeURIComponent(u.username)}:${decodeURIComponent(u.password || '')}` : '',
    }
  } catch {
    return null
  }
}

export class CookieJar {
  constructor() {
    this.byHost = new Map()
  }

  setFromResponse(url, setCookie) {
    if (!setCookie) return
    const list = Array.isArray(setCookie) ? setCookie : [setCookie]
    const host = normalizeUrl(url)?.hostname || ''
    if (!this.byHost.has(host)) this.byHost.set(host, new Map())
    const jar = this.byHost.get(host)
    for (const raw of list) {
      const [pair] = String(raw).split(';')
      const idx = pair.indexOf('=')
      if (idx <= 0) continue
      const name = pair.slice(0, idx).trim()
      const value = pair.slice(idx + 1).trim()
      if (/expires=Thu, 01 Jan 1970/i.test(raw) || value === 'deleted') jar.delete(name)
      else jar.set(name, value)
    }
  }

  header(url) {
    const host = normalizeUrl(url)?.hostname || ''
    const jar = this.byHost.get(host)
    if (!jar || !jar.size) return ''
    return [...jar.entries()].map(([k, v]) => `${k}=${v}`).join('; ')
  }

  set(url, name, value) {
    const host = normalizeUrl(url)?.hostname || ''
    if (!this.byHost.has(host)) this.byHost.set(host, new Map())
    this.byHost.get(host).set(name, value)
  }

  clear() {
    this.byHost.clear()
  }

  toJSON() {
    const out = {}
    for (const [host, jar] of this.byHost) out[host] = Object.fromEntries(jar)
    return out
  }
}

/**
 * 发一个原始请求（不处理重定向）。
 * @returns {Promise<{status:number, headers:object, body:Buffer, rawHeaders:string[], url:string, elapsedMs:number, truncated:boolean}>}
 */
function rawRequest(target, opts) {
  return new Promise((resolve, reject) => {
    const u = typeof target === 'string' ? new URL(target) : target
    const isHttps = u.protocol === 'https:'
    const lib = isHttps ? https : http
    const proxy = opts.proxy
    const port = Number(u.port || DEFAULT_PORTS[u.protocol])
    const timeout = opts.timeoutMs || 15000
    const started = Date.now()

    const headers = { ...(opts.headers || {}) }
    if (!Object.keys(headers).some((h) => h.toLowerCase() === 'host')) headers.Host = u.host
    if (!Object.keys(headers).some((h) => h.toLowerCase() === 'accept-encoding')) {
      headers['Accept-Encoding'] = 'gzip, deflate, br'
    }

    const done = (res, extra = {}) => {
      const chunks = []
      let size = 0
      let truncated = false
      res.on('data', (chunk) => {
        size += chunk.length
        if (opts.maxBodyBytes && size > opts.maxBodyBytes) {
          truncated = true
          chunks.push(chunk.subarray(0, Math.max(0, chunk.length - (size - opts.maxBodyBytes))))
          res.destroy()
          return
        }
        chunks.push(chunk)
      })
      res.on('end', () => finalize(res, chunks, truncated))
      res.on('close', () => finalize(res, chunks, truncated))
      res.on('error', (error) => reject(new HttpError(`响应流错误：${error.message}`, 'RESPONSE_STREAM', { url: u.href })))

      let settled = false
      function finalize(response, parts, wasTruncated) {
        if (settled) return
        settled = true
        let body = Buffer.concat(parts)
        const enc = String(response.headers['content-encoding'] || '').toLowerCase()
        try {
          if (enc.includes('gzip')) body = zlib.gunzipSync(body)
          else if (enc.includes('deflate')) body = zlib.inflateSync(body)
          else if (enc.includes('br')) body = zlib.brotliDecompressSync(body)
        } catch {
          /* 解压失败保留原始字节 */
        }
        resolve({
          status: response.statusCode || 0,
          headers: response.headers,
          rawHeaders: response.rawHeaders,
          body,
          url: u.href,
          elapsedMs: Date.now() - started,
          truncated: wasTruncated,
          ...extra,
        })
      }
    }

    let req
    try {
      if (proxy) {
        if (isHttps) {
          // CONNECT 隧道
          const connectReq = http.request({
            host: proxy.host,
            port: proxy.port,
            method: 'CONNECT',
            path: `${u.hostname}:${port}`,
            headers: proxy.auth ? { 'Proxy-Authorization': `Basic ${Buffer.from(proxy.auth).toString('base64')}` } : {},
            timeout,
          })
          connectReq.on('connect', (res, socket) => {
            if (res.statusCode !== 200) {
              socket.destroy()
              return reject(new HttpError(`代理 CONNECT 失败：${res.statusCode}`, 'PROXY_CONNECT', { url: u.href }))
            }
            const tlsSocket = tls.connect(
              { socket, servername: u.hostname, rejectUnauthorized: opts.rejectUnauthorized !== false },
              () => {
                const inner = https.request({
                  host: u.hostname,
                  port,
                  path: `${u.pathname}${u.search}`,
                  method: opts.method || 'GET',
                  headers,
                  createConnection: () => tlsSocket,
                  timeout,
                })
                inner.on('response', (res2) => done(res2, { viaProxy: 'connect' }))
                inner.on('error', (error) => reject(new HttpError(error.message, 'REQUEST_ERROR', { url: u.href })))
                inner.on('timeout', () => inner.destroy(new HttpError('超时', 'TIMEOUT', { url: u.href })))
                if (opts.body) inner.write(opts.body)
                inner.end()
              },
            )
            tlsSocket.on('error', (error) => reject(new HttpError(`TLS 隧道错误：${error.message}`, 'TLS', { url: u.href })))
          })
          connectReq.on('error', (error) => reject(new HttpError(`代理连接失败：${error.message}`, 'PROXY_CONNECT', { url: u.href })))
          connectReq.on('timeout', () => connectReq.destroy(new HttpError('代理超时', 'TIMEOUT')))
          connectReq.end()
          return
        }
        // http 走绝对 URI
        req = lib.request(
          {
            host: proxy.host,
            port: proxy.port,
            path: u.href,
            method: opts.method || 'GET',
            headers: {
              ...headers,
              ...(proxy.auth ? { 'Proxy-Authorization': `Basic ${Buffer.from(proxy.auth).toString('base64')}` } : {}),
            },
            timeout,
            rejectUnauthorized: opts.rejectUnauthorized !== false,
          },
          (res) => done(res, { viaProxy: 'absolute' }),
        )
      } else {
        req = lib.request(
          {
            protocol: u.protocol,
            hostname: u.hostname,
            port,
            path: `${u.pathname}${u.search}`,
            method: opts.method || 'GET',
            headers,
            timeout,
            rejectUnauthorized: opts.rejectUnauthorized !== false,
            servername: isHttps ? u.hostname : undefined,
          },
          (res) => done(res),
        )
      }
    } catch (error) {
      return reject(new HttpError(error.message, 'REQUEST_SETUP', { url: u.href }))
    }

    req.on('error', (error) => {
      const code = error.code === 'ECONNREFUSED' ? 'ECONNREFUSED' : error.code === 'ENOTFOUND' ? 'DNS' : 'REQUEST_ERROR'
      reject(new HttpError(error.message, code, { url: u.href }))
    })
    req.on('timeout', () => req.destroy(new HttpError(`请求超时 ${timeout}ms`, 'TIMEOUT', { url: u.href })))
    if (opts.body) req.write(opts.body)
    req.end()
  })
}

/** 原始 TCP 连接测试（端口存活）。 */
export function tcpCheck(host, port, timeoutMs = 3000) {
  return new Promise((resolve) => {
    const started = Date.now()
    const socket = net.connect({ host, port })
    const finish = (open, error) => {
      socket.removeAllListeners()
      socket.destroy()
      resolve({ host, port, open, elapsedMs: Date.now() - started, error: error || '' })
    }
    socket.setTimeout(timeoutMs)
    socket.once('connect', () => finish(true))
    socket.once('timeout', () => finish(false, 'timeout'))
    socket.once('error', (error) => finish(false, error.code || error.message))
  })
}

export class HttpClient {
  /**
   * @param {object} cfg     完整配置
   * @param {object} deps    { guard, ledger, log }
   */
  constructor(cfg, { guard = null, ledger = null, log = () => {} } = {}) {
    this.cfg = cfg
    this.guard = guard
    this.ledger = ledger
    this.log = log
    this.jar = new CookieJar()
    this.limiter = createLimiter(cfg.http.concurrency || 8)
    // ratePerSecond=0 表示不限速：把桶放大到无限，避免被 Math.max(1,0) 误当成 1 req/s
    this.rate = new RateLimiter({
      count: cfg.http.ratePerSecond > 0 ? Math.round(cfg.http.ratePerSecond) : Number.MAX_SAFE_INTEGER,
      windowMs: 1000,
    })
    this.pacer = new Pacer(cfg.http.jitterMs || 0)
    this.proxy = parseProxy(cfg.http.proxy)
    this.profileIndex = 0
    this.stats = { requests: 0, errors: 0, scopeDenied: 0, bytes: 0, byHost: {}, startedAt: Date.now() }
  }

  _headers(url, extra = {}) {
    const base = this.cfg.evade?.enabled === false ? pickProfile('scanner') : rotateProfile(this.cfg.evade?.headerProfiles || ['chrome'], this.profileIndex)
    const ua = this.cfg.http.userAgent
    const headers = {
      ...base,
      ...(ua ? { 'User-Agent': ua } : {}),
      ...(this.cfg.http.headers || {}),
      ...extra,
    }
    const cookie = this.jar.header(url)
    if (cookie && !Object.keys(headers).some((h) => h.toLowerCase() === 'cookie')) headers.Cookie = cookie
    if (!Object.keys(headers).some((h) => h.toLowerCase() === 'connection')) headers.Connection = 'close'
    return headers
  }

  async _wait(url) {
    const host = normalizeUrl(url)?.hostname || 'default'
    const wait = this.rate.take(host)
    if (wait > 0) await sleep(wait)
    if (this.cfg.http.jitterMs) await sleep(jitterMs([0, this.cfg.http.jitterMs]))
    await this.pacer.wait()
  }

  /**
   * 主入口。
   * @param {string} url
   * @param {object} opts { method, headers, body, redirect, timeoutMs, maxBodyBytes, guard:boolean, identity }
   */
  async request(url, opts = {}) {
    const method = String(opts.method || 'GET').toUpperCase()
    const followRedirects = opts.redirect !== false
    const maxRedirects = opts.maxRedirects ?? this.cfg.http.maxRedirects
    let current = normalizeUrl(url)
    if (!current) throw new HttpError(`非法 URL：${url}`, 'BAD_URL')

    // 作用域
    if (this.guard && opts.guard !== false) {
      const verdict = this.guard.check(current)
      if (!verdict.allowed) {
        this.stats.scopeDenied += 1
        await this.ledger?.log('http.denied', { target: current.href, reason: verdict.reason })
        throw new ScopeAccessError(verdict)
      }
      const wait = this.guard.consume(1)
      if (wait > 0) await sleep(wait)
    }

    if (this.cfg.dryRun) {
      this.stats.requests += 1
      await this.ledger?.log('http.dryrun', { target: current.href, method })
      return {
        url: current.href,
        status: 0,
        headers: {},
        rawHeaders: [],
        body: Buffer.alloc(0),
        text: '',
        length: 0,
        truncated: false,
        elapsedMs: 0,
        dryRun: true,
        at: nowIso(),
      }
    }

    let redirects = 0
    let body = opts.body
    for (;;) {
      const headers = this._headers(current.href, opts.headers)
      const rejectUnauthorized = !this.cfg.http.insecureTLS
      this.profileIndex += 1
      this.stats.requests += 1
      const hostKey = current.hostname
      this.stats.byHost[hostKey] = (this.stats.byHost[hostKey] || 0) + 1

      await this._wait(current.href)
      let res
      try {
        res = await this._withRetry(() =>
          rawRequest(current.href, {
            method,
            headers,
            body,
            timeoutMs: opts.timeoutMs || this.cfg.http.timeoutMs,
            maxBodyBytes: opts.maxBodyBytes ?? this.cfg.http.maxBodyBytes,
            proxy: opts.noProxy ? null : this.proxy,
            rejectUnauthorized,
          }),
        )
      } catch (error) {
        this.stats.errors += 1
        await this.ledger?.log('http.error', { target: current.href, method, error: error.message, code: error.code })
        throw error
      }

      this.jar.setFromResponse(current.href, res.headers['set-cookie'])
      this.stats.bytes += res.body.length

      if (followRedirects && [301, 302, 303, 307, 308].includes(res.status)) {
        const loc = res.headers.location
        if (!loc) return this._shape(res, current.href)
        if (redirects >= maxRedirects) {
          return this._shape(res, current.href, { redirectLimit: true })
        }
        const next = normalizeUrl(loc, current.href)
        if (!next) return this._shape(res, current.href)
        if (this.guard && this.cfg.http.verifyRedirectScope && opts.guard !== false) {
          const verdict = this.guard.check(next)
          if (!verdict.allowed) {
            await this.ledger?.log('http.redirect-denied', { from: current.href, to: next.href, reason: verdict.reason })
            return this._shape(res, current.href, { redirectBlocked: next.href })
          }
        }
        redirects += 1
        current = next
        if ([301, 302, 303].includes(res.status) && method !== 'GET' && method !== 'HEAD') {
          // 经典行为：POST → GET
          body = undefined
        }
        continue
      }
      return this._shape(res, current.href, { redirects })
    }
  }

  async _withRetry(fn) {
    const retries = Math.max(0, this.cfg.http.retries || 0)
    let last
    for (let i = 0; i <= retries; i += 1) {
      try {
        return await fn()
      } catch (error) {
        last = error
        const retryable = ['TIMEOUT', 'REQUEST_ERROR', 'ECONNREFUSED', 'RESPONSE_STREAM'].includes(error.code)
        if (!retryable || i === retries) break
        await sleep(200 * (i + 1) + jitterMs([0, 200]))
      }
    }
    throw last
  }

  _shape(res, finalUrl, extra = {}) {
    const text = this._decode(res.body, res.headers)
    return {
      url: finalUrl,
      status: res.status,
      headers: res.headers,
      rawHeaders: res.rawHeaders,
      body: res.body,
      text,
      length: res.body.length,
      truncated: Boolean(res.truncated),
      elapsedMs: res.elapsedMs,
      viaProxy: res.viaProxy || null,
      at: nowIso(),
      ...extra,
    }
  }

  _decode(buffer, headers) {
    const ct = String(headers['content-type'] || '')
    const m = ct.match(/charset=([\w-]+)/i)
    const charset = (m ? m[1] : 'utf-8').toLowerCase()
    try {
      if (charset === 'gbk' || charset === 'gb2312') {
        // Windows 中文站常见；用 TextDecoder 兜底
        return new TextDecoder('gbk').decode(buffer)
      }
      return new TextDecoder(charset).decode(buffer)
    } catch {
      return buffer.toString('utf8')
    }
  }

  get(url, opts = {}) {
    return this.request(url, { ...opts, method: 'GET' })
  }

  post(url, body, opts = {}) {
    const isJson = opts.json === true
    const payload = isJson ? JSON.stringify(body) : body
    return this.request(url, {
      ...opts,
      method: opts.method || 'POST',
      body: typeof payload === 'string' || Buffer.isBuffer(payload) ? payload : String(payload ?? ''),
      headers: {
        ...(isJson ? { 'Content-Type': 'application/json' } : {}),
        ...(payload ? { 'Content-Length': Buffer.byteLength(payload) } : {}),
        ...(opts.headers || {}),
      },
    })
  }

  /** 并发抓取，失败不抛出，返回 Map<url, result|error>。 */
  async batch(urls = [], { concurrency = this.cfg.http.concurrency, ...opts } = {}) {
    const limit = createLimiter(concurrency)
    const out = []
    await Promise.all(
      urls.map((url) =>
        limit(async () => {
          try {
            out.push({ url, ok: true, res: await this.get(url, opts) })
          } catch (error) {
            out.push({ url, ok: false, error: error.message, code: error.code })
          }
        }),
      ),
    )
    return out
  }

  summary() {
    return {
      ...this.stats,
      elapsedMs: Date.now() - this.stats.startedAt,
      proxy: this.proxy ? `${this.proxy.host}:${this.proxy.port}` : 'direct',
      cookies: Object.keys(this.jar.toJSON()).length,
    }
  }

  describe() {
    const s = this.summary()
    return [
      `requests   : ${s.requests}  errors=${s.errors}  scopeDenied=${s.scopeDenied}`,
      `bytes      : ${s.bytes}`,
      `proxy      : ${s.proxy}`,
      `insecureTLS: ${this.cfg.http.insecureTLS}`,
      `timeout    : ${this.cfg.http.timeoutMs}ms  retries=${this.cfg.http.retries}`,
      `hosts      : ${truncate(JSON.stringify(s.byHost), 300)}`,
    ].join('\n')
  }
}

export class ScopeAccessError extends HttpError {
  constructor(verdict) {
    super(`目标不在授权范围内：${verdict.host || ''} (${verdict.reason})`, 'SCOPE_DENIED', verdict)
    this.name = 'ScopeAccessError'
    this.verdict = verdict
  }
}

export { rawRequest }