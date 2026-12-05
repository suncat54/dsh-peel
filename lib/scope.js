/**
 * 作用域守卫（scope guard）
 *
 * 这是整个插件的第一道闸：任何请求在发出前都要过 `ScopeGuard.check()`。
 * 两种模式：
 *   guard —— 默认。只允许清单里的 host / CIDR / 端口 / 路径，exclude 优先。
 *   open  —— 不做目标校验（自建靶场、CTF、已获授权的红队演练）。
 *
 * 清单同时记录授权信息（授权人、工单号、到期时间）。到期即拒绝，避免"一次授权跑三年"。
 */
import path from 'node:path'
import { readJson } from './util.js'
import { matchHost, matchPath, normalizeUrl, cidrContains, isIp, nowIso } from './util.js'

export class ScopeError extends Error {
  constructor(message, code = 'SCOPE_DENIED', detail = {}) {
    super(message)
    this.name = 'ScopeError'
    this.code = code
    this.detail = detail
  }
}

/** 把简写目标（字符串）规范成对象。 */
function normalizeTarget(t) {
  if (typeof t === 'string') {
    const s = t.trim()
    if (!s) return null
    const u = /^[a-z]+:\/\//i.test(s) ? normalizeUrl(s) : null
    if (u) {
      return {
        host: u.hostname,
        schemes: [u.protocol.replace(':', '')],
        ports: u.port ? [Number(u.port)] : [],
        paths: [u.pathname === '/' ? '*' : u.pathname],
        include: [],
      }
    }
    return { host: s, schemes: [], ports: [], paths: ['*'], include: [] }
  }
  if (t && typeof t === 'object' && t.host) {
    return {
      host: String(t.host),
      include: Array.isArray(t.include) ? t.include.map(String) : [],
      schemes: Array.isArray(t.schemes) ? t.schemes.map(String) : [],
      ports: Array.isArray(t.ports) ? t.ports.map(Number).filter(Number.isFinite) : [],
      paths: Array.isArray(t.paths) ? t.paths.map(String) : ['*'],
      note: t.note ? String(t.note) : '',
    }
  }
  return null
}

export function normalizeScope(raw = {}) {
  const scope = raw && typeof raw === 'object' ? raw : {}
  const targets = (Array.isArray(scope.targets) ? scope.targets : []).map(normalizeTarget).filter(Boolean)
  const limits = {
    maxRequests: Number(scope.limits?.maxRequests ?? 0) || 0,
    ratePerSecond: Number(scope.limits?.ratePerSecond ?? 0) || 0,
    maxConcurrency: Number(scope.limits?.maxConcurrency ?? 0) || 0,
    timeBudgetMs: Number(scope.limits?.timeBudgetMs ?? 0) || 0,
  }
  return {
    version: Number(scope.version || 1),
    name: String(scope.name || 'engagement'),
    mode: ['guard', 'open'].includes(scope.mode) ? scope.mode : 'guard',
    targets,
    exclude: (Array.isArray(scope.exclude) ? scope.exclude : []).map(String),
    ports: Array.isArray(scope.ports) ? scope.ports.map(Number).filter(Number.isFinite) : [],
    limits,
    authorization: {
      grantedBy: String(scope.authorization?.grantedBy || ''),
      reference: String(scope.authorization?.reference || ''),
      expiresAt: String(scope.authorization?.expiresAt || ''),
      statement: String(scope.authorization?.statement || ''),
    },
    notes: String(scope.notes || ''),
  }
}

export async function loadScope(file, { required = false } = {}) {
  if (!file) {
    if (required) throw new ScopeError('未指定 scope 文件', 'SCOPE_MISSING')
    return normalizeScope({})
  }
  const raw = await readJson(file, null)
  if (raw === null) {
    if (required) throw new ScopeError(`scope 文件不存在或不是合法 JSON: ${file}`, 'SCOPE_MISSING', { file })
    return normalizeScope({})
  }
  return normalizeScope(raw)
}

export class ScopeGuard {
  /**
   * @param {object} scope  normalizeScope 的结果
   * @param {object} opts   { mode: 'guard'|'open', limits: {...} }
   */
  constructor(scope, opts = {}) {
    this.scope = scope || normalizeScope({})
    this.mode = opts.mode || this.scope.mode || 'guard'
    this.limits = { ...this.scope.limits, ...(opts.limits || {}) }
    this.requests = 0
    this.denied = 0
    this.lastVerdict = null
    this.startedAt = Date.now()
    this.rateWindow = []
  }

  get isOpen() {
    return this.mode === 'open'
  }

  /** 授权是否在有效期内（guard 模式下强制）。 */
  authorizationState(now = Date.now()) {
    const exp = this.scope.authorization?.expiresAt
    if (!exp) return { valid: true, reason: 'no-expiry' }
    const t = Date.parse(exp)
    if (Number.isNaN(t)) return { valid: true, reason: 'unparsable-expiry' }
    return t >= now ? { valid: true, reason: 'ok', expiresAt: new Date(t).toISOString() } : { valid: false, reason: 'expired', expiresAt: new Date(t).toISOString() }
  }

  /** 逐条规则匹配，返回命中的规则描述。 */
  matchRule(host, urlPath, port, scheme) {
    const hostPatterns = []
    for (const excluded of this.scope.exclude) {
      if (matchHost(excluded, host)) return { hit: false, excluded }
    }
    for (const target of this.scope.targets) {
      const candidates = [target.host, ...(target.include || [])]
      for (const pat of candidates) {
        if (!matchHost(pat, host) && !(isIp(host) && pat.includes('/') && cidrContains(pat, host))) continue
        if (target.schemes.length && scheme && !target.schemes.includes(scheme)) {
          hostPatterns.push(`${pat} (scheme ${scheme} 未允许)`)
          continue
        }
        if (target.ports.length && port && !target.ports.includes(port)) {
          hostPatterns.push(`${pat} (port ${port} 未允许)`)
          continue
        }
        if (!target.paths.some((p) => matchPath(p, urlPath))) {
          hostPatterns.push(`${pat} (path ${urlPath} 未允许)`)
          continue
        }
        return { hit: true, rule: pat, target: target.host }
      }
    }
    return { hit: false, nearMiss: hostPatterns.slice(0, 3) }
  }

  /**
   * 判定一个 URL 是否可发。
   * @returns {{allowed:boolean, reason:string, host?:string, rule?:string}}
   */
  check(input) {
    const u = input instanceof URL ? input : normalizeUrl(input)
    if (!u) {
      this.denied += 1
      return (this.lastVerdict = { allowed: false, reason: 'invalid-url' })
    }
    const host = u.hostname
    const port = Number(u.port || (u.protocol === 'https:' ? 443 : 80))
    const scheme = u.protocol.replace(':', '')

    if (!['http', 'https'].includes(scheme)) {
      this.denied += 1
      return (this.lastVerdict = { allowed: false, reason: `non-http-scheme:${scheme}`, host })
    }
    if (!host) {
      this.denied += 1
      return (this.lastVerdict = { allowed: false, reason: 'empty-host', host })
    }

    if (this.isOpen) return (this.lastVerdict = { allowed: true, reason: 'open-mode', host })

    const auth = this.authorizationState()
    if (!auth.valid) {
      this.denied += 1
      return (this.lastVerdict = { allowed: false, reason: `authorization-${auth.reason}`, host, expiresAt: auth.expiresAt })
    }
    if (!this.scope.targets.length) {
      this.denied += 1
      return (this.lastVerdict = { allowed: false, reason: 'empty-scope', host })
    }
    const m = this.matchRule(host, u.pathname, port, scheme)
    if (m.hit) return (this.lastVerdict = { allowed: true, reason: 'in-scope', host, rule: m.rule })
    this.denied += 1
    return (this.lastVerdict = {
      allowed: false,
      reason: m.excluded ? `excluded:${m.excluded}` : 'out-of-scope',
      host,
      nearMiss: m.nearMiss || [],
    })
  }

  /** 发请求前调用；不允许直接抛。 */
  assert(input) {
    const v = this.check(input)
    if (!v.allowed) {
      throw new ScopeError(`目标不在授权范围内：${v.host || input} (${v.reason})`, 'SCOPE_DENIED', v)
    }
    return v
  }

  /** 请求预算与速率；返回需要 sleep 的毫秒数。 */
  consume(n = 1) {
    this.requests += n
    if (this.limits.maxRequests && this.requests > this.limits.maxRequests) {
      throw new ScopeError(`请求数超过授权上限 ${this.limits.maxRequests}`, 'SCOPE_BUDGET', {
        requests: this.requests,
        maxRequests: this.limits.maxRequests,
      })
    }
    if (this.limits.timeBudgetMs && Date.now() - this.startedAt > this.limits.timeBudgetMs) {
      throw new ScopeError(`超过授权时间预算 ${this.limits.timeBudgetMs}ms`, 'SCOPE_BUDGET')
    }
    const rps = this.limits.ratePerSecond
    if (!rps) return 0
    const now = Date.now()
    this.rateWindow = this.rateWindow.filter((t) => now - t < 1000)
    if (this.rateWindow.length >= rps) {
      return 1000 - (now - this.rateWindow[0]) + 1
    }
    this.rateWindow.push(now)
    return 0
  }

  /** 供报告与状态工具使用的快照。 */
  snapshot() {
    const auth = this.authorizationState()
    return {
      mode: this.mode,
      name: this.scope.name,
      targets: this.scope.targets.map((t) => ({
        host: t.host,
        include: t.include,
        ports: t.ports,
        paths: t.paths,
        schemes: t.schemes,
      })),
      exclude: this.scope.exclude,
      limits: this.limits,
      authorization: { ...this.scope.authorization, state: auth },
      counters: {
        requests: this.requests,
        denied: this.denied,
        elapsedMs: Date.now() - this.startedAt,
      },
      at: nowIso(),
    }
  }

  describe() {
    const s = this.snapshot()
    const lines = [
      `scope      : ${s.name}  mode=${s.mode}`,
      `targets    : ${s.targets.length ? s.targets.map((t) => t.host).join(', ') : '(empty)'}`,
      `exclude    : ${s.exclude.length ? s.exclude.join(', ') : '-'}`,
      `limits     : maxRequests=${s.limits.maxRequests || '∞'} rate=${s.limits.ratePerSecond || '∞'}/s concurrency=${s.limits.maxConcurrency || '∞'}`,
      `auth       : ${s.authorization.reference || '-'} by ${s.authorization.grantedBy || '-'} state=${s.authorization.state.valid ? 'valid' : s.authorization.state.reason}`,
      `counters   : requests=${s.counters.requests} denied=${s.counters.denied}`,
    ]
    return lines.join('\n')
  }
}

/** 生成一份可直接编辑的 scope 模板。 */
export function scopeTemplate({ host = 'example.com', reference = 'AUTH-0001' } = {}) {
  return {
    version: 1,
    name: 'authorized-assessment',
    mode: 'guard',
    targets: [
      {
        host,
        include: [`*.${host}`],
        schemes: ['https'],
        ports: [443],
        paths: ['*'],
        note: '根域与全部子域，仅 443',
      },
    ],
    exclude: ['admin.' + host, 'pay.' + host],
    limits: { maxRequests: 5000, ratePerSecond: 10, maxConcurrency: 8, timeBudgetMs: 3600000 },
    authorization: {
      grantedBy: 'owner@example.com',
      reference,
      expiresAt: new Date(Date.now() + 30 * 864e5).toISOString().slice(0, 10),
      statement: '客户书面授权，仅限本清单内资产的非破坏性验证。',
    },
    notes: '把 exclude 里的生产敏感资产保持在清单外；到期后 guard 自动拒绝。',
  }
}

export function scopeFilePath(cwd, file) {
  return path.resolve(cwd || process.cwd(), file || 'peel.scope.json')
}