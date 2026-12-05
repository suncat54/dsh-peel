/**
 * dsh-peel — 通用工具层
 *
 * 只依赖 node: 内置模块，无第三方运行时依赖。
 * 这里放的是纯函数：哈希、链式审计、通配匹配、CIDR、限流、原子写、脱敏。
 */
import { createHash, randomBytes } from 'node:crypto'
import { promises as fs } from 'node:fs'
import path from 'node:path'
import net from 'node:net'

export const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, Math.max(0, ms | 0)))

export const nowIso = (d = new Date()) => d.toISOString()

export function sha256(input) {
  const h = createHash('sha256')
  h.update(typeof input === 'string' ? input : Buffer.from(input))
  return h.digest('hex')
}

export function shortHash(input, len = 12) {
  return sha256(input).slice(0, Math.max(4, Math.min(64, len)))
}

/** 稳定序列化：键序固定，保证同一条记录在不同进程里哈希一致。 */
export function stableStringify(value) {
  const seen = new WeakSet()
  const walk = (v) => {
    if (v === null || typeof v !== 'object') return v
    if (Array.isArray(v)) return v.map(walk)
    if (seen.has(v)) return '[circular]'
    seen.add(v)
    const out = {}
    for (const key of Object.keys(v).sort()) out[key] = walk(v[key])
    return out
  }
  return JSON.stringify(walk(value))
}

/** 审计链：每条记录的 hash = sha256(prev + 稳定序列化的正文)。 */
export function chainHash(prev, body) {
  return sha256(`${prev || 'GENESIS'}\n${stableStringify(body)}`)
}

export function truncate(text, max = 4000) {
  const s = typeof text === 'string' ? text : String(text ?? '')
  if (s.length <= max) return s
  return `${s.slice(0, max)}\n…[truncated ${s.length - max} chars]`
}

export function safeJsonParse(text, fallback = null) {
  try {
    return JSON.parse(text)
  } catch {
    return fallback
  }
}

// ── 网络地址判定 ────────────────────────────────────────────────────────
export function isIp(host) {
  return net.isIP(String(host || '').replace(/^\[|\]$/g, '')) !== 0
}

export function ipv4ToInt(ip) {
  const parts = String(ip).split('.')
  if (parts.length !== 4) return null
  let n = 0
  for (const p of parts) {
    const v = Number(p)
    if (!Number.isInteger(v) || v < 0 || v > 255) return null
    n = (n << 8) + v
  }
  return n >>> 0
}

export function cidrContains(cidr, ip) {
  const [base, bitsRaw] = String(cidr).split('/')
  const bits = Number(bitsRaw)
  const a = ipv4ToInt(base)
  const b = ipv4ToInt(ip)
  if (a === null || b === null) return String(base) === String(ip)
  if (!Number.isInteger(bits) || bits < 0 || bits > 32) return false
  const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0
  return (a & mask) === (b & mask)
}

/** 把通配写法转成 RegExp：`*` 任意字符（含点），`?` 单字符。 */
export function wildcardToRegExp(pattern) {
  const src = String(pattern)
    .replace(/[.+^${}()|[\]\\]/g, '\\$&')
    .replace(/\*\*/g, '\u0000')
    .replace(/\*/g, '[^/]*')
    .replace(/\u0000/g, '.*')
    .replace(/\?/g, '.')
  return new RegExp(`^${src}$`, 'i')
}

/** 主机匹配：`*.example.com` 覆盖任意深度子域，但不覆盖 apex。 */
export function matchHost(pattern, host) {
  const h = String(host || '').toLowerCase().replace(/\.$/, '')
  const p = String(pattern || '').toLowerCase().replace(/\.$/, '')
  if (!p) return false
  if (p === h) return true
  if (isIp(p) || p.includes('/')) return isIp(h) && (p === h || cidrContains(p, h))
  if (p.startsWith('*.')) {
    const suffix = p.slice(1) // .example.com
    return h.endsWith(suffix) && h.length > suffix.length
  }
  if (p.includes('*') || p.includes('?')) return wildcardToRegExp(p).test(h)
  return false
}

/** 路径匹配：`/api/*` 只覆盖一级，`/api/**` 覆盖任意深度，无通配符按目录前缀匹配。 */
export function matchPath(pattern, pathname) {
  if (!pattern || pattern === '*') return true
  const p = String(pathname || '/')
  if (pattern === p) return true
  if (pattern.endsWith('/**')) {
    const base = pattern.slice(0, -3) || '/'
    return p === base || p.startsWith(base.endsWith('/') ? base : `${base}/`)
  }
  if (pattern.includes('*') || pattern.includes('?')) return wildcardToRegExp(pattern).test(p)
  const prefix = pattern.endsWith('/') ? pattern : `${pattern}/`
  return p.startsWith(prefix)
}

export function normalizeUrl(input, base) {
  try {
    const u = base ? new URL(input, base) : new URL(input)
    u.hash = ''
    return u
  } catch {
    return null
  }
}

/** 只保留 scheme://host:port/path，用于报告里避免泄露查询串里的凭证。 */
export function redactUrl(input, { keepQuery = false } = {}) {
  const u = normalizeUrl(input)
  if (!u) return String(input)
  const q = keepQuery && u.search ? u.search : ''
  return `${u.protocol}//${u.host}${u.pathname}${q}`
}

// ── 集合 / 并发 ────────────────────────────────────────────────────────
export const unique = (arr) => [...new Set(arr)]

export function chunk(arr, n) {
  const out = []
  for (let i = 0; i < arr.length; i += n) out.push(arr.slice(i, i + n))
  return out
}

export function clamp(n, min, max) {
  return Math.min(max, Math.max(min, n))
}

/** 最小并发闸门：不引入 p-limit 依赖。 */
export function createLimiter(concurrency = 8) {
  let active = 0
  const queue = []
  const next = () => {
    if (active >= concurrency || !queue.length) return
    active += 1
    const { fn, resolve, reject } = queue.shift()
    Promise.resolve()
      .then(fn)
      .then(resolve, reject)
      .finally(() => {
        active -= 1
        next()
      })
  }
  return (fn) =>
    new Promise((resolve, reject) => {
      queue.push({ fn, resolve, reject })
      next()
    })
}

export class RateLimiter {
  constructor({ count = 10, windowMs = 1000 } = {}) {
    this.count = Math.max(1, count | 0)
    this.windowMs = Math.max(50, windowMs | 0)
    this.hits = new Map()
  }

  /** 返回需要等待的毫秒数（0 = 立刻可发）。 */
  take(key = 'default') {
    const now = Date.now()
    const bucket = (this.hits.get(key) || []).filter((t) => now - t < this.windowMs)
    if (bucket.length >= this.count) {
      const wait = this.windowMs - (now - bucket[0]) + 1
      this.hits.set(key, bucket)
      return wait
    }
    bucket.push(now)
    this.hits.set(key, bucket)
    return 0
  }
}

// ── 文件 ───────────────────────────────────────────────────────────────
export async function ensureDir(dir) {
  await fs.mkdir(dir, { recursive: true })
  return dir
}

export async function readJson(file, fallback = null) {
  try {
    return JSON.parse(await fs.readFile(file, 'utf8'))
  } catch {
    return fallback
  }
}

export async function readText(file, fallback = null) {
  try {
    return await fs.readFile(file, 'utf8')
  } catch {
    return fallback
  }
}

/** 先写 tmp 再 rename，Windows 上 rename 覆盖失败时退化为 unlink+rename。 */
export async function writeFileAtomic(file, data) {
  await ensureDir(path.dirname(file))
  const tmp = `${file}.${process.pid}.${randomBytes(4).toString('hex')}.tmp`
  await fs.writeFile(tmp, data)
  try {
    await fs.rename(tmp, file)
  } catch {
    await fs.rm(file, { force: true })
    await fs.rename(tmp, file)
  }
  return file
}

export async function writeJsonAtomic(file, value) {
  return writeFileAtomic(file, `${JSON.stringify(value, null, 2)}\n`)
}

export async function appendLine(file, line) {
  await ensureDir(path.dirname(file))
  await fs.appendFile(file, line.endsWith('\n') ? line : `${line}\n`)
}

export async function exists(file) {
  try {
    await fs.access(file)
    return true
  } catch {
    return false
  }
}

export async function listFiles(dir, { extensions = null, maxDepth = 4 } = {}) {
  const out = []
  const walk = async (d, depth) => {
    if (depth > maxDepth) return
    let entries = []
    try {
      entries = await fs.readdir(d, { withFileTypes: true })
    } catch {
      return
    }
    for (const e of entries) {
      const full = path.join(d, e.name)
      if (e.isDirectory()) {
        if (e.name === 'node_modules' || e.name === '.git') continue
        await walk(full, depth + 1)
      } else if (e.isFile()) {
        if (extensions && !extensions.some((ext) => e.name.endsWith(ext))) continue
        out.push(full)
      }
    }
  }
  await walk(dir, 0)
  return out
}

// ── 脱敏 ───────────────────────────────────────────────────────────────
const SECRET_PATTERNS = [
  [/\b(sk-[A-Za-z0-9._-]{12,})/g, 'sk-***'],
  [/\b(AKIA[0-9A-Z]{16})\b/g, 'AKIA***'],
  [/\b(gh[pousr]_[A-Za-z0-9]{20,})\b/g, 'gh***'],
  [/\b(eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,})\b/g, 'jwt.***'],
  [/((?<=password=)|(?<=passwd=)|(?<=token=)|(?<=api_key=)|(?<=apikey=)|(?<=secret=)|(?<=access_token=))[^&\s"']+/gi, '***'],
  [/(Proxy-Authorization:\s*)[^\r\n]+/gi, '$1***'],
  [/(Authorization:\s*)[^\r\n]+/gi, '$1***'],
  [/(X-API-Key:\s*)[^\r\n]+/gi, '$1***'],
  [/(X-Auth-Token:\s*)[^\r\n]+/gi, '$1***'],
  [/(Cookie:\s*)[^\r\n]+/gi, '$1***'],
  [/(Set-Cookie:\s*)[^\r\n]+/gi, '$1***'],
]

/** 输出前的统一脱敏：先按调用方给的键名，再按内置模式。 */
export function redact(text, extraKeys = []) {
  let s = typeof text === 'string' ? text : String(text ?? '')
  for (const key of extraKeys) {
    if (!key) continue
    s = s.replace(new RegExp(`("?${key}"?\\s*[:=]\\s*)("[^"]*"|'[^']*'|[^\\s,;}]+)`, 'gi'), '$1***')
  }
  for (const [re, replacement] of SECRET_PATTERNS) s = s.replace(re, replacement)
  return s
}

export function parseKVList(input) {
  if (!input) return {}
  if (typeof input === 'object') return { ...input }
  const out = {}
  for (const pair of String(input).split(',')) {
    const idx = pair.indexOf('=')
    if (idx < 0) continue
    out[pair.slice(0, idx).trim()] = pair.slice(idx + 1).trim()
  }
  return out
}

export const SEVERITY_ORDER = ['info', 'low', 'medium', 'high', 'critical']

export function severityRank(sev) {
  const i = SEVERITY_ORDER.indexOf(String(sev || '').toLowerCase())
  return i < 0 ? 0 : i
}

export function fingerprint(...parts) {
  return sha256(parts.filter((p) => p !== undefined && p !== null).join('|')).slice(0, 16)
}

export function toPosix(p) {
  return String(p).split(path.sep).join('/')
}

export function formatDuration(ms) {
  if (ms < 1000) return `${ms}ms`
  if (ms < 60_000) return `${(ms / 1000).toFixed(2)}s`
  return `${(ms / 60_000).toFixed(2)}m`
}