/**
 * 请求塑形与痕迹清理
 *
 * 三块：
 *   1. 浏览器指纹档（UA / Client Hints / Accept-Language）—— 让流量看起来像正常浏览器；
 *   2. 载荷编码器 —— 大小写、注释符、双重 URL、Unicode、空格替换，用来验证 WAF 规则覆盖度；
 *   3. 本地痕迹清理 —— 覆写后删除，避免把测试产物留在磁盘上。
 */
import { promises as fs } from 'node:fs'
import { createHash, randomBytes } from 'node:crypto'
import path from 'node:path'
import { ensureDir, nowIso } from './util.js'

export const HEADER_PROFILES = {
  chrome: {
    'User-Agent':
      'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
    Accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8',
    'Accept-Language': 'zh-CN,zh;q=0.9,en;q=0.8',
    'Sec-CH-UA': '"Chromium";v="131", "Not_A Brand";v="24"',
    'Sec-CH-UA-Mobile': '?0',
    'Sec-CH-UA-Platform': '"Windows"',
    'Upgrade-Insecure-Requests': '1',
  },
  firefox: {
    'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0',
    Accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
    'Accept-Language': 'zh-CN,zh;q=0.8,en-US;q=0.5,en;q=0.3',
    'Upgrade-Insecure-Requests': '1',
  },
  safari: {
    'User-Agent':
      'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15',
    Accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
    'Accept-Language': 'zh-CN,zh-Hans;q=0.9',
  },
  mobile: {
    'User-Agent':
      'Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1',
    Accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
    'Accept-Language': 'zh-CN,zh-Hans;q=0.9',
  },
  scanner: {
    'User-Agent': 'peel/1.0 (+authorized-assessment)',
    Accept: '*/*',
    'Accept-Language': 'en',
  },
}

export function pickProfile(name) {
  return { ...(HEADER_PROFILES[name] || HEADER_PROFILES.chrome) }
}

export function rotateProfile(names = ['chrome', 'firefox'], index = 0) {
  const list = names.length ? names : ['chrome']
  return pickProfile(list[Math.abs(index) % list.length])
}

export function jitterMs(range) {
  const [min, max] = Array.isArray(range) ? range : [0, Number(range) || 0]
  const lo = Math.max(0, Number(min) || 0)
  const hi = Math.max(lo, Number(max) || 0)
  return lo + Math.floor(Math.random() * (hi - lo + 1))
}

// ── 载荷编码 ────────────────────────────────────────────────────────────
const SQL_KEYWORDS = /\b(select|union|and|or|sleep|benchmark|update|insert|delete|where|from|order|by)\b/gi

export const ENCODERS = {
  /** 大小写互换：`UnIoN SeLeCt` */
  case: (s) => s.replace(SQL_KEYWORDS, (m) => m.split('').map((c, i) => (i % 2 ? c.toLowerCase() : c.toUpperCase())).join('')),
  // 空格换注释：union 与 select 之间插入 SQL 注释分隔符
  comment: (s) => s.replace(/ /g, '/**/'),
  // SQL 内联注释版本号：把 union 包成 注释+版本号+关键字 的形式
  versioned: (s) => s.replace(SQL_KEYWORDS, (m) => `/*!50000${m}*/`),
  /** 双重 URL 编码 */
  'double-url': (s) => encodeURIComponent(encodeURIComponent(s)),
  /** 全角/兼容字符替换（绕简单黑名单） */
  unicode: (s) => s.replace(/[<>'"()=]/g, (c) => `%u${c.charCodeAt(0).toString(16).toUpperCase().padStart(4, '0')}`),
  /** 单引号转 %27 */
  quote: (s) => s.replace(/'/g, '%27'),
  /** 关键词之间插入制表符/换行（HTTP 层常被规整，用于验证解析差异） */
  whitespace: (s) => s.replace(/ /g, '\t'),
}

/**
 * 生成载荷变体。返回 [{label, text}]，第一个永远是原文。
 * @param {string} payload
 * @param {string[]} encodings
 */
export function mutatePayload(payload, encodings = ['case', 'comment']) {
  const out = [{ label: 'raw', text: payload }]
  for (const name of encodings) {
    const fn = ENCODERS[name]
    if (!fn) continue
    try {
      const text = fn(payload)
      if (text !== payload && !out.some((o) => o.text === text)) out.push({ label: name, text })
    } catch {
      /* 编码器坏了不影响主流程 */
    }
  }
  // 组合：大小写 + 注释
  if (encodings.includes('case') && encodings.includes('comment')) {
    const text = ENCODERS.comment(ENCODERS.case(payload))
    if (!out.some((o) => o.text === text)) out.push({ label: 'case+comment', text })
  }
  return out
}

/** 路径变形：绕基于字符串匹配的访问控制。 */
export function pathVariants(pathname) {
  const p = pathname.startsWith('/') ? pathname : `/${pathname}`
  const base = p.replace(/\/+$/, '') || '/'
  const out = [
    { label: 'raw', text: p },
    { label: 'dot-segment', text: `${base}/.` },
    { label: 'double-slash', text: `/${base}` },
    { label: 'semicolon', text: `${base};/` },
    { label: 'trailing-slash', text: `${base}/` },
    { label: 'encoded-dot', text: p.replace(/\//g, '/%2e/').replace(/\/%2e\/$/, '') },
    { label: 'double-encoded', text: encodeURIComponent(p).replace(/%2F/g, '%252F') },
    { label: 'uppercase', text: p.toUpperCase() },
    { label: 'query-suffix', text: `${base}?` },
    { label: 'fragment-suffix', text: `${base}#` },
    { label: 'null-byte', text: `${base}%00` },
    { label: 'case-extension', text: `${base}.` },
  ]
  const seen = new Set()
  return out.filter((v) => {
    if (seen.has(v.text)) return false
    seen.add(v.text)
    return true
  })
}

// ── 痕迹清理 ────────────────────────────────────────────────────────────
/**
 * 覆写后删除（best-effort，SSD/日志型文件系统不保证物理抹除）。
 * @param {string[]} files
 */
export async function shredFiles(files = [], { passes = 1 } = {}) {
  const report = { removed: [], failed: [] }
  for (const file of files) {
    try {
      const stat = await fs.stat(file)
      if (stat.isFile()) {
        const size = Math.min(stat.size, 1024 * 1024)
        for (let i = 0; i < Math.max(1, passes); i += 1) {
          await fs.writeFile(file, randomBytes(size))
        }
      }
      await fs.rm(file, { recursive: true, force: true })
      report.removed.push(file)
    } catch (error) {
      report.failed.push({ file, error: error.message })
    }
  }
  return report
}

/** 清空一个目录（保留目录本身）。 */
export async function purgeDir(dir) {
  let entries = []
  try {
    entries = await fs.readdir(dir)
  } catch {
    return { removed: [], failed: [] }
  }
  return shredFiles(entries.map((e) => path.join(dir, e)))
}

/** 生成一次性标记（用于回连/上传验证），并记录到账本。 */
export function makeMarker(prefix = 'peel', length = 10) {
  return `${prefix}-${Date.now().toString(36)}-${randomBytes(length).toString('hex').slice(0, length)}`
}

export function markerDigest(marker) {
  return createHash('sha256').update(String(marker)).digest('hex').slice(0, 16)
}

/** 简单节流器：N 次请求之间至少间隔 ms。 */
export class Pacer {
  constructor(ms = 0) {
    this.ms = Math.max(0, ms | 0)
    this.last = 0
  }

  async wait() {
    if (!this.ms) return
    const delta = Date.now() - this.last
    if (delta < this.ms) await new Promise((r) => setTimeout(r, this.ms - delta))
    this.last = Date.now()
  }
}

export function evadeReport(cfg) {
  return {
    enabled: cfg.evade?.enabled !== false,
    profiles: cfg.evade?.headerProfiles || [],
    encodings: cfg.evade?.encodings || [],
    chunked: Boolean(cfg.evade?.chunked),
    at: nowIso(),
  }
}

export async function ensureArtifactDir(dir) {
  await ensureDir(dir)
  return dir
}