/**
 * nuclei 兼容模板引擎（白帽子集）
 *
 * 目标：把 ProjectDiscovery/nuclei 的模板生态"读懂"，而不只是自己发明一套 JSON 模板。
 * 支持 nuclei v2/v3 的常用子集：
 *   http[]  method / path / headers / body / redirects / cookie-reuse
 *   payloads + attack(batteringram|pitchfork|clusterbomb)
 *   matchers(word|regex|status|dsize|size|binary) + matchers-condition(and|or) + negative
 *   extractors(regex|kval|json) + internal
 *   variables / info.metadata / stop-at-first-match
 *
 * 不执行 DSL、不跑 tcp/dns/websocket 请求：白帽场景够用，且不引入模板里的任意表达式执行面。
 *
 * 依赖：本文件只用 node 内置模块与 util/http，可独立测试。
 */
import fs from 'node:fs/promises'
import path from 'node:path'
import { createLimiter, fingerprint, nowIso, safeJsonParse, sha256, truncate, unique } from './util.js'

export const NUCLEI_SEVERITIES = ['info', 'low', 'medium', 'high', 'critical', 'unknown']
export const DEFAULT_EXCLUDE_TAGS = ['dos', 'fuzz', 'intrusive', 'bruteforce', 'brute-force', 'exploit-chain']

// ── YAML 子集解析 ────────────────────────────────────────────────────────
/**
 * 只解析 nuclei 模板会用到的那一小撮 YAML：映射、序列、标量、块标量、行内数组。
 * 解析失败抛 Error('yaml:<line>: ...')，调用方按模板级错误处理，不影响其他模板。
 */
export function parseYaml(text) {
  const lines = tokenizeYaml(text)
  if (!lines.length) return null
  const { value, next } = parseBlock(lines, 0, lines[0].indent)
  if (next < lines.length) {
    // 顶层还有剩余行：通常是缩进不一致，直接报错而不是悄悄丢数据
    throw new Error(`yaml:${lines[next].no}: 无法解析的缩进`)
  }
  return value
}

function tokenizeYaml(text) {
  const raw = String(text == null ? '' : text).replace(/\r\n?/g, '\n').split('\n')
  const out = []
  for (let i = 0; i < raw.length; i += 1) {
    const line = raw[i]
    if (!line.trim()) continue
    const indent = line.match(/^ */)[0].length
    let content = line.slice(indent).replace(/\s+$/, '')
    content = stripComment(content)
    if (!content) continue
    if (content === '---' || content === '...') continue
    out.push({ indent, content, no: i + 1 })
  }
  return out
}

function stripComment(line) {
  let quote = ''
  let escape = false
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i]
    if (escape) {
      escape = false
      continue
    }
    if (ch === '\\' && quote === '"') {
      escape = true
      continue
    }
    if (quote) {
      if (ch === quote) quote = ''
      continue
    }
    if (ch === '"' || ch === "'") {
      quote = ch
      continue
    }
    if (ch === '#' && (i === 0 || /\s/.test(line[i - 1]))) {
      return line.slice(0, i).replace(/\s+$/, '')
    }
  }
  return line
}

function parseBlock(lines, index, indent) {
  const line = lines[index]
  if (line.content === '-' || line.content.startsWith('- ')) return parseList(lines, index, indent)
  return parseMap(lines, index, indent)
}

function parseMap(lines, index, indent) {
  const obj = {}
  let i = index
  while (i < lines.length) {
    const line = lines[i]
    if (line.indent < indent) break
    if (line.indent > indent) throw new Error(`yaml:${line.no}: 意外缩进`)
    if (line.content === '-' || line.content.startsWith('- ')) break
    const pair = splitKeyValue(line.content)
    if (!pair) throw new Error(`yaml:${line.no}: 期望 key: value`)
    const { key, rest } = pair
    if (rest === '' || rest === '|' || rest === '>' || rest === '|-' || rest === '>-') {
      if (rest === '' ) {
        i += 1
        if (i < lines.length && lines[i].indent > indent) {
          const child = parseBlock(lines, i, lines[i].indent)
          obj[key] = child.value
          i = child.next
        } else {
          obj[key] = null
        }
      } else {
        const block = readBlockScalar(lines, i + 1, indent, rest)
        obj[key] = block.value
        i = block.next
      }
      continue
    }
    obj[key] = parseScalar(rest)
    i += 1
  }
  return { value: obj, next: i }
}

function parseList(lines, index, indent) {
  const arr = []
  let i = index
  while (i < lines.length) {
    const line = lines[i]
    if (line.indent !== indent) break
    if (!(line.content === '-' || line.content.startsWith('- '))) break
    const rest = line.content === '-' ? '' : line.content.slice(2).trim()
    if (!rest) {
      i += 1
      if (i < lines.length && lines[i].indent > indent) {
        const child = parseBlock(lines, i, lines[i].indent)
        arr.push(child.value)
        i = child.next
      } else {
        arr.push(null)
      }
      continue
    }
    const pair = splitKeyValue(rest)
    if (pair && (pair.rest === '' || pair.rest.startsWith('|') || pair.rest.startsWith('>'))) {
      // `- key:` 或 `- key: |`：列表项本身是一个映射
      const childIndent = line.indent + 2
      const synthetic = [{ indent: childIndent, content: `${pair.key}:${pair.rest ? ` ${pair.rest}` : ''}`, no: line.no }, ...lines.slice(i + 1)]
      const child = parseMap(synthetic, 0, childIndent)
      // child.next 是 synthetic 的下标，换算回原数组
      const consumed = child.next - 1
      arr.push(child.value)
      i += 1 + consumed
      continue
    }
    if (pair) {
      // `- key: value` 后可能跟同级的其他 key
      const map = { [pair.key]: parseScalar(pair.rest) }
      i += 1
      while (i < lines.length && lines[i].indent > indent) {
        const inner = lines[i]
        if (inner.indent !== indent + 2) break
        const p2 = splitKeyValue(inner.content)
        if (!p2) break
        if (p2.rest === '' || p2.rest.startsWith('|') || p2.rest.startsWith('>')) {
          if (p2.rest) {
            const block = readBlockScalar(lines, i + 1, inner.indent, p2.rest)
            map[p2.key] = block.value
            i = block.next
          } else {
            i += 1
            if (i < lines.length && lines[i].indent > inner.indent) {
              const child = parseBlock(lines, i, lines[i].indent)
              map[p2.key] = child.value
              i = child.next
            } else {
              map[p2.key] = null
            }
          }
        } else {
          map[p2.key] = parseScalar(p2.rest)
          i += 1
        }
      }
      arr.push(map)
      continue
    }
    arr.push(parseScalar(rest))
    i += 1
  }
  return { value: arr, next: i }
}

function readBlockScalar(lines, index, parentIndent, marker) {
  const collected = []
  let i = index
  while (i < lines.length && lines[i].indent > parentIndent) {
    collected.push(lines[i].content)
    i += 1
  }
  const fold = marker.startsWith('>')
  const chomp = marker.endsWith('-') ? '' : '\n'
  const text = fold ? collected.join(' ') : collected.join('\n')
  return { value: collected.length ? text + (marker.endsWith('-') ? '' : chomp) : '', next: i }
}

function splitKeyValue(content) {
  let quote = ''
  let depth = 0
  for (let i = 0; i < content.length; i += 1) {
    const ch = content[i]
    if (quote) {
      if (ch === quote) quote = ''
      continue
    }
    if (ch === '"' || ch === "'") {
      quote = ch
      continue
    }
    if (ch === '[' || ch === '{') depth += 1
    if (ch === ']' || ch === '}') depth -= 1
    if (ch === ':' && depth === 0) {
      const next = content[i + 1]
      if (next === undefined || next === ' ') {
        const key = content.slice(0, i).trim().replace(/^["']|["']$/g, '')
        return { key, rest: content.slice(i + 1).trim() }
      }
    }
  }
  return null
}

function parseScalar(raw) {
  const text = String(raw).trim()
  if (!text) return ''
  if (text.startsWith('"') && text.endsWith('"') && text.length >= 2) {
    try {
      return JSON.parse(text.replace(/\n/g, '\\n'))
    } catch {
      return text.slice(1, -1)
    }
  }
  if (text.startsWith("'") && text.endsWith("'") && text.length >= 2) {
    return text.slice(1, -1).replace(/''/g, "'")
  }
  if (text.startsWith('[') && text.endsWith(']')) {
    const inner = text.slice(1, -1).trim()
    if (!inner) return []
    return splitFlow(inner).map((part) => parseScalar(part))
  }
  if (text.startsWith('{') && text.endsWith('}')) {
    const inner = text.slice(1, -1).trim()
    if (!inner) return {}
    const obj = {}
    for (const part of splitFlow(inner)) {
      const pair = splitKeyValue(part)
      if (pair) obj[pair.key] = parseScalar(pair.rest)
    }
    return obj
  }
  if (/^(true|false)$/i.test(text)) return text.toLowerCase() === 'true'
  if (/^(null|~)$/i.test(text)) return null
  if (/^-?\d+$/.test(text)) return Number(text)
  if (/^-?\d*\.\d+$/.test(text)) return Number(text)
  return text
}

function splitFlow(text) {
  const out = []
  let quote = ''
  let depth = 0
  let cur = ''
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i]
    if (quote) {
      cur += ch
      if (ch === quote && text[i - 1] !== '\\') quote = ''
      continue
    }
    if (ch === '"' || ch === "'") {
      quote = ch
      cur += ch
      continue
    }
    if (ch === '[' || ch === '{') depth += 1
    if (ch === ']' || ch === '}') depth -= 1
    if (ch === ',' && depth === 0) {
      out.push(cur.trim())
      cur = ''
      continue
    }
    cur += ch
  }
  if (cur.trim()) out.push(cur.trim())
  return out
}

// ── 模板规范化 ───────────────────────────────────────────────────────────
const asArray = (v) => (v === undefined || v === null ? [] : Array.isArray(v) ? v : [v])

export function normalizeTemplate(raw, { source = '' } = {}) {
  if (!raw || typeof raw !== 'object') throw new Error('模板不是对象')
  const info = raw.info || {}
  const id = String(raw.id || '').trim()
  if (!id) throw new Error('缺少 id')
  const requests = []
  for (const req of asArray(raw.requests || raw.http)) {
    if (!req || typeof req !== 'object') continue
    const paths = asArray(req.path).map(String).filter(Boolean)
    requests.push({
      method: String(req.method || 'GET').toUpperCase(),
      path: paths.length ? paths : ['{{BaseURL}}'],
      headers: req.headers && typeof req.headers === 'object' ? { ...req.headers } : {},
      body: req.body === undefined || req.body === null ? '' : String(req.body),
      payloads: req.payloads && typeof req.payloads === 'object' ? req.payloads : {},
      attack: String(req.attack || 'batteringram'),
      matchersCondition: String(req['matchers-condition'] || raw['matchers-condition'] || 'or').toLowerCase(),
      matchers: asArray(req.matchers || raw.matchers).map(normalizeMatcher).filter(Boolean),
      extractors: asArray(req.extractors || raw.extractors).map(normalizeExtractor).filter(Boolean),
      redirects: req.redirects !== false,
      maxRedirects: Number(req['max-redirects'] || req.maxRedirects || 0) || 0,
      cookieReuse: Boolean(req['cookie-reuse'] || req.cookieReuse),
      stopAtFirstMatch: req['stop-at-first-match'] === undefined ? raw['stop-at-first-match'] !== false : req['stop-at-first-match'] !== false,
    })
  }
  if (!requests.length) throw new Error('模板没有 http 请求')
  const tags = asArray(info.tags)
    .flatMap((t) => String(t).split(','))
    .map((t) => t.trim().toLowerCase())
    .filter(Boolean)
  return {
    id,
    name: String(info.name || id),
    severity: String(info.severity || 'unknown').toLowerCase(),
    description: String(info.description || ''),
    remediation: String(info.remediation || ''),
    tags,
    reference: asArray(info.reference).map(String),
    classification: info.classification && typeof info.classification === 'object' ? info.classification : {},
    metadata: info.metadata && typeof info.metadata === 'object' ? info.metadata : {},
    variables: raw.variables && typeof raw.variables === 'object' ? raw.variables : {},
    requests,
    source,
    raw,
  }
}

function normalizeMatcher(m) {
  if (!m || typeof m !== 'object') return null
  const type = String(m.type || '').toLowerCase()
  if (!type) return null
  const out = {
    type,
    part: String(m.part || (type === 'status' ? 'status' : 'body')).toLowerCase(),
    condition: String(m.condition || 'or').toLowerCase(),
    negative: Boolean(m.negative),
    caseInsensitive: Boolean(m['case-insensitive'] || m.caseInsensitive),
    encoding: String(m.encoding || '').toLowerCase(),
  }
  if (type === 'status') out.status = asArray(m.status).map((s) => Number(s)).filter((n) => Number.isFinite(n))
  if (type === 'dsize') {
    out.dsize = asArray(m.dsize).map((s) => Number(s)).filter(Number.isFinite)
    out.dsize = out.dsize.length ? out.dsize : [Number(m.dsize) || 0]
  }
  if (type === 'size') {
    out.size = asArray(m.size).map((s) => Number(s)).filter(Number.isFinite)
    out.size = out.size.length ? out.size : [Number(m.size) || 0]
  }
  if (type === 'word') out.words = asArray(m.words).map(String)
  if (type === 'regex') out.regex = asArray(m.regex).map(String)
  if (type === 'binary') out.binary = asArray(m.binary).map(String)
  return out
}

function normalizeExtractor(e) {
  if (!e || typeof e !== 'object') return null
  const type = String(e.type || '').toLowerCase()
  if (!type) return null
  const out = {
    type,
    name: String(e.name || ''),
    part: String(e.part || 'body').toLowerCase(),
    group: Number(e.group || 0) || 0,
    internal: Boolean(e.internal),
  }
  if (type === 'regex') out.regex = asArray(e.regex).map(String)
  if (type === 'kval') out.kval = asArray(e.kval).map(String)
  if (type === 'json') out.json = asArray(e.json).map(String)
  return out
}

/** 过滤模板：tags / ids / severity / excludeTags。 */
export function filterTemplates(list = [], { tags = [], ids = [], severities = [], excludeTags = [] } = {}) {
  return list.filter((t) => {
    if (ids.length && !ids.includes(t.id)) return false
    if (severities.length && !severities.includes(t.severity)) return false
    if (tags.length && !t.tags.some((tag) => tags.includes(tag))) return false
    if (excludeTags.length && t.tags.some((tag) => excludeTags.includes(tag))) return false
    return true
  })
}

// ── 匹配 / 提取 ──────────────────────────────────────────────────────────
export function headerText(headers = {}) {
  return Object.entries(headers || {})
    .map(([k, v]) => `${k}: ${Array.isArray(v) ? v.join(', ') : v}`)
    .join('\n')
}

function matcherPart(m, res) {
  if (m.part === 'status') return String(res.status || '')
  if (m.part === 'header' || m.part === 'headers') return headerText(res.headers)
  if (m.part === 'all') return `${headerText(res.headers)}\n\n${res.text || ''}`
  if (m.part === 'raw') return `${headerText(res.headers)}\n\n${res.text || ''}`
  return res.text || ''
}

function decodeMaybe(text, encoding) {
  if (!encoding) return text
  if (encoding === 'base64') {
    try {
      return Buffer.from(text, 'base64').toString('utf8')
    } catch {
      return text
    }
  }
  if (encoding === 'hex') {
    try {
      return Buffer.from(text, 'hex').toString('utf8')
    } catch {
      return text
    }
  }
  return text
}

const SEMVER_FLAGS = new Set(['i', 'm', 's', 'g', 'u', 'y'])

/**
 * 编译 nuclei/Go 风格正则：把开头的 (?i)(?m)(?s) 内联标志转成 JS flags。
 * JavaScript 不支持内联标志，直接 new RegExp 会抛异常，模板会静默失效。
 */
export function compileRegex(pattern, { caseInsensitive = false, global = false } = {}) {
  let src = String(pattern == null ? '' : pattern)
  const flags = new Set()
  if (global) flags.add('g')
  if (caseInsensitive) flags.add('i')
  for (let guard = 0; guard < 4; guard += 1) {
    const m = src.match(/^\(\?([a-zA-Z]+)\)/)
    if (!m) break
    for (const f of m[1]) if (SEMVER_FLAGS.has(f)) flags.add(f)
    src = src.slice(m[0].length)
  }
  try {
    return new RegExp(src, [...flags].join(''))
  } catch {
    return null
  }
}

export function matcherTest(m, res) {
  if (!m) return false
  let hit = false
  const body = matcherPart(m, res)
  if (m.type === 'status') {
    hit = (m.status || []).includes(Number(res.status))
  } else if (m.type === 'word' || m.type === 'binary') {
    const words = m.type === 'word' ? m.words : m.binary
    const hay = m.caseInsensitive ? body.toLowerCase() : body
    const results = (words || []).map((w) => {
      const needle = m.caseInsensitive ? String(w).toLowerCase() : String(w)
      return body.includes(needle) || hay.includes(needle)
    })
    hit = m.condition === 'and' ? results.length > 0 && results.every(Boolean) : results.some(Boolean)
  } else if (m.type === 'regex') {
    const results = (m.regex || []).map((pattern) => {
      const re = compileRegex(decodeMaybe(pattern, m.encoding), { caseInsensitive: m.caseInsensitive })
      return re ? re.test(body) : false
    })
    hit = m.condition === 'and' ? results.length > 0 && results.every(Boolean) : results.some(Boolean)
  } else if (m.type === 'dsize') {
    hit = (m.dsize || []).includes(Number(res.length ?? 0))
  } else if (m.type === 'size') {
    hit = (m.size || []).includes(Number(res.length ?? 0))
  }
  return m.negative ? !hit : hit
}

export function matchersTest(matchers = [], res, condition = 'or') {
  if (!matchers.length) return false
  const results = matchers.map((m) => matcherTest(m, res))
  return condition === 'and' ? results.every(Boolean) : results.some(Boolean)
}

function jsonGet(obj, dotted) {
  const parts = String(dotted)
    .replace(/^\$\.?/, '')
    .replace(/\[(\d+)\]/g, '.$1')
    .split('.')
    .filter(Boolean)
  let cur = obj
  for (const part of parts) {
    if (cur === null || cur === undefined) return undefined
    cur = cur[part]
  }
  return cur
}

export function extractValues(extractors = [], res) {
  const out = {}
  for (const ex of extractors) {
    if (ex.internal) continue
    const name = ex.name || ex.type
    const values = []
    const body = matcherPart(ex, res)
    if (ex.type === 'regex') {
      for (const pattern of ex.regex || []) {
        try {
          const re = compileRegex(pattern, { global: true })
          if (!re) continue
          let m
          let guard = 0
          while ((m = re.exec(body)) && guard < 50) {
            guard += 1
            values.push(m[ex.group] ?? m[1] ?? m[0])
            if (m.index === re.lastIndex) re.lastIndex += 1
          }
        } catch {
          /* 单条正则坏了不影响其他提取器 */
        }
      }
    } else if (ex.type === 'kval') {
      const headers = res.headers || {}
      for (const key of ex.kval || []) {
        const found = Object.entries(headers).find(([k]) => k.toLowerCase() === key.toLowerCase())
        if (found) values.push(Array.isArray(found[1]) ? found[1].join(', ') : found[1])
      }
    } else if (ex.type === 'json') {
      const parsed = safeJsonParse(body, undefined)
      if (parsed !== undefined) {
        for (const pointer of ex.json || []) {
          const val = jsonGet(parsed, pointer)
          if (val !== undefined && val !== null) values.push(typeof val === 'object' ? JSON.stringify(val) : String(val))
        }
      }
    }
    if (values.length) out[name] = unique(values).slice(0, 20)
  }
  return out
}

// ── 请求构造 ─────────────────────────────────────────────────────────────
export function baseVars(base) {
  const u = new URL(base)
  const root = u.origin
  return {
    BaseURL: root,
    RootURL: root,
    Hostname: u.hostname,
    Host: u.host,
    Port: u.port || (u.protocol === 'https:' ? '443' : '80'),
    Scheme: u.protocol.replace(':', ''),
    Path: u.pathname || '/',
  }
}

const randomToken = (len = 10) => {
  const alphabet = 'abcdefghijklmnopqrstuvwxyz0123456789'
  let s = ''
  for (let i = 0; i < len; i += 1) s += alphabet[Math.floor(Math.random() * alphabet.length)]
  return s
}

export function substitute(template, vars) {
  return String(template).replace(/\{\{([^}]+)\}\}/g, (full, expr) => {
    const key = String(expr).trim()
    if (Object.prototype.hasOwnProperty.call(vars, key)) return String(vars[key])
    const lower = key.toLowerCase()
    const found = Object.keys(vars).find((k) => k.toLowerCase() === lower)
    return found ? String(vars[found]) : full
  })
}

/** 展开 payload 组合；返回 [{payloadVars}]。 */
export function expandPayloads(request) {
  const keys = Object.keys(request.payloads || {})
  if (!keys.length) return [{}]
  const lists = keys.map((k) => asArray(request.payloads[k]).map(String))
  const attack = request.attack || 'batteringram'
  if (attack === 'pitchfork') {
    const len = Math.min(...lists.map((l) => l.length))
    const out = []
    for (let i = 0; i < len; i += 1) {
      const combo = {}
      keys.forEach((k, idx) => {
        combo[k] = lists[idx][i]
      })
      out.push(combo)
    }
    return out
  }
  if (attack === 'clusterbomb') {
    let combos = [{}]
    keys.forEach((k, idx) => {
      const next = []
      for (const combo of combos) {
        for (const value of lists[idx]) next.push({ ...combo, [k]: value })
      }
      combos = next
    })
    return combos
  }
  // batteringram：同一组值依次替换所有占位符
  return lists[0].map((value) => Object.fromEntries(keys.map((k) => [k, value])))
}

export function buildRequests(template, base, { oast = null, extraVars = {} } = {}) {
  const vars = { ...baseVars(base), ...(template.variables || {}), ...extraVars }
  const requests = []
  const seen = new Set()
  for (const req of template.requests) {
    const combos = expandPayloads(req)
    for (const payloadVars of combos) {
      const merged = { ...vars, ...payloadVars, randstr: randomToken(8), interactsh_url: '{{interactsh-url}}', 'interactsh-url': '{{interactsh-url}}' }
      const needsOast = [req.body, JSON.stringify(req.headers), req.path.join(' ')].some((s) => String(s || '').includes('{{interactsh-url}}'))
      if (needsOast && !oast) continue
      if (needsOast && oast) {
        const token = oast.newToken('nuclei')
        // 模板里通常写成 ldap://{{interactsh-url}}，这里给 host:port/path 形态，避免出现 ldap://http://...
        const hostForm = token.url.replace(/^https?:\/\//, '')
        merged.interactsh_url = hostForm
        merged['interactsh-url'] = hostForm
      }
      for (const rawPath of req.path) {
        let pathStr = substitute(rawPath, merged)
        let url
        try {
          url = new URL(/^https?:\/\//i.test(pathStr) ? pathStr : pathStr.startsWith('/') ? `${base.replace(/\/$/, '')}${pathStr}` : new URL(pathStr, base).href).href
        } catch {
          continue
        }
        const headers = {}
        for (const [k, v] of Object.entries(req.headers)) headers[k] = substitute(v, merged)
        const body = req.body ? substitute(req.body, merged) : ''
        const key = `${req.method} ${url} ${sha256(body).slice(0, 16)}`
        if (seen.has(key)) continue
        seen.add(key)
        requests.push({ method: req.method, url, headers, body, payloadVars, req, oastToken: needsOast ? merged.interactsh_url.split('/').pop() : '' })
      }
    }
  }
  return requests
}

// ── 执行 ─────────────────────────────────────────────────────────────────
export async function runNuclei({
  http,
  base,
  templates = [],
  threads = 16,
  timeoutMs = 8000,
  oast = null,
  ledger = null,
  stopAtFirstMatch = true,
  maxRequests = 0,
  log = () => {},
} = {}) {
  const started = Date.now()
  const findings = []
  const errors = []
  const skipped = []
  let tested = 0
  const limit = createLimiter(Math.max(1, Math.min(Number(threads) || 16, 128)))
  const budget = Number(maxRequests) > 0 ? Number(maxRequests) : 0

  const tasks = []
  for (const template of templates) {
    const requests = buildRequests(template, base, { oast })
    if (!requests.length && template.requests.some((r) => JSON.stringify(r).includes('interactsh-url'))) {
      skipped.push({ id: template.id, reason: '需要 OAST 回连，但本地回调未启动' })
      continue
    }
    if (!requests.length) {
      skipped.push({ id: template.id, reason: '没有可执行的请求（路径/载荷展开为空）' })
      continue
    }
    tasks.push({ template, requests })
  }

  for (const task of tasks) {
    const { template, requests } = task
    if (budget && tested >= budget) break
    let matched = false
    const runOne = async (request) => {
      if (matched && stopAtFirstMatch) return
      if (budget && tested >= budget) return
      tested += 1
      let res
      try {
        res = await http.request(request.url, {
          method: request.method,
          headers: request.headers,
          body: request.body,
          timeoutMs,
          redirect: request.req.redirects,
          maxRedirects: request.req.maxRedirects || undefined,
        })
      } catch (error) {
        if (error.code === 'SCOPE_DENIED' || error.code === 'SCOPE_BUDGET') throw error
        errors.push({ id: template.id, url: request.url, code: error.code || 'REQUEST_ERROR', error: error.message })
        return
      }
      const reqDef = request.req
      let hit = matchersTest(reqDef.matchers, res, reqDef.matchersCondition)
      let oastHits = 0
      if (!hit && request.oastToken && oast) {
        await oast.waitFor(request.oastToken, 1500)
        oastHits = oast.hitCount(request.oastToken)
        if (oastHits > 0 && template.tags.includes('oast')) hit = true
      }
      if (!hit) return
      matched = true
      const extracted = extractValues(reqDef.extractors, res)
      const finding = {
        id: fingerprint('nuclei', template.id, res.url, request.method),
        check: 'nuclei',
        title: template.name,
        severity: ['critical', 'high', 'medium', 'low', 'info'].includes(template.severity) ? template.severity : 'medium',
        confidence: 'confirmed',
        target: res.url,
        parameter: '',
        payload: truncate(`${request.method} ${request.url}${request.body ? ` body=${request.body}` : ''}`, 300),
        evidence: {
          template: template.id,
          tags: template.tags,
          cve: template.classification?.['cve-id'] || '',
          cwe: template.classification?.['cwe-id'] || '',
          request: { method: request.method, url: res.url, headers: Object.keys(request.headers).length ? request.headers : undefined, body: request.body || undefined },
          response: { status: res.status, length: res.length, excerpt: truncate(String(res.text || '').replace(/\s+/g, ' '), 300) },
          extracted,
          oastHits: oastHits || undefined,
        },
        remediation: template.remediation || '',
        refs: template.reference,
        tags: unique([...template.tags, 'nuclei']),
        at: nowIso(),
        template: template.id,
      }
      findings.push(finding)
    }
    try {
      await Promise.all(requests.map((r) => limit(() => runOne(r))))
    } catch (error) {
      if (error.code === 'SCOPE_DENIED' || error.code === 'SCOPE_BUDGET') throw error
      errors.push({ id: template.id, code: error.code || 'TEMPLATE_ERROR', error: error.message })
    }
  }

  if (ledger) {
    await ledger.log('nuclei.run', { base, templates: templates.length, tested, findings: findings.length, errors: errors.length }).catch(() => {})
  }
  log(`nuclei: templates=${templates.length} tested=${tested} hit=${findings.length}`)
  return {
    ok: true,
    base,
    tested,
    templates: templates.length,
    findings,
    errors,
    skipped,
    elapsedMs: Date.now() - started,
  }
}

export function summarizeNuclei(result = {}) {
  const findings = result.findings || []
  const bySeverity = {}
  for (const f of findings) bySeverity[f.severity] = (bySeverity[f.severity] || 0) + 1
  return [
    `nuclei ${result.base || ''}  templates=${result.templates ?? 0} tested=${result.tested ?? 0} hit=${findings.length} errors=${(result.errors || []).length} skipped=${(result.skipped || []).length} ${Math.round((result.elapsedMs || 0) / 100) / 10}s`,
    `bySeverity=${JSON.stringify(bySeverity)}`,
    ...findings.slice(0, 60).map((f) => `[${f.severity}] ${f.template}  ${f.title}  → ${f.target}`),
    ...(result.skipped || []).slice(0, 10).map((s) => `skip ${s.id}: ${s.reason}`),
  ].join('\n')
}

// ── 模板装载 ─────────────────────────────────────────────────────────────
export async function loadNucleiDir(dir, { max = 2000, depth = 2 } = {}) {
  const templates = []
  const errors = []
  const walk = async (current, level) => {
    let entries = []
    try {
      entries = await fs.readdir(current, { withFileTypes: true })
    } catch (error) {
      errors.push({ file: current, error: error.message })
      return
    }
    for (const entry of entries) {
      if (templates.length >= max) return
      const full = path.join(current, entry.name)
      if (entry.isDirectory()) {
        if (level < depth) await walk(full, level + 1)
        continue
      }
      if (!/\.ya?ml$/i.test(entry.name)) continue
      try {
        const text = await fs.readFile(full, 'utf8')
        templates.push(normalizeTemplate(parseYaml(text), { source: full }))
      } catch (error) {
        errors.push({ file: full, error: error.message })
      }
    }
  }
  await walk(path.resolve(dir), 0)
  return { templates, errors }
}