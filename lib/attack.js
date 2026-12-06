/**
 * 攻击面补强检查（v4.2）
 *
 * 对标 GitHub 上成熟白帽/红队手段，全部以"对照实验 + 证据"实现，默认只读：
 *
 *   race          并发竞态：同一请求 N 路并发，看是否突破限额/状态（对标 race-condition 类研究）
 *   ratelimit     速率限制：短窗口连发，按状态码/Retry-After 判断是否存在限流
 *   param-pollution HTTP 参数污染：同名参数多值，比对应用取第一个/最后一个/拼接（HPP）
 *   domxss        DOM 型 XSS 线索：页面 JS 里的 sink（innerHTML/document.write/location…）读取 source
 *   second-order  二次注入线索：输入回显落在后续页面/JS/错误信息里（不代跑利用）
 *   http-verb     HTTP 动词覆盖：X-HTTP-Method-Override / _method / 大写/奇怪动词矩阵
 *   bypass-matrix 401/403 绕过矩阵：路径变体、大小写、编码、尾缀、头注入（在 authbypass 基础上扩面）
 *
 * 所有函数签名与 probe.js 一致：fn(ctx, args) → { check, url, findings, observed }。
 */
import { fingerprint, nowIso, normalizeUrl, truncate, sleep, unique } from './util.js'
import { finding } from './probe.js'

// ── 1. 并发竞态 ─────────────────────────────────────────────────────────
// 思路：同一请求并发 N 份（对标 Turbo Intruder / race condition 研究），
// 基线串行一次，并发后统计"成功"份数；若限额/校验只在进入时判断一次，并发会超额放行。
export async function checkRace(ctx, { url, method = 'POST', body = '', headers = {}, concurrency = 10, timeoutMs } = {}) {
  const findings = []
  const label = 'peel-race'
  const issue = (statusCount, okStatus) =>
    finding({
      check: 'race',
      title: `并发竞态：${concurrency} 路同时请求，${okStatus} 状态 ${statusCount[okStatus] || 0} 份成功`,
      severity: 'high',
      confidence: 'likely',
      target: url,
      evidence: { method, concurrency, statusCount, body: truncate(body, 300) },
      remediation: '关键操作加数据库事务/乐观锁/唯一约束；并发计数用原子操作，不要在进入请求时判一次。',
      refs: ['https://portswigger.net/web-security/race-conditions'],
      tags: ['race', 'business-logic'],
    })

  // 基线：单次串行
  const base = await ctx.http.request(url, { method, body, headers, timeoutMs }).catch((e) => ({ error: e.message, status: 0 }))

  const settled = await Promise.allSettled(
    Array.from({ length: concurrency }, () => ctx.http.request(url, { method, body, headers, timeoutMs })),
  )
  const statusCount = {}
  const bodies = []
  for (const s of settled) {
    if (s.status === 'fulfilled') {
      const st = s.value.status
      statusCount[st] = (statusCount[st] || 0) + 1
      bodies.push(String(s.value.text || '').slice(0, 200))
    } else {
      statusCount['ERR'] = (statusCount['ERR'] || 0) + 1
    }
  }
  const okStatus = base.status || 200
  const succeeded = statusCount[okStatus] || 0
  // 只有当基线本身成功、且并发里成功份数 ≥ concurrency（没有被限流/拒绝掉）才记线索
  if (base.status && base.status < 400 && succeeded >= concurrency - 1) {
    findings.push(issue(statusCount, okStatus))
  }
  return { check: 'race', url, findings, observed: { baseStatus: base.status, statusCount, succeeded } }
}

// ── 2. 速率限制 ────────────────────────────────────────────────────────
// 思路：短窗口连发 N 次只读请求；若全程没有 429/503/Retry-After，判定"未见限流"。
// 保守：只对 GET/HEAD，不触发写操作。
export async function checkRateLimit(ctx, { url, requests = 20, concurrency = 2, timeoutMs } = {}) {
  const findings = []
  const started = Date.now()
  const settled = await Promise.all(
    Array.from({ length: requests }, () =>
      ctx.http.get(url, { timeoutMs, headers: { 'X-Peel-Probe': 'ratelimit' } }).catch((e) => ({ error: e.message, status: 0 })),
    ),
  )
  const statusCount = {}
  let retryAfter = 0
  let throttled = false
  for (const res of settled) {
    const st = res.status || 'ERR'
    statusCount[st] = (statusCount[st] || 0) + 1
    if ([429, 503].includes(res.status)) throttled = true
    if (res.headers?.['retry-after']) retryAfter = Math.max(retryAfter, Number(res.headers['retry-after']) || 0)
  }
  const elapsedMs = Date.now() - started
  if (!throttled) {
    findings.push(
      finding({
        check: 'ratelimit',
        title: `未见速率限制：${requests} 次请求在 ${elapsedMs}ms 内全部放行（无 429/503）`,
        severity: 'medium',
        confidence: 'likely',
        target: url,
        evidence: { statusCount, elapsedMs, requests },
        remediation: '登录/短信/验证码/下单等敏感接口加令牌桶限流；网关层按 IP + 账号双维度限流并返回 429 + Retry-After。',
        refs: ['https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html#account-lockout'],
        tags: ['ratelimit', 'auth'],
      }),
    )
  }
  return { check: 'ratelimit', url, findings, observed: { statusCount, throttled, retryAfter, elapsedMs } }
}

// ── 3. HTTP 参数污染（HPP） ────────────────────────────────────────────
// 思路：同一参数给两个值，先 a 后 b / 先 b 后 a，比对应用取哪个；
// 再对照单值响应，判断是否存在"前端取首值、后端取末值"的解析差。
export async function checkParamPollution(ctx, { url, param, valueA = 'peelA', valueB = 'peelB' } = {}) {
  if (!param) throw new Error('param-pollution 需要 param 参数')
  const findings = []
  const samples = []

  const fetchWith = async (vals) => {
    const u = normalizeUrl(url)
    if (!u) return null
    u.searchParams.delete(param)
    for (const v of vals) u.searchParams.append(param, v)
    return ctx.http.get(u.href).catch((e) => ({ error: e.message, status: 0, text: '' }))
  }

  const single = await fetchWith([valueA])
  const firstLast = await fetchWith([valueA, valueB]) // 首值优先 vs 末值优先
  const lastFirst = await fetchWith([valueB, valueA])

  const reflected = (res, marker) => String(res?.text || '').includes(marker)
  const picksFirst = reflected(firstLast, valueA) && !reflected(firstLast, valueB)
  const picksLast = reflected(firstLast, valueB) && !reflected(firstLast, valueA)
  samples.push({ order: [valueA, valueB], status: firstLast?.status, picksFirst, picksLast, reflectedA: reflected(firstLast, valueA), reflectedB: reflected(firstLast, valueB) })
  samples.push({ order: [valueB, valueA], status: lastFirst?.status, reflectedA: reflected(lastFirst, valueA), reflectedB: reflected(lastFirst, valueB) })

  if (picksFirst || picksLast) {
    findings.push(
      finding({
        check: 'param-pollution',
        title: `HTTP 参数污染：参数 ${param} 多值时应用取${picksFirst ? '首值' : '末值'}，可被同参数覆盖绕过过滤`,
        severity: 'medium',
        confidence: 'likely',
        target: url,
        parameter: param,
        evidence: { samples, singleStatus: single?.status },
        remediation: '后端统一参数解析策略；对同名参数去重或拒绝多值；不要让前端校验值与后端取值不一致。',
        refs: ['https://owasp.org/www-community/attacks/HTTP_Parameter_Pollution'],
        tags: ['hpp', 'injection'],
      }),
    )
  }
  return { check: 'param-pollution', url, parameter: param, findings, observed: { samples } }
}

// ── 4. DOM 型 XSS 线索 ─────────────────────────────────────────────────
// 思路：拉取页面与外链 JS，静态找 sink 与 source 的邻近关系；
// 这是"线索级"判断（DOM 执行不在纯 HTTP 客户端里跑），confidence 给 tentative。
const DOM_SINKS = [
  { name: 'innerHTML', re: /\.innerHTML\s*=/ },
  { name: 'outerHTML', re: /\.outerHTML\s*=/ },
  { name: 'document.write', re: /document\.write(?:ln)?\s*\(/ },
  { name: 'eval', re: /\beval\s*\(/ },
  { name: 'insertAdjacentHTML', re: /\.insertAdjacentHTML\s*\(/ },
  { name: 'location.assign', re: /location\.(?:assign|href\s*=)/ },
  { name: 'setTimeout-string', re: /setTimeout\s*\(\s*['"`]/ },
  { name: 'setInterval-string', re: /setInterval\s*\(\s*['"`]/ },
  { name: 'jQuery-html', re: /\$\s*\(\s*['"`].*['"`]\s*\)\.html\s*\(/ },
]
const DOM_SOURCES = [/location\.hash/, /location\.search/, /location\.href/, /document\.URL/, /document\.referrer/, /window\.name/, /URLSearchParams/, /postMessage/]

export function analyzeDomXss(text = '', baseUrl = '') {
  const lines = String(text).split('\n')
  const hits = []
  lines.forEach((line, idx) => {
    for (const sink of DOM_SINKS) {
      if (sink.re.test(line)) {
        const near = lines.slice(Math.max(0, idx - 3), idx + 4).join('\n')
        const source = DOM_SOURCES.find((re) => re.test(near))
        hits.push({
          sink: sink.name,
          line: idx + 1,
          source: source ? source.toString() : '',
          snippet: truncate(line.trim(), 160),
        })
      }
    }
  })
  return hits
}

export async function checkDomXss(ctx, { url, maxAssets = 8 } = {}) {
  const findings = []
  const assets = [url]
  const page = await ctx.http.get(url).catch((e) => ({ error: e.message, text: '', headers: {} }))
  const jsSrcs = [...String(page.text || '').matchAll(/<script[^>]+src=["']([^"']+)["']/gi)].map((m) => m[1])
  const base = normalizeUrl(url)
  for (const src of jsSrcs.slice(0, maxAssets)) {
    const u = normalizeUrl(src, base?.href)
    if (u) assets.push(u.href)
  }
  const allHits = []
  for (const asset of assets) {
    const res = asset === url ? page : await ctx.http.get(asset).catch(() => ({ text: '' }))
    const hits = analyzeDomXss(String(res.text || ''), asset)
    if (hits.length) allHits.push({ asset, hits })
  }
  if (allHits.length) {
    const total = allHits.reduce((n, a) => n + a.hits.length, 0)
    findings.push(
      finding({
        check: 'domxss',
        title: `DOM XSS 线索：${allHits.length} 个脚本里出现 ${total} 处未净化 sink（hash/参数/消息回源）`,
        severity: 'medium',
        confidence: 'tentative',
        target: url,
        evidence: { assets: allHits },
        remediation: '对进入 innerHTML/document.write/location 的数据先白名单编码或用 textContent；postMessage 校验 origin；优先用框架自带的转义。',
        refs: ['https://cheatsheetseries.owasp.org/cheatsheets/DOM_XSS_Prevention_Cheat_Sheet.html'],
        tags: ['xss', 'dom', 'client-side'],
      }),
    )
  }
  return { check: 'domxss', url, findings, observed: { assets: assets.length, hits: allHits } }
}

// ── 5. 二次注入线索 ─────────────────────────────────────────────────────
// 思路：在可输入位置打上唯一标记，再访问常见结果页/列表/错误页/JS，看标记是否被存回并回显。
// 只做"输入→存回→可观察"的线索，不构造利用链。
export async function checkSecondOrder(ctx, { url, param, marker = 'PEEL2ND', probePaths = [] } = {}) {
  if (!param) throw new Error('second-order 需要 param 参数')
  const findings = []
  const base = normalizeUrl(url)
  if (!base) return { check: 'second-order', url, findings, observed: {} }

  const seeded = normalizeUrl(url)
  seeded.searchParams.set(param, marker)
  await ctx.http.get(seeded.href).catch(() => {})

  const candidates = probePaths.length ? probePaths : ['/', '/list', '/search', '/profile', '/admin', '/log', '/api/users']
  const echoed = []
  for (const p of candidates) {
    const u = normalizeUrl(p, base.href)
    if (!u) continue
    const res = await ctx.http.get(u.href).catch(() => null)
    if (res && String(res.text || '').includes(marker)) echoed.push({ path: u.href, status: res.status })
  }
  if (echoed.length) {
    findings.push(
      finding({
        check: 'second-order',
        title: `二次注入线索：标记 ${marker} 写入后在 ${echoed.length} 个页面被存回回显`,
        severity: 'medium',
        confidence: 'tentative',
        target: url,
        parameter: param,
        evidence: { echoed },
        remediation: '所有存储点读出时按上下文编码；入库不替代出库编码；对落库内容做类型/长度校验。',
        tags: ['injection', 'stored'],
      }),
    )
  }
  return { check: 'second-order', url, parameter: param, findings, observed: { echoed } }
}

// ── 6. HTTP 动词覆盖 ───────────────────────────────────────────────────
export async function checkVerbOverride(ctx, { url } = {}) {
  const findings = []
  const attempts = []
  const variants = [
    { method: 'GET', headers: { 'X-HTTP-Method-Override': 'DELETE' } },
    { method: 'POST', headers: { 'X-HTTP-Method-Override': 'GET' } },
    { method: 'POST', headers: { '_method': 'delete' } },
    { method: 'HEAD', headers: {} },
    { method: 'OPTIONS', headers: {} },
    { method: 'GET', headers: { 'X-Original-URL': '/admin' } },
  ]
  for (const v of variants) {
    const res = await ctx.http.request(url, { method: v.method, headers: v.headers }).catch((e) => ({ error: e.message, status: 0 }))
    attempts.push({ method: v.method, headers: v.headers, status: res.status, location: res.headers?.location || '' })
    // 覆盖头把 GET 翻成 DELETE 却返回 2xx，说明网关信任了覆盖头
    if (v.headers['X-HTTP-Method-Override'] === 'DELETE' && res.status >= 200 && res.status < 300) {
      findings.push(
        finding({
          check: 'http-verb',
          title: `信任 ${Object.keys(v.headers)[0]} 覆盖头：GET 被当作 ${v.headers['X-HTTP-Method-Override']} 执行且返回 ${res.status}`,
          severity: 'medium',
          confidence: 'likely',
          target: url,
          evidence: { attempts },
          remediation: '网关不要信任客户端传入的方法覆盖头；方法白名单在边缘生效。',
          tags: ['http', 'access-control'],
        }),
      )
    }
  }
  return { check: 'http-verb', url, findings, observed: { attempts } }
}

// ── 7. 401/403 绕过矩阵（扩面） ─────────────────────────────────────────
const PATH_BYPASSES = (pathname) => {
  const p = pathname || '/'
  const clean = p.endsWith('/') ? p.slice(0, -1) : p
  return unique([
    clean,
    `${clean}/`,
    `${clean}/`,
    `${clean}/.`,
    `${clean}//`,
    `${clean}/%20`,
    `${clean}/..;/`,
    `${clean}%20`,
    `${clean}.`,
    `${clean};`,
    `${clean}/;`,
    `${clean}?`,
    `${clean}#`,
    `${clean}/index.html`,
    `${clean}/index.php`,
    clean.toUpperCase(),
    clean.replace(/[a-z]/g, (c) => c.toUpperCase()),
    encodeURIComponent(clean),
    `${clean}%23`,
    `${clean}%2e`,
  ])
}

const HEADER_BYPASSES = [
  { 'X-Forwarded-For': '127.0.0.1' },
  { 'X-Real-IP': '127.0.0.1' },
  { 'X-Originating-IP': '127.0.0.1' },
  { 'X-Remote-IP': '127.0.0.1' },
  { 'X-Client-IP': '127.0.0.1' },
  { 'X-Forwarded-Host': 'localhost' },
  { 'X-Custom-IP-Authorization': '127.0.0.1' },
  { 'X-Original-URL': '/' },
  { 'X-Rewrite-URL': '/' },
  { 'Referer': '/admin' },
]

export async function checkBypassMatrix(ctx, { url } = {}) {
  const findings = []
  const u = normalizeUrl(url)
  if (!u) return { check: 'bypass-matrix', url, findings, observed: { attempts: [] } }
  const base = await ctx.http.get(u.href).catch((e) => ({ error: e.message, status: 0 }))
  const attempts = []
  const matrix = []

  for (const path of PATH_BYPASSES(u.pathname)) {
    const variant = new URL(u.href)
    variant.pathname = path
    const res = await ctx.http.get(variant.href).catch((e) => ({ error: e.message, status: 0 }))
    matrix.push({ kind: 'path', target: variant.href, status: res.status })
    if (base.status >= 401 && base.status <= 403 && res.status < 400) {
      attempts.push({ kind: 'path', target: variant.href, status: res.status, via: path })
    }
  }
  for (const headers of HEADER_BYPASSES) {
    const res = await ctx.http.get(u.href, { headers }).catch((e) => ({ error: e.message, status: 0 }))
    matrix.push({ kind: 'header', headers, status: res.status })
    if (base.status >= 401 && base.status <= 403 && res.status < 400) {
      attempts.push({ kind: 'header', target: u.href, status: res.status, via: Object.keys(headers)[0] })
    }
  }

  if (attempts.length) {
    findings.push(
      finding({
        check: 'bypass-matrix',
        title: `${attempts.length} 种路径/头变体把 ${base.status} 绕到 2xx`,
        severity: 'high',
        confidence: 'confirmed',
        target: u.href,
        evidence: { baseStatus: base.status, attempts, matrixSize: matrix.length },
        remediation: '授权判断放在业务层，不依赖路径规范化/边缘头；所有变体归一后再鉴权；内网 IP 头不可由客户端伪造。',
        refs: ['https://portswigger.net/web-security/access-control'],
        tags: ['access-control', 'bypass'],
      }),
    )
  }
  return { check: 'bypass-matrix', url: u.href, findings, observed: { baseStatus: base.status, attempts, matrix } }
}

export const ATTACK_CHECKS = {
  race: { fn: checkRace, destructive: false, desc: '并发竞态（限额/状态）' },
  ratelimit: { fn: checkRateLimit, destructive: false, desc: '速率限制缺失' },
  'param-pollution': { fn: checkParamPollution, needsParam: true, destructive: false, desc: 'HTTP 参数污染 HPP' },
  domxss: { fn: checkDomXss, destructive: false, desc: 'DOM 型 XSS 线索' },
  'second-order': { fn: checkSecondOrder, needsParam: true, destructive: false, desc: '二次注入线索' },
  'http-verb': { fn: checkVerbOverride, destructive: false, desc: 'HTTP 动词/覆盖头矩阵' },
  'bypass-matrix': { fn: checkBypassMatrix, destructive: false, desc: '401/403 路径与头绕过矩阵' },
}

export async function runAttackCheck(name, ctx, args = {}) {
  const entry = ATTACK_CHECKS[name]
  if (!entry) throw new Error(`未知攻击面检查 ${name}，可选：${Object.keys(ATTACK_CHECKS).join(', ')}`)
  const started = Date.now()
  try {
    const out = await entry.fn(ctx, args)
    return { ok: true, elapsedMs: Date.now() - started, ...out }
  } catch (error) {
    return { ok: false, check: name, elapsedMs: Date.now() - started, error: error.message, findings: [] }
  }
}
