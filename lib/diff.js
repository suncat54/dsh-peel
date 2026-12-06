/**
 * 差异与证据强度引擎（v4.1）
 *
 * 解决的问题：v4.0 的检查大多是"一次对照 → 有差异就报"，于是
 *   - 页面里有时间戳 / CSRF token / 随机广告位时，相似度抖动被当成注入信号；
 *   - 载荷"回显了"但没有判断回显在 HTML 文本、属性、脚本还是注释里，危害判错；
 *   - 单一采样，无法区分"目标真延时"和"网络抖了一下"。
 *
 * 这一层只做纯函数 + 采样器，不构造 Finding、不认识 HTTP 细节：
 *   1. normalizeForCompare  去掉易变 token，再比对，避免噪声被当成信号；
 *   2. diceSimilarity       3-gram 集合的 Dice 系数（比 Jaccard 对短文本更稳）；
 *   3. sampleBaseline       多次采样基线，算出"噪声地板"（基线自身的不稳定度）；
 *   4. compareToBaseline    与噪声地板比，而不是与 1.0 比；
 *   5. reflectionContext    判定回显上下文及其可利用性（xss 的核心）；
 *   6. timingProbe          两点独立延时采样，两次都成立才算确认；
 *   7. gradeConfidence      把若干信号折算成 confirmed/likely/tentative + 分数 + 理由。
 *
 * 设计原则：所有结论都带 reasons，报告里能直接回答"你凭什么这么说"。
 */
import { sleep } from './util.js'

// ── 归一化 ─────────────────────────────────────────────────────────────
const VOLATILE_RULES = [
  [/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/gi, ' ‹uuid› '],
  [/\b(?:19|20)\d{2}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}[^\s"']*/g, ' ‹ts› '],
  [/\b\d{10,13}\b/g, ' ‹ts› '],
  [
    /\b(?:csrf|xsrf|nonce|authenticity|request[_-]?id|trace[_-]?id|session[_-]?id|jsessionid)["']?\s*[:=]\s*["']?[A-Za-z0-9+/=_-]{6,}/gi,
    ' ‹volatile› ',
  ],
  [/\b[A-Za-z0-9+/=_-]{40,}\b/g, ' ‹blob› '],
  [/\s+/g, ' '],
]

/** 去掉时间戳 / token / 长随机串，只留"页面结构"。 */
export function normalizeForCompare(text = '') {
  let out = String(text || '')
  for (const [re, rep] of VOLATILE_RULES) out = out.replace(re, rep)
  return out.trim()
}

export function tokenShingles(text = '', n = 3) {
  const words = normalizeForCompare(text)
    .toLowerCase()
    .split(/[^a-z0-9\u4e00-\u9fa5]+/i)
    .filter(Boolean)
  if (!words.length) return new Set()
  if (words.length <= n) return new Set([words.join(' ')])
  const set = new Set()
  for (let i = 0; i + n <= words.length; i += 1) set.add(words.slice(i, i + n).join(' '))
  return set
}

/** 3-gram Dice 系数；1 = 完全一致，0 = 毫无交集。 */
export function diceSimilarity(a = '', b = '') {
  const sa = tokenShingles(a)
  const sb = tokenShingles(b)
  if (!sa.size && !sb.size) return 1
  if (!sa.size || !sb.size) return 0
  let inter = 0
  for (const t of sa) if (sb.has(t)) inter += 1
  return (2 * inter) / (sa.size + sb.size)
}

export function lengthDelta(a = '', b = '') {
  const la = String(a || '').length
  const lb = String(b || '').length
  const base = Math.max(la, lb, 1)
  return { a: la, b: lb, abs: Math.abs(lb - la), ratio: Number((Math.abs(lb - la) / base).toFixed(3)) }
}

export function median(nums = []) {
  const list = nums.filter((n) => Number.isFinite(n)).sort((x, y) => x - y)
  if (!list.length) return 0
  const mid = list.length >> 1
  return list.length % 2 ? list[mid] : (list[mid - 1] + list[mid]) / 2
}

// ── 回显上下文 ─────────────────────────────────────────────────────────
function quoteState(segment = '') {
  let double = 0
  let single = 0
  for (const ch of segment) {
    if (ch === '\\') continue
    if (ch === '"') double ^= 1
    else if (ch === "'") single ^= 1
  }
  return { double: Boolean(double), single: Boolean(single) }
}

function escapeVariants(needle = '') {
  const html = needle
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#x27;')
  const js = needle.replace(/[<>&"']/g, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`)
  const url = needle.replace(/[<>&"']/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`)
  return { 'html-entity': html, 'js-unicode': js, 'url-encoded': url }
}

/**
 * 判定载荷落在什么上下文，以及该上下文下"能不能真执行"。
 *
 * 返回值：
 *   context    html-text | attr-double | attr-single | attr-unquoted | script-block |
 *              script-string | style | comment | json | encoded | absent
 *   executable 该上下文 + 该载荷是否构成可执行注入（true/false）
 *   score      0..1，供置信度打分用
 *   note       人类可读理由
 */
export function reflectionContext(body = '', needle = '') {
  const html = String(body || '')
  if (!needle) return { context: 'absent', executable: false, raw: false, score: 0, encoded: null, note: '未提供载荷' }
  const index = html.indexOf(needle)
  if (index < 0) {
    for (const [kind, value] of Object.entries(escapeVariants(needle))) {
      if (value && value !== needle && html.includes(value)) {
        return { context: 'encoded', executable: false, raw: false, score: 0.15, encoded: kind, note: `载荷被 ${kind} 编码后回显，未构成注入` }
      }
    }
    return { context: 'absent', executable: false, raw: false, score: 0, encoded: null, note: '载荷未回显' }
  }

  const before = html.slice(0, index)
  const lower = before.toLowerCase()
  const insideScript = lower.lastIndexOf('<script') > lower.lastIndexOf('</script')
  const insideStyle = lower.lastIndexOf('<style') > lower.lastIndexOf('</style')
  const insideComment = before.lastIndexOf('<!--') > before.lastIndexOf('-->')
  const lastLt = before.lastIndexOf('<')
  const lastGt = before.lastIndexOf('>')
  const insideTag = lastLt > lastGt
  const looksJson = /^\s*[[{]/.test(html)

  if (insideScript) {
    const seg = before.slice(lower.lastIndexOf('<script'))
    const q = quoteState(seg)
    if (q.double || q.single) {
      const quote = q.double ? '"' : "'"
      const breakout = needle.includes(quote) || /<\/script/i.test(needle)
      return {
        context: 'script-string',
        executable: breakout,
        raw: true,
        score: breakout ? 0.85 : 0.3,
        encoded: null,
        note: breakout ? '脚本字符串内可闭合引号逃逸' : '脚本字符串内，引号被编码则不可逃逸',
      }
    }
    const jsish = /[;()=]|alert|onload|=>/i.test(needle) || /<\/script/i.test(needle)
    return {
      context: 'script-block',
      executable: jsish,
      raw: true,
      score: jsish ? 0.95 : 0.4,
      encoded: null,
      note: jsish ? '脚本块内直接进入 JS 语法位置' : '脚本块内但载荷不含可执行 JS',
    }
  }

  if (insideStyle) {
    return {
      context: 'style',
      executable: /<\/style/i.test(needle),
      raw: true,
      score: 0.15,
      encoded: null,
      note: '样式块内，现代浏览器不执行表达式',
    }
  }

  if (insideComment) {
    return {
      context: 'comment',
      executable: needle.includes('-->'),
      raw: true,
      score: needle.includes('-->') ? 0.5 : 0.1,
      encoded: null,
      note: needle.includes('-->') ? '注释内可闭合注释逃逸' : '注释内，需先闭合 -->',
    }
  }

  if (insideTag) {
    const q = quoteState(before.slice(lastLt))
    if (q.double || q.single) {
      const quote = q.double ? '"' : "'"
      const context = q.double ? 'attr-double' : 'attr-single'
      const breakout = needle.includes(quote) || /^[^"']*>/.test(needle)
      return {
        context,
        executable: breakout,
        raw: true,
        score: breakout ? 0.8 : 0.35,
        encoded: null,
        note: breakout ? `${context} 属性内可闭合引号新增属性/标签` : `${context} 属性内，引号未被编码才可逃逸`,
      }
    }
    const breakout = /[\s/>]/.test(needle)
    return {
      context: 'attr-unquoted',
      executable: breakout,
      raw: true,
      score: breakout ? 0.8 : 0.3,
      encoded: null,
      note: breakout ? '无引号属性内可用空格/>/新属性逃逸' : '无引号属性内但载荷不含分隔符',
    }
  }

  if (looksJson) {
    const jsonBreak = needle.includes('"') || needle.includes('\\')
    return {
      context: 'json',
      executable: jsonBreak,
      raw: true,
      score: jsonBreak ? 0.3 : 0.1,
      encoded: null,
      note: 'JSON 响应体内回显，需前端消费方式配合',
    }
  }

  const tagish = /<[a-z!/]/i.test(needle)
  return {
    context: 'html-text',
    executable: tagish,
    raw: true,
    score: tagish ? 0.95 : 0.35,
    encoded: null,
    note: tagish ? 'HTML 文本位置原样输出标签，可直接执行' : 'HTML 文本位置回显但载荷不含标签',
  }
}

// ── 基线采样与噪声地板 ─────────────────────────────────────────────────
/**
 * 多次采样同一 URL，得到"这个页面自己有多不稳定"。
 * 基线噪声高（比如带实时计数、随机广告）时，后续所有差异阈值都要抬高。
 */
export async function sampleBaseline(ctx, url, { samples = 2, gapMs = 60, opts = {} } = {}) {
  const list = []
  for (let i = 0; i < Math.max(1, samples); i += 1) {
    const res = await ctx.http.get(url, opts)
    list.push({
      status: res.status,
      text: res.text || '',
      length: (res.text || '').length,
      elapsedMs: res.elapsedMs || 0,
      url: res.url,
    })
    if (gapMs && i < samples - 1) await sleep(gapMs)
  }
  const first = list[0]
  let minSim = 1
  for (let i = 0; i < list.length; i += 1) {
    for (let j = i + 1; j < list.length; j += 1) {
      minSim = Math.min(minSim, diceSimilarity(list[i].text, list[j].text))
    }
  }
  const lengths = list.map((x) => x.length)
  const statuses = new Set(list.map((x) => x.status))
  const maxLen = Math.max(...lengths, 1)
  return {
    status: first.status,
    text: first.text,
    length: first.length,
    elapsedMs: median(list.map((x) => x.elapsedMs)),
    samples: list.length,
    noise: {
      minSimilarity: Number(minSim.toFixed(3)),
      lengthJitter: Number(((Math.max(...lengths) - Math.min(...lengths)) / maxLen).toFixed(3)),
      statusStable: statuses.size === 1,
    },
  }
}

/** 与基线比对：差异要显著高于"基线自己都会抖的量"，才算信号。 */
export function compareToBaseline(baseline, res, { margin = 0.02 } = {}) {
  const text = res.text || ''
  const sim = diceSimilarity(baseline.text, text)
  const len = lengthDelta(baseline.text, text)
  const floor = baseline.noise?.minSimilarity ?? 1
  const jitter = baseline.noise?.lengthJitter ?? 0
  const drop = Number((floor - sim).toFixed(3))
  const statusShift = baseline.status !== res.status
  const above = drop > margin || len.ratio > Math.max(0.15, jitter + 0.1) || statusShift
  return {
    sim: Number(sim.toFixed(3)),
    floor,
    drop,
    lengthDelta: len,
    statusShift,
    status: res.status,
    above,
  }
}

// ── 延时采样 ───────────────────────────────────────────────────────────
/**
 * 两点独立延时采样：两次都超过 baselineMax + 阈值才算 confirmed。
 * 单次成立只给 single，避免把一次网络阻塞说成盲注。
 */
export async function timingProbe(ctx, makeUrl, { delaySeconds = 5, attempts = 2, opts = {}, tolerance = 0.7 } = {}) {
  const baseline = []
  const injected = []
  for (let i = 0; i < attempts; i += 1) {
    const res = await ctx.http.get(makeUrl.baseline ? makeUrl.baseline() : makeUrl(), opts)
    baseline.push(res.elapsedMs || 0)
  }
  for (let i = 0; i < attempts; i += 1) {
    const started = Date.now()
    let elapsed
    try {
      const res = await ctx.http.get(makeUrl(delaySeconds), { ...opts, timeoutMs: (delaySeconds + 15) * 1000 })
      elapsed = res.elapsedMs || Date.now() - started
    } catch {
      elapsed = Date.now() - started
    }
    injected.push(elapsed)
  }
  const baseMax = Math.max(...baseline, 1)
  const threshold = baseMax + delaySeconds * 1000 * tolerance
  const hits = injected.filter((ms) => ms >= threshold).length
  const spread = injected.length > 1 ? Math.max(...injected) - Math.min(...injected) : 0
  const stable = spread <= delaySeconds * 1000
  return {
    confirmed: hits === injected.length && injected.length >= 2 && stable,
    single: hits > 0 && !(hits === injected.length && stable),
    baselineMs: baseline.map((n) => Math.round(n)),
    injectedMs: injected.map((n) => Math.round(n)),
    delaySeconds,
    thresholdMs: Math.round(threshold),
    spreadMs: Math.round(spread),
    note: hits === injected.length && stable ? '两次独立采样均达到延时阈值' : hits > 0 ? '仅部分采样成立或抖动过大，需人工复测' : '未观察到延时',
  }
}

// ── 置信度打分 ─────────────────────────────────────────────────────────
/**
 * 把信号折算成统一置信度。所有输入都是"已观察到的事实"，不含猜测。
 *
 * signals:
 *   { refuted, callback, timing: 'confirmed'|'single', echo: {executable, raw, context},
 *     control, marker, repeats, noise, note }
 */
export function gradeConfidence(signals = {}) {
  const reasons = []
  if (signals.refuted) return { level: 'tentative', score: 10, reasons: ['对照组否定了假设（差异可被基线噪声解释）'] }
  let score = 0
  const add = (n, why) => {
    score += n
    reasons.push(why)
  }
  if (signals.callback) add(70, '带外回调命中：目标主动向外部地址发起了请求')
  if (signals.timing === 'confirmed') add(35, '两点独立延时采样均成立')
  else if (signals.timing === 'single') add(15, '延时仅单次成立，未通过复测')
  if (signals.marker) add(55, '注入标记被目标端求值后回显（非原样反射）')
  if (signals.error) add(30, `响应出现数据库错误指纹（${signals.error}）`)
  if (signals.boolean) add(30, '真假条件对照的响应差异稳定复现')
  if (signals.echo?.executable) add(55, `回显上下文可利用（${signals.echo.context}）`)
  else if (signals.echo?.raw) add(15, `载荷原样回显但上下文不可直接执行（${signals.echo.context}）`)
  if (signals.control) add(15, '对照组与基线存在超过噪声地板的可量化差异')
  if (Number(signals.repeats) >= 2) add(5, `${signals.repeats} 次重复采样结果一致`)
  const noise = Number(signals.noise)
  if (Number.isFinite(noise) && noise < 0.9) {
    const penalty = Math.round((1 - noise) * 40)
    score -= penalty
    reasons.push(`基线噪声地板 ${noise.toFixed(2)}，扣 ${penalty} 分`)
  }
  const level = score >= 70 ? 'confirmed' : score >= 40 ? 'likely' : 'tentative'
  return { level, score: Math.max(0, Math.min(100, Math.round(score))), reasons }
}

/** 汇总一组信号的摘要行，进 evidence 用。 */
export function describeSignals(signals = {}) {
  return gradeConfidence(signals).reasons.join('；')
}