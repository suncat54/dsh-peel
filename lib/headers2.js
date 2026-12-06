/**
 * 安全响应头 / Cookie / 缓存策略 深度评分（v4.2）
 *
 * 对标 GitHub 上 secureheaders / Mozilla Observatory / 浏览器安全策略基线，
 * 在 probe.checkHeaders 基础上做细粒度分解：CSP 指令覆盖、Cookie 分类、框架嵌入、
 * 缓存与引用策略、HSTS 预加载。输出结构化建议，供 hardening 模块直接消费。
 */
import { finding } from './probe.js'

const CSP_DIRECTIVES = [
  { id: 'default-src', needed: true },
  { id: 'script-src', needed: true },
  { id: 'style-src', needed: false },
  { id: 'img-src', needed: false },
  { id: 'frame-ancestors', needed: true },
  { id: 'object-src', needed: true },
  { id: 'base-uri', needed: false },
  { id: 'form-action', needed: false },
]

function parseCsp(csp = '') {
  const directives = {}
  for (const part of String(csp).split(';')) {
    const [name, ...rest] = part.trim().split(/\s+/)
    if (name) directives[name.toLowerCase()] = rest
  }
  return directives
}

function parseCookies(setCookie = []) {
  const list = Array.isArray(setCookie) ? setCookie : [setCookie]
  return list.filter(Boolean).map((raw) => {
    const [pair, ...flags] = String(raw).split(';').map((s) => s.trim())
    const [name] = pair.split('=')
    const flagText = flags.join(' ').toLowerCase()
    return {
      name,
      httpOnly: /httponly/.test(flagText),
      secure: /secure/.test(flagText),
      sameSite: (flagText.match(/samesite=(\w+)/) || [])[1] || '',
      path: (flagText.match(/path=([^;]+)/) || [])[1] || '',
    }
  })
}

/**
 * 深度响应头评审。
 * @param {object} ctx probeCtx
 * @param {object} args { url }
 */
export async function auditHeaders2(ctx, { url } = {}) {
  const findings = []
  const res = await ctx.http.get(url)
  const h = res.headers || {}
  const evidence = {}

  // 1. HSTS
  const hsts = String(h['strict-transport-security'] || '')
  if (hsts) {
    const maxAge = Number((hsts.match(/max-age=(\d+)/) || [])[1] || 0)
    if (maxAge > 0 && maxAge < 31536000) {
      findings.push(
        finding({
          check: 'headers2',
          title: `HSTS max-age 偏短（${maxAge}s），建议 ≥31536000 并 includeSubDomains`,
          severity: 'low',
          confidence: 'confirmed',
          target: res.url,
          evidence: { hsts },
          remediation: `Strict-Transport-Security: max-age=31536000; includeSubDomains; preload`,
          tags: ['headers', 'tls'],
        }),
      )
    }
    evidence.hsts = hsts
  }

  // 2. CSP 分解
  const csp = String(h['content-security-policy'] || h['content-security-policy-report-only'] || '')
  const directives = parseCsp(csp)
  evidence.cspDirectives = Object.keys(directives)
  if (!csp) {
    findings.push(
      finding({
        check: 'headers2',
        title: '未设置 Content-Security-Policy',
        severity: 'medium',
        confidence: 'confirmed',
        target: res.url,
        remediation: '下发 CSP：default-src \'self\'；script-src 避免 unsafe-inline；frame-ancestors \'self\'。',
        tags: ['headers', 'csp', 'xss'],
      }),
    )
  } else {
    const missing = CSP_DIRECTIVES.filter((d) => d.needed && !directives[d.id]).map((d) => d.id)
    if (missing.length) {
      findings.push(
        finding({
          check: 'headers2',
          title: `CSP 缺少关键指令：${missing.join(', ')}`,
          severity: 'low',
          confidence: 'confirmed',
          target: res.url,
          evidence: { missing, directives: evidence.cspDirectives },
          remediation: `补齐：${missing.map((m) => `${m} 'self'`).join('; ')}`,
          tags: ['headers', 'csp'],
        }),
      )
    }
    if (/unsafe-inline|unsafe-eval/.test(csp) && directives['script-src']) {
      findings.push(
        finding({
          check: 'headers2',
          title: 'CSP script-src 含 unsafe-inline / unsafe-eval',
          severity: 'medium',
          confidence: 'confirmed',
          target: res.url,
          evidence: { scriptSrc: directives['script-src'] },
          remediation: '改用 nonce/hash 加载内联脚本；移除 unsafe-eval。',
          tags: ['headers', 'csp', 'xss'],
        }),
      )
    }
  }

  // 3. 框架嵌入
  const xfo = String(h['x-frame-options'] || '')
  const frameAncestors = directives['frame-ancestors'] || []
  if (!xfo && frameAncestors.length === 0) {
    findings.push(
      finding({
        check: 'headers2',
        title: '未限制页面被嵌入（点击劫持）：缺 X-Frame-Options 与 frame-ancestors',
        severity: 'medium',
        confidence: 'confirmed',
        target: res.url,
        remediation: "X-Frame-Options: DENY 或 CSP frame-ancestors 'self'。",
        tags: ['headers', 'clickjacking'],
      }),
    )
  }

  // 4. Cookie 分类评审
  const cookies = parseCookies(h['set-cookie'])
  evidence.cookies = cookies
  for (const c of cookies) {
    const problems = []
    if (!c.httpOnly) problems.push('缺 HttpOnly')
    if (!c.secure) problems.push('缺 Secure')
    if (!c.sameSite) problems.push('缺 SameSite')
    if (/session|sid|token|auth|jwt|remember/i.test(c.name) && problems.length) {
      findings.push(
        finding({
          check: 'cookie-flags',
          title: `会话 Cookie ${c.name}：${problems.join('、')}`,
          severity: 'medium',
          confidence: 'confirmed',
          target: res.url,
          evidence: { cookie: c },
          remediation: '会话 Cookie 加 HttpOnly; Secure; SameSite=Lax/Strict; Path=/。',
          tags: ['headers', 'cookie', 'session'],
        }),
      )
    }
  }

  // 5. 缓存策略：敏感响应不应被公共缓存
  const cacheControl = String(h['cache-control'] || '')
  const setCookiePresent = Boolean(h['set-cookie'])
  if (setCookiePresent && /public/i.test(cacheControl)) {
    findings.push(
      finding({
        check: 'headers2',
        title: '带 Set-Cookie 的响应被标记为 public 可缓存',
        severity: 'medium',
        confidence: 'confirmed',
        target: res.url,
        evidence: { cacheControl },
        remediation: '认证后响应 Cache-Control: no-store; 私有内容禁止边缘缓存。',
        tags: ['headers', 'cache'],
      }),
    )
  }

  // 6. 引用策略 / MIME 嗅探
  if (!h['referrer-policy']) {
    findings.push(
      finding({
        check: 'headers2',
        title: '缺 Referrer-Policy',
        severity: 'low',
        confidence: 'confirmed',
        target: res.url,
        remediation: 'Referrer-Policy: strict-origin-when-cross-origin。',
        tags: ['headers'],
      }),
    )
  }
  if (!h['x-content-type-options']) {
    findings.push(
      finding({
        check: 'headers2',
        title: '缺 X-Content-Type-Options: nosniff',
        severity: 'low',
        confidence: 'confirmed',
        target: res.url,
        remediation: 'X-Content-Type-Options: nosniff。',
        tags: ['headers'],
      }),
    )
  }

  // 头整体打分（0-100）
  const checks = [hsts, csp, xfo || frameAncestors.length, h['referrer-policy'], h['x-content-type-options'], h['x-xss-protection']]
  const score = Math.round((checks.filter(Boolean).length / checks.length) * 100)

  return { check: 'headers2', url: res.url, findings, observed: { score, evidence } }
}
