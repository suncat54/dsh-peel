/**
 * 产品指纹与 CVE 关联（v3.1）
 *
 * 这里不是 PoC 库：只做"这个响应暴露了什么产品/版本，该版本命中哪些已知 CVE"的匹配，
 * 全部为只读请求，不发利用载荷。命中给的是"待复核"线索，不是"已可利用"结论。
 *
 * 规则结构：
 *   {id, product, severity, cves, match(res) -> {version,evidence} | null, fix}
 */

function cmpVersion(a, b) {
  const pa = String(a).split('.').map((n) => Number(n.replace(/\D/g, '')) || 0)
  const pb = String(b).split('.').map((n) => Number(n.replace(/\D/g, '')) || 0)
  for (let i = 0; i < Math.max(pa.length, pb.length); i += 1) {
    const x = pa[i] || 0
    const y = pb[i] || 0
    if (x !== y) return x < y ? -1 : 1
  }
  return 0
}

export const PRODUCT_RULES = [
  {
    id: 'jquery',
    product: 'jQuery',
    severity: 'medium',
    cves: ['CVE-2020-11022', 'CVE-2020-11023'],
    fix: '升级 jQuery >= 3.5.0，或改用框架内置的 DOM 操作。',
    match(res) {
      const m = String(res.text || '').match(/jquery[.-]?(\d+\.\d+\.\d+)(?:\.min)?\.js/i)
      if (!m) return null
      return { version: m[1], affected: cmpVersion(m[1], '3.5.0') < 0, evidence: m[0] }
    },
  },
  {
    id: 'bootstrap',
    product: 'Bootstrap',
    severity: 'medium',
    cves: ['CVE-2019-8331'],
    fix: '升级 Bootstrap >= 3.4.1 / 4.3.1。',
    match(res) {
      const m = String(res.text || '').match(/bootstrap[.-]?(\d+\.\d+\.\d+)(?:\.min)?\.(?:js|css)/i)
      if (!m) return null
      return { version: m[1], affected: cmpVersion(m[1], '3.4.1') < 0, evidence: m[0] }
    },
  },
  {
    id: 'jenkins',
    product: 'Jenkins',
    severity: 'critical',
    cves: ['CVE-2024-23897'],
    fix: '升级 Jenkins >= 2.442 / LTS 2.426.3，并限制 CLI 访问。',
    match(res) {
      const v = res.headers?.['x-jenkins']
      if (!v) return null
      return { version: v, affected: cmpVersion(v, '2.442') < 0 || /^2\.426\.[0-2]$/.test(v), evidence: `X-Jenkins: ${v}` }
    },
  },
  {
    id: 'confluence',
    product: 'Atlassian Confluence',
    severity: 'critical',
    cves: ['CVE-2023-22515', 'CVE-2023-22518'],
    fix: '升级到 8.5.2+ / 8.6.1+，并检查是否被创建管理员。',
    match(res) {
      const body = String(res.text || '')
      if (!/confluence/i.test(body)) return null
      const m = body.match(/version["':\s]+(\d+\.\d+\.\d+)/i) || body.match(/Confluence\s+(\d+\.\d+\.\d+)/i)
      if (!m) return { version: '', affected: true, evidence: 'Confluence 页面（版本未知）' }
      return { version: m[1], affected: cmpVersion(m[1], '8.5.2') < 0, evidence: m[0] }
    },
  },
  {
    id: 'wordpress',
    product: 'WordPress',
    severity: 'medium',
    cves: ['CVE-2023-2745'],
    fix: '升级到最新 minor，并收敛插件版本暴露。',
    match(res) {
      const m = String(res.text || '').match(/<meta[^>]+name=["']generator["'][^>]+content=["']WordPress\s+(\d+\.\d+(?:\.\d+)?)/i)
      if (!m) return null
      return { version: m[1], affected: cmpVersion(m[1], '6.4.3') < 0, evidence: m[0].slice(0, 120) }
    },
  },
  {
    id: 'php',
    product: 'PHP',
    severity: 'high',
    cves: ['EOL'],
    fix: '升级到受支持版本（8.1+），并在响应头移除 X-Powered-By。',
    match(res) {
      const v = res.headers?.['x-powered-by']
      if (!v || !/php/i.test(v)) return null
      const m = v.match(/PHP\/(\d+\.\d+\.\d+)/i)
      if (!m) return null
      const major = Number(m[1].split('.')[0])
      return { version: m[1], affected: major < 8, evidence: `X-Powered-By: ${v}` }
    },
  },
  {
    id: 'shiro',
    product: 'Apache Shiro',
    severity: 'high',
    cves: ['CVE-2016-4437'],
    fix: '更换 rememberMe 默认密钥，升级 Shiro >= 1.2.5；无效 rememberMe 不应回写 deleteMe。',
    match(res) {
      const cookie = [].concat(res.headers?.['set-cookie'] || []).join(';')
      if (!/rememberMe=deleteMe/i.test(cookie)) return null
      return { version: '', affected: true, evidence: 'Set-Cookie: rememberMe=deleteMe' }
    },
  },
  {
    id: 'struts2',
    product: 'Apache Struts2',
    severity: 'critical',
    cves: ['CVE-2017-5638', 'CVE-2018-11776'],
    fix: '升级 Struts >= 2.5.33 / 6.3.0.1，禁用 devMode 与动态方法调用。',
    match(res) {
      const body = String(res.text || '')
      if (!/Struts Problem Report|struts\.devmode|struts2/i.test(body)) return null
      return { version: '', affected: true, evidence: 'Struts 错误页/调试信息' }
    },
  },
  {
    id: 'weblogic',
    product: 'Oracle WebLogic',
    severity: 'critical',
    cves: ['CVE-2020-14882', 'CVE-2020-14883'],
    fix: '打 2020 年 10 月 CPU；控制台仅管理网可达。',
    match(res) {
      if (!/WebLogic/i.test(String(res.text || '')) && !/WebLogic/i.test(String(res.headers?.server || ''))) return null
      const m = String(res.text || '').match(/WebLogic Server\s+(\d+\.\d+(?:\.\d+)?)/i)
      return { version: m ? m[1] : '', affected: true, evidence: m ? m[0] : 'WebLogic 控制台' }
    },
  },
  {
    id: 'gitlab',
    product: 'GitLab',
    severity: 'high',
    cves: ['CVE-2023-7028'],
    fix: '升级 GitLab 到修复版本，检查账号邮箱是否被篡改。',
    match(res) {
      const body = String(res.text || '')
      if (!/gitlab/i.test(body) && !res.headers?.['x-gitlab-mirror']) return null
      const m = body.match(/GitLab\s+(?:Community Edition|Enterprise Edition)?\s*(\d+\.\d+\.\d+)/i)
      return { version: m ? m[1] : '', affected: true, evidence: m ? m[0] : 'GitLab 页面' }
    },
  },
]

export const EXTRA_PATHS = ['/login', '/login.action', '/wp-login.php', '/jenkins/', '/api/health']

/**
 * 只读探测：拉首页 + 少量常见登录页，匹配产品与版本。
 */
export async function detectVulns({ http, url, extraPaths = EXTRA_PATHS, timeoutMs = 8000 } = {}) {
  const base = new URL(url)
  const targets = [base.href, ...extraPaths.map((p) => `${base.origin}${p}`)]
  const responses = []
  for (const target of targets) {
    try {
      responses.push(await http.get(target, { redirect: false, timeoutMs }))
    } catch {
      /* 单个路径失败不影响 */
    }
  }

  const findings = []
  for (const res of responses) {
    for (const rule of PRODUCT_RULES) {
      let hit
      try {
        hit = rule.match(res)
      } catch {
        hit = null
      }
      if (!hit || !hit.affected) continue
      findings.push({
        check: `cve:${rule.id}`,
        title: `${rule.product} ${hit.version || ''} 命中已知 CVE（待复核）`.replace(/\s+/g, ' '),
        severity: rule.severity,
        confidence: hit.version ? 'likely' : 'tentative',
        target: res.url,
        parameter: '',
        payload: '',
        evidence: {
          product: rule.product,
          version: hit.version || 'unknown',
          cves: rule.cves,
          matched: hit.evidence,
          response: { status: res.status, server: res.headers?.server || '' },
        },
        remediation: rule.fix,
        refs: rule.cves.filter((c) => c.startsWith('CVE')).map((c) => `https://nvd.nist.gov/vuln/detail/${c}`),
        tags: ['cve', rule.id],
      })
    }
  }
  // 同一产品去重
  const seen = new Set()
  return findings.filter((f) => (seen.has(f.check) ? false : (seen.add(f.check), true)))
}

export function summarizeVulns(findings) {
  if (!findings.length) return '未命中已知产品版本线索'
  return findings.map((f) => `[${f.severity}] ${f.title} @ ${f.target}`).join('\n')
}

export { cmpVersion }