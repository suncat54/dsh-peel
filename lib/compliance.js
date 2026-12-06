/**
 * 合规映射：把发现映射到 OWASP Top 10 (2021)、CWE 与 ASVS 4.0.3 章节。
 *
 * 用途：
 *   - 报告里给出"这条问题属于哪一类"，方便甲方安全评审；
 *   - 评估覆盖度：哪些类目已有工具覆盖、哪些还没测。
 *
 * 注意：这是"映射建议"，不是认证结论。
 */
export const OWASP_TOP10_2021 = {
  A01: 'A01:2021 – Broken Access Control',
  A02: 'A02:2021 – Cryptographic Failures',
  A03: 'A03:2021 – Injection',
  A04: 'A04:2021 – Insecure Design',
  A05: 'A05:2021 – Security Misconfiguration',
  A06: 'A06:2021 – Vulnerable and Outdated Components',
  A07: 'A07:2021 – Identification and Authentication Failures',
  A08: 'A08:2021 – Software and Data Integrity Failures',
  A09: 'A09:2021 – Security Logging and Monitoring Failures',
  A10: 'A10:2021 – Server-Side Request Forgery',
}

export const ASVS_HINTS = {
  A01: 'V4 Access Control / V8 Data Protection',
  A02: 'V6 Stored Cryptography / V9 Communication',
  A03: 'V5 Validation, Sanitization and Encoding',
  A04: 'V1 Architecture / V11 Business Logic',
  A05: 'V14 Configuration',
  A06: 'V14.2 Dependency',
  A07: 'V2 Authentication / V3 Session Management',
  A08: 'V10 Malicious Code / V12 Files and Resources',
  A09: 'V7 Error Handling and Logging',
  A10: 'V5.2.5 / V12.6 SSRF',
}

const CHECK_MAP = {
  xss: ['A03'],
  sqli: ['A03'],
  'sql-injection': ['A03'],
  ssti: ['A03'],
  traversal: ['A01', 'A03'],
  lfi: ['A01', 'A03'],
  cmdi: ['A03'],
  ssrf: ['A10'],
  xxe: ['A05', 'A03'],
  deser: ['A08'],
  upload: ['A04', 'A08'],
  headers: ['A05'],
  'cookie-flags': ['A05', 'A02'],
  cors: ['A05', 'A01'],
  csrf: ['A01', 'A05'],
  clickjacking: ['A05'],
  hostheader: ['A05'],
  cachepoison: ['A05', 'A08'],
  methods: ['A05'],
  sourcemap: ['A05', 'A02'],
  idor: ['A01'],
  authbypass: ['A01', 'A07'],
  jwt: ['A02', 'A07'],
  creds: ['A07'],
  'rate-limit': ['A07', 'A04'],
  openredirect: ['A01'],
  graphql: ['A01', 'A05'],
  'api-openapi': ['A05', 'A01'],
  'api-authz': ['A01'],
  waf: ['A05'],
  secrets: ['A02', 'A05'],
  'dns-spf': ['A05'],
  'dns-dmarc': ['A05'],
  'dns-caa': ['A05', 'A02'],
  'dns-ns': ['A05'],
  'dns-axfr': ['A05', 'A01'],
  'dns-wildcard': ['A05'],
  'dns-mx': ['A05'],
  tls: ['A02'],
  'tls-cert': ['A02'],
  'tls-protocol': ['A02'],
  'tls-grade': ['A02'],
  takeover: ['A01', 'A05'],
  sca: ['A06', 'A08'],
  sast: ['A03'],
  nuclei: ['A05', 'A06'],
  'misconfig': ['A05'],
  exposure: ['A05', 'A01'],
  cve: ['A06'],
  'well-known': ['A05'],
  'security-txt': ['A05', 'A09'],
  race: ['A04', 'A01'],
  ratelimit: ['A07', 'A04'],
  'param-pollution': ['A03'],
  domxss: ['A03'],
  'second-order': ['A03'],
  'http-verb': ['A01', 'A05'],
  'bypass-matrix': ['A01'],
  headers2: ['A05'],
  bucket: ['A05', 'A01'],
  metadata: ['A10', 'A01'],
  cdn: ['A05'],
}

const CWE_OWASP = [
  [/^CWE-79$/, ['A03']],
  [/^CWE-89$/, ['A03']],
  [/^CWE-78$/, ['A03']],
  [/^CWE-94$/, ['A03']],
  [/^CWE-95$/, ['A03']],
  [/^CWE-22$/, ['A01']],
  [/^CWE-98$/, ['A03']],
  [/^CWE-502$/, ['A08']],
  [/^CWE-918$/, ['A10']],
  [/^CWE-1321$/, ['A03']],
  [/^CWE-347$/, ['A02']],
  [/^CWE-327$/, ['A02']],
  [/^CWE-338$/, ['A02']],
  [/^CWE-295$/, ['A02']],
  [/^CWE-601$/, ['A01']],
  [/^CWE-942$/, ['A05']],
  [/^CWE-1333$/, ['A04']],
  [/^CWE-434$/, ['A04', 'A08']],
  [/^CWE-287$/, ['A07']],
  [/^CWE-306$/, ['A07']],
  [/^CWE-862$/, ['A01']],
  [/^CWE-863$/, ['A01']],
  [/^CWE-284$/, ['A01']],
  [/^CWE-311$/, ['A02']],
  [/^CWE-798$/, ['A02']],
  [/^CWE-1104$/, ['A06']],
  [/^CWE-489$/, ['A05']],
  [/^CWE-200$/, ['A01']],
]

export function mapFinding(f = {}) {
  const owasp = new Set()
  const check = String(f.check || '')
  for (const [key, ids] of Object.entries(CHECK_MAP)) {
    if (check === key || check.includes(key)) ids.forEach((id) => owasp.add(id))
  }
  if (Array.isArray(f.tags)) {
    for (const tag of f.tags) {
      const key = String(tag).toLowerCase()
      if (CHECK_MAP[key]) CHECK_MAP[key].forEach((id) => owasp.add(id))
      if (key === 'xss') owasp.add('A03')
      if (key === 'sqli') owasp.add('A03')
      if (key === 'ssrf') owasp.add('A10')
      if (key === 'rce') owasp.add('A03')
      if (key === 'lfi') owasp.add('A01')
      if (key === 'exposure') owasp.add('A05')
      if (key === 'cve') owasp.add('A06')
      if (key === 'takeover') owasp.add('A01')
    }
  }
  const cwe = f.evidence?.cwe || f.cwe || (String(f.check || '').startsWith('sast') ? f.evidence?.cwe : '')
  if (cwe) {
    for (const [re, ids] of CWE_OWASP) {
      if (re.test(String(cwe).trim())) ids.forEach((id) => owasp.add(id))
    }
  }
  const list = [...owasp].sort()
  return {
    owasp: list,
    owaspNames: list.map((id) => OWASP_TOP10_2021[id]).filter(Boolean),
    asvs: list.map((id) => ASVS_HINTS[id]).filter(Boolean),
    cwe: cwe ? String(cwe).split(',')[0].trim() : '',
  }
}

export function enrichFindings(findings = []) {
  return findings.map((f) => {
    const mapped = mapFinding(f)
    return { ...f, compliance: mapped }
  })
}

export function coverageReport(findings = []) {
  const counts = {}
  for (const id of Object.keys(OWASP_TOP10_2021)) counts[id] = { findings: 0, severities: {} }
  for (const f of findings) {
    const mapped = f.compliance || mapFinding(f)
    for (const id of mapped.owasp) {
      if (!counts[id]) counts[id] = { findings: 0, severities: {} }
      counts[id].findings += 1
      counts[id].severities[f.severity] = (counts[id].severities[f.severity] || 0) + 1
    }
  }
  const rows = Object.entries(OWASP_TOP10_2021).map(([id, name]) => ({
    id,
    name,
    findings: counts[id]?.findings || 0,
    severities: counts[id]?.severities || {},
    asvs: ASVS_HINTS[id],
  }))
  const covered = rows.filter((r) => r.findings > 0).length
  return {
    rows,
    covered,
    total: rows.length,
    note: '覆盖 = 至少一条发现落在该类目；不代表该类目已充分测试。',
  }
}

export function complianceSummary(findings = []) {
  const report = coverageReport(findings)
  return [
    `合规映射：OWASP Top10 覆盖 ${report.covered}/${report.total} 类`,
    ...report.rows.filter((r) => r.findings).map((r) => `${r.id} ${r.name.split('–')[1]?.trim() || ''}  findings=${r.findings}`),
  ].join('\n')
}