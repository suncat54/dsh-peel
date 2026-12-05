/**
 * CVSS 与严重度（v3.1）
 *
 * 不追求每个洞都精确打分：给每类检查一个默认向量与分数，允许 finding 自带 cvss 覆盖。
 * 报告里同时给 severity 与 CVSS，便于客户按风险排序。
 */
import { SEVERITY_ORDER, severityRank } from './util.js'

export const CVSS_MAP = {
  'exploit:lfi': { score: 7.5, vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N' },
  'exploit:cmdi': { score: 9.8, vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' },
  'exploit:sqli-union': { score: 9.1, vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N' },
  'exploit:ssti': { score: 9.8, vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' },
  'exploit:upload': { score: 9.1, vector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N' },
  'exploit:xxe': { score: 8.2, vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:L' },
  sqli: { score: 8.2, vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N' },
  xss: { score: 6.1, vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N' },
  ssrf: { score: 7.5, vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N' },
  traversal: { score: 7.5, vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N' },
  idor: { score: 6.5, vector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N' },
  authbypass: { score: 8.8, vector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H' },
  jwt: { score: 8.1, vector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H' },
  upload: { score: 8.8, vector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H' },
  creds: { score: 8.1, vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N' },
  'waf-bypass': { score: 5.3, vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N' },
  openredirect: { score: 4.3, vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N' },
  headers: { score: 3.1, vector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N' },
  'cookie-flags': { score: 3.7, vector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N' },
  cors: { score: 4.3, vector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N' },
}

const SEVERITY_SCORE = { critical: 9.5, high: 8.0, medium: 5.5, low: 2.5, info: 0 }

/** 给一条 finding 补 cvss/severity 一致性；已有 cvss 不覆盖。 */
export function withCvss(finding) {
  if (!finding) return finding
  const hit = finding.cvss || CVSS_MAP[finding.check]
  if (hit) finding.cvss = { ...hit }
  else finding.cvss = { score: SEVERITY_SCORE[finding.severity] ?? 0, vector: '' }
  // severity 与分数对齐（保留人工给的更高级别）
  const derived = finding.cvss.score >= 9 ? 'critical' : finding.cvss.score >= 7 ? 'high' : finding.cvss.score >= 4 ? 'medium' : finding.cvss.score > 0 ? 'low' : 'info'
  if (severityRank(derived) > severityRank(finding.severity)) finding.severity = derived
  return finding
}

export function cvssBand(score) {
  if (score >= 9) return 'critical'
  if (score >= 7) return 'high'
  if (score >= 4) return 'medium'
  if (score > 0) return 'low'
  return 'info'
}

export function sortByCvss(findings = []) {
  return [...findings].sort((a, b) => (b.cvss?.score || 0) - (a.cvss?.score || 0) || severityRank(b.severity) - severityRank(a.severity))
}

export { SEVERITY_ORDER }