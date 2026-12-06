/**
 * 报告层
 *
 * 输入是 Finding 数组 + scope 快照 + 审计统计，输出三种格式：
 *   - md   人读（GitHub 上直接看）
 *   - json 机读（后续接 Jira/DefectDojo）
 *   - sarif 2.1.0（GitHub Code Scanning / 通用 SAST 平台）
 *
 * 落盘时同时写一份 findings.jsonl 作为增量记录，便于多次扫描累积。
 */
import path from 'node:path'
import { promises as fs } from 'node:fs'
import { ensureDir, nowIso, stableStringify, truncate, writeFileAtomic, appendLine, readText } from './util.js'
import { SEVERITY_ORDER, severityRank } from './util.js'
import { withCvss, sortByCvss } from './cvss.js'
import { partition } from './triage.js'
import { VERSION } from './config.js'
import { coverageReport } from './compliance.js'
import { enrichAttack, attackOverview } from './attackmap.js'
import { buildHardening } from './hardening.js'
import { buildIocPackage, iocText, iocCsv } from './ioc.js'

export const TOOL_NAME = 'dsh-peel'
export const TOOL_VERSION = VERSION

export function sortFindings(findings = []) {
  return [...findings].sort((a, b) => severityRank(b.severity) - severityRank(a.severity) || String(a.check).localeCompare(String(b.check)))
}

export function groupBySeverity(findings = []) {
  const groups = {}
  for (const sev of [...SEVERITY_ORDER].reverse()) groups[sev] = findings.filter((f) => f.severity === sev)
  return groups
}

function mdEscape(s) {
  return String(s ?? '').replace(/\|/g, '\\|').replace(/\r?\n/g, ' ')
}

export function buildMarkdown({ meta = {}, findings = [], scope = null, audit = null, stats = {} } = {}) {
  const decorated = enrichAttack(findings.map((f) => withCvss(f)))
  const parts = partition(decorated)
  const sorted = sortByCvss(parts.main)
  const groups = groupBySeverity(sorted)
  const counts = Object.fromEntries(SEVERITY_ORDER.map((s) => [s, groups[s].length]))
  const lines = []
  lines.push(`# ${meta.title || 'Security Assessment Report'}`)
  lines.push('')
  lines.push(`- 生成时间：${meta.generatedAt || nowIso()}`)
  lines.push(`- 工具：${TOOL_NAME} v${TOOL_VERSION}`)
  if (meta.client) lines.push(`- 客户/项目：${meta.client}`)
  if (meta.auditor) lines.push(`- 执行人：${meta.auditor}`)
  if (meta.scopeName) lines.push(`- 授权范围：${meta.scopeName}`)
  if (meta.mode) {
    lines.push(`- 模式：${meta.mode === 'open' ? '**open**（未做目标校验，仅限自建靶场/已授权演练）' : 'guard（按清单校验）'}`)
  }
  lines.push('')
  lines.push('## 摘要')
  lines.push('')
  if (scope?.mode === 'open') {
    lines.push('> ⚠ 本报告在 **open** 模式下生成：未做目标校验、无授权清单。仅适用于自建靶场/已授权演练。')
    lines.push('')
  }
  lines.push('| 等级 | 数量 |')
  lines.push('|---|---|')
  for (const sev of [...SEVERITY_ORDER].reverse()) lines.push(`| ${sev} | ${counts[sev]} |`)
  lines.push(`| **合计** | **${sorted.length}** |`)
  lines.push('')
  lines.push(
    `处置状态：待复核 ${parts.main.filter((f) => (f.triage?.state || 'open') === 'open').length} · 已确认 ${
      parts.main.filter((f) => f.triage?.state === 'confirmed').length
    } · 误报 ${parts.falsePositives.length} · 已修复 ${parts.fixed.length} · 接受风险 ${parts.accepted.length}`,
  )
  lines.push('')
  if (stats.requests != null) {
    lines.push(
      `请求统计（本次进程）：${stats.requests} 次 / 错误 ${stats.errors || 0} / 被作用域拦截 ${stats.scopeDenied || 0}` +
        (audit?.records ? `；账本累计 ${audit.records} 条动作` : ''),
    )
    lines.push('')
  }

  if (scope) {
    lines.push('## 授权与范围')
    lines.push('')
    lines.push('```')
    lines.push(`mode      : ${scope.mode}`)
    lines.push(`targets   : ${(scope.targets || []).map((t) => t.host).join(', ') || '-'}`)
    lines.push(`exclude   : ${(scope.exclude || []).join(', ') || '-'}`)
    lines.push(`reference : ${scope.authorization?.reference || '-'}`)
    lines.push(`expires   : ${scope.authorization?.expiresAt || '-'}`)
    lines.push(`state     : ${scope.authorization?.state?.valid ? 'valid' : scope.authorization?.state?.reason}`)
    lines.push('```')
    lines.push('')
  }

  const compliance = coverageReport(sorted)
  lines.push('## 合规映射')
  lines.push('')
  lines.push(`OWASP Top 10 (2021) 覆盖：${compliance.covered}/${compliance.total} 类（映射为建议，不代表该类目已充分测试）。`)
  lines.push('')
  if (compliance.rows.some((row) => row.findings)) {
    lines.push('| 类目 | 名称 | 发现数 |')
    lines.push('|---|---|---|')
    for (const row of compliance.rows.filter((r) => r.findings)) lines.push(`| ${row.id} | ${row.name} | ${row.findings} |`)
    lines.push('')
  }
  // 攻击链总览（红队视角：阶段 → 战术 → 发现）
  const overview = attackOverview(sorted)
  if (overview.length) {
    lines.push('## 攻击链映射')
    lines.push('')
    lines.push('| 阶段 | ATT&CK 战术 | 发现数 |')
    lines.push('|---|---|---|')
    for (const stage of overview) lines.push(`| ${stage.stage} | ${(stage.tactics || []).join(' / ')} | ${stage.count} |`)
    lines.push('')
  }

  // 加固清单（蓝队视角：代码/网关/基础设施/流程）
  const hardening = buildHardening(sorted)
  if (hardening.items.length) {
    lines.push('## 加固清单')
    lines.push('')
    for (const layer of ['code', 'gateway', 'infra', 'process']) {
      const group = hardening.byLayer[layer] || []
      if (!group.length) continue
      lines.push(`### ${group[0].layerLabel}`)
      lines.push('')
      for (const item of group) {
        lines.push(`- **[${item.priority}] ${item.title}**（${item.ref}）`)
        for (const action of item.actions) lines.push(`  - ${action}`)
      }
      lines.push('')
    }
  }

  lines.push('## 发现')
  lines.push('')
  if (!sorted.length) {
    lines.push('本轮未发现可确认问题。注意：未发现不等于不存在，结论仅覆盖已测试的检查项与参数。')
    lines.push('')
  }
  sorted.forEach((f, i) => {
    const cvss = f.cvss ? ` · CVSS ${f.cvss.score}${f.cvss.vector ? ` (\`${f.cvss.vector}\`)` : ''}` : ''
    lines.push(`### ${i + 1}. [${f.severity.toUpperCase()}] ${f.title}${cvss}`)
    lines.push('')
    lines.push(`- 检查项：\`${f.check}\`  置信度：${f.confidence}  状态：${f.triage?.state || 'open'}`)
    if (f.cvss) lines.push(`- CVSS：${f.cvss.score}${f.cvss.vector ? `  \`${f.cvss.vector}\`` : ''}`)
    lines.push(`- 目标：\`${f.target}\`${f.parameter ? `  参数：\`${f.parameter}\`` : ''}`)
    if (f.payload) lines.push(`- 载荷：\`${truncate(mdEscape(f.payload), 200)}\``)
    if (f.evidence?.repro) {
      lines.push('')
      lines.push('复现：')
      lines.push('')
      lines.push('```bash')
      lines.push(f.evidence.repro)
      lines.push('```')
    }
    if (f.evidence?.request || f.evidence?.response) {
      const req = f.evidence.request || {}
      const res = f.evidence.response || {}
      lines.push('')
      lines.push(`- 请求：\`${req.method || 'GET'} ${req.url || f.target}\``)
      lines.push(`- 响应：status=${res.status ?? '-'} length=${res.length ?? '-'} sha256=${res.sha256 ? res.sha256.slice(0, 16) : '-'} elapsed=${res.elapsedMs ?? '-'}ms`)
      if (res.excerpt) {
        lines.push('')
        lines.push('```text')
        lines.push(truncate(res.excerpt, 400))
        lines.push('```')
      }
    }
    if (f.evidence && Object.keys(f.evidence).length) {
      const rest = { ...f.evidence }
      delete rest.request
      delete rest.response
      delete rest.repro
      if (Object.keys(rest).length) {
        lines.push('')
        lines.push('证据：')
        lines.push('')
        lines.push('```json')
        lines.push(truncate(JSON.stringify(rest, null, 2), 1400))
        lines.push('```')
      }
    }
    if (f.attack?.chain?.length) {
      lines.push('')
      lines.push(`- 攻击链：${f.attack.chain.map((s) => s.stage).join(' → ')}${f.attack.technique ? `（${f.attack.technique}）` : ''}`)
      if (f.attack.detection?.length) lines.push(`- 检测点：${f.attack.detection.join('；')}`)
      if (f.attack.counter?.length) lines.push(`- 反制：${f.attack.counter.join('；')}`)
    }
    if (f.remediation) {
      lines.push('')
      lines.push(`修复建议：${f.remediation}`)
    }
    if (f.refs?.length) lines.push(`参考：${f.refs.join(' , ')}`)
    lines.push('')
  })

  const appendix = (title, list) => {
    if (!list.length) return
    lines.push(`## ${title}`)
    lines.push('')
    for (const f of list) {
      lines.push(`- [${f.severity}] ${f.title} — \`${f.target}\`${f.triage?.note ? `（${f.triage.note}）` : ''}`)
    }
    lines.push('')
  }
  appendix('附录 A：误报（不计入风险）', parts.falsePositives)
  appendix('附录 B：已修复 / 待复测', parts.fixed)
  appendix('附录 C：客户接受风险', parts.accepted)

  lines.push('## 方法与限制')
  lines.push('')
  lines.push('- 结论来自自动化对照实验，`confirmed` 表示可复现的响应差异，`tentative` 需人工复核。')
  lines.push('- 未覆盖：需要登录后多步业务流程、客户端加密参数、需要人工构造的业务逻辑缺陷。')
  lines.push('- 全程受 `peel.scope.json` 约束；被拦截的越界请求计入审计账本的 `http.denied`。')
  lines.push('')
  if (audit) {
    lines.push('## 审计')
    lines.push('')
    lines.push('```')
    lines.push(`ledger records : ${audit.records ?? '-'}`)
    lines.push(`last hash      : ${audit.lastHash || '-'}`)
    lines.push(`verify         : ${audit.verify || 'not-run'}`)
    lines.push('```')
    lines.push('')
  }
  return lines.join('\n')
}

/** guard 模式下报告必须带授权引用与到期时间；open 模式只告警。 */
export function authorizationGaps(scope) {
  const auth = scope?.authorization || {}
  const gaps = []
  if (!auth.reference) gaps.push('authorization.reference')
  if (!auth.expiresAt) gaps.push('authorization.expiresAt')
  return gaps
}

export function assertReportable(payload) {
  const mode = payload?.scope?.mode
  // 没给 scope 的调用（单测/内部预览）不做强制；真实报告一定带 scope 快照
  if (!mode || mode === 'open') return
  const gaps = authorizationGaps(payload?.scope)
  if (gaps.length) {
    throw new Error(`guard 模式报告缺少授权字段：${gaps.join(', ')}。补进 peel.scope.json 后重试，或显式 --scope-mode open（报告会标注 UNSCOPED）。`)
  }
}

export function buildJson({ meta = {}, findings = [], scope = null, audit = null, stats = {} } = {}) {
  const decorated = enrichAttack(findings)
  const sorted = sortFindings(decorated)
  const hardening = buildHardening(sorted)
  const ioc = buildIocPackage(sorted, { target: meta.target, auditor: meta.auditor })
  return {
    schema: 'peel.report/1',
    tool: { name: TOOL_NAME, version: TOOL_VERSION },
    meta: { generatedAt: meta.generatedAt || nowIso(), ...meta },
    scope,
    stats,
    audit,
    findings: sorted,
    summary: groupBySeverity(sorted),
    compliance: coverageReport(sorted),
    attackChain: attackOverview(sorted),
    hardening,
    ioc,
  }
}

const SARIF_LEVEL = { critical: 'error', high: 'error', medium: 'warning', low: 'note', info: 'note' }

export function buildSarif({ findings = [], meta = {} } = {}) {
  const rules = new Map()
  for (const f of findings) {
    if (!rules.has(f.check)) {
      rules.set(f.check, {
        id: f.check,
        name: f.check,
        shortDescription: { text: f.title },
        fullDescription: { text: f.remediation || f.title },
        defaultConfiguration: { level: SARIF_LEVEL[f.severity] || 'warning' },
        properties: { tags: ['security', 'authorized-assessment'] },
      })
    }
  }
  const results = findings.map((f) => ({
    ruleId: f.check,
    level: SARIF_LEVEL[f.severity] || 'warning',
    message: { text: `${f.title}${f.parameter ? ` (参数 ${f.parameter})` : ''}` },
    locations: [
      {
        physicalLocation: {
          artifactLocation: { uri: f.target },
          region: { startLine: 1, startColumn: 1 },
        },
      },
    ],
    properties: {
      confidence: f.confidence,
      severity: f.severity,
      cwe: f.compliance?.cwe || f.evidence?.cwe || '',
      owasp: (f.compliance?.owasp || []).join(','),
      evidence: f.evidence ? truncate(stableStringify(f.evidence), 2000) : '',
      remediation: f.remediation || '',
    },
    partialFingerprints: { peelFindingId: f.id },
  }))
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: TOOL_NAME,
            version: TOOL_VERSION,
            informationUri: 'https://github.com/suncat54/dsh-peel',
            rules: [...rules.values()],
          },
        },
        invocations: [{ executionSuccessful: true, endTimeUtc: meta.generatedAt || nowIso() }],
        results,
      },
    ],
  }
}

/** 落盘：返回实际写出的文件列表。 */
export async function writeReports({ dir, formats = ['md', 'json'], payload, stamp = null }) {
  assertReportable(payload)
  await ensureDir(dir)
  const ts = stamp || new Date().toISOString().replace(/[:.]/g, '-')
  const written = []
  for (const fmt of formats) {
    const file = path.join(dir, `report-${ts}.${fmt}`)
    let data
    if (fmt === 'md') data = buildMarkdown(payload)
    else if (fmt === 'json') data = `${JSON.stringify(buildJson(payload), null, 2)}\n`
    else if (fmt === 'sarif') data = `${JSON.stringify(buildSarif(payload), null, 2)}\n`
    else if (fmt === 'html') data = buildHtml(payload)
    else continue
    await writeFileAtomic(file, data)
    written.push(file)
  }
  return written
}

export function buildHtml(payload) {
  const md = buildMarkdown(payload)
  const esc = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
  return `<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8">
<title>${esc(payload.meta?.title || 'Security Assessment Report')}</title>
<style>
:root{color-scheme:light dark}
body{font:15px/1.65 -apple-system,Segoe UI,Roboto,"Noto Sans SC",sans-serif;max-width:960px;margin:40px auto;padding:0 20px}
pre{background:#f6f8fa;padding:14px;border-radius:8px;overflow:auto;font-size:13px}
code{font-family:ui-monospace,SFMono-Regular,Consolas,monospace}
h1{border-bottom:2px solid #eaecef;padding-bottom:.3em}
h2{margin-top:2em;border-bottom:1px solid #eaecef;padding-bottom:.2em}
table{border-collapse:collapse}td,th{border:1px solid #d0d7de;padding:6px 12px}
</style></head>
<body><pre style="background:none;padding:0;white-space:pre-wrap">${esc(md)}</pre></body></html>
`
}

// ── 增量存储 ────────────────────────────────────────────────────────────
export async function appendFindings(file, findings = []) {
  for (const f of findings) {
    await appendLine(file, JSON.stringify(f))
  }
  return findings.length
}

export async function readFindings(file) {
  const text = await readText(file, '')
  if (!text) return []
  const out = []
  for (const line of text.split('\n')) {
    if (!line.trim()) continue
    try {
      out.push(JSON.parse(line))
    } catch {
      /* 跳过坏行 */
    }
  }
  return out
}

/** 按 id 去重（保留最新一条）。 */
export function mergeFindings(oldList = [], newList = []) {
  const map = new Map()
  for (const f of oldList) map.set(f.id, f)
  for (const f of newList) map.set(f.id, f)
  return [...map.values()]
}

export async function resetFindings(file) {
  await fs.rm(file, { force: true })
}