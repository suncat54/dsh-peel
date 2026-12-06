/**
 * 一键只读评估编排：指纹 → 同源收录 → 暴露面模板 → 无参数只读探测。
 *
 * 设计约束（白帽默认收敛）：
 * - 只跑 destructive=false、且不需要业务参数的检查；
 * - 命令级强制 safeOnly / proofOnly，即使配置被放宽也不拿业务数据；
 * - 不调用 exploit、不跑 upload / creds 等破坏性检查；
 * - 每一步失败只记录错误，不中断整体流程。
 */
import { reconHost } from './recon.js'
import { crawlSite } from './crawler.js'
import { runTemplates, TEMPLATES } from './templates.js'
import { runCheck, summarizeFindings, dedupeFindings } from './probe.js'

/** 纳入自动评估的无参数只读检查。带参数与破坏性检查不在此列。 */
export const ASSESSMENT_READONLY_CHECKS = ['headers', 'authbypass', 'jwt', 'graphql', 'waf', 'java']

export async function runAssessment(rt, options = {}) {
  const url = options.url
  if (!url) throw new Error('runAssessment: 缺少 url')
  rt.guard.assert(url)

  // 命令级强制收敛：评估流程只走只读、只证明存在。
  rt.cfg.probe.safeOnly = true
  rt.cfg.probe.proofOnly = true

  const base = new URL(url).origin
  const started = Date.now()
  const steps = { fingerprint: null, crawl: null, templates: null, probes: [] }
  const allFindings = []

  // 1) 指纹（只读）
  try {
    steps.fingerprint = await reconHost({ url, http: rt.http, cfg: rt.cfg })
    await rt.ledger.log('assessment.fingerprint', { target: url, status: steps.fingerprint.fingerprint.status })
  } catch (error) {
    steps.fingerprint = { error: error.message }
  }

  // 2) 同源收录（只读）
  try {
    steps.crawl = await crawlSite({
      http: rt.http,
      seed: url,
      maxPages: Number(options.maxPages || 100),
      depth: Number(options.depth || 2),
      sameOriginOnly: options.sameOriginOnly !== false,
    })
    await rt.ledger.log('assessment.crawl', { seed: steps.crawl.seed, pages: steps.crawl.total, forms: steps.crawl.forms.length })
  } catch (error) {
    steps.crawl = { error: error.message }
  }

  // 3) 暴露面模板（只读）
  try {
    steps.templates = await runTemplates({
      http: rt.http,
      base,
      templates: TEMPLATES,
      threads: Number(options.threads || rt.cfg.scan.threads),
      timeoutMs: rt.cfg.scan.templateTimeoutMs,
    })
    allFindings.push(...(steps.templates.findings || []))
    await rt.ledger.log('assessment.templates', { base, tested: steps.templates.tested, hit: steps.templates.findings.length })
  } catch (error) {
    steps.templates = { error: error.message }
  }

  // 4) 无参数只读探测
  for (const name of ASSESSMENT_READONLY_CHECKS) {
    try {
      const res = await runCheck(name, rt.probeCtx, { url })
      steps.probes.push({ check: name, ok: res.ok, elapsedMs: res.elapsedMs, findings: res.findings || [], error: res.error })
      allFindings.push(...(res.findings || []))
    } catch (error) {
      steps.probes.push({ check: name, ok: false, findings: [], error: error.message })
    }
  }

  await rt.addFindings(allFindings)
  const findings = dedupeFindings(allFindings)
  const summary = summarizeFindings(findings)
  await rt.ledger.log('assessment', { base, elapsedMs: Date.now() - started, findings: summary.total })

  return { base, elapsedMs: Date.now() - started, steps, findings, summary }
}
