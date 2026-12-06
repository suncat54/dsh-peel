/**
 * 一站式评估编排（assess）
 *
 * 把"侦察 → 指纹 → 模板 → 验证 → 基础设施姿态 → API/密钥 → 报告"串成一条可复现流水线。
 * 分三档：
 *   quick    只读、低噪音，适合上线前/例行巡检（约 1-2 分钟）
 *   standard 默认：加模板包、API 审计、密钥扫描、TLS/DNS/well-known
 *   deep     加目录发现、参数发现、子域接管、全量模板（更慢、更响）
 *
 * 任何一档都不包含写入/爆破/DoS；破坏性检查仍需显式 safeOnly=false。
 */
import { reconHost } from './recon.js'
import { runSuite, dedupeFindings, summarizeFindings } from './probe.js'
import { runNuclei, filterTemplates, summarizeNuclei } from './nuclei.js'
import { builtinNucleiTemplates } from './nuclei-pack.js'
import { dnsPosture, summarizeDns } from './dnsx.js'
import { probeTls, summarizeTls } from './tlsx.js'
import { scanWellKnown, summarizeWellKnown } from './wellknown.js'
import { auditApi, summarizeApi } from './openapi.js'
import { scanUrl, summarizeSecrets } from './secrets.js'
import { checkTakeover, summarizeTakeover } from './takeover.js'
import { fuzzPaths } from './fuzz.js'
import { DIRS } from './wordlists.js'
import { enrichFindings } from './compliance.js'
import { formatDuration, nowIso, isIp } from './util.js'

export const ASSESS_MODES = ['quick', 'standard', 'deep']

const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low', 'info']

export function normalizeTarget(input) {
  const raw = String(input || '').trim()
  if (!raw) throw new Error('需要 url')
  const withScheme = /^https?:\/\//i.test(raw) ? raw : `https://${raw}`
  const u = new URL(withScheme)
  return { url: u.href, origin: u.origin, host: u.hostname, domain: u.hostname.replace(/^www\./i, '') }
}

async function stage(name, fn, ctx, results, log) {
  const started = Date.now()
  try {
    const out = await fn()
    const findings = out?.findings || []
    results.push({ name, ok: true, findings: findings.length, elapsedMs: Date.now() - started, note: out?.note || '' })
    log(`assess.${name}: ok findings=${findings.length} ${Date.now() - started}ms`)
    return { findings, out }
  } catch (error) {
    if (error.code === 'SCOPE_DENIED' || error.code === 'SCOPE_BUDGET') throw error
    results.push({ name, ok: false, findings: 0, elapsedMs: Date.now() - started, note: error.code || error.message })
    log(`assess.${name}: failed ${error.message}`)
    return { findings: [], out: { error: error.message } }
  }
}

export async function runAssessment(rt, { url, mode = 'standard', options = {} } = {}) {
  const started = Date.now()
  if (!ASSESS_MODES.includes(mode)) throw new Error(`未知 mode：${mode}（${ASSESS_MODES.join(' / ')}）`)
  const target = normalizeTarget(url)
  rt.guard.assert(target.url)
  const base = target.origin
  const domain = target.domain
  const log = options.log || rt.log || (() => {})
  const stages = []
  const collected = []
  const details = {}
  const push = (list) => {
    if (Array.isArray(list)) collected.push(...list)
  }

  // 0. 指纹（所有档位）
  {
    const { findings, out } = await stage('fingerprint', async () => {
      const res = await reconHost({ url: target.url, http: rt.http, cfg: rt.cfg, log })
      const found = []
      const fp = res.fingerprint
      if (fp?.server) {
        found.push({
          id: `fp-server-${domain}`,
          check: 'fingerprint',
          title: `服务端指纹：${fp.server}${fp.poweredBy ? ` / ${fp.poweredBy}` : ''}`,
          severity: 'info',
          confidence: 'confirmed',
          target: target.url,
          evidence: { techs: fp.techs, title: fp.title, server: fp.server, poweredBy: fp.poweredBy },
          remediation: '隐藏精确版本，减少已知 CVE 匹配面。',
          tags: ['recon'],
          at: nowIso(),
        })
      }
      return { findings: found, note: `techs=${(fp?.techs || []).join(',') || '-'} links=${res.links?.length || 0} endpoints=${res.endpoints?.length || 0}` }
    }, null, stages, log)
    push(findings)
    details.fingerprint = out
  }

  // 1. 响应头 / Cookie / CORS
  {
    const { findings, out } = await stage('headers', async () => {
      const res = await runSuite(['headers'], rt.probeCtx, { url: target.url })
      return { findings: res.findings, note: res.results?.[0]?.ok === false ? res.results[0].error : '' }
    }, null, stages, log)
    push(findings)
    details.headers = out
  }

  // 2. 模板包
  {
    const { findings, out } = await stage('nuclei', async () => {
      const pack = builtinNucleiTemplates()
      const severities = mode === 'quick' ? ['critical', 'high'] : mode === 'deep' ? ['critical', 'high', 'medium', 'low', 'info'] : ['critical', 'high', 'medium']
      const templates = filterTemplates(pack.templates, { severities, excludeTags: options.excludeTags || [] })
      const res = await runNuclei({
        http: rt.http,
        base,
        templates,
        threads: rt.cfg.scan.threads,
        timeoutMs: rt.cfg.scan.templateTimeoutMs,
        oast: options.oast ? await rt.ensureOast() : null,
        ledger: rt.ledger,
        log,
      })
      return { findings: res.findings, note: `templates=${res.templates} tested=${res.tested} skipped=${res.skipped.length}`, res }
    }, null, stages, log)
    push(findings)
    details.nuclei = out
  }

  // 3. 基础设施姿态（IP 目标没有 SPF/DMARC/CAA 语义，跳过 DNS 段）
  if (!isIp(target.host)) {
    const { findings, out } = await stage('dns', async () => {
      const res = await dnsPosture({ domain, servers: rt.cfg.recon.dnsServers, axfr: mode === 'deep', log })
      return { findings: res.findings, note: `score=${res.score}`, res }
    }, null, stages, log)
    push(findings)
    details.dns = out
  } else {
    stages.push({ name: 'dns', ok: true, findings: 0, elapsedMs: 0, note: 'IP 目标：跳过邮件/域名姿态' })
  }
  if (/^https:/i.test(target.url)) {
    const { findings, out } = await stage('tls', async () => {
      const res = await probeTls({ host: target.host, port: Number(options.port) || 443, timeoutMs: rt.cfg.http.timeoutMs, checkVersions: mode !== 'quick', log })
      return { findings: res.findings, note: res.ok ? `grade=${res.tls?.grade?.grade}` : res.error, res }
    }, null, stages, log)
    push(findings)
    details.tls = out
  }

  // 4. well-known
  {
    const { findings, out } = await stage('well-known', async () => {
      const res = await scanWellKnown({ http: rt.http, base })
      return { findings: res.findings, note: `present=${res.results.filter((x) => x.status === 200).length}`, res }
    }, null, stages, log)
    push(findings)
    details.wellKnown = out
  }

  // 5. API 面
  if (mode !== 'quick' || options.api) {
    const { findings, out } = await stage('api', async () => {
      const res = await auditApi({ http: rt.http, base, maxOps: mode === 'deep' ? 40 : 20, log })
      return { findings: res.findings, note: `specs=${res.discovery.found.length}`, res }
    }, null, stages, log)
    push(findings)
    details.api = out
  }

  // 6. 密钥扫描
  if (mode !== 'quick' || options.secrets) {
    const { findings, out } = await stage('secrets', async () => {
      const res = await scanUrl({ http: rt.http, url: target.url, maxAssets: mode === 'deep' ? 25 : 12 })
      return { findings: res.findings, note: `assets=${res.assets.length} hits=${res.secrets.length}`, res }
    }, null, stages, log)
    push(findings)
    details.secrets = out
  }

  // 7. 子域接管（deep）
  if (mode === 'deep') {
    const { findings, out } = await stage('takeover', async () => {
      const res = await checkTakeover({ host: target.host, http: rt.http, dnsServers: rt.cfg.recon.dnsServers })
      return { findings: res.findings, note: res.verdict, res }
    }, null, stages, log)
    push(findings)
    details.takeover = out
  }

  // 8. 目录发现（deep，低深度）
  if (mode === 'deep' && options.fuzz !== false) {
    const { findings, out } = await stage('discovery', async () => {
      const res = await fuzzPaths({ http: rt.http, base, words: DIRS.slice(0, options.wordLimit || 120), depth: 1, threads: Math.min(rt.cfg.scan.threads, 16) })
      const found = []
      for (const hit of res.hits.filter((h) => h.status === 200).slice(0, 20)) {
        if (/\.(sql|bak|zip|log|env|git|config)$/i.test(hit.path)) {
          found.push({
            id: `discovery-${hit.path}`,
            check: 'exposure',
            title: `敏感路径可访问：${hit.path}`,
            severity: /sql|\.env|\.git|credentials/i.test(hit.path) ? 'high' : 'medium',
            confidence: 'confirmed',
            target: new URL(hit.path, base).href,
            evidence: { status: hit.status, length: hit.length, title: hit.title },
            remediation: '移除或加访问控制，并检查是否含凭据。',
            tags: ['exposure', 'discovery'],
            at: nowIso(),
          })
        }
      }
      return { findings: found, note: `tested=${res.tested} hits=${res.hits.length}` }
    }, null, stages, log)
    push(findings)
    details.discovery = out
  }

  // 9. 只读验证（standard/deep）
  if (mode !== 'quick') {
    const { findings, out } = await stage('probes', async () => {
      const names = ['authbypass', 'graphql', 'cors', 'clickjacking', 'csrf', 'methods', 'headers2', 'cdn', 'ratelimit', 'http-verb', 'bypass-matrix']
      const res = await runSuite(names, rt.probeCtx, { url: target.url })
      return { findings: res.findings, note: `checks=${names.length}` }
    }, null, stages, log)
    push(findings)
    details.probes = out
  }

  // 10. 攻击面补强（deep）：DOM XSS 线索、竞态、云元数据线索
  if (mode === 'deep') {
    const { findings, out } = await stage('attack-surface', async () => {
      const names = ['domxss', 'race', 'metadata']
      const res = await runSuite(names, rt.probeCtx, { url: target.url })
      return { findings: res.findings, note: `checks=${names.length}` }
    }, null, stages, log)
    push(findings)
    details.attackSurface = out
  }

  const findings = dedupeFindings(enrichFindings(collected))
  await rt.addFindings(findings)
  const summary = summarizeFindings(findings)
  await rt.ledger.log('assess', { url: target.url, mode, stages: stages.length, findings: findings.length, elapsedMs: Date.now() - started })
  return {
    url: target.url,
    mode,
    startedAt: nowIso(),
    elapsedMs: Date.now() - started,
    stages,
    details,
    findings,
    summary,
  }
}

export function summarizeAssessment(result = {}) {
  const findings = result.findings || []
  const bySeverity = {}
  for (const f of findings) bySeverity[f.severity] = (bySeverity[f.severity] || 0) + 1
  const lines = [
    `ASSESS ${result.url}  mode=${result.mode}  ${formatDuration(result.elapsedMs || 0)}  findings=${findings.length}`,
    `bySeverity=${JSON.stringify(bySeverity)}`,
    'stages:',
    ...(result.stages || []).map((s) => `  ${s.ok ? 'ok  ' : 'FAIL'} ${s.name.padEnd(12)} findings=${String(s.findings).padEnd(3)} ${formatDuration(s.elapsedMs || 0)}${s.note ? `  ${s.note}` : ''}`),
    '',
    ...SEVERITY_ORDER.flatMap((sev) => findings.filter((f) => f.severity === sev).slice(0, 8).map((f) => `[${sev}] ${f.title}  → ${f.target}`)),
  ]
  return lines.filter(Boolean).join('\n')
}

export { summarizeNuclei, summarizeDns, summarizeTls, summarizeWellKnown, summarizeApi, summarizeSecrets, summarizeTakeover }