#!/usr/bin/env node
/**
 * peel CLI
 *
 * 与 DSH 工具同源：所有动作都走 lib/，所以 CLI 能复现插件里的每一步。
 *
 *   peel init [--host example.com]
 *   peel status | doctor
 *   peel scope show | peel scope check <url>
 *   peel recon fingerprint|subdomains|crtsh|dirs|assets|ports <target> [--words a,b] [--ports 80,443]
 *   peel probe <check[,check]> --url <url> [--param q] [--token jwt] [--safe-only=false]
 *   peel fetch <url> [--engine stealth] [--crawl]
 *   peel rea tools|call|open|analyze [--tool X] [--path P] [--procedure F]
 *   peel report [--formats md,json,sarif] [--title T]
 *   peel ledger verify|tail|stats
 *   peel clean [--inject] [--all]
 *
 * 全局参数：--cwd <dir> --config <file> --json --quiet --scope-mode open
 */
import path from 'node:path'
import { promises as fs } from 'node:fs'
import { pathToFileURL } from 'node:url'

import { createRuntime } from '../lib/runtime.js'
import { CONFIG_TEMPLATE_JSON } from './templates.js'
import { CHECKS, runCheck, summarizeFindings, dedupeFindings } from '../lib/probe.js'
import { reconHost, enumerateSubdomains, crtshSubdomains, dirBrute, portScan, extractEndpoints, resolveHost } from '../lib/recon.js'
import { tcpCheck } from '../lib/http.js'
import { readFindings, writeReports, buildMarkdown } from '../lib/report.js'
import { restoreInject, injectStatus } from '../lib/inject.js'
import { callReaOnce, withRea } from '../lib/rea.js'
import { shredFiles } from '../lib/evade.js'
import { runTemplates, TEMPLATES } from '../lib/templates.js'
import { fuzzPaths, fuzzParams, fuzzBackups, fuzzMethods, dictionaryStats } from '../lib/fuzz.js'
import { dictionaryStats as builtinWordlistStats, loadWordlistDir, resolveWordlist } from '../lib/wordlists.js'
import { runExploit, EXPLOITS } from '../lib/exploit.js'
import { analyze as revAnalyze, summarize as revSummary, extractArchive } from '../lib/rev.js'
import { discoverOrigins, summarizeOrigins } from '../lib/origin.js'
import { detectWaf, testBypass, summarizeWaf } from '../lib/waf.js'
import { clusterSites, summarizeClusters, watchDomains } from '../lib/cluster.js'
import { crawlSite, summarizeCrawl } from '../lib/crawler.js'
import { parseHar, summarizeHar } from '../lib/har.js'
import { auditConfig, summarizeAudit } from '../lib/baseline.js'
import { loadTemplates } from '../lib/templates.js'
import { detectVulns, summarizeVulns } from '../lib/vulndb.js'
import { runAssessment as runReadonlyAudit } from '../lib/assessment.js'
import { TriageStore, triageFile, STATES } from '../lib/triage.js'
import { formLogin, saveAuth, loadAuthFile, applyAuth } from '../lib/auth.js'
import { exportBundle, readBundleFindings, diffFindings, summarizeDiff } from '../lib/bundle.js'
import { redact, truncate, nowIso, formatDuration, parseKVList, isIp } from '../lib/util.js'
import { VERSION } from '../lib/config.js'
import { runAssessment, summarizeAssessment } from '../lib/workflow.js'
import { runNuclei, filterTemplates, summarizeNuclei, loadNucleiDir } from '../lib/nuclei.js'
import { builtinNucleiTemplates } from '../lib/nuclei-pack.js'
import { scanUrl as scanSecretsUrl, scanDir as scanSecretsDir, scanText as scanSecretsText, toFindings as secretsToFindings, summarizeSecrets } from '../lib/secrets.js'
import { dnsPosture, summarizeDns } from '../lib/dnsx.js'
import { probeTls, summarizeTls } from '../lib/tlsx.js'
import { scanWellKnown, summarizeWellKnown } from '../lib/wellknown.js'
import { auditApi, summarizeApi } from '../lib/openapi.js'
import { sweepTakeover, summarizeTakeover } from '../lib/takeover.js'
import { scanProject, summarizeSca } from '../lib/sca.js'
import { scanTree as scanSastTree, summarizeSast } from '../lib/sast.js'
import { buildHardening, summarizeHardening } from '../lib/hardening.js'
import { enrichAttack, attackOverview } from '../lib/attackmap.js'
import { buildIocPackage, iocText, iocCsv, summarizeIoc } from '../lib/ioc.js'
import { replayLedger, parseLedgerText, summarizeReplay, diffReplay, replayOne } from '../lib/replay.js'

// ── 参数解析 ────────────────────────────────────────────────────────────
export function parseArgs(argv = []) {
  const positional = []
  const flags = {}
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]
    if (arg === '--') {
      positional.push(...argv.slice(i + 1))
      break
    }
    if (arg.startsWith('--')) {
      const body = arg.slice(2)
      const eq = body.indexOf('=')
      if (eq >= 0) {
        flags[body.slice(0, eq)] = body.slice(eq + 1)
      } else {
        const next = argv[i + 1]
        if (next !== undefined && !next.startsWith('--')) {
          flags[body] = next
          i += 1
        } else {
          flags[body] = true
        }
      }
    } else if (arg.startsWith('-') && arg.length === 2) {
      flags[arg.slice(1)] = true
    } else {
      positional.push(arg)
    }
  }
  return { positional, flags }
}

const bool = (v, dflt = false) => (v === undefined ? dflt : v === true || v === 'true' || v === '1' || v === 'yes')

function list(value, fallback = []) {
  if (value === undefined || value === true) return fallback
  return String(value)
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean)
}

// ── 输出 ────────────────────────────────────────────────────────────────
function makeOut(flags) {
  const json = bool(flags.json)
  return {
    json,
    print(value) {
      if (json) console.log(JSON.stringify(value, null, 2))
      else if (typeof value === 'string') console.log(value)
      else console.log(JSON.stringify(value, null, 2))
    },
    text(value) {
      if (!json) console.log(redact(String(value)))
    },
  }
}

// ── 主流程 ──────────────────────────────────────────────────────────────
export async function main(argv = process.argv.slice(2)) {
  const { positional, flags } = parseArgs(argv)
  const out = makeOut(flags)
  const cwd = path.resolve(flags.cwd || process.cwd())
  const command = positional[0] || 'help'
  const sub = positional[1] || ''

  if (['help', '--help', '-h'].includes(command)) {
    out.print(HELP)
    return 0
  }
  if (command === 'version') {
    out.print(`peel ${VERSION}`)
    return 0
  }

  const overrides = {}
  if (flags['scope-mode']) overrides.scopeMode = String(flags['scope-mode'])
  if (flags.proxy) overrides.http = { ...(overrides.http || {}), proxy: String(flags.proxy) }
  if (flags.quiet) overrides.quiet = true
  if (flags.audit === 'false') overrides.audit = { enabled: false }
  if (flags['dry-run']) overrides.dryRun = true

  // 默认走配置里的 guard：有清单才放行；open 需显式 --scope-mode open
  const scopeRequired = false
  const rt = await createRuntime({
    cwd,
    configFile: flags.config ? path.resolve(cwd, String(flags.config)) : '',
    overrides,
    log: bool(flags.verbose) ? (m) => console.error(`[peel] ${m}`) : () => {},
    scopeRequired: scopeRequired && !bool(flags.force),
  })

  for (const w of rt.cfg.__warnings || []) console.error(`[peel] 配置告警: ${w}`)

  // fail-closed：guard 模式下没有清单就不发网络请求
  const networkCommands = new Set(['assess', 'nuclei', 'secrets', 'posture', 'takeover', 'api', 'audit', 'recon', 'probe', 'scan', 'exploit', 'waf', 'cluster', 'cve', 'login', 'crawl', 'cloud', 'replay'])
  const fetchOnline = command === 'fetch' && !['status', 'extract'].includes(String(flags.action || ''))
  const localOnlySecrets = command === 'secrets' && (flags.path || flags.text)
  const needsScope = (networkCommands.has(command) && !localOnlySecrets) || fetchOnline
  if (needsScope && rt.guard.mode !== 'open' && !rt.guard.scope.targets.length) {
    out.print(
      [
        '未配置授权清单：guard 模式拒绝发出任何请求。',
        '',
        '二选一：',
        '  1) peel init --host 目标.com   然后编辑 peel.scope.json 的 targets/authorization',
        '  2) 显式降级：--scope-mode open（仅限自建靶场/已授权演练）',
      ].join('\n'),
    )
    return 2
  }

  try {
    switch (command) {
      case 'init':
        return await cmdInit(rt, out, flags, sub)
      case 'status':
        out.print(rt.status())
        return 0
      case 'doctor':
        return await cmdDoctor(rt, out)
      case 'words':
        return await cmdWords(rt, out, sub, flags)
      case 'scope':
        return await cmdScope(rt, out, sub, positional[2])
      case 'audit':
        return await cmdAudit(rt, out, sub || positional[2], flags)
      case 'recon':
        return await cmdRecon(rt, out, sub, positional[2], flags)
      case 'assess':
        return await cmdAssess(rt, out, sub || positional[2], flags)
      case 'nuclei':
        return await cmdNuclei(rt, out, sub || positional[2], flags)
      case 'secrets':
        return await cmdSecrets(rt, out, sub || positional[2], flags)
      case 'posture':
        return await cmdPosture(rt, out, sub || positional[2], flags)
      case 'takeover':
        return await cmdTakeover(rt, out, positional.slice(1), flags)
      case 'api':
        return await cmdApi(rt, out, sub || positional[2], flags)
      case 'supply':
        return await cmdSupply(rt, out, sub || positional[2], flags)
      case 'scan':
        return await cmdScan(rt, out, sub || positional[2], flags)
      case 'exploit':
        return await cmdExploit(rt, out, sub, flags)
      case 'rev':
        return await cmdRev(rt, out, sub || positional[2], flags)
      case 'preset':
        return await cmdPreset(rt, out, sub, flags)
      case 'probe':
        return await cmdProbe(rt, out, sub, flags)
      case 'waf':
        return await cmdWaf(rt, out, sub || positional[2], flags)
      case 'cluster':
        return await cmdCluster(rt, out, positional.slice(1), flags)
      case 'crawl':
        return await cmdCrawl(rt, out, sub || positional[2], flags)
      case 'import':
        return await cmdImport(rt, out, flags)
      case 'audit-config':
        return await cmdAuditConfig(rt, out)
      case 'cve':
        return await cmdCve(rt, out, sub || positional[2])
      case 'triage':
        return await cmdTriage(rt, out, sub, positional[2], positional[3], flags)
      case 'login':
        return await cmdLogin(rt, out, flags)
      case 'export':
        return await cmdExport(rt, out, flags)
      case 'diff':
        return await cmdDiff(rt, out, sub, positional[2])
      case 'fetch':
        return await cmdFetch(rt, out, sub || positional[2], flags)
      case 'rea':
        return await cmdRea(rt, out, sub, flags)
      case 'report':
        return await cmdReport(rt, out, flags)
      case 'ledger':
        return await cmdLedger(rt, out, sub, flags)
      case 'hardening':
        return await cmdHardening(rt, out, flags)
      case 'attackmap':
        return await cmdAttackMap(rt, out, flags)
      case 'ioc':
        return await cmdIoc(rt, out, flags)
      case 'replay':
        return await cmdReplay(rt, out, sub, flags)
      case 'cloud':
        return await cmdCloud(rt, out, sub, positional[2], flags)
      case 'clean':
        return await cmdClean(rt, out, flags)
      default:
        out.print(`未知命令：${command}\n\n${HELP}`)
        return 2
    }
  } finally {
    await rt.dispose()
  }
}

const HELP = `peel — 授权范围内的安全评估工作台

用法:
  peel init [--host example.com]                生成 peel.scope.json + peel.config.json 模板
  peel doctor                                   环境自检
  peel words [表名] [--dir ./wordlists]         内置词表规模 / 打印词表 / 并入外部字典
  peel status                                   JSON 状态（scope/账本/http/scrapling/REA）
  peel scope show | check <url> | validate      作用域
  peel audit <url|host> [--max 100] [--depth 2] [--report]   一键只读审计（指纹→收录→暴露面→无参数探测），不跑破坏性检查
  peel assess <url> [--mode quick|standard|deep] [--oast] [--report]   一站式评估（侦察→模板→姿态→API→密钥→报告）
  peel nuclei <url> [--tags a,b] [--ids x,y] [--severity h,c] [--dir templates] [--oast]   nuclei 兼容模板
  peel secrets <url> | --path <dir> | --text "..."     凭据扫描（打码，不验证不使用）
  peel posture <domain|url> [--action dns|tls|wellknown|all] [--axfr] [--doh]   基础设施姿态
  peel takeover <host...> | --file hosts.txt           子域接管检测
  peel api <url> [--max-ops 20]                        OpenAPI / GraphQL 审计
  peel supply [dir] [--online] [--no-sast] [--no-sbom] 供应链 SCA + SBOM + SAST
  peel recon fingerprint <url|host>             指纹 + 安全头 + 页面资产摘要
  peel recon subdomains <domain>                字典枚举 + crt.sh
  peel recon crtsh <domain>                     仅证书透明日志
  peel recon dirs <url> [--words a,b]           目录探测（404 基线）
  peel recon assets <url>                       接口/参数/疑似密钥
  peel recon ports <host> --ports 80,443        端口（必须显式给端口）
  peel recon origin <domain> [--candidates a,b] [--no-crt]
  peel waf <url> [--bypass --param q --payload "<script>alert(1)</script>"]
  peel cluster <url...> | --file urls.txt | --watch <domain>
  peel crawl <seed> [--max 100] [--depth 2]
  peel import --har traffic.har [--json]
  peel audit-config                            上线前配置基线评审
  peel cve <url>                               产品版本 → 已知 CVE 关联（只读）
  peel triage [list] | set <id> <state> [--note "..."]
  peel login --url --user --pass [--user-field u --pass-field p] [--label name]
  peel export [--out dir] [--formats md,json,sarif]
  peel diff <bundleA> <bundleB>                复测对比：新增/修复/仍存在
  peel probe <check[,check]> --url <url> [--param q] [--token jwt]
  peel scan <url> [--mode templates|fuzz|full] [--tags a,b] [--ids x,y] [--depth 2] [--threads 64]
  peel exploit <lfi|cmdi|sqli|ssti|upload|xxe> --url <url> [--param p] [--file /etc/passwd] [--cmd id] [--full]
  peel rev <path> [--strings 200] [--extract] [--no-external] [--json]
  peel preset intense|balanced|stealth
  peel fetch <url> [--engine auto|http|stealth|playwright] [--crawl] [--depth 2]
  peel rea tools|call|open|analyze|web [--tool ...] [--path ...] [--procedure ...]
  peel report [--formats md,json,sarif] [--title T]
  peel hardening [--layer code|gateway|infra|process]   由发现生成分层加固清单
  peel attackmap                                        攻击链/ATT&CK 阶段映射总览
  peel ioc [--format json|text|csv] [--out dir]         导出蓝队 IOC 指标包
  peel replay [--action probe] [--target url] [--har f] [--marker TOKEN]   账本/HAR 重放差分
  peel cloud bucket|metadata|cdn <url|domain> [--allow-external]
  peel ledger verify|tail [--n 20]|stats
  peel clean [--inject] [--all]

全局:
  --cwd <dir>  --config <file>  --json  --quiet  --verbose
  --scope-mode guard|open  --proxy http://user:pass@host:port  --force

检查项: ${Object.keys(CHECKS).join(', ')}
`

async function cmdInit(rt, out, flags, sub) {
  const host = flags.host || sub || 'example.com'
  await rt.initScopeTemplate(String(host))
  const cfgFile = path.join(rt.cfg.cwd, 'peel.config.json')
  await fs.writeFile(cfgFile, `${JSON.stringify(CONFIG_TEMPLATE_JSON, null, 2)}\n`, { flag: 'wx' }).catch(() => {})
  out.print(`已生成:\n- ${rt.paths.scopeFile}\n- ${cfgFile}（若已存在则保留原文件）\n\n下一步：编辑 targets/exclude/authorization，然后 peel doctor`)
  return 0
}

async function cmdWords(rt, out, sub, flags) {
  let merged = null
  if (flags.dir) {
    merged = await loadWordlistDir(path.resolve(rt.cfg.cwd, String(flags.dir)))
    for (const e of merged.errors) out.print(`warn ${e.file || e.dir}: ${e.error}`)
    out.print(`已并入外部字典：${Object.keys(merged.lists).length} 个文件`)
  }
  const stats = builtinWordlistStats()
  const name = String(sub || '').trim()
  if (!name) {
    out.print(['peel words — 内置词表（可叠加 --dir 外部字典）', ...Object.entries(stats).map(([k, v]) => `  ${k.padEnd(12)} ${v}`)].join('\n'))
    return 0
  }
  const list = resolveWordlist(name)
  if (!list.length) {
    out.print(`未知词表 ${name}；可选：${Object.keys(stats).join(', ')}`)
    return 2
  }
  const limit = Number(flags.limit || 200)
  out.print(list.slice(0, limit).join('\n'))
  if (list.length > limit) out.print(`… 共 ${list.length} 条，用 --limit 调整`)
  return 0
}

async function cmdDoctor(rt, out) {
  const checks = []
  const nodeMajor = Number(process.versions.node.split('.')[0])
  checks.push(['node', nodeMajor >= 18, process.version])
  checks.push(['scope', rt.guard.scope.targets.length > 0 || rt.guard.mode === 'open', `${rt.guard.scope.targets.length} targets / mode=${rt.guard.mode}`])
  const sc = await rt.scrapling.probe()
  checks.push(['scrapling', Boolean(sc.ok), sc.ok ? `engine=${sc.engine} scrapling=${sc.scrapling}` : sc.error])
  const rea = await callReaOnce(rt.cfg, '__list__').catch((error) => ({ ok: false, error: error.message }))
  checks.push(['rea', Boolean(rea.ok), rea.ok ? `tools=${rea.tools.length}` : rea.error])
  const oast = await rt.ensureOast()
  checks.push(['oast', Boolean(oast), oast ? `${oast.host}:${oast.port}` : 'unavailable'])
  const dns = await resolveHost('example.com')
  checks.push(['dns', dns.a.length > 0, dns.a.join(',') || dns.error || '-'])
  const ledger = await rt.ledger.verify()
  checks.push(['ledger', ledger.ok, `records=${ledger.records}`])
  for (const [n, ok, detail] of checks) out.print(`${ok ? 'ok  ' : 'FAIL'} ${n.padEnd(11)} ${truncate(String(detail), 160)}`)
  return checks.every((c) => c[1]) ? 0 : 1
}

async function cmdScope(rt, out, sub, url) {
  const action = sub || 'show'
  if (action === 'check') {
    if (!url) {
      out.print('用法: peel scope check <url>')
      return 2
    }
    const v = rt.guard.check(url)
    out.print(v)
    return v.allowed ? 0 : 3
  }
  if (action === 'validate') {
    const problems = []
    if (!rt.guard.scope.targets.length) problems.push('targets 为空')
    if (!rt.guard.authorizationState().valid) problems.push('授权过期')
    if (!rt.guard.scope.authorization.reference) problems.push('缺 authorization.reference')
    out.print({ ok: !problems.length, problems })
    return problems.length ? 1 : 0
  }
  out.print({
    file: rt.paths.scopeFile,
    guard: rt.guard.snapshot(),
  })
  return 0
}

async function cmdRecon(rt, out, action, target, flags) {
  const act = action || 'fingerprint'
  if (!target) {
    out.print(`用法: peel recon ${act} <target>`)
    return 2
  }
  const started = Date.now()
  if (act === 'fingerprint') {
    const url = /^https?:\/\//i.test(target) ? target : `https://${target}`
    const res = await reconHost({ url, http: rt.http, cfg: rt.cfg })
    await rt.ledger.log('recon.fingerprint', { target: url, status: res.fingerprint.status })
    out.print(out.json ? res : [
      `${res.fingerprint.status} ${res.fingerprint.title || '(no title)'}`,
      `server=${res.fingerprint.server || '-'} tech=${res.fingerprint.techs.join(',') || '-'}`,
      `endpoints=${res.endpoints.length} secrets=${res.secrets.length}`,
      JSON.stringify(res.headers, null, 2),
    ].join('\n'))
    return 0
  }
  if (act === 'subdomains' || act === 'crtsh') {
    const domain = String(target).replace(/^https?:\/\//i, '').replace(/\/.*$/, '')
    if (act === 'crtsh') {
      const res = await crtshSubdomains(domain, { http: rt.http })
      out.print(res)
      return 0
    }
    const words = list(flags.words, rt.cfg.recon.wordlist)
    const [brute, crt] = await Promise.all([
      enumerateSubdomains({ domain, wordlist: words, dnsServers: rt.cfg.recon.dnsServers }),
      rt.cfg.recon.crtsh ? crtshSubdomains(domain, { http: rt.http }) : Promise.resolve({ hosts: [] }),
    ])
    const all = [...new Set([...brute.hosts.map((h) => h.host), ...(crt.hosts || [])])]
    await rt.ledger.log('recon.subdomains', { domain, total: all.length })
    out.print(out.json ? { domain, brute, crt, hosts: all } : [`${domain}: ${all.length} hosts`, ...all].join('\n'))
    return 0
  }
  if (act === 'dirs') {
    const base = /^https?:\/\//i.test(target) ? target : `https://${target}`
    const res = await dirBrute({
      base,
      http: rt.http,
      words: list(flags.words, rt.cfg.recon.dirWordlist),
      extensions: list(flags.ext, rt.cfg.recon.extensions),
    })
    await rt.ledger.log('recon.dirs', { base, hits: res.hits.length })
    out.print(out.json ? res : [`${res.base} tested=${res.tested} hits=${res.hits.length}`, ...res.hits.map((h) => `${h.status} ${h.length}B ${h.path}`)].join('\n'))
    return 0
  }
  if (act === 'assets') {
    const url = /^https?:\/\//i.test(target) ? target : `https://${target}`
    const page = await rt.http.get(url)
    const found = extractEndpoints(page.text, { base: page.url })
    out.print(out.json ? found : [`endpoints=${found.endpoints.length} params=${found.params.length} secrets=${found.secrets.length}`, ...found.endpoints.slice(0, 100)].join('\n'))
    return 0
  }
  if (act === 'ports') {
    const host = String(target).replace(/^https?:\/\//i, '').replace(/[:/].*$/, '')
    const ports = list(flags.ports).map(Number).filter(Number.isFinite)
    if (!ports.length) {
      out.print('必须显式给出 --ports（例如 --ports 80,443,8080）')
      return 2
    }
    const res = await portScan({ host, ports, tcpCheck })
    await rt.ledger.log('recon.ports', { host, open: res.open })
    out.print(res)
    return 0
  }
  if (act === 'origin') {
    const res = await discoverOrigins({
      domain: String(target),
      http: rt.http,
      ports: list(flags.ports).map(Number).filter(Number.isFinite).length ? list(flags.ports).map(Number).filter(Number.isFinite) : undefined,
      candidates: list(flags.candidates),
      useCrt: !bool(flags['no-crt']),
      threads: Number(flags.threads || rt.cfg.scan.threads),
    })
    await rt.ledger.log('recon.origin', { domain: res.domain, origins: res.origins.length })
    out.print(out.json ? res : summarizeOrigins(res))
    return 0
  }
  out.print(`未知 recon action: ${act}  (${formatDuration(Date.now() - started)})`)
  return 2
}

async function cmdProbe(rt, out, sub, flags) {
  const names = list(sub || flags.check)
  if (!names.length) {
    out.print(`用法: peel probe <check> --url <url>  （可选：${Object.keys(CHECKS).join(', ')}）`)
    return 2
  }
  if (!flags.url) {
    out.print('缺少 --url')
    return 2
  }
  if (bool(flags['safe-only'], true) === false) rt.cfg.probe.safeOnly = false
  if (flags['oast-domain']) rt.cfg.probe.oastDomain = String(flags['oast-domain'])
  await rt.ensureOast()
  const results = []
  for (const name of names) {
    const r = await runCheck(name, rt.probeCtx, {
      url: String(flags.url),
      param: flags.param ? String(flags.param) : undefined,
      token: flags.token ? String(flags.token) : undefined,
      delaySeconds: flags.delay ? Number(flags.delay) : undefined,
      field: flags.field ? String(flags.field) : undefined,
      verifyUrl: flags['verify-url'] ? String(flags['verify-url']) : undefined,
    })
    results.push(r)
    await rt.ledger.log('probe', { check: name, target: r.url || flags.url, ok: r.ok, findings: r.findings?.length || 0 })
  }
  const findings = dedupeFindings(results.flatMap((r) => r.findings || []))
  await rt.addFindings(findings)
  const summary = summarizeFindings(findings)
  out.print(out.json ? { results, findings, summary } : [
    ...results.map((r) => `${r.check}: ${r.ok ? 'ok' : `FAILED ${r.error}`} findings=${(r.findings || []).length} ${formatDuration(r.elapsedMs || 0)}`),
    '',
    `total findings=${summary.total} bySeverity=${JSON.stringify(summary.bySeverity)}`,
    ...findings.map((f) => `- [${f.severity}/${f.confidence}] ${f.check} ${f.target} ${f.parameter || ''}${f.evidence?.technique ? ` (${f.evidence.technique})` : ''}`),
  ].join('\n'))
  return 0
}

async function cmdFetch(rt, out, url, flags) {
  const action = String(flags.action || (bool(flags.crawl) ? 'crawl' : 'fetch'))
  const engine = flags.engine ? String(flags.engine) : undefined
  const parseJson = (value, fallback) => {
    if (!value || value === true) return fallback
    try {
      return JSON.parse(String(value))
    } catch {
      return fallback
    }
  }
  // Windows 的 PowerShell 会吃掉内层双引号，`--selectors '{"a":"b"}'` 常被毁掉。
  // 所以同时支持 `name=selector` 简写：--selectors "links=a::attr(href),rows=.row"
  const parseSelectors = (value) => {
    if (!value || value === true) return {}
    const raw = String(value).trim()
    if (raw.startsWith('{')) return parseJson(raw, {})
    const out = {}
    for (const pair of raw.split(',')) {
      const idx = pair.indexOf('=')
      if (idx <= 0) continue
      out[pair.slice(0, idx).trim()] = pair.slice(idx + 1).trim()
    }
    return out
  }
  const parseCookies = (value) => {
    if (!value || value === true) return {}
    const raw = String(value).trim()
    return raw.startsWith('{') ? parseJson(raw, {}) : parseKVList(raw)
  }

  if (action === 'status') {
    out.print(await rt.scrapling.probe({ refresh: true }))
    return 0
  }

  if (action === 'extract') {
    let html = flags.html ? String(flags.html) : ''
    if (!html && flags['html-file']) html = await fs.readFile(path.resolve(rt.cfg.cwd, String(flags['html-file'])), 'utf8')
    if (!html) {
      out.print('用法: peel fetch --action extract --html "<div>..</div>" 或 --html-file page.html [--selectors JSON]')
      return 2
    }
    const selectors = flags.selectors ? parseSelectors(flags.selectors) : flags.selector ? { _: String(flags.selector) } : {}
    const res = await rt.scrapling.extract(html, selectors)
    out.print(res)
    return res.ok === false ? 1 : 0
  }

  if (!url) {
    out.print('用法: peel fetch <url> [--action fetch|crawl|session|screenshot|status]')
    return 2
  }
  rt.guard.assert(url)

  if (action === 'session') {
    const urls = list(flags.urls, [url])
    const res = await rt.scrapling.session(urls, { cookies: parseCookies(flags.cookies), limit: Number(flags.limit || urls.length), engine })
    await rt.ledger.log('fetch.session', { pages: res.pages?.length || 0 })
    out.print(res)
    return res.ok === false ? 1 : 0
  }

  if (action === 'crawl') {
    const res = await rt.scrapling.crawl(url, {
      depth: Number(flags.depth || 1),
      limit: Number(flags.limit || 10),
      engine,
      sameOrigin: flags['cross-origin'] ? false : true,
    })
    await rt.ledger.log('fetch.crawl', { url, ok: res.ok !== false })
    out.print(res)
    return res.ok === false ? 1 : 0
  }

  if (action === 'screenshot') {
    const outPath = path.join(rt.paths.dataDir, 'shots', `shot-${Date.now().toString(36)}.png`)
    const res = await rt.scrapling.screenshot(url, { outPath })
    await rt.ledger.log('fetch.screenshot', { url, ok: res.ok !== false })
    out.print(res)
    return res.ok === false ? 1 : 0
  }

  const res = await rt.scrapling.fetch(url, {
    engine,
    selector: flags.selector ? String(flags.selector) : undefined,
    selectors: flags.selectors ? parseSelectors(flags.selectors) : undefined,
    markdown: bool(flags.markdown),
    cookies: flags.cookies ? parseCookies(flags.cookies) : undefined,
  })
  if (res.ok === false) {
    const fallback = await rt.http.get(url)
    out.print(
      out.json
        ? { scrapling: res, fallback: { status: fallback.status, length: fallback.length, title: (fallback.text.match(/<title[^>]*>([\s\S]*?)<\/title>/i) || [])[1] || '' } }
        : `scrapling 不可用（${res.code}）：${res.error}\n降级 HTTP：${fallback.status} ${fallback.length}B`,
    )
    return 1
  }
  out.print(res)
  return 0
}

async function cmdRea(rt, out, action, flags) {
  const act = action || 'tools'
  const need = (name) => {
    const value = flags[name]
    if (!value || value === true) throw new Error(`peel rea ${act} 需要 --${name}`)
    return String(value)
  }
  const parseArgs = () => {
    if (!flags.args || flags.args === true) return {}
    try {
      return JSON.parse(String(flags.args))
    } catch (error) {
      throw new Error(`--args 不是合法 JSON：${error.message}`)
    }
  }

  if (act === 'tools' || act === 'manifest') {
    const res = await callReaOnce(rt.cfg, act === 'tools' ? '__list__' : '__manifest__')
    out.print(res)
    return res.ok ? 0 : 1
  }

  const result = await withRea(rt.cfg, async (client, meta) => {
    switch (act) {
      case 'open':
        return { label: act, res: await client.openBinary(need('path')) }
      case 'overview':
        return { label: act, res: await client.binaryOverview() }
      case 'list':
        return { label: act, res: flags.list === 'strings' ? await client.listStrings() : await client.listProcedures() }
      case 'strings':
        return { label: act, res: await client.listStrings() }
      case 'analyze':
        return { label: act, res: await client.analyzeFunction(need('procedure')) }
      case 'pseudo':
        return { label: act, res: await client.pseudo(need('procedure')) }
      case 'xrefs':
        return { label: act, res: await client.xrefs(need('address')) }
      case 'inspect':
        return { label: act, res: await client.inspectArtifact(need('path')) }
      case 'extract':
        return { label: act, res: await client.extractArtifact(need('path'), flags.out ? String(flags.out) : path.join(rt.paths.dataDir, 'artifacts')) }
      case 'web':
        return { label: act, res: await client.webApp(need('path'), parseArgs()) }
      case 'bundle':
        return { label: act, res: await client.webBundle(need('cdp'), need('target'), parseArgs()) }
      case 'unknowns':
        return { label: act, res: await client.listUnknowns() }
      case 'evidence':
        return { label: act, res: await client.exportEvidence(flags.out ? String(flags.out) : path.join(rt.paths.dataDir, `evidence-${Date.now()}.json`)) }
      case 'triage':
        return { label: act, triage: await client.triage(need('path')), meta }
      case 'call':
        return { label: String(flags.tool || 'call'), res: await client.callTool(String(flags.tool || ''), parseArgs()) }
      default:
        throw new Error(`未知 rea action: ${act}`)
    }
  })

  out.print(result.triage ? { triage: result.triage, via: result.meta?.via } : result.res)
  if (result.triage) return result.triage.errors?.length ? 1 : 0
  return result.res.isError ? 1 : 0
}

// 一键只读审计：指纹 → 收录 → 暴露面模板 → 无参数只读探测；不跑破坏性检查与利用。
async function cmdAudit(rt, out, target, flags) {
  const raw = target || flags.url
  if (!raw) {
    out.print('用法: peel audit <url|host> [--max 100] [--depth 2] [--report] [--formats md,json]')
    return 2
  }
  const url = /^https?:\/\//i.test(String(raw)) ? String(raw) : `https://${raw}`
  rt.guard.assert(url)

  const res = await runReadonlyAudit(rt, {
    url,
    maxPages: Number(flags.max || 100),
    depth: Number(flags.depth || 2),
    sameOriginOnly: !bool(flags['cross-origin']),
    threads: Number(flags.threads || rt.cfg.scan.threads),
  })

  if (out.json) {
    out.print({ base: res.base, elapsedMs: res.elapsedMs, steps: res.steps, summary: res.summary })
    return 0
  }

  const lines = [`AUDIT ${res.base} 只读 · proofOnly · 耗时 ${formatDuration(res.elapsedMs)}`]
  const fp = res.steps.fingerprint
  if (fp && !fp.error) {
    lines.push(`[指纹] ${fp.fingerprint.status} ${fp.fingerprint.title || '(no title)'} · server=${fp.fingerprint.server || '-'} tech=${(fp.fingerprint.techs || []).join(',') || '-'}`)
  } else if (fp) {
    lines.push(`[指纹] 失败：${fp.error}`)
  }
  const cr = res.steps.crawl
  if (cr && !cr.error) lines.push(`[收录] pages=${cr.total} forms=${cr.forms.length} urls=${cr.urls.length}`)
  else if (cr) lines.push(`[收录] 失败：${cr.error}`)
  const tp = res.steps.templates
  if (tp && !tp.error) lines.push(`[暴露面] templates tested=${tp.tested} hit=${(tp.findings || []).length}`)
  else if (tp) lines.push(`[暴露面] 失败：${tp.error}`)
  for (const p of res.steps.probes) {
    lines.push(`[探测] ${p.check} ${p.ok ? 'ok' : `FAILED ${p.error || ''}`} findings=${p.findings.length}`)
  }
  lines.push('')
  lines.push(`总发现=${res.summary.total} 按严重度=${JSON.stringify(res.summary.bySeverity)}`)
  for (const f of res.findings.slice(0, 30)) {
    lines.push(`  - [${f.severity}/${f.confidence}] ${f.check} ${f.target} ${f.parameter || ''}`)
  }
  lines.push('')
  lines.push('提示：带参数的检查（xss/sqli/ssrf/idor/traversal/openredirect）请用 `peel probe <check> --url <url> --param <参数>` 单项跑；upload/creds 为破坏性检查，默认不纳入审计。')

  if (bool(flags.report)) {
    const triage = await new TriageStore(triageFile(rt.paths)).load()
    const findings = triage.apply(dedupeFindings(await readFindings(rt.paths.findingsFile)))
    const audit = await rt.ledger.verify()
    const payload = {
      meta: {
        title: flags.title || rt.cfg.report.title,
        client: rt.cfg.report.client,
        auditor: rt.cfg.report.auditor,
        generatedAt: nowIso(),
        scopeName: rt.guard.scope.name,
        mode: rt.guard.mode,
      },
      findings,
      scope: rt.guard.snapshot(),
      audit: { records: audit.records, lastHash: audit.lastHash, verify: audit.ok ? 'ok' : 'fail' },
      stats: rt.http.summary(),
    }
    const formats = list(flags.formats, rt.cfg.report.formats)
    const files = await writeReports({ dir: rt.paths.reportDir, formats, payload })
    lines.push('', '报告：', ...files.map((f) => `- ${f}`))
  }
  out.print(lines.join('\n'))
  return 0
}

async function cmdScan(rt, out, target, flags) {
  const raw = target || flags.url
  if (!raw) {
    out.print('用法: peel scan <url|host> [--mode templates|fuzz|full] [--tags a,b] [--ids x,y] [--depth 2] [--threads 64]')
    return 2
  }
  const url = /^https?:\/\//i.test(String(raw)) ? String(raw) : `https://${raw}`
  rt.guard.assert(url)
  const base = new URL(url).origin
  const threads = Number(flags.threads || rt.cfg.scan.threads)
  const mode = String(flags.mode || 'full')
  const started = Date.now()
  const payload = { base, mode, threads, templates: null, dirs: null, backups: null, params: null, methods: null }

  if (mode !== 'fuzz') {
    let selected = TEMPLATES
    if (flags['templates-dir']) {
      const loaded = loadTemplates(path.resolve(rt.cfg.cwd, String(flags['templates-dir'])))
      selected = selected.concat(loaded.templates)
      if (loaded.errors.length) out.text(`templates-dir: ${loaded.errors.length} 条被跳过`)
    }
    const ids = list(flags.ids)
    const tags = list(flags.tags)
    if (ids.length) selected = selected.filter((t) => ids.includes(t.id))
    if (tags.length) selected = selected.filter((t) => (t.tags || []).some((tag) => tags.includes(tag)))
    payload.templates = await runTemplates({ http: rt.http, base, templates: selected, threads, timeoutMs: rt.cfg.scan.templateTimeoutMs })
  }
  if (mode !== 'templates') {
    const words = list(flags.words)
    payload.dirs = await fuzzPaths({ http: rt.http, base, words: words.length ? words : undefined, depth: Number(flags.depth || rt.cfg.scan.pathDepth), threads })
    const hot = payload.dirs.hits.filter((h) => h.status === 200).map((h) => h.path).slice(0, 30)
    if (hot.length) payload.backups = await fuzzBackups({ http: rt.http, base, paths: hot, threads })
    if (!bool(flags['no-params'])) payload.params = await fuzzParams({ http: rt.http, url, threads: Math.min(threads, 16) })
    payload.methods = await fuzzMethods({ http: rt.http, url })
  }
  await rt.ledger.log('scan', { base, mode, elapsedMs: Date.now() - started })

  if (out.json) {
    out.print(payload)
    return 0
  }
  const lines = [`SCAN ${base} mode=${mode} threads=${threads} elapsed=${formatDuration(Date.now() - started)}`]
  if (payload.templates) {
    lines.push(`templates: tested=${payload.templates.tested} hit=${payload.templates.findings.length} errors=${payload.templates.errors.length}`)
    for (const f of payload.templates.findings) lines.push(`  [${f.severity}] ${f.title} → ${f.target}`)
  }
  if (payload.dirs) {
    lines.push(`dirs: tested=${payload.dirs.tested} hits=${payload.dirs.hits.length}`)
    for (const h of payload.dirs.hits.slice(0, 40)) lines.push(`  ${String(h.status || 'ERR').padEnd(4)} ${String(h.length ?? '-').padEnd(7)} ${h.path}${h.title ? ` «${truncate(h.title, 40)}»` : ''}`)
  }
  if (payload.backups) lines.push(`backups: tested=${payload.backups.tested} hit=${payload.backups.hits.length}`)
  if (payload.params) lines.push(`params: tested=${payload.params.tested} interesting=${payload.params.params.length}`)
  if (payload.methods) {
    const odd = payload.methods.methods.filter((m) => m.status && m.status < 400 && m.method !== 'OPTIONS')
    if (odd.length) lines.push(`methods: ${odd.map((m) => `${m.method}:${m.status}`).join(', ')}`)
  }
  out.print(lines.join('\n'))
  return 0
}

async function cmdExploit(rt, out, type, flags) {
  const t = type || flags.type
  if (!t || !EXPLOITS[t]) {
    out.print(`用法: peel exploit <${Object.keys(EXPLOITS).join('|')}> --url <url> [--param p] [--file /etc/passwd] [--cmd id]`)
    return 2
  }
  if (!flags.url) {
    out.print('缺少 --url')
    return 2
  }
  rt.guard.assert(String(flags.url))
  if (t === 'xxe') await rt.ensureOast().catch(() => null)
  const res = await runExploit(t, rt.probeCtx, {
    url: String(flags.url),
    param: flags.param ? String(flags.param) : undefined,
    file: flags.file ? String(flags.file) : undefined,
    cmd: flags.cmd ? String(flags.cmd) : undefined,
    field: flags.field ? String(flags.field) : undefined,
    verifyBase: flags['verify-base'] ? String(flags['verify-base']) : new URL(String(flags.url)).origin,
    full: bool(flags.full),
  })
  await rt.addFindings(res.findings || [])
  out.print(out.json ? res : [
    `EXPLOIT ${t} ${res.ok ? 'HIT' : 'miss'} elapsed=${formatDuration(res.elapsedMs || 0)}`,
    `attempts=${truncate(JSON.stringify(res.attempts || res.data || {}), 900)}`,
    ...(res.findings || []).map((f) => `[${f.severity}/${f.confidence}] ${f.title}\n  payload=${truncate(f.payload, 160)}\n  evidence=${truncate(JSON.stringify(f.evidence), 800)}`),
  ].join('\n'))
  return res.ok ? 0 : 1
}

async function cmdRev(rt, out, target, flags) {
  if (!target) {
    out.print('用法: peel rev <path> [--strings 200] [--extract] [--no-external] [--json]')
    return 2
  }
  const file = path.resolve(rt.cfg.cwd, String(target))
  const analysis = await revAnalyze(file, {
    strings: Number(flags.strings || rt.cfg.rev.strings),
    externalTools: bool(flags['no-external']) ? false : rt.cfg.rev.externalTools,
    maxBytes: rt.cfg.rev.maxBytes,
  })
  let extracted = []
  if (bool(flags.extract)) {
    const buf = await fs.readFile(file)
    const dir = path.join(rt.paths.dataDir, rt.cfg.rev.outDir, path.basename(file))
    const res = await extractArchive(buf, analysis.format.kind, dir)
    extracted = res.written || []
    if (res.error) extracted.push(`ERROR: ${res.error}`)
  }
  await rt.ledger.log('rev', { file, kind: analysis.format.kind, size: analysis.size })
  out.print(out.json ? { ...analysis, extracted } : [revSummary(analysis), extracted.length ? `extracted  : ${extracted.length} → ${path.dirname(extracted[0])}` : ''].filter(Boolean).join('\n'))
  return 0
}

async function readRawConfig(rt) {
  const file = rt.cfg.configFile || path.join(rt.cfg.cwd, 'peel.config.json')
  try {
    return { file, raw: JSON.parse(await fs.readFile(file, 'utf8')) }
  } catch {
    return { file, raw: {} }
  }
}

async function cmdPreset(rt, out, name, flags) {
  const preset = name || flags.preset
  if (!['intense', 'balanced', 'stealth'].includes(String(preset))) {
    out.print('用法: peel preset intense|balanced|stealth')
    return 2
  }
  const { file, raw } = await readRawConfig(rt)
  raw.preset = String(preset)
  await fs.writeFile(file, `${JSON.stringify(raw, null, 2)}\n`)
  out.print(`preset=${preset} → ${file}\n下次启动生效；DSH 会话内用 peel_toggle target=preset preset=${preset} 立即切换。`)
  return 0
}

async function cmdWaf(rt, out, target, flags) {
  const url = target || flags.url
  if (!url) {
    out.print('用法: peel waf <url> [--bypass --param q --payload "<script>alert(1)</script>"]')
    return 2
  }
  rt.guard.assert(String(url))
  if (bool(flags.bypass)) {
    const wafRes = await detectWaf({ http: rt.http, url: String(url) })
    const res = await testBypass({
      http: rt.http,
      url: String(url),
      param: flags.param ? String(flags.param) : 'q',
      payload: flags.payload ? String(flags.payload) : '<script>alert(1)</script>',
      waf: wafRes.waf,
    })
    await rt.ledger.log('waf.bypass', { url: res.url, passed: res.passed })
    out.print(out.json ? { detect: wafRes, bypass: res } : [
      summarizeWaf(wafRes),
      `raw        : ${res.raw.status} blocked=${res.raw.blocked}`,
      `tested     : ${res.tested}  passed=${res.passed}`,
      ...res.winners.slice(0, 10).map((w) => `  PASS ${w.label.padEnd(14)} ${w.status}  ${truncate(w.text, 60)}`),
    ].join('\n'))
    return res.ok ? 0 : 1
  }
  const res = await detectWaf({ http: rt.http, url: String(url) })
  await rt.ledger.log('waf.detect', { url: String(url), waf: res.waf?.id || 'none' })
  out.print(out.json ? res : summarizeWaf(res))
  return 0
}

async function cmdCluster(rt, out, targets, flags) {
  if (flags.watch) {
    const res = await watchDomains({
      domain: String(flags.watch),
      http: rt.http,
      stateFile: flags['state-file'] ? path.resolve(rt.cfg.cwd, String(flags['state-file'])) : path.join(rt.paths.cacheDir, `crt-${String(flags.watch).replace(/[^\w.-]/g, '_')}.json`),
    })
    await rt.ledger.log('cluster.watch', { domain: res.domain, added: res.added.length })
    out.print(out.json ? res : [
      `watch ${res.domain} total=${res.total} added=${res.added.length} removed=${res.removed.length}${res.firstRun ? ' (first run)' : ''}`,
      res.added.length ? res.added.slice(0, 100).join('\n') : '无新增',
    ].join('\n'))
    return 0
  }
  let urls = (targets || []).filter(Boolean)
  if (flags.file) {
    const text = await fs.readFile(path.resolve(rt.cfg.cwd, String(flags.file)), 'utf8')
    urls = urls.concat(text.split('\n').map((l) => l.trim()).filter(Boolean))
  }
  if (!urls.length) {
    out.print('用法: peel cluster <url...> | --file urls.txt [--threshold 0.6]  或  peel cluster --watch 域名')
    return 2
  }
  for (const u of urls) rt.guard.assert(u)
  const res = await clusterSites({ http: rt.http, urls, threshold: Number(flags.threshold || 0.6), threads: Number(flags.threads || rt.cfg.scan.threads) })
  await rt.ledger.log('cluster.compare', { sites: res.sites.length, clusters: res.clusters.length })
  out.print(out.json ? res : [summarizeClusters(res), ...(res.pairs?.length ? ['', 'top pairs:', ...res.pairs.slice(0, 8).map((p) => `  ${p.score}  ${p.a} ↔ ${p.b}`)] : [])].join('\n'))
  return 0
}

async function cmdCrawl(rt, out, seed, flags) {
  if (!seed) {
    out.print('用法: peel crawl <seed> [--max 100] [--depth 2] [--cross-origin]')
    return 2
  }
  rt.guard.assert(String(seed))
  const res = await crawlSite({
    http: rt.http,
    seed: String(seed),
    maxPages: Number(flags.max || 100),
    depth: Number(flags.depth || 2),
    sameOriginOnly: !bool(flags['cross-origin']),
  })
  await rt.ledger.log('crawl', { seed: res.seed, pages: res.total, forms: res.forms.length })
  out.print(out.json ? res : summarizeCrawl(res))
  return 0
}

async function cmdImport(rt, out, flags) {
  if (!flags.har) {
    out.print('用法: peel import --har traffic.har [--json]')
    return 2
  }
  const file = path.resolve(rt.cfg.cwd, String(flags.har))
  const har = JSON.parse(await fs.readFile(file, 'utf8'))
  const res = parseHar(har)
  await fs.mkdir(rt.paths.cacheDir, { recursive: true })
  const saved = path.join(rt.paths.cacheDir, `har-${Date.now().toString(36)}.json`)
  await fs.writeFile(saved, JSON.stringify(res, null, 2))
  await rt.ledger.log('import.har', { file, entries: res.total, hosts: res.hosts.length })
  out.print(out.json ? { ...res, saved } : [summarizeHar(res), `saved: ${saved}`].join('\n'))
  return 0
}

async function cmdAuditConfig(rt, out) {
  const configFile = rt.cfg.configFile || path.join(rt.cfg.cwd, 'peel.config.json')
  const readSafe = async (file) => {
    try {
      return await fs.readFile(file, 'utf8')
    } catch {
      return ''
    }
  }
  const result = auditConfig({
    cfg: rt.cfg,
    configText: await readSafe(configFile),
    scopeText: await readSafe(rt.paths.scopeFile),
    scopeFile: rt.paths.scopeFile,
  })
  await rt.ledger.log('audit.config', { ok: result.ok, score: result.score })
  out.print(out.json ? result : summarizeAudit(result))
  return result.ok ? 0 : 1
}

async function cmdCve(rt, out, target) {
  if (!target) {
    out.print('用法: peel cve <url>')
    return 2
  }
  const url = /^https?:\/\//i.test(String(target)) ? String(target) : `https://${target}`
  rt.guard.assert(url)
  const findings = await detectVulns({ http: rt.http, url })
  await rt.addFindings(findings)
  await rt.ledger.log('cve.detect', { url, findings: findings.length })
  out.print(out.json ? findings : summarizeVulns(findings))
  return 0
}

async function cmdTriage(rt, out, action, id, stateArg, flags) {
  const store = await new TriageStore(triageFile(rt.paths)).load()
  const findings = await readFindings(rt.paths.findingsFile)
  const act = action || 'list'

  if (act === 'set') {
    if (!id) {
      out.print(`用法: peel triage set <finding-id> <${STATES.join('|')}> [--note "..."]`)
      return 2
    }
    const finding = findings.find((f) => f.id === id)
    if (!finding) {
      out.print(`未找到 finding: ${id}`)
      return 2
    }
    const state = String(stateArg || flags.state || 'confirmed')
    store.set(id, state, flags.note ? String(flags.note) : '')
    await store.save()
    await rt.ledger.log('triage.set', { id, state })
    out.print(`${id} → ${state}${flags.note ? ` (${flags.note})` : ''}`)
    return 0
  }

  if (act === 'stats') {
    out.print(out.json ? store.summary(findings) : store.summary(findings))
    return 0
  }

  const rows = store.apply(findings)
  const summary = Object.entries(store.summary(findings)).map(([k, v]) => `${k}=${v}`).join('  ')
  out.print(
    out.json
      ? rows
      : [
          `findings=${rows.length}  ${summary}`,
          ...rows.slice(0, 200).map((f) => `${(f.triage.state || 'open').padEnd(15)} ${f.severity.padEnd(8)} ${f.id}  ${f.title.slice(0, 60)}  ${f.target}`),
        ].join('\n'),
  )
  return 0
}

async function cmdLogin(rt, out, flags) {
  if (!flags.url || !flags.user || !flags.pass) {
    out.print('用法: peel login --url https://target/login --user u --pass p [--user-field username --pass-field password] [--label default]')
    return 2
  }
  rt.guard.assert(String(flags.url))
  const res = await formLogin({
    http: rt.http,
    url: String(flags.url),
    user: String(flags.user),
    pass: String(flags.pass),
    userField: flags['user-field'] ? String(flags['user-field']) : 'username',
    passField: flags['pass-field'] ? String(flags['pass-field']) : 'password',
    successRe: flags['success-re'] ? String(flags['success-re']) : '',
  })
  if (!res.ok || !res.cookieCount) {
    out.print(out.json ? res : `login failed: status=${res.status} cookies=${res.cookieCount} ${res.hint}`)
    return 1
  }
  const file = await saveAuth(path.join(rt.paths.dataDir, 'auth'), { url: String(flags.url), cookies: res.cookies, label: String(flags.label || 'default') })
  await rt.ledger.log('auth.login', { url: String(flags.url), cookies: res.cookieCount })
  out.print(out.json ? { ...res, file } : `login ok status=${res.status} cookies=${res.cookieCount}\nfile=${file}`)
  return 0
}

async function cmdExport(rt, out, flags) {
  const triageStore = await new TriageStore(triageFile(rt.paths)).load()
  const findings = triageStore.apply(dedupeFindings(await readFindings(rt.paths.findingsFile)))
  const audit = await rt.ledger.verify()
  const payload = {
    tool: { name: 'dsh-peel', version: '3.1.0' },
    meta: {
      title: flags.title || rt.cfg.report.title,
      client: rt.cfg.report.client,
      auditor: rt.cfg.report.auditor,
      generatedAt: nowIso(),
      scopeName: rt.guard.scope.name,
      mode: rt.guard.mode,
    },
    findings,
    scope: rt.guard.snapshot(),
    audit: { records: audit.records, lastHash: audit.lastHash, verify: audit.ok ? 'ok' : 'fail' },
    stats: rt.http.summary(),
  }
  const outDir = flags.out ? path.resolve(rt.cfg.cwd, String(flags.out)) : path.join(rt.paths.dataDir, 'exports', `bundle-${Date.now().toString(36)}`)
  const res = await exportBundle({
    outDir,
    payload,
    findings,
    triage: triageStore.state,
    paths: rt.paths,
    formats: list(flags.formats, ['md', 'json', 'sarif']),
    ledger: audit,
    evidenceDir: path.join(rt.paths.dataDir, 'evidence'),
  })
  await rt.ledger.log('export.bundle', { outDir, files: res.files.length })
  out.print(out.json ? res : `bundle: ${res.outDir}\nfiles=${res.files.length}\nmanifest=${res.manifestFile}`)
  return 0
}

async function cmdDiff(rt, out, a, b) {
  if (!a || !b) {
    out.print('用法: peel diff <bundleA> <bundleB>')
    return 2
  }
  const left = await readBundleFindings(path.resolve(rt.cfg.cwd, String(a)))
  const right = await readBundleFindings(path.resolve(rt.cfg.cwd, String(b)))
  const res = diffFindings(left, right)
  await rt.ledger.log('diff', { left: a, right: b, added: res.counts.added, fixed: res.counts.fixed })
  out.print(out.json ? res : summarizeDiff(res))
  return 0
}

async function cmdReport(rt, out, flags) {
  const triage = await new TriageStore(triageFile(rt.paths)).load()
  const findings = triage.apply(dedupeFindings(await readFindings(rt.paths.findingsFile)))
  const audit = await rt.ledger.verify()
  const payload = {
    meta: {
      title: flags.title || rt.cfg.report.title,
      client: rt.cfg.report.client,
      auditor: rt.cfg.report.auditor,
      generatedAt: nowIso(),
      scopeName: rt.guard.scope.name,
      mode: rt.guard.mode,
    },
    findings,
    scope: rt.guard.snapshot(),
    audit: { records: audit.records, lastHash: audit.lastHash, verify: audit.ok ? 'ok' : 'fail' },
    stats: rt.http.summary(),
  }
  if (bool(flags.preview)) {
    out.print(buildMarkdown(payload))
    return 0
  }
  const formats = list(flags.formats, rt.cfg.report.formats)
  const files = await writeReports({ dir: rt.paths.reportDir, formats, payload })
  await rt.ledger.log('report.write', { files, findings: findings.length })
  out.print(out.json ? { files, findings: findings.length } : files.map((f) => `- ${f}`).join('\n'))
  return 0
}

async function loadDecoratedFindings(rt) {
  const triage = await new TriageStore(triageFile(rt.paths)).load()
  return enrichAttack(triage.apply(dedupeFindings(await readFindings(rt.paths.findingsFile))))
}

async function cmdHardening(rt, out, flags) {
  const findings = await loadDecoratedFindings(rt)
  const result = buildHardening(findings)
  if (flags.layer) {
    const layer = String(flags.layer)
    result.items = result.byLayer[layer] || []
  }
  await rt.ledger.log('hardening', { items: result.counts.total })
  out.print(out.json ? result : summarizeHardening(result) + '\n\n' + result.items.map((i) => `[${i.priority}] ${i.layerLabel} · ${i.title}\n  ${i.actions.join('\n  ')}`).join('\n\n'))
  return 0
}

async function cmdAttackMap(rt, out, flags) {
  const findings = await loadDecoratedFindings(rt)
  const overview = attackOverview(findings)
  await rt.ledger.log('attackmap', { stages: overview.length, findings: findings.length })
  out.print(out.json ? overview : overview.map((s) => `${s.stage} (${s.tactics.join(', ')}) — ${s.count} 条\n` + s.findings.map((f) => `  [${f.severity}] ${f.title}`).join('\n')).join('\n\n'))
  return 0
}

async function cmdIoc(rt, out, flags) {
  const findings = await loadDecoratedFindings(rt)
  const pkg = buildIocPackage(findings, { target: flags.target || '', auditor: rt.cfg.report.auditor, generatedAt: nowIso() })
  const format = String(flags.format || 'json')
  let data
  if (format === 'text') data = iocText(pkg)
  else if (format === 'csv') data = iocCsv(pkg)
  else data = JSON.stringify(pkg, null, 2)
  if (flags.out) {
    const dir = path.resolve(rt.cfg.cwd, String(flags.out))
    await fs.mkdir(dir, { recursive: true })
    const file = path.join(dir, `ioc-${Date.now().toString(36)}.${format === 'json' ? 'json' : format}`)
    await fs.writeFile(file, data)
    await rt.ledger.log('ioc.export', { file, format, count: pkg.count })
    out.print(`ioc: ${file}\n${summarizeIoc(pkg)}`)
    return 0
  }
  out.print(out.json || format === 'json' ? pkg : data)
  return 0
}

async function cmdReplay(rt, out, sub, flags) {
  let records = []
  if (flags.har) {
    const harText = await fs.readFile(path.resolve(rt.cfg.cwd, String(flags.har)), 'utf8')
    const parsed = parseHar(JSON.parse(harText))
    records = parsed.entries.map((e) => ({ action: 'har', target: e.url, method: e.method }))
  } else {
    const text = await fs.readFile(rt.paths.auditFile, 'utf8').catch(() => '')
    records = parseLedgerText(text)
  }
  const result = await replayLedger(rt.http, {
    records,
    filter: { action: flags.action ? String(flags.action) : '', target: flags.target ? String(flags.target) : '' },
    marker: flags.marker ? String(flags.marker) : '',
  })
  await rt.ledger.log('replay', { total: result.total, har: Boolean(flags.har) })
  out.print(out.json ? result : summarizeReplay(result))
  return 0
}

async function cmdCloud(rt, out, action, target, flags) {
  const act = action || 'cdn'
  if (!target) {
    out.print('用法: peel cloud bucket|metadata|cdn <url|domain> [--allow-external]')
    return 2
  }
  const url = /^https?:\/\//i.test(String(target)) ? String(target) : `https://${target}`
  let result
  if (act === 'bucket') {
    result = await runCheck('bucket', rt.probeCtx, { url, allowExternal: bool(flags['allow-external']) })
  } else if (act === 'metadata') {
    result = await runCheck('metadata', rt.probeCtx, { url })
  } else {
    result = await runCheck('cdn', rt.probeCtx, { url })
  }
  await rt.addFindings(result.findings || [])
  out.print(out.json ? result : (result.findings || []).map((f) => `[${f.severity}] ${f.title} — ${f.target}`).join('\n') || '无发现')
  return 0
}

async function cmdLedger(rt, out, action, flags) {
  const act = action || 'verify'
  if (act === 'tail') {
    out.print(await rt.ledger.tail(Number(flags.n || 20)))
    return 0
  }
  if (act === 'stats') {
    out.print(rt.ledger.stats())
    return 0
  }
  const res = await rt.ledger.verify()
  out.print(res)
  return res.ok ? 0 : 1
}

async function cmdClean(rt, out, flags) {
  const actions = []
  if (bool(flags.all)) {
    const res = await shredFiles([rt.paths.dataDir])
    actions.push(`shredded dataDir: removed=${res.removed.length} failed=${res.failed.length}`)
  }
  if (bool(flags.inject)) {
    const res = await restoreInject()
    actions.push(`inject: ${res.changed ? res.mode : res.reason}`)
  }
  const status = await injectStatus()
  out.print({ actions, inject: status })
  return 0
}

async function cmdAssess(rt, out, url, flags) {
  if (!url) {
    out.print('用法: peel assess <url> [--mode quick|standard|deep] [--oast] [--report]')
    return 2
  }
  const res = await runAssessment(rt, {
    url,
    mode: flags.mode ? String(flags.mode) : rt.cfg.assess.mode,
    options: {
      oast: bool(flags.oast),
      port: flags.port ? Number(flags.port) : undefined,
      fuzz: flags.fuzz === undefined ? undefined : bool(flags.fuzz),
      wordLimit: flags['word-limit'] ? Number(flags['word-limit']) : undefined,
      excludeTags: flags['exclude-tag'] ? list(flags['exclude-tag']) : rt.cfg.nuclei.excludeTags,
    },
  })
  if (out.json) out.print(res)
  else out.print(summarizeAssessment(res))
  if (bool(flags.report)) {
    await cmdReport(rt, out, { ...flags, formats: flags.formats })
  }
  return 0
}

async function cmdNuclei(rt, out, url, flags) {
  if (!url) {
    out.print('用法: peel nuclei <url> [--tags a,b] [--ids x,y] [--severity high,critical] [--dir templates] [--oast]')
    return 2
  }
  const target = /^https?:\/\//i.test(url) ? url : `https://${url}`
  rt.guard.assert(target)
  const pack = builtinNucleiTemplates()
  let templates = [...pack.templates]
  const errors = [...pack.errors]
  const dir = flags.dir || rt.cfg.nuclei.templatesDir
  if (dir) {
    const loaded = await loadNucleiDir(path.resolve(rt.cfg.cwd, String(dir)))
    templates = templates.concat(loaded.templates)
    errors.push(...loaded.errors)
  }
  templates = filterTemplates(templates, {
    tags: flags.tags ? list(flags.tags) : rt.cfg.nuclei.tags,
    ids: flags.ids ? list(flags.ids) : [],
    severities: flags.severity ? list(flags.severity) : rt.cfg.nuclei.severities,
    excludeTags: flags['exclude-tag'] ? list(flags['exclude-tag']) : rt.cfg.nuclei.excludeTags,
  })
  const oast = bool(flags.oast) ? await rt.ensureOast() : null
  const res = await runNuclei({
    http: rt.http,
    base: new URL(target).origin,
    templates,
    threads: flags.threads ? Number(flags.threads) : rt.cfg.scan.threads,
    timeoutMs: rt.cfg.scan.templateTimeoutMs,
    oast,
    ledger: rt.ledger,
    maxRequests: flags.max ? Number(flags.max) : rt.cfg.nuclei.maxRequests,
  })
  await rt.addFindings(res.findings)
  if (out.json) out.print(res)
  else out.print(summarizeNuclei(res))
  if (errors.length) out.text(`模板装载错误 ${errors.length}：${errors.slice(0, 5).map((e) => `${e.file || e.index}:${e.error}`).join(' | ')}`)
  return 0
}

async function cmdSecrets(rt, out, target, flags) {
  const minEntropy = flags['min-entropy'] ? Number(flags['min-entropy']) : rt.cfg.secrets.minEntropy
  if (!target && !flags.path && !flags.text) {
    out.print('用法: peel secrets <url> | --path <dir> | --text "..." [--min-entropy 3.3]')
    return 2
  }
  if (flags.text) {
    const secrets = scanSecretsText(String(flags.text), { source: 'inline', minEntropy })
    const findings = secretsToFindings(secrets, { target: 'inline' })
    await rt.addFindings(findings)
    out.print(out.json ? { secrets, findings } : summarizeSecrets({ secrets, scanned: 1 }))
    return 0
  }
  if (flags.path) {
    const res = await scanSecretsDir(path.resolve(rt.cfg.cwd, String(flags.path)), { minEntropy })
    await rt.addFindings(res.findings)
    out.print(out.json ? res : summarizeSecrets(res))
    return 0
  }
  const url = /^https?:\/\//i.test(target) ? target : `https://${target}`
  rt.guard.assert(url)
  const res = await scanSecretsUrl({ http: rt.http, url, maxAssets: flags.assets ? Number(flags.assets) : rt.cfg.secrets.maxAssets, minEntropy })
  await rt.addFindings(res.findings)
  out.print(out.json ? res : summarizeSecrets(res))
  return 0
}

async function cmdPosture(rt, out, target, flags) {
  if (!target) {
    out.print('用法: peel posture <domain|url> [--action dns|tls|wellknown|all] [--axfr] [--doh]')
    return 2
  }
  const host = target.replace(/^https?:\/\//i, '').replace(/[/:].*$/, '')
  const baseUrl = /^https?:\/\//i.test(target) ? new URL(target).origin : `https://${host}`
  rt.guard.assert(baseUrl)
  const action = String(flags.action || 'all')
  const findings = []
  const result = {}
  if ((action === 'dns' || action === 'all') && !isIp(host)) {
    result.dns = await dnsPosture({
      domain: host,
      servers: rt.cfg.recon.dnsServers,
      axfr: flags.axfr === undefined ? rt.cfg.dns.axfr : bool(flags.axfr),
      doh: flags.doh === undefined ? rt.cfg.dns.doh : bool(flags.doh),
      dkimSelectors: rt.cfg.dns.dkimSelectors,
    })
    findings.push(...result.dns.findings)
    if (!out.json) out.print(summarizeDns(result.dns))
  }
  if (action === 'tls' || action === 'all') {
    result.tls = await probeTls({ host, port: flags.port ? Number(flags.port) : rt.cfg.tls.port, timeoutMs: rt.cfg.tls.timeoutMs, checkVersions: rt.cfg.tls.checkVersions })
    findings.push(...result.tls.findings)
    if (!out.json) out.print(summarizeTls(result.tls))
  }
  if (action === 'wellknown' || action === 'all') {
    result.wellKnown = await scanWellKnown({ http: rt.http, base: baseUrl })
    findings.push(...result.wellKnown.findings)
    if (!out.json) out.print(summarizeWellKnown(result.wellKnown))
  }
  await rt.addFindings(findings)
  if (out.json) out.print({ target: host, findings, ...result })
  return 0
}

async function cmdTakeover(rt, out, hosts, flags) {
  let list0 = hosts.filter(Boolean)
  if (flags.file) {
    const text = await fs.readFile(path.resolve(rt.cfg.cwd, String(flags.file)), 'utf8')
    list0 = list0.concat(text.split(/\r?\n/).map((s) => s.trim()).filter(Boolean))
  }
  if (!list0.length) {
    out.print('用法: peel takeover <host...> | --file hosts.txt')
    return 2
  }
  const allowed = []
  const skipped = []
  for (const host of list0.map((h) => h.replace(/^https?:\/\//i, '').replace(/[/:].*$/, ''))) {
    const verdict = rt.guard.check(`https://${host}/`)
    if (verdict.allowed || rt.guard.mode === 'open') allowed.push(host)
    else skipped.push(`${host}（${verdict.reason}）`)
  }
  if (!allowed.length) {
    out.print(`全部主机不在授权范围：\n- ${skipped.join('\n- ')}`)
    return 2
  }
  const res = await sweepTakeover({ hosts: allowed, http: rt.http, threads: flags.threads ? Number(flags.threads) : 12, dnsServers: rt.cfg.recon.dnsServers })
  await rt.addFindings(res.findings)
  if (out.json) out.print({ ...res, skipped })
  else out.print(summarizeTakeover(res))
  return 0
}

async function cmdApi(rt, out, url, flags) {
  if (!url) {
    out.print('用法: peel api <url> [--max-ops 20]')
    return 2
  }
  const target = /^https?:\/\//i.test(url) ? url : `https://${url}`
  rt.guard.assert(target)
  const res = await auditApi({
    http: rt.http,
    base: new URL(target).origin,
    maxOps: flags['max-ops'] ? Number(flags['max-ops']) : rt.cfg.api.maxOps,
  })
  await rt.addFindings(res.findings)
  if (out.json) out.print(res)
  else out.print(summarizeApi(res))
  return 0
}

async function cmdSupply(rt, out, target, flags) {
  const dir = path.resolve(rt.cfg.cwd, String(target || flags.path || '.'))
  const result = {}
  const findings = []
  if (!bool(flags['no-sca'])) {
    result.sca = await scanProject(dir, { online: bool(flags.online), maxFiles: rt.cfg.sca.maxFiles })
    findings.push(...result.sca.findings)
    if (!out.json) out.print(summarizeSca(result.sca))
    if (!bool(flags['no-sbom']) && result.sca.components.length) {
      const outDir = path.join(rt.paths.dataDir, 'sbom')
      await fs.mkdir(outDir, { recursive: true })
      const file = path.join(outDir, `${path.basename(dir) || 'project'}.cdx.json`)
      await fs.writeFile(file, `${JSON.stringify(result.sca.sbom, null, 2)}\n`, 'utf8')
      result.sbomFile = file
      if (!out.json) out.print(`sbom: ${file}`)
    }
  }
  if (!bool(flags['no-sast']) && rt.cfg.sast.enabled !== false) {
    result.sast = await scanSastTree(dir, { maxFiles: rt.cfg.sast.maxFiles, maxBytes: rt.cfg.sast.maxBytes })
    findings.push(...result.sast.findings)
    if (!out.json) out.print(summarizeSast(result.sast))
  }
  await rt.addFindings(findings)
  if (out.json) out.print({ dir, findings, ...result })
  return 0
}

const entryHref = process.argv[1] ? pathToFileURL(path.resolve(process.argv[1])).href : ''
const isMain = entryHref && entryHref.toLowerCase() === import.meta.url.toLowerCase()
if (isMain) {
  main()
    .then((code) => {
      process.exitCode = code || 0
    })
    .catch((error) => {
      console.error(`peel: ${error?.message || error}`)
      process.exitCode = 1
    })
}