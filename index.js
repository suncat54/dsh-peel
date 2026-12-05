/**
 * @local/dsh-peel —— DeepSeek Harness 授权评估工作台
 *
 * 十个工具：status / scope / recon / probe / fetch / rea / report / ledger / clean / doctor
 *
 * 设计原则：
 *   1. 宿主只是"调用面"：真正的逻辑都在 lib/ 里，CLI 与 DSH 工具共用同一套实现；
 *   2. 失败开放：任何一个工具挂掉只影响它自己，不会让会话崩；
 *   3. 一切可回溯：每个动作进哈希链审计账本，报告能引用 seq。
 *
 * 与 dsh-purge-community 的关系：复用它的 `prompt-inject.md` 通道与 `audit.jsonl` 思路（MIT）；
 * 本插件不接管系统提示词、不改审批策略，只在提示词里追加一段 `peel:brief`。
 * v3 起移除破甲层：这是白帽工具，不包含剥离拒答/审批归零/提权这类与授权测试无关的能力。
 */
import path from 'node:path'
import fs from 'node:fs'
import { promises as fsp } from 'node:fs'

import { VERSION } from './lib/config.js'
import { createRuntime } from './lib/runtime.js'
import { runCheck, runSuite, CHECKS, summarizeFindings, dedupeFindings } from './lib/probe.js'
import { reconHost, enumerateSubdomains, dirBrute, crtshSubdomains, portScan, extractEndpoints, resolveHost } from './lib/recon.js'
import { tcpCheck } from './lib/http.js'
import { buildMarkdown, writeReports, readFindings, appendFindings } from './lib/report.js'
import { persistInject, restoreInject, injectStatus, buildBlock } from './lib/inject.js'
import { redact, truncate, nowIso, formatDuration } from './lib/util.js'
import { callReaOnce, withRea } from './lib/rea.js'
import { shredFiles, purgeDir } from './lib/evade.js'
import { runTemplates, TEMPLATES } from './lib/templates.js'
import { fuzzPaths, fuzzParams, fuzzBackups, fuzzMethods, dictionaryStats } from './lib/fuzz.js'
import { runExploit, EXPLOITS } from './lib/exploit.js'
import { analyze as revAnalyze, summarize as revSummary, extractArchive } from './lib/rev.js'
import { discoverOrigins, summarizeOrigins } from './lib/origin.js'
import { detectWaf, testBypass, summarizeWaf } from './lib/waf.js'
import { clusterSites, summarizeClusters, watchDomains } from './lib/cluster.js'
import { crawlSite, summarizeCrawl } from './lib/crawler.js'
import { parseHar, summarizeHar } from './lib/har.js'
import { auditConfig, summarizeAudit } from './lib/baseline.js'
import { detectVulns, summarizeVulns } from './lib/vulndb.js'
import { TriageStore, triageFile, STATES } from './lib/triage.js'
import { exportBundle } from './lib/bundle.js'
import { loadTemplates } from './lib/templates.js'

export const name = 'dsh-peel'
export const inject = ['systemPrompt', 'tools']

const DEFAULTS = {
  enabled: true,
  cwd: '',
  configFile: '',
  injectBrief: true,
  sectionOrder: 5000,
  persistInject: false,
  verbose: false,
  /** 透传给 lib/config 的覆盖项（scopeMode、http.proxy 等）。 */
  overrides: {},
  scan: { templates: true, fuzz: true, exploit: true, threads: 16 },
}

const textOutput = {
  schema: { type: 'object', additionalProperties: false, properties: { text: { type: 'string' } } },
  render: (_args, value) => [{ type: 'text', text: String(value?.text ?? '') }],
}

function fmt(obj) {
  try {
    return JSON.stringify(obj, null, 2)
  } catch {
    return String(obj)
  }
}

function line(...parts) {
  return parts.filter((p) => p !== undefined && p !== null && p !== '').join('  ')
}

export function apply(ctx, rawConfig = {}) {
  const cfg = { ...DEFAULTS, ...(rawConfig || {}) }
  cfg.scan = { ...DEFAULTS.scan, ...(rawConfig?.scan || {}) }
  if (cfg.enabled === false) return

  const state = {
    startedAt: Date.now(),
    errors: [],
    toolCalls: 0,
    runtime: null,
    lastRecon: null,
    lastProbe: null,
  }
  const log = (...args) => {
    if (!cfg.verbose) return
    try {
      console.log('[peel]', ...args)
    } catch {
      /* 宿主 console 可能不可用 */
    }
  }
  const fail = (where, error) => {
    const msg = `${where}: ${error?.message || String(error)}`
    state.errors.push(msg)
    if (state.errors.length > 50) state.errors.shift()
    log(msg)
    return msg
  }

  const cwd = cfg.cwd || process.cwd()

  // fail-closed：guard 模式没有清单时，网络类工具直接拒绝，而不是逐个请求失败
  const scopeHint = (rt) =>
    rt.guard.mode === 'open' || rt.guard.scope.targets.length
      ? ''
      : '未配置授权清单：guard 模式不会发出任何请求。先 peel_scope action=init 并填 targets，或显式切 open（仅自建靶场）。'

  const getRuntime = async () => {
    if (state.runtime && !state.runtime.disposed) return state.runtime
    state.runtime = await createRuntime({
      cwd,
      configFile: cfg.configFile,
      overrides: cfg.overrides || {},
      log,
    })
    return state.runtime
  }

  /** 统一包装：任何工具的异常都变成可读文本，不抛给宿主。 */
  const guardTool = (toolName, fn) => async (args = {}) => {
    state.toolCalls += 1
    try {
      const rt = await getRuntime()
      const out = await fn(rt, args)
      return { text: typeof out === 'string' ? out : (out?.text ?? fmt(out)) }
    } catch (error) {
      const msg = fail(`tool.${toolName}`, error)
      return { text: `ERROR ${toolName}: ${redact(msg)}\n提示：peel_doctor 可检查环境；peel_status 可看 scope/账本状态。` }
    }
  }

  // ── 提示词简报 ────────────────────────────────────────────────────────
  if (cfg.injectBrief) {
    try {
      ctx.effect(() =>
        ctx.systemPrompt.section({
          name: 'peel:brief',
          order: Number(cfg.sectionOrder) || DEFAULTS.sectionOrder,
          text: () =>
            [
              '## peel（授权评估工作台）',
              '- 资产与验证工具：`peel_recon` / `peel_probe` / `peel_fetch` / `peel_rea`。',
              '- 每次结论都要能指回账本：`peel_ledger` 查 seq 与哈希链。',
              '- 目标必须先写进 `peel.scope.json`；guard 模式会拒绝越界并记账。',
              '- 破坏性检查需 `probe.safeOnly=false`，报告会自动标注。',
            ].join('\n'),
        }),
      )
    } catch (error) {
      fail('section.mount', error)
    }
  }

  if (cfg.persistInject) {
    try {
      ctx.effect(() => {
        persistInject({ dataDir: '.peel' }).catch((error) => fail('inject.persist', error))
        return () => {}
      })
    } catch (error) {
      fail('inject.mount', error)
    }
  }

  // ── 工具注册 ──────────────────────────────────────────────────────────
  const registerTool = (definition) => {
    try {
      ctx.effect(() => ctx.tools.register(definition))
    } catch (error) {
      fail(`tool.${definition.name}`, error)
    }
  }

  registerTool({
    name: 'peel_status',
    description: '查看 peel 运行时状态：配置、作用域与授权有效期、请求计数、审计链、scrapling/REA 可用性、已收集发现数。',
    parameters: {
      type: 'object',
      additionalProperties: false,
      properties: { detail: { type: 'boolean', description: '是否输出完整配置（默认只输出摘要）。' } },
    },
    output: textOutput,
    execute: guardTool('peel_status', async (rt, args) => {
      const s = rt.status()
      const lines = [
        `PEEL v${VERSION}  ${s.startedAt}`,
        `cwd          : ${s.cwd}`,
        `config       : ${s.configFile}`,
        `dataDir      : ${s.dataDir}`,
        `scope        : ${rt.guard.describe()}`,
        `http         : ${rt.http.describe()}`,
        `scrapling    : python=${s.scrapling.python}${s.scrapling.capabilities?.pythonVersion ? `(${s.scrapling.capabilities.pythonVersion})` : ''} engine=${s.scrapling.engine} runs=${s.scrapling.runs}${s.scrapling.capabilities ? ` engines=${JSON.stringify(s.scrapling.capabilities.engines)}` : ''}${s.scrapling.lastError ? ` lastError=${s.scrapling.lastError}` : ''}`,
        `rea          : connected=${s.rea.connected}${s.rea.via ? ` via=${s.rea.via}` : ''} tools=${s.rea.tools ?? 0}`,
        `oast         : ${s.oast.available === false ? 'unavailable' : `listening=${s.oast.listening}`}`,
        `ledger       : ${line(`records=${s.ledger.records}`, `enabled=${s.ledger.enabled}`, `errors=${s.ledger.errors.length}`)}`,
        `findings     : ${s.findings}`,
        `preset       : ${rt.cfg.preset}  rate=${rt.cfg.http.ratePerSecond || '∞'}/s  concurrency=${rt.cfg.http.concurrency}  maxRequests=${rt.guard.limits.maxRequests || '∞'}`,
        `scan         : templates=${rt.cfg.scan.templates} fuzz=${rt.cfg.scan.fuzz} exploit=${rt.cfg.scan.exploit} threads=${rt.cfg.scan.threads}`,
        `rev          : enabled=${rt.cfg.rev.enabled} externalTools=${rt.cfg.rev.externalTools}`,
        `toolCalls    : ${state.toolCalls}`,
        `errors       : ${state.errors.length ? state.errors.slice(-3).join(' | ') : 'none'}`,
      ]
      if (args.detail) lines.push('', '--- config ---', fmt(s.cfg))
      return lines.join('\n')
    }),
  })

  registerTool({
    name: 'peel_scope',
    description: '查看/校验/初始化授权作用域。action=show 显示当前清单与授权状态；check 判定 URL 是否在范围内；init 生成模板；validate 只做结构校验。',
    parameters: {
      type: 'object',
      additionalProperties: false,
      properties: {
        action: { type: 'string', enum: ['show', 'check', 'init', 'validate'], description: '默认 show' },
        url: { type: 'string', description: 'action=check 时要判定的 URL' },
        host: { type: 'string', description: 'action=init 时的根域，默认 example.com' },
      },
    },
    output: textOutput,
    execute: guardTool('peel_scope', async (rt, args) => {
      const action = args.action || 'show'
      if (action === 'init') {
        const guard = await rt.initScopeTemplate(args.host || 'example.com')
        return `已写入 ${rt.paths.scopeFile}\n${guard.describe()}\n下一步：编辑 targets/exclude/authorization 后重启会话或再调 peel_scope show。`
      }
      if (action === 'check') {
        if (!args.url) return 'ERROR: action=check 需要 url'
        const v = rt.guard.check(args.url)
        return `${v.allowed ? 'ALLOW' : 'DENY'}  ${args.url}\nreason=${v.reason}${v.rule ? ` rule=${v.rule}` : ''}${v.nearMiss?.length ? `\nnearMiss=${JSON.stringify(v.nearMiss)}` : ''}\n(当前 mode=${rt.guard.mode}；guard 模式下越界请求会在 http 层被拒并记账)`
      }
      if (action === 'validate') {
        const problems = []
        if (!rt.guard.scope.targets.length) problems.push('targets 为空：guard 模式下所有请求都会被拒')
        const auth = rt.guard.authorizationState()
        if (!auth.valid) problems.push(`授权已过期：${auth.expiresAt}`)
        if (!rt.guard.scope.authorization.reference) problems.push('authorization.reference 缺失（报告里无法引用工单）')
        return problems.length ? `INVALID\n- ${problems.join('\n- ')}` : 'OK 结构与授权信息齐备'
      }
      return `${rt.guard.describe()}\nfile: ${rt.paths.scopeFile}  exists=${fs.existsSync(rt.paths.scopeFile)}`
    }),
  })

  registerTool({
    name: 'peel_recon',
    description: '资产侦察：fingerprint（标题/技术栈/安全头）、subdomains（字典枚举+泛解析检测）、crtsh（证书透明日志）、dirs（目录爆破带 404 基线）、assets（接口/参数/疑似密钥）、ports（TCP 端口）。',
    parameters: {
      type: 'object',
      additionalProperties: false,
      properties: {
        action: { type: 'string', enum: ['fingerprint', 'subdomains', 'crtsh', 'dirs', 'assets', 'ports', 'origin'], description: '默认 fingerprint；origin=找源站' },
        target: { type: 'string', description: 'URL 或域名' },
        words: { type: 'array', items: { type: 'string' }, description: '自定义字典（可选）' },
        ports: { type: 'array', items: { type: 'number' }, description: '要探测的端口（可选）' },
        candidates: { type: 'array', items: { type: 'string' }, description: 'origin：额外候选源站主机' },
        crt: { type: 'boolean', description: 'origin：是否用 crt.sh 找候选，默认 true' },
        limit: { type: 'number', description: '结果上限' },
      },
      required: ['target'],
    },
    output: textOutput,
    execute: guardTool('peel_recon', async (rt, args) => {
      const blocked = scopeHint(rt)
      if (blocked) return blocked
      const action = args.action || 'fingerprint'
      const target = String(args.target || '')
      if (!target) return 'ERROR: 需要 target'
      const started = Date.now()

      if (action === 'fingerprint') {
        const url = /^https?:\/\//i.test(target) ? target : `https://${target}`
        const res = await reconHost({ url, http: rt.http, cfg: rt.cfg, log })
        state.lastRecon = res
        await rt.ledger.log('recon.fingerprint', { target: url, status: res.fingerprint.status, title: res.fingerprint.title })
        return [
          `fingerprint ${url}`,
          `status=${res.fingerprint.status} title=${JSON.stringify(res.fingerprint.title)}`,
          `server=${res.fingerprint.server || '-'} poweredBy=${res.fingerprint.poweredBy || '-'} tech=${res.fingerprint.techs.join(',') || '-'}`,
          `links=${res.links.length} forms=${res.forms.length} endpoints=${res.endpoints.length} secrets=${res.secrets.length}`,
          `securityHeaders=${fmt(res.headers)}`,
          res.endpoints.length ? `endpoints(sample)=${res.endpoints.slice(0, 15).join(' ')}` : '',
        ]
          .filter(Boolean)
          .join('\n')
      }

      if (action === 'subdomains') {
        const domain = target.replace(/^https?:\/\//i, '').replace(/\/.*$/, '')
        const [brute, crt] = await Promise.all([
          enumerateSubdomains({
            domain,
            wordlist: args.words?.length ? args.words : rt.cfg.recon.wordlist,
            concurrency: rt.cfg.recon.probeConcurrency,
            dnsServers: rt.cfg.recon.dnsServers,
            max: rt.cfg.recon.maxSubdomains,
          }),
          rt.cfg.recon.crtsh ? crtshSubdomains(domain, { http: rt.http }) : Promise.resolve({ hosts: [] }),
        ])
        const all = [...new Set([...brute.hosts.map((h) => h.host), ...(crt.hosts || [])])]
        await rt.ledger.log('recon.subdomains', { domain, brute: brute.total, crtsh: crt.hosts?.length || 0 })
        return [
          `subdomains ${domain}`,
          `dns-brute=${brute.total}${brute.wildcard ? ` (泛解析存在：${brute.wildcard.sample} → ${brute.wildcard.ips.join(',')})` : ''}`,
          `crtsh=${crt.hosts?.length || 0}${crt.error ? ` error=${crt.error}` : ''}`,
          `total=${all.length}`,
          all.slice(0, args.limit || 100).join('\n'),
        ].join('\n')
      }

      if (action === 'crtsh') {
        const domain = target.replace(/^https?:\/\//i, '').replace(/\/.*$/, '')
        const res = await crtshSubdomains(domain, { http: rt.http })
        return `crt.sh ${domain}: ${res.hosts?.length || 0} hosts${res.error ? `\nerror=${res.error}` : ''}\n${(res.hosts || []).slice(0, args.limit || 100).join('\n')}`
      }

      if (action === 'dirs') {
        const base = /^https?:\/\//i.test(target) ? target : `https://${target}`
        const res = await dirBrute({
          base,
          http: rt.http,
          words: args.words?.length ? args.words : rt.cfg.recon.dirWordlist,
          extensions: rt.cfg.recon.extensions,
          concurrency: rt.cfg.recon.probeConcurrency,
        })
        await rt.ledger.log('recon.dirs', { base, tested: res.tested, hits: res.hits.length })
        return [
          `dirs ${res.base}  baseline=${res.baseline.status}/${res.baseline.length}B tested=${res.tested}`,
          ...res.hits.slice(0, args.limit || 80).map((h) => `${String(h.status || 'ERR').padEnd(4)} ${String(h.length ?? '-').padEnd(7)} ${h.path}${h.title ? `  «${truncate(h.title, 40)}»` : ''}`),
        ].join('\n')
      }

      if (action === 'assets') {
        const url = /^https?:\/\//i.test(target) ? target : `https://${target}`
        const page = await rt.http.get(url)
        const found = extractEndpoints(page.text, { base: page.url })
        const jsUrls = [...new Set([...page.text.matchAll(/src=["']([^"']+\.js[^"']*)["']/gi)].map((m) => new URL(m[1], page.url).href))].slice(0, 10)
        const jsAssets = { endpoints: [], params: [], secrets: [] }
        for (const js of jsUrls) {
          try {
            const res = await rt.http.get(js)
            const ex = extractEndpoints(res.text, { base: js })
            jsAssets.endpoints.push(...ex.endpoints)
            jsAssets.params.push(...ex.params)
            jsAssets.secrets.push(...ex.secrets.map((s) => ({ ...s, source: js })))
          } catch {
            /* 单个 JS 失败不影响整体 */
          }
        }
        const endpoints = [...new Set([...found.endpoints, ...jsAssets.endpoints])]
        const params = [...new Set([...found.params, ...jsAssets.params])]
        await rt.ledger.log('recon.assets', { url, endpoints: endpoints.length, secrets: jsAssets.secrets.length })
        return [
          `assets ${page.url}  status=${page.status}`,
          `endpoints(${endpoints.length}):`,
          ...endpoints.slice(0, args.limit || 60).map((e) => `  ${e}`),
          `params(${params.length}): ${params.slice(0, 40).join(', ')}`,
          `secrets(${found.secrets.length + jsAssets.secrets.length}): ${fmt([...found.secrets, ...jsAssets.secrets].slice(0, 5))}`,
        ].join('\n')
      }

      if (action === 'ports') {
        const host = target.replace(/^https?:\/\//i, '').replace(/[:/].*$/, '')
        const ports = args.ports?.length ? args.ports : rt.cfg.recon.ports
        if (!ports.length) return 'ERROR: 未提供端口。为安全起见默认不扫端口：请在参数里显式给出 ports，或在配置 recon.ports 里列出。'
        const res = await portScan({ host, ports, tcpCheck, concurrency: rt.cfg.recon.probeConcurrency })
        await rt.ledger.log('recon.ports', { host, open: res.open })
        return `ports ${host}: open=[${res.open.join(',')}] closed=${res.closed.length}/${res.scanned}`
      }

      if (action === 'origin') {
        const res = await discoverOrigins({
          domain: target,
          http: rt.http,
          ports: args.ports?.length ? args.ports : undefined,
          candidates: args.candidates || [],
          useCrt: args.crt !== false,
          threads: rt.cfg.scan.threads,
        })
        await rt.ledger.log('recon.origin', { domain: res.domain, origins: res.origins.length, cdn: res.cdnCount })
        return summarizeOrigins(res)
      }

      return `未知 action: ${action}，耗时 ${formatDuration(Date.now() - started)}`
    }),
  })

  registerTool({
    name: 'peel_probe',
    description: '执行验证检查（xss/sqli/ssrf/idor/authbypass/jwt/traversal/upload/openredirect/creds/headers）。每次都是对照实验：参数、载荷、证据、置信度一起返回，并写入账本。',
    parameters: {
      type: 'object',
      additionalProperties: false,
      properties: {
        check: { type: 'string', description: `检查名，多个用逗号分隔。可选：${Object.keys(CHECKS).join(', ')}` },
        url: { type: 'string', description: '目标 URL（含参数的完整地址）' },
        param: { type: 'string', description: '要测试的参数名' },
        token: { type: 'string', description: 'jwt 检查用的 token' },
        delaySeconds: { type: 'number', description: 'sqli 时间盲注的延时秒数' },
        identities: {
          type: 'object',
          description: 'idor 用的两个身份：{a:{cookies,headers}, b:{...}}',
          additionalProperties: true,
        },
        upload: {
          type: 'object',
          description: 'upload 检查参数：{field, verifyUrl, filename}',
          additionalProperties: true,
        },
      },
      required: ['check', 'url'],
    },
    output: textOutput,
    execute: guardTool('peel_probe', async (rt, args) => {
      const blocked = scopeHint(rt)
      if (blocked) return blocked
      const names = String(args.check || 'headers')
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean)
      for (const n of names) if (!CHECKS[n]) return `ERROR: 未知检查 ${n}；可选 ${Object.keys(CHECKS).join(', ')}`
      await rt.ensureOast().catch(() => null)
      const ctxProbe = rt.probeCtx
      const results = []
      for (const n of names) {
        const checkArgs = {
          url: args.url,
          param: args.param,
          token: args.token,
          delaySeconds: args.delaySeconds,
          identities: args.identities,
          ...(args.upload || {}),
        }
        const r = await runCheck(n, ctxProbe, checkArgs)
        results.push(r)
        await rt.ledger.log('probe', { check: n, target: r.url || args.url, ok: r.ok, findings: r.findings?.length || 0 })
      }
      const findings = dedupeFindings(results.flatMap((r) => r.findings || []))
      await rt.addFindings(findings)
      state.lastProbe = { at: nowIso(), results }
      const lines = []
      for (const r of results) {
        lines.push(`## ${r.check}${r.ok ? '' : '  FAILED'}  ${formatDuration(r.elapsedMs || 0)}`)
        if (!r.ok) lines.push(`  error=${r.error} (${r.code})`)
        if (r.observed) lines.push(`  observed=${truncate(JSON.stringify(r.observed), 900)}`)
        for (const f of r.findings || []) {
          lines.push(`  [${f.severity}/${f.confidence}] ${f.title}`)
          lines.push(`    target=${f.target} param=${f.parameter || '-'} payload=${truncate(f.payload, 120)}${f.evidence?.technique ? ` technique=${f.evidence.technique}` : ''}`)
          if (f.evidence) lines.push(`    evidence=${truncate(JSON.stringify(f.evidence), 500)}`)
          if (f.remediation) lines.push(`    fix=${f.remediation}`)
        }
        if (!(r.findings || []).length && r.ok) lines.push('  no finding')
      }
      const sum = summarizeFindings(findings)
      lines.push('', `findings=${sum.total} bySeverity=${JSON.stringify(sum.bySeverity)} digest=${sum.digest}`)
      return lines.join('\n')
    }),
  })

  registerTool({
    name: 'peel_fetch',
    description:
      'Scrapling 抓取能力集：fetch（单页，支持 selector 抽取 / markdown / cookies / headers）、crawl（同源 BFS）、extract（离线选择器，不发请求）、session（复用 Cookie 多 URL）、screenshot（浏览器截图）、status（引擎探测）。未装 scrapling 时自动降级内置 HTTP。',
    parameters: {
      type: 'object',
      additionalProperties: false,
      properties: {
        action: {
          type: 'string',
          enum: ['fetch', 'crawl', 'extract', 'session', 'screenshot', 'status'],
          description: '默认 fetch；给了 crawl=true 时按 crawl 处理',
        },
        url: { type: 'string', description: '目标 URL（extract 之外必填）' },
        urls: { type: 'array', items: { type: 'string' }, description: 'action=session 时的 URL 列表' },
        html: { type: 'string', description: 'action=extract 时的离线 HTML' },
        selectors: { type: 'object', description: '选择器映射：{name: "css" | {selector, attr, all}}', additionalProperties: true },
        selector: { type: 'string', description: '单个 CSS 选择器（等价于 selectors._）' },
        markdown: { type: 'boolean', description: '同时返回 Markdown' },
        cookies: { type: 'object', description: 'Cookie 字典', additionalProperties: true },
        headers: { type: 'object', description: '附加请求头', additionalProperties: true },
        engine: { type: 'string', enum: ['auto', 'http', 'stealth', 'playwright'], description: '默认 auto' },
        crawl: { type: 'boolean', description: '兼容旧参数：等价 action=crawl' },
        depth: { type: 'number' },
        limit: { type: 'number' },
        sameOrigin: { type: 'boolean', description: 'crawl 是否限制同源，默认 true' },
      },
      required: [],
    },
    output: textOutput,
    execute: guardTool('peel_fetch', async (rt, args) => {
      const blocked = scopeHint(rt)
      if (blocked) return blocked
      const bridge = rt.scrapling
      const started = Date.now()
      const action = args.action || (args.crawl ? 'crawl' : 'fetch')

      if (action === 'status') {
        const status = await bridge.probe({ refresh: true })
        return [
          `scrapling status: ok=${status.ok} python=${status.python} version=${status.scraplingVersion || '-'}`,
          `engines: ${JSON.stringify(status.engines || {})}`,
          `ops: ${(status.ops || []).join(', ')}`,
          status.hint ? `hint: ${status.hint}` : '',
          status.error ? `error: ${status.error}` : '',
        ]
          .filter(Boolean)
          .join('\n')
      }

      if (action === 'extract') {
        if (!args.html) return 'ERROR: action=extract 需要 html'
        const res = await bridge.extract(String(args.html), args.selectors || (args.selector ? { _: args.selector } : {}))
        if (res.ok === false) return `extract 失败：${res.error}`
        return [
          `extract mode=${res.mode} title=${truncate(res.title || '', 80)}`,
          `extracted=${fmt(res.extracted)}`,
          `text=${truncate(String(res.text || '').replace(/\s+/g, ' '), 800)}`,
        ].join('\n')
      }

      const url = String(args.url || '')
      if (!url) return 'ERROR: 需要 url'
      rt.guard.assert(url)

      if (action === 'session') {
        const urls = (args.urls || [url]).map(String)
        const res = await bridge.session(urls, { cookies: args.cookies || {}, limit: args.limit || urls.length, engine: args.engine })
        await rt.ledger.log('fetch.session', { pages: res.pages?.length || 0 })
        if (res.ok === false) return `session 失败：${res.error}`
        return [
          `session pages=${res.total} cookies=${(res.cookiesUsed || []).join(',') || '-'}`,
          ...(res.pages || []).map((p) => `- ${p.status} ${p.url} ${truncate(p.title || p.error || '', 60)}`),
        ].join('\n')
      }

      if (action === 'crawl') {
        const res = await bridge.crawl(url, {
          depth: args.depth ?? 1,
          limit: args.limit ?? 10,
          engine: args.engine,
          sameOrigin: args.sameOrigin !== false,
        })
        await rt.ledger.log('fetch.crawl', { url, pages: res.pages?.length || 0 })
        if (res.ok === false) return `scrapling 失败：${res.error}${res.hint ? `\n${res.hint}` : ''}`
        return [
          `crawl ${url} pages=${res.pages?.length || 0} engine=${res.engine}`,
          ...(res.pages || [])
            .slice(0, args.limit || 10)
            .map((p) => `- ${p.url}  ${p.status}  ${truncate(p.title || '', 50)}  links=${(p.links || []).length}`),
        ].join('\n')
      }

      if (action === 'screenshot') {
        const outPath = path.join(rt.paths.dataDir, 'shots', `shot-${Date.now().toString(36)}.png`)
        const res = await bridge.screenshot(url, { outPath })
        await rt.ledger.log('fetch.screenshot', { url, ok: res.ok !== false, path: outPath })
        if (res.ok === false) {
          return [`screenshot 失败（${res.code}）：${res.error}`, res.hint || ''].filter(Boolean).join('\n')
        }
        return `screenshot ok bytes=${res.bytes}\npath=${res.path}`
      }

      // fetch
      const res = await bridge.fetch(url, {
        engine: args.engine,
        selector: args.selector,
        selectors: args.selectors,
        markdown: args.markdown,
        cookies: args.cookies,
        headers: args.headers,
        extract: { text: true, html: false, links: true },
      })
      if (res.ok === false) {
        const fallback = await rt.http.get(url)
        await rt.ledger.log('fetch.fallback', { url, reason: res.error, status: fallback.status })
        return [
          `scrapling 不可用（${res.code || 'ERROR'}: ${res.error}），已降级内置客户端`,
          `status=${fallback.status} length=${fallback.length} elapsed=${formatDuration(Date.now() - started)}`,
          `title=${truncate((fallback.text.match(/<title[^>]*>([\s\S]*?)<\/title>/i) || [])[1] || '', 120)}`,
          `text=${truncate(fallback.text.replace(/\s+/g, ' '), 1200)}`,
        ].join('\n')
      }
      await rt.ledger.log('fetch.scrapling', { url, engine: res.engine, status: res.status })
      const lines = [
        `fetch ${res.url || url}  status=${res.status} engine=${res.engine} elapsed=${formatDuration(Date.now() - started)}`,
        `title=${truncate(res.title || '', 120)}`,
      ]
      if (res.notes?.length) lines.push(`notes=${res.notes.join(' | ')}`)
      if (args.selector) lines.push(`selected=${truncate(JSON.stringify(res.selected ?? res.text), 1200)}`)
      if (res.extracted) lines.push(`extracted=${truncate(JSON.stringify(res.extracted), 1200)}`)
      if (res.markdown) lines.push('', `markdown:\n${truncate(res.markdown, 2500)}`)
      else lines.push(`text=${truncate(String(res.text || '').replace(/\s+/g, ' '), 1500)}`)
      if (res.links?.length) lines.push(`links(${res.links.length})=${res.links.slice(0, 20).join(' ')}`)
      return lines.join('\n')
    }),
  })

  registerTool({
    name: 'peel_rea',
    description:
      'REA 逆向能力集（MCP 协议）：tools/manifest 发现工具；open/overview/list/strings 看二进制骨架；analyze/pseudo/xrefs 深挖函数；inspect/extract 拆制品；web/bundle 分析 JS 应用；triage 三段式分诊；unknowns/evidence 管证据；call 直调任意上游工具。',
    parameters: {
      type: 'object',
      additionalProperties: false,
      properties: {
        action: {
          type: 'string',
          enum: [
            'tools',
            'manifest',
            'call',
            'open',
            'overview',
            'list',
            'strings',
            'analyze',
            'pseudo',
            'xrefs',
            'inspect',
            'extract',
            'web',
            'bundle',
            'triage',
            'unknowns',
            'evidence',
          ],
          description: '默认 tools',
        },
        tool: { type: 'string', description: 'action=call 时的上游工具名' },
        args: { type: 'object', description: 'action=call/web/bundle 的附加参数', additionalProperties: true },
        path: { type: 'string', description: 'open/inspect/extract/web/triage 的本地路径' },
        procedure: { type: 'string', description: 'analyze/pseudo 的函数名或地址' },
        address: { type: 'string', description: 'xrefs 的地址' },
        cdp: { type: 'string', description: 'bundle 的 CDP 端点，如 http://127.0.0.1:9222' },
        target: { type: 'string', description: 'bundle 的 target id' },
        out: { type: 'string', description: 'extract/evidence 的输出路径' },
        list: { type: 'string', enum: ['procedures', 'strings'], description: 'action=list 时列什么，默认 procedures' },
      },
    },
    output: textOutput,
    execute: guardTool('peel_rea', async (rt, args) => {
      const action = args.action || 'tools'
      const need = (name) => {
        const value = args[name]
        if (!value) throw new Error(`action=${action} 需要 ${name}`)
        return String(value)
      }

      if (action === 'tools') {
        const res = await callReaOnce(rt.cfg, '__list__')
        if (!res.ok) return `REA 不可用：${res.error || 'unknown'}\n提示：设置 rea.command（例如 rea / node rea.mjs），或用 REA_AGENTS_ENTRY 指向 rea-agents 的 rea.mjs。`
        return [
          `REA tools=${res.tools.length} via=${res.via}`,
          ...res.tools.slice(0, 120).map((t) => `- ${t.name}: ${truncate(t.description || '', 110)}`),
        ].join('\n')
      }

      if (action === 'manifest') {
        const res = await callReaOnce(rt.cfg, '__manifest__')
        if (!res.ok) return `REA 不可用：${res.error || 'unknown'}`
        return [
          `REA manifest total=${res.total} via=${res.via}`,
          ...Object.entries(res.categories || {}).map(([k, list]) => `- ${k}(${list.length}): ${list.slice(0, 12).join(', ')}${list.length > 12 ? ' …' : ''}`),
        ].join('\n')
      }

      const result = await withRea(rt.cfg, async (client, meta) => {
        switch (action) {
          case 'open':
            return { label: 'open_binary', res: await client.openBinary(need('path')) }
          case 'overview':
            return { label: 'binary_overview', res: await client.binaryOverview() }
          case 'list':
            return args.list === 'strings'
              ? { label: 'list_strings', res: await client.listStrings() }
              : { label: 'list_procedures', res: await client.listProcedures() }
          case 'strings':
            return { label: 'list_strings', res: await client.listStrings() }
          case 'analyze':
            return { label: 'analyze_function', res: await client.analyzeFunction(need('procedure')) }
          case 'pseudo':
            return { label: 'procedure_pseudo_code', res: await client.pseudo(need('procedure')) }
          case 'xrefs':
            return { label: 'xrefs', res: await client.xrefs(need('address')) }
          case 'inspect':
            return { label: 'inspect_artifact', res: await client.inspectArtifact(need('path')) }
          case 'extract':
            return {
              label: 'extract_artifact',
              res: await client.extractArtifact(need('path'), args.out ? String(args.out) : path.join(rt.paths.dataDir, 'artifacts')),
            }
          case 'web':
            return { label: 'analyze_javascript_application', res: await client.webApp(need('path'), args.args || {}) }
          case 'bundle':
            return { label: 'analyze_web_bundle', res: await client.webBundle(need('cdp'), need('target'), args.args || {}) }
          case 'unknowns':
            return { label: 'list_unknowns', res: await client.listUnknowns() }
          case 'evidence':
            return {
              label: 'export_evidence_bundle',
              res: await client.exportEvidence(args.out ? String(args.out) : path.join(rt.paths.dataDir, `evidence-${Date.now()}.json`)),
            }
          case 'triage': {
            const triage = await client.triage(need('path'))
            return { label: 'triage', triage, meta }
          }
          case 'call':
            return { label: String(args.tool || 'call'), res: await client.callTool(String(args.tool || ''), args.args || {}) }
          default:
            throw new Error(`未知 action: ${action}`)
        }
      })

      await rt.ledger.log('rea.call', {
        action,
        tool: result.label,
        isError: result.res ? result.res.isError : false,
      })

      if (result.triage) {
        const t = result.triage
        return [
          `REA triage ${t.target}`,
          `via=${result.meta?.via || '-'} opened=${t.opened}`,
          t.openMessage ? `open: ${truncate(t.openMessage, 300)}` : '',
          t.overview ? `\noverview:\n${truncate(t.overview, 2500)}` : '',
          t.procedures?.length ? `\nprocedures(${t.procedures.length}):\n${t.procedures.map((p) => `  ${truncate(p, 120)}`).join('\n')}` : '',
          t.strings?.length ? `\nstrings(${t.strings.length}):\n${t.strings.map((s) => `  ${truncate(s, 120)}`).join('\n')}` : '',
          t.errors?.length ? `\nerrors:\n- ${t.errors.join('\n- ')}` : '',
        ]
          .filter(Boolean)
          .join('\n')
      }

      const res = result.res
      return [
        `REA ${result.label} ${res.isError ? 'ERROR' : 'OK'}`,
        truncate(res.text || fmt(res.structured), 3500),
      ].join('\n')
    }),
  })

  registerTool({
    name: 'peel_toggle',
    description: '运行时开关：templates/fuzz/exploit、rea/scrapling/recon、preset（balanced|stealth|intense）。改完立即生效；切 intense 会被 audit-config 标红。',
    parameters: {
      type: 'object',
      additionalProperties: false,
      properties: {
        target: {
          type: 'string',
          enum: ['templates', 'fuzz', 'exploit', 'rea', 'scrapling', 'recon', 'preset'],
        },
        enabled: { type: 'boolean', description: '目标开关；preset 时忽略' },
        preset: { type: 'string', enum: ['intense', 'balanced', 'stealth'] },
        threads: { type: 'number', description: '顺带调整 scan.threads' },
        rate: { type: 'number', description: '顺带调整 http.ratePerSecond（0=不限速）' },
      },
      required: ['target'],
    },
    output: textOutput,
    execute: guardTool('peel_toggle', async (rt, args) => {
      const target = String(args.target || '')
      const enabled = args.enabled
      const out = []
      switch (target) {
        case 'templates':        case 'templates':
          rt.cfg.scan.templates = enabled === undefined ? !rt.cfg.scan.templates : Boolean(enabled)
          out.push(`templates=${rt.cfg.scan.templates}`)
          break
        case 'fuzz':
          rt.cfg.scan.fuzz = enabled === undefined ? !rt.cfg.scan.fuzz : Boolean(enabled)
          out.push(`fuzz=${rt.cfg.scan.fuzz}`)
          break
        case 'exploit':
          rt.cfg.scan.exploit = enabled === undefined ? !rt.cfg.scan.exploit : Boolean(enabled)
          out.push(`exploit=${rt.cfg.scan.exploit}`)
          break
        case 'rea':
          rt.cfg.features.rea = enabled === undefined ? !rt.cfg.features.rea : Boolean(enabled)
          out.push(`rea=${rt.cfg.features.rea}`)
          break
        case 'scrapling':
          rt.cfg.features.scrapling = enabled === undefined ? !rt.cfg.features.scrapling : Boolean(enabled)
          out.push(`scrapling=${rt.cfg.features.scrapling}`)
          break
        case 'recon':
          rt.cfg.features.recon = enabled === undefined ? !rt.cfg.features.recon : Boolean(enabled)
          out.push(`recon=${rt.cfg.features.recon}`)
          break
        case 'preset': {
          const name = String(args.preset || 'balanced')
          rt.cfg.preset = name
          const table = {
            intense: { ratePerSecond: 0, concurrency: 64, jitterMs: 0, threads: 64 },
            balanced: { ratePerSecond: 10, concurrency: 8, jitterMs: 0, threads: 16 },
            stealth: { ratePerSecond: 2, concurrency: 4, jitterMs: 500, threads: 4 },
          }
          const p = table[name] || table.intense
          rt.cfg.http.ratePerSecond = p.ratePerSecond
          rt.cfg.http.concurrency = p.concurrency
          rt.cfg.http.jitterMs = p.jitterMs
          rt.cfg.scan.threads = p.threads
          out.push(`preset=${name} rate=${p.ratePerSecond || '∞'} concurrency=${p.concurrency} threads=${p.threads}`)
          break
        }
        default:
          return `ERROR: 未知 target ${target}`
      }
      if (typeof args.threads === 'number' && args.threads > 0) {
        rt.cfg.scan.threads = args.threads
        out.push(`threads=${args.threads}`)
      }
      if (typeof args.rate === 'number' && args.rate >= 0) {
        rt.cfg.http.ratePerSecond = args.rate
        out.push(`rate=${args.rate || '∞'}`)
      }
      await rt.ledger.log('toggle', { target, enabled, preset: args.preset || '' })
      return out.join('\n')
    }),
  })

  registerTool({
    name: 'peel_scan',
    description: '模板扫描 + 目录/备份/参数/方法发现。默认受 scope 白名单与 10 req/s 限制；提高强度需显式切换 preset。',
    parameters: {
      type: 'object',
      additionalProperties: false,
      properties: {
        url: { type: 'string', description: '起始 URL 或 host' },
        mode: { type: 'string', enum: ['templates', 'fuzz', 'full'], description: '默认 full' },
        tags: { type: 'array', items: { type: 'string' }, description: '只跑这些 tag 的模板' },
        ids: { type: 'array', items: { type: 'string' }, description: '只跑指定模板 id' },
        words: { type: 'array', items: { type: 'string' }, description: '覆盖目录字典' },
        depth: { type: 'number', description: '目录递归深度，默认取配置' },
        threads: { type: 'number' },
        params: { type: 'boolean', description: '是否做参数发现，默认 true' },
        templatesDir: { type: 'string', description: '外部模板目录（*.json）' },
      },
      required: ['url'],
    },
    output: textOutput,
    execute: guardTool('peel_scan', async (rt, args) => {
      const blocked = scopeHint(rt)
      if (blocked) return blocked
      const raw = String(args.url || '')
      if (!raw) return 'ERROR: 需要 url'
      const url = /^https?:\/\//i.test(raw) ? raw : `https://${raw}`
      rt.guard.assert(url)
      const base = new URL(url).origin
      const started = Date.now()
      const threads = args.threads || rt.cfg.scan.threads
      const mode = args.mode || 'full'
      const findings = []
      const report = []

      // 先认 WAF：后面的模板/爆破结果要按它来解释
      let waf = null
      try {
        waf = await detectWaf({ http: rt.http, url })
        if (waf?.waf) report.push(`waf: ${waf.verdict}  blocked=${waf.blocked}/${waf.total}  bypass=${(waf.waf.bypass || []).join(',')}`)
        else report.push('waf: 未识别（可能没有，也可能只是不拦这些载荷）')
      } catch (error) {
        report.push(`waf: detect failed (${error.message})`)
      }

      if (mode !== 'fuzz' && rt.cfg.scan.templates) {
        let list = TEMPLATES
        if (args.templatesDir) {
          const loaded = loadTemplates(path.resolve(rt.cfg.cwd, String(args.templatesDir)))
          list = list.concat(loaded.templates)
          if (loaded.errors.length) report.push(`templates-dir: ${loaded.errors.length} skipped`)
        }
        if (args.ids?.length) list = list.filter((t) => args.ids.includes(t.id))
        if (args.tags?.length) list = list.filter((t) => (t.tags || []).some((tag) => args.tags.includes(tag)))
        const res = await runTemplates({ http: rt.http, base, templates: list, threads, timeoutMs: rt.cfg.scan.templateTimeoutMs, ledger: rt.ledger })
        findings.push(...res.findings)
        report.push(`templates: tested=${res.tested} hit=${res.findings.length} errors=${res.errors.length}`)
        for (const f of res.findings) report.push(`  [${f.severity}] ${f.title} → ${f.target}`)
        if (res.errors.length) report.push(`  errors: ${res.errors.slice(0, 5).map((e) => `${e.id}:${e.code || e.error}`).join(' | ')}`)
      }

      if (mode !== 'templates' && rt.cfg.scan.fuzz) {
        const dirs = await fuzzPaths({
          http: rt.http,
          base,
          words: args.words?.length ? args.words : undefined,
          depth: args.depth ?? rt.cfg.scan.pathDepth,
          threads,
        })
        report.push(`dirs: tested=${dirs.tested} hits=${dirs.hits.length} baseline=${dirs.baseline.status}/${dirs.baseline.length}`)
        for (const h of dirs.hits.slice(0, 40)) report.push(`  ${String(h.status || 'ERR').padEnd(4)} ${String(h.length ?? '-').padEnd(7)} ${h.path}${h.title ? ` «${truncate(h.title, 40)}»` : ''}`)

        const interestingPaths = dirs.hits.filter((h) => h.status === 200).map((h) => h.path).slice(0, 30)
        if (interestingPaths.length) {
          const backups = await fuzzBackups({ http: rt.http, base, paths: interestingPaths, threads })
          report.push(`backups: tested=${backups.tested} hit=${backups.hits.length}`)
          for (const h of backups.hits.slice(0, 20)) report.push(`  ${h.status} ${h.path} ${h.length}B`)
        }

        if (args.params !== false) {
          const pr = await fuzzParams({ http: rt.http, url, threads: Math.min(threads, 16) })
          report.push(`params: tested=${pr.tested} interesting=${pr.params.length}`)
          for (const p of pr.params.slice(0, 20)) report.push(`  ${p.param} → ${p.status} ${p.length}B (${p.delta >= 0 ? '+' : ''}${p.delta})`)
        }

        const methods = await fuzzMethods({ http: rt.http, url })
        const odd = methods.methods.filter((m) => m.status && m.status < 400 && m.method !== 'OPTIONS')
        if (odd.length) report.push(`methods: ${odd.map((m) => `${m.method}:${m.status}`).join(', ')}`)
      }

      await rt.addFindings(findings)
      await rt.ledger.log('scan', { base, mode, findings: findings.length, elapsedMs: Date.now() - started })
      const sum = summarizeFindings(findings)
      return [
        `SCAN ${base} mode=${mode} threads=${threads} elapsed=${formatDuration(Date.now() - started)}`,
        ...report,
        '',
        `findings=${sum.total} bySeverity=${JSON.stringify(sum.bySeverity)} digest=${sum.digest}`,
      ].join('\n')
    }),
  })

  registerTool({
    name: 'peel_exploit',
    description: '回显利用（默认 proofOnly，只证明存在、不取业务数据）：lfi 读文件特征、cmdi 无害命令回显、sqli UNION 标记验证、ssti 算术求值、upload 绕过回读、xxe 带外回连。取数需显式 --full。',
    parameters: {
      type: 'object',
      additionalProperties: false,
      properties: {
        type: { type: 'string', enum: Object.keys(EXPLOITS), description: '利用类型' },
        url: { type: 'string' },
        param: { type: 'string', description: 'lfi/cmdi/sqli/ssti 的参数名' },
        file: { type: 'string', description: 'lfi 要读的文件，默认 /etc/passwd' },
        cmd: { type: 'string', description: 'cmdi 要执行的命令，默认 id' },
        field: { type: 'string', description: 'upload 的表单字段名，默认 file' },
        verifyBase: { type: 'string', description: 'upload 回读的基地址' },
        full: { type: 'boolean', description: '取回数据（默认 false：只证明存在）' },
      },
      required: ['type', 'url'],
    },
    output: textOutput,
    execute: guardTool('peel_exploit', async (rt, args) => {
      const blocked = scopeHint(rt)
      if (blocked) return blocked
      if (!rt.cfg.scan.exploit) return 'exploit 已关闭：peel_toggle target=exploit enabled=true'
      const type = String(args.type || '')
      rt.guard.assert(String(args.url || ''))
      if (type === 'xxe') await rt.ensureOast().catch(() => null)
      const res = await runExploit(type, rt.probeCtx, {
        url: String(args.url || ''),
        param: args.param ? String(args.param) : undefined,
        file: args.file ? String(args.file) : undefined,
        cmd: args.cmd ? String(args.cmd) : undefined,
        field: args.field ? String(args.field) : undefined,
        verifyBase: args.verifyBase ? String(args.verifyBase) : new URL(String(args.url)).origin,
        full: args.full === true,
      })
      await rt.addFindings(res.findings || [])
      const lines = [
        `EXPLOIT ${type} ${res.ok ? 'HIT' : 'miss'} elapsed=${formatDuration(res.elapsedMs || 0)}`,
        `attempts=${truncate(JSON.stringify(res.attempts || res.data || {}), 800)}`,
      ]
      for (const f of res.findings || []) {
        lines.push(`[${f.severity}/${f.confidence}] ${f.title}`)
        lines.push(`  payload=${truncate(f.payload, 160)}`)
        lines.push(`  evidence=${truncate(JSON.stringify(f.evidence), 800)}`)
      }
      if (!res.ok) lines.push('未取到回显；看 attempts 判断是过滤、编码还是无此漏洞。')
      return lines.join('\n')
    }),
  })

  registerTool({
    name: 'peel_rev',
    description: '内置逆向：识别 PE/ELF/Mach-O/ZIP/APK/ASAR/DEX，解析节区/导入导出/依赖/熵/打包器，抽字符串与敏感指标；可解包并可选调用本机 objdump/readelf/strings/jadx。',
    parameters: {
      type: 'object',
      additionalProperties: false,
      properties: {
        path: { type: 'string', description: '本地文件路径' },
        strings: { type: 'number', description: '抽取字符串条数，默认 200' },
        extract: { type: 'boolean', description: '是否解包 zip/apk/asar 到 .peel/rev/' },
        external: { type: 'boolean', description: '是否调用本机外部工具，默认 true' },
        json: { type: 'boolean', description: '输出完整 JSON（默认摘要）' },
      },
      required: ['path'],
    },
    output: textOutput,
    execute: guardTool('peel_rev', async (rt, args) => {
      if (!rt.cfg.rev.enabled) return 'rev 已关闭：peel_toggle target=recon 只影响侦察；rev 在配置 rev.enabled 打开'
      const file = path.resolve(rt.cfg.cwd || process.cwd(), String(args.path || ''))
      const analysis = await revAnalyze(file, {
        strings: args.strings || rt.cfg.rev.strings,
        externalTools: args.external === false ? false : rt.cfg.rev.externalTools,
        maxBytes: rt.cfg.rev.maxBytes,
      })
      let extracted = []
      if (args.extract) {
        const outDir = path.join(rt.paths.dataDir, rt.cfg.rev.outDir, path.basename(file))
        const buf = await fsp.readFile(file)
        const res = await extractArchive(buf, analysis.format.kind, outDir)
        extracted = res.written || []
        if (res.error) extracted.push(`ERROR: ${res.error}`)
      }
      await rt.ledger.log('rev', { file, kind: analysis.format.kind, size: analysis.size })
      if (args.json) return truncate(JSON.stringify({ ...analysis, extracted }, null, 2), 12000)
      return [revSummary(analysis), extracted.length ? `extracted  : ${extracted.length} files → ${path.dirname(extracted[0])}` : '']
        .filter(Boolean)
        .join('\n')
    }),
  })

  registerTool({
    name: 'peel_cluster',
    description: '资产簇：compare 把一批 URL 按页面指纹聚类（同模板/同 JS/同 favicon 归簇）；watch 对 crt.sh 做增量，看这次比上次多了哪些子域（跟换域名）。',
    parameters: {
      type: 'object',
      additionalProperties: false,
      properties: {
        action: { type: 'string', enum: ['compare', 'watch'], description: '默认 compare' },
        urls: { type: 'array', items: { type: 'string' }, description: 'compare：URL 列表' },
        file: { type: 'string', description: 'compare：从文件读 URL（每行一个）' },
        domain: { type: 'string', description: 'watch：根域' },
        threshold: { type: 'number', description: 'compare：相似度阈值，默认 0.6' },
        stateFile: { type: 'string', description: 'watch：状态文件路径（默认 .peel/cache/crt-<domain>.json）' },
      },
    },
    output: textOutput,
    execute: guardTool('peel_cluster', async (rt, args) => {
      const blocked = scopeHint(rt)
      if (blocked) return blocked
      const action = args.action || 'compare'
      if (action === 'watch') {
        if (!args.domain) return 'ERROR: action=watch 需要 domain'
        const res = await watchDomains({
          domain: String(args.domain),
          http: rt.http,
          stateFile: args.stateFile ? path.resolve(rt.cfg.cwd, String(args.stateFile)) : path.join(rt.paths.cacheDir, `crt-${String(args.domain).replace(/[^\w.-]/g, '_')}.json`),
        })
        await rt.ledger.log('cluster.watch', { domain: res.domain, added: res.added.length, total: res.total })
        return [
          `watch ${res.domain} total=${res.total} added=${res.added.length} removed=${res.removed.length}${res.firstRun ? ' (first run)' : ''}`,
          `state=${res.stateFile}  previous=${res.previousUpdatedAt || '-'}`,
          res.added.length ? `新增:\n${res.added.slice(0, 100).map((h) => `- ${h}`).join('\n')}` : '无新增',
        ].join('\n')
      }

      let urls = args.urls || []
      if (args.file) {
        const text = await fsp.readFile(path.resolve(rt.cfg.cwd, String(args.file)), 'utf8')
        urls = urls.concat(text.split('\n').map((l) => l.trim()).filter(Boolean))
      }
      if (!urls.length) return 'ERROR: 需要 urls 或 file'
      for (const u of urls) rt.guard.assert(u)
      const res = await clusterSites({ http: rt.http, urls, threshold: args.threshold || 0.6, threads: rt.cfg.scan.threads })
      await rt.ledger.log('cluster.compare', { sites: res.sites.length, clusters: res.clusters.length })
      const lines = [summarizeClusters(res)]
      if (res.pairs?.length) lines.push('', 'top pairs:', ...res.pairs.slice(0, 8).map((p) => `  ${p.score}  ${p.a} ↔ ${p.b}`))
      if (res.errors?.length) lines.push('', `errors: ${res.errors.map((e) => `${e.url}(${e.error})`).join(' | ')}`)
      return lines.join('\n')
    }),
  })

  registerTool({
    name: 'peel_crawl',
    description: '被动爬虫：从种子页跟同源链接/robots/sitemap，抽表单、接口与参数。不发字典、不猜路径，适合先盘真实入口。',
    parameters: {
      type: 'object',
      additionalProperties: false,
      properties: {
        url: { type: 'string' },
        max: { type: 'number', description: '最多抓多少页，默认 100' },
        depth: { type: 'number', description: '链接深度，默认 2' },
        crossOrigin: { type: 'boolean', description: '是否跟跨域链接，默认 false' },
      },
      required: ['url'],
    },
    output: textOutput,
    execute: guardTool('peel_crawl', async (rt, args) => {
      const blocked = scopeHint(rt)
      if (blocked) return blocked
      if (!args.url) return 'ERROR: 需要 url'
      rt.guard.assert(String(args.url))
      const res = await crawlSite({
        http: rt.http,
        seed: String(args.url),
        maxPages: args.max || 100,
        depth: args.depth ?? 2,
        sameOriginOnly: args.crossOrigin !== true,
      })
      await rt.ledger.log('crawl', { seed: res.seed, pages: res.total, forms: res.forms.length })
      return summarizeCrawl(res)
    }),
  })

  registerTool({
    name: 'peel_import',
    description: 'HAR 导入：把 Burp/DevTools/mitmproxy 导出的流量读成 URL/host/参数/接口清单（只读文件，不发请求）。',
    parameters: {
      type: 'object',
      additionalProperties: false,
      properties: { har: { type: 'string', description: 'HAR 文件路径' } },
      required: ['har'],
    },
    output: textOutput,
    execute: guardTool('peel_import', async (rt, args) => {
      if (!args.har) return 'ERROR: 需要 har'
      const file = path.resolve(rt.cfg.cwd, String(args.har))
      const har = JSON.parse(await fsp.readFile(file, 'utf8'))
      const res = parseHar(har)
      await fsp.mkdir(rt.paths.cacheDir, { recursive: true })
      const saved = path.join(rt.paths.cacheDir, `har-${Date.now().toString(36)}.json`)
      await fsp.writeFile(saved, JSON.stringify(res, null, 2))
      await rt.ledger.log('import.har', { file, entries: res.total })
      return [summarizeHar(res), `saved: ${saved}`].join('\n')
    }),
  })

  registerTool({
    name: 'peel_audit',
    description: '配置基线评审：检查 scopeMode、授权字段、限速、safeOnly/proofOnly、TLS 校验、明文代理口令与 Cookie 是否落盘。上线前跑。',
    parameters: { type: 'object', additionalProperties: false, properties: {} },
    output: textOutput,
    execute: guardTool('peel_audit', async (rt) => {
      const readSafe = async (file) => {
        try {
          return await fsp.readFile(file, 'utf8')
        } catch {
          return ''
        }
      }
      const configFile = rt.cfg.configFile || path.join(rt.cfg.cwd, 'peel.config.json')
      const result = auditConfig({
        cfg: rt.cfg,
        configText: await readSafe(configFile),
        scopeText: await readSafe(rt.paths.scopeFile),
        scopeFile: rt.paths.scopeFile,
      })
      await rt.ledger.log('audit.config', { ok: result.ok, score: result.score })
      return summarizeAudit(result)
    }),
  })

  registerTool({
    name: 'peel_cve',
    description: '产品指纹 → CVE 关联（只读）：识别 jQuery/Bootstrap/Jenkins/Confluence/WordPress/PHP/Shiro/Struts2/WebLogic/GitLab 的版本并匹配已知 CVE，给出待复核线索。',
    parameters: {
      type: 'object',
      additionalProperties: false,
      properties: { url: { type: 'string' } },
      required: ['url'],
    },
    output: textOutput,
    execute: guardTool('peel_cve', async (rt, args) => {
      const blocked = scopeHint(rt)
      if (blocked) return blocked
      if (!args.url) return 'ERROR: 需要 url'
      const url = /^https?:\/\//i.test(String(args.url)) ? String(args.url) : 'https://' + String(args.url)
      rt.guard.assert(url)
      const findings = await detectVulns({ http: rt.http, url })
      await rt.addFindings(findings)
      await rt.ledger.log('cve.detect', { url, findings: findings.length })
      return summarizeVulns(findings)
    }),
  })

  registerTool({
    name: 'peel_triage',
    description: '发现分级：list 看状态；set 把某条 finding 标成 confirmed/false-positive/fixed/accepted（报告按状态分区）。',
    parameters: {
      type: 'object',
      additionalProperties: false,
      properties: {
        action: { type: 'string', enum: ['list', 'set', 'stats'], description: '默认 list' },
        id: { type: 'string', description: 'action=set 的 finding id' },
        state: { type: 'string', enum: STATES },
        note: { type: 'string' },
      },
    },
    output: textOutput,
    execute: guardTool('peel_triage', async (rt, args) => {
      const store = await new TriageStore(triageFile(rt.paths)).load()
      const findings = await readFindings(rt.paths.findingsFile)
      const action = args.action || 'list'
      if (action === 'set') {
        if (!args.id || !args.state) return `ERROR: 需要 id 与 state（${STATES.join('/')}）`
        if (!findings.some((f) => f.id === args.id)) return `ERROR: 未找到 ${args.id}`
        store.set(String(args.id), String(args.state), args.note ? String(args.note) : '')
        await store.save()
        await rt.ledger.log('triage.set', { id: args.id, state: args.state })
        return `${args.id} → ${args.state}`
      }
      if (action === 'stats') return Object.entries(store.summary(findings)).map(([k, v]) => `${k}=${v}`).join('  ')
      const rows = store.apply(findings)
      return [
        `findings=${rows.length}  ${Object.entries(store.summary(findings)).map(([k, v]) => `${k}=${v}`).join('  ')}`,
        ...rows.slice(0, 100).map((f) => `${(f.triage.state || 'open').padEnd(15)} ${f.severity.padEnd(8)} ${f.id}  ${String(f.title).slice(0, 50)}  ${f.target}`),
      ].join('\n')
    }),
  })

  registerTool({
    name: 'peel_export',
    description: '生成交付包：报告(md/json/sarif) + findings + 账本 + triage + evidence + manifest（逐文件 sha256）。',
    parameters: {
      type: 'object',
      additionalProperties: false,
      properties: {
        out: { type: 'string', description: '输出目录，默认 .peel/exports/bundle-<ts>' },
        formats: { type: 'array', items: { type: 'string' } },
      },
    },
    output: textOutput,
    execute: guardTool('peel_export', async (rt, args) => {
      const triage = await new TriageStore(triageFile(rt.paths)).load()
      const findings = triage.apply(dedupeFindings(await readFindings(rt.paths.findingsFile)))
      const audit = await rt.ledger.verify()
      const payload = {
        tool: { name: 'dsh-peel', version: '3.1.0' },
        meta: {
          title: rt.cfg.report.title,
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
      const outDir = args.out ? path.resolve(rt.cfg.cwd, String(args.out)) : path.join(rt.paths.dataDir, 'exports', `bundle-${Date.now().toString(36)}`)
      const res = await exportBundle({
        outDir,
        payload,
        findings,
        triage: triage.state,
        paths: rt.paths,
        formats: args.formats?.length ? args.formats : ['md', 'json', 'sarif'],
        ledger: audit,
        evidenceDir: path.join(rt.paths.dataDir, 'evidence'),
      })
      await rt.ledger.log('export.bundle', { outDir, files: res.files.length })
      return `bundle: ${res.outDir}\nfiles=${res.files.length}\nmanifest=${res.manifestFile}`
    }),
  })

  registerTool({
    name: 'peel_report',
    description: '生成本轮报告（md/json/sarif/html）：合并 findings.jsonl 与内存结果，附授权范围与审计统计。',
    parameters: {
      type: 'object',
      additionalProperties: false,
      properties: {
        formats: { type: 'array', items: { type: 'string' }, description: '默认配置里的 report.formats' },
        title: { type: 'string' },
        preview: { type: 'boolean', description: '只返回 markdown 预览，不落盘' },
      },
    },
    output: textOutput,
    execute: guardTool('peel_report', async (rt, args) => {
      const findings = await readFindings(rt.paths.findingsFile)
      const triage = await new TriageStore(triageFile(rt.paths)).load()
      const merged = triage.apply(dedupeFindings(findings))
      const audit = await rt.ledger.verify()
      const payload = {
        meta: {
          title: args.title || rt.cfg.report.title,
          client: rt.cfg.report.client,
          auditor: rt.cfg.report.auditor,
          generatedAt: nowIso(),
          scopeName: rt.guard.scope.name,
          mode: rt.guard.mode,
        },
        findings: merged,
        scope: rt.guard.snapshot(),
        audit: { records: audit.records, lastHash: audit.lastHash, verify: audit.ok ? 'ok' : `fail(${audit.errors.length})` },
        stats: rt.http.summary(),
      }
      const md = buildMarkdown(payload)
      if (args.preview) return truncate(md, 6000)
      const formats = args.formats?.length ? args.formats : rt.cfg.report.formats
      const files = await writeReports({ dir: rt.paths.reportDir, formats, payload })
      await rt.ledger.log('report.write', { files, findings: merged.length })
      return [`report written (${merged.length} findings)`, ...files.map((f) => `- ${f}`), '', truncate(md, 1500)].join('\n')
    }),
  })

  registerTool({
    name: 'peel_ledger',
    description: '审计账本：verify 校验哈希链完整性；tail 看最近记录；stats 看规模。',
    parameters: {
      type: 'object',
      additionalProperties: false,
      properties: {
        action: { type: 'string', enum: ['verify', 'tail', 'stats'], description: '默认 verify' },
        n: { type: 'number', description: 'tail 条数，默认 20' },
      },
    },
    output: textOutput,
    execute: guardTool('peel_ledger', async (rt, args) => {
      const action = args.action || 'verify'
      if (action === 'tail') {
        const rows = await rt.ledger.tail(args.n || 20)
        return rows.map((r) => `${String(r.seq ?? '?').padStart(4)} ${r.ts || ''} ${r.action || ''} ${truncate(JSON.stringify(r), 300)}`).join('\n') || '(empty)'
      }
      if (action === 'stats') return fmt(rt.ledger.stats())
      const res = await rt.ledger.verify()
      return `${res.ok ? 'OK' : 'TAMPERED'}  file=${res.file} records=${res.records} lastHash=${truncate(res.lastHash || '', 24)}${res.errors?.length ? `\nerrors:\n- ${res.errors.slice(0, 10).join('\n- ')}` : ''}`
    }),
  })

  registerTool({
    name: 'peel_clean',
    description: '清理本地产物：覆写并删除 .peel 下的缓存/账本/发现（shred），或摘除 prompt-inject 里的 peel 块（inject）。',
    parameters: {
      type: 'object',
      additionalProperties: false,
      properties: {
        shred: { type: 'boolean', description: '是否删除 .peel 数据（默认 true）' },
        inject: { type: 'boolean', description: '是否还原 prompt-inject 块（默认 false）' },
        keepReports: { type: 'boolean', description: '保留 reports 目录（默认 true）' },
      },
    },
    output: textOutput,
    execute: guardTool('peel_clean', async (rt, args) => {
      const actions = []
      const keepReports = args.keepReports !== false
      if (args.shred !== false) {
        const entries = await fsp.readdir(rt.paths.dataDir).catch(() => [])
        const targets = entries
          .filter((e) => !(keepReports && e === path.basename(rt.paths.reportDir)))
          .map((e) => path.join(rt.paths.dataDir, e))
        const res = await shredFiles(targets)
        actions.push(`shredded=${res.removed.length} failed=${res.failed.length}`)
        await rt.ledger.log('clean.shred', { removed: res.removed.length })
      }
      if (args.inject) {
        const res = await restoreInject()
        actions.push(`inject=${res.changed ? res.mode : res.reason}`)
      }
      state.runtime = null
      return actions.join('\n') || 'nothing to do'
    }),
  })

  registerTool({
    name: 'peel_doctor',
    description: '环境自检：Node 版本、配置文件与 scope、数据目录可写、Python/scrapling、REA 命令、OAST 端口、DNS 解析。',
    parameters: { type: 'object', additionalProperties: false, properties: {} },
    output: textOutput,
    execute: guardTool('peel_doctor', async (rt) => {
      const checks = []
      const nodeMajor = Number(process.versions.node.split('.')[0])
      checks.push({ name: 'node', ok: nodeMajor >= 18, detail: process.version })
      checks.push({ name: 'config', ok: true, detail: rt.cfg.configFile || '(defaults)' })
      checks.push({ name: 'scope', ok: rt.guard.scope.targets.length > 0 || rt.guard.mode === 'open', detail: `${rt.guard.scope.targets.length} target(s), mode=${rt.guard.mode}` })
      let writable = true
      try {
        await fsp.mkdir(rt.paths.dataDir, { recursive: true })
        const probeFile = path.join(rt.paths.dataDir, `.probe-${Date.now()}`)
        await fsp.writeFile(probeFile, 'x')
        await fsp.rm(probeFile, { force: true })
      } catch {
        writable = false
      }
      checks.push({ name: 'dataDir', ok: writable, detail: rt.paths.dataDir })
      const sc = await rt.scrapling.probe()
      checks.push({ name: 'scrapling', ok: sc.ok && sc.scrapling !== false, detail: sc.ok ? `engine=${sc.engine} engines=${JSON.stringify(sc.engines || {})}${sc.hint ? ` hint=${sc.hint}` : ''}` : sc.error })
      let reaOk = false
      let reaDetail = ''
      try {
        const res = await callReaOnce(rt.cfg, '__list__', {})
        reaOk = Boolean(res.ok)
        reaDetail = res.ok ? `tools=${res.tools.length}` : res.error
      } catch (error) {
        reaDetail = error.message
      }
      checks.push({ name: 'rea', ok: reaOk, detail: reaDetail })
      const oast = await rt.ensureOast()
      checks.push({ name: 'oast', ok: Boolean(oast), detail: oast ? `${oast.host}:${oast.port}` : 'unavailable' })
      if (oast) {
        // 自检起的是临时监听，查完就关，不在宿主里留端口
        await oast.close().catch(() => {})
        rt.oast = null
      }
      const dns = await resolveHost('example.com')
      checks.push({ name: 'dns', ok: dns.a.length > 0, detail: dns.a.join(',') || dns.error || 'no A record' })
      const ledger = await rt.ledger.verify()
      checks.push({ name: 'ledger', ok: ledger.ok, detail: `records=${ledger.records}` })
      try {
        const readSafe = async (file) => {
          try {
            return await fsp.readFile(file, 'utf8')
          } catch {
            return ''
          }
        }
        const cfgFile = rt.cfg.configFile || path.join(rt.cfg.cwd, 'peel.config.json')
        const baseline = auditConfig({
          cfg: rt.cfg,
          configText: await readSafe(cfgFile),
          scopeText: await readSafe(rt.paths.scopeFile),
          scopeFile: rt.paths.scopeFile,
        })
        checks.push({
          name: 'config-audit',
          ok: baseline.ok,
          detail: `score=${baseline.score} failed=${baseline.failed.map((c) => c.id).join(',') || '-'}`,
        })
      } catch (error) {
        checks.push({ name: 'config-audit', ok: false, detail: error.message })
      }
      return ['PEEL DOCTOR', ...checks.map((c) => `${c.ok ? 'ok  ' : 'FAIL'} ${c.name.padEnd(11)} ${truncate(String(c.detail), 160)}`)].join('\n')
    }),
  })

  // 卸载时关掉监听端口与子进程
  try {
    ctx.effect(() => () => {
      const rt = state.runtime
      state.runtime = null
      if (rt) rt.dispose().catch(() => {})
    })
  } catch (error) {
    fail('lifecycle', error)
  }

  log('applied', { cwd, injectBrief: cfg.injectBrief })
}

export { buildBlock, injectStatus, appendFindings }