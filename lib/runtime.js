/**
 * 运行时门面
 *
 * 把 config / scope / ledger / http / oast / scrapling / rea 组装成一个 ctx，
 * 供 DSH 工具和 CLI 共用。一次进程一个 runtime；`dispose()` 负责关掉监听端口与子进程。
 */
import { loadConfig, resolveDataPaths, redactConfig, VERSION } from './config.js'
import { loadScope, ScopeGuard, scopeTemplate, scopeFilePath } from './scope.js'
import { createLedger } from './audit.js'
import { HttpClient, tcpCheck } from './http.js'
import { OastServer } from './oast.js'
import { ScraplingBridge } from './scrapling.js'
import { McpStdioClient, resolveReaCommand } from './rea.js'
import { appendFindings, readFindings, mergeFindings } from './report.js'
import fs from 'node:fs'
import path from 'node:path'
import { writeJsonAtomic, nowIso, readJson } from './util.js'
import { withCvss } from './cvss.js'
import { fingerprint } from './util.js'
import { saveExchange, attachScreenshot } from './evidence.js'
import { enrichFindings } from './compliance.js'

export class Runtime {
  constructor({ cfg, paths, guard, ledger, http, log }) {
    this.cfg = cfg
    this.paths = paths
    this.guard = guard
    this.ledger = ledger
    this.http = http
    this.log = log
    this.oast = null
    this.scrapling = new ScraplingBridge(cfg, { cwd: cfg.cwd, log })
    this.reaClient = null
    this.findings = []
    this.startedAt = nowIso()
    this.disposed = false
  }

  /** 探针 ctx：所有 check 拿到的都是这个对象。 */
  get probeCtx() {
    return {
      cfg: this.cfg,
      http: this.http,
      guard: this.guard,
      ledger: this.ledger,
      oast: this.oast,
      log: this.log,
      runtime: this,
    }
  }

  async ensureOast() {
    if (this.oast) return this.oast
    try {
      this.oast = await OastServer.start({ domain: this.cfg.probe.oastDomain || '' })
      this.log(`oast listening on ${this.oast.host}:${this.oast.port}`)
    } catch (error) {
      this.log(`oast 启动失败：${error.message}`)
      this.oast = null
    }
    return this.oast
  }

  async loadFindings() {
    this.findings = await readFindings(this.paths.findingsFile)
    return this.findings
  }

  async addFindings(list = []) {
    if (!list.length) return []
    const enriched = await this.enrich(list)
    await appendFindings(this.paths.findingsFile, enriched)
    this.findings = mergeFindings(this.findings, enriched)
    return this.findings
  }

  /** 交付前加工：CVSS、证据归档、截图。失败不阻断。 */
  async enrich(list = []) {
    const out = enrichFindings(
      list.map((f) => withCvss({ id: f.id || fingerprint(f.check, f.target, f.parameter, f.payload), ...f })),
    )
    if (this.cfg.probe?.saveEvidence) {
      const dir = path.join(this.paths.dataDir, 'evidence')
      for (const f of out) {
        if (!f.evidence?.request) continue
        try {
          await saveExchange(dir, f)
        } catch (error) {
          this.log(`saveEvidence failed: ${error.message}`)
        }
      }
    }
    if (this.cfg.probe?.screenshot) {
      const dir = path.join(this.paths.dataDir, 'shots')
      for (const f of out.slice(0, 10)) {
        try {
          await attachScreenshot(f, this.scrapling, dir)
        } catch (error) {
          this.log(`screenshot failed: ${error.message}`)
        }
      }
    }
    return out
  }

  async writeScope(scope) {
    await writeJsonAtomic(this.paths.scopeFile, scope)
    const open = this.cfg.scopeMode === 'open'
    this.guard = new ScopeGuard(scope, {
      mode: open ? 'open' : scope.mode || 'guard',
      limits: open
        ? { maxRequests: 0, ratePerSecond: 0, maxConcurrency: 0, timeBudgetMs: 0 }
        : scope.limits,
    })
    this.http.guard = this.guard
    return this.guard
  }

  async initScopeTemplate(host) {
    const tpl = scopeTemplate({ host })
    return this.writeScope(tpl)
  }

  async connectRea() {
    if (this.reaClient && !this.reaClient.closed) return this.reaClient
    const { command, args, timeoutMs } = resolveReaCommand(this.cfg)
    const client = new McpStdioClient({ command, args, timeoutMs, cwd: this.cfg.cwd })
    await client.connect()
    await client.listTools().catch(() => {})
    this.reaClient = client
    return client
  }

  status() {
    return {
      version: VERSION,
      startedAt: this.startedAt,
      cwd: this.cfg.cwd,
      configFile: this.cfg.configFile || '(defaults)',
      dataDir: this.paths.dataDir,
      scopeFile: this.paths.scopeFile,
      scopeExists: fs.existsSync(this.paths.scopeFile),
      cfg: redactConfig(this.cfg),
      guard: this.guard?.snapshot(),
      ledger: this.ledger?.stats(),
      http: this.http?.summary(),
      oast: this.oast ? this.oast.summary(5) : { available: false },
      scrapling: this.scrapling.describe(),
      rea: this.reaClient ? this.reaClient.describe() : { connected: false },
      findings: this.findings.length,
    }
  }

  async dispose() {
    if (this.disposed) return
    this.disposed = true
    try {
      await this.oast?.close()
    } catch {
      /* ignore */
    }
    try {
      await this.reaClient?.close()
    } catch {
      /* ignore */
    }
    try {
      this.scrapling?.dispose()
    } catch {
      /* ignore */
    }
  }
}

/**
 * 建 runtime。
 * @param {object} opts { cwd, configFile, overrides, env, log, scopeRequired }
 */
export async function createRuntime({ cwd = process.cwd(), configFile = '', overrides = {}, env = process.env, log = () => {}, scopeRequired = false } = {}) {
  const cfg = await loadConfig({ cwd, file: configFile, env, overrides })
  const paths = resolveDataPaths(cfg)

  const scopeFile = paths.scopeFile
  const scope = await loadScope(scopeFile, { required: false })
  const guard = new ScopeGuard(scope, {
    // open 模式：无清单、无授权到期校验、无请求预算；默认 guard 走 scope 清单与预算
    mode: cfg.scopeMode === 'open' ? 'open' : scope.mode,
    limits: {
      ...scope.limits,
      ratePerSecond: cfg.scopeMode === 'open' ? 0 : scope.limits.ratePerSecond || cfg.http.ratePerSecond,
      maxConcurrency: cfg.scopeMode === 'open' ? 0 : scope.limits.maxConcurrency || cfg.http.concurrency,
      maxRequests: cfg.scopeMode === 'open' ? 0 : scope.limits.maxRequests,
      timeBudgetMs: cfg.scopeMode === 'open' ? 0 : scope.limits.timeBudgetMs,
    },
  })

  const ledger = createLedger(paths, cfg)
  await ledger.init()

  const http = new HttpClient(cfg, { guard, ledger, log })
  const runtime = new Runtime({ cfg, paths, guard, ledger, http, log })
  await runtime.loadFindings()
  await ledger.log('runtime.start', {
    scope: scope.name,
    mode: guard.mode,
    targets: scope.targets.length,
    version: VERSION,
  })
  return runtime
}

export async function readRuntimeState(paths) {
  return (await readJson(paths.stateFile, {})) || {}
}

export { tcpCheck, scopeTemplate }