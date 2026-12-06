/**
 * 桌面控制台桥接层（v1）
 *
 * 纯 Node，不依赖 Electron。Electron 主进程（main.mjs）与 Web 降级模式（server.mjs）
 * 共用这一层，所以两种形态的能力完全一致：一样的 action、一样的日志流、一样的数据目录。
 *
 * 设计要点：
 *   1. Runtime 单例。createRuntime 会初始化账本与 HTTP 客户端，重复创建会重复打点。
 *   2. 长任务串行。guardBusy 保证同时只跑一个 assess/probe，避免同一账本并发写。
 *   3. 日志广播。Runtime 的 log 回调 → EventEmitter → IPC / SSE，前端实时看到阶段推进。
 *   4. 只做原语。每个 action 只返回结构化数据，格式化交给前端。
 */
import path from 'node:path'
import { EventEmitter } from 'node:events'

import { createRuntime } from '../lib/runtime.js'
import { runAssessment } from '../lib/workflow.js'
import { runCheck, CHECKS, dedupeFindings } from '../lib/probe.js'
import { readFindings, writeReports, buildMarkdown } from '../lib/report.js'
import { buildHardening } from '../lib/hardening.js'
import { enrichAttack, attackOverview, KILL_CHAIN } from '../lib/attackmap.js'
import { buildIocPackage, iocText, iocCsv } from '../lib/ioc.js'
import { replayLedger, parseLedgerText } from '../lib/replay.js'
import { TriageStore, triageFile, STATES } from '../lib/triage.js'
import { scopeTemplate, normalizeScope } from '../lib/scope.js'
import { VERSION } from '../lib/config.js'
import { readJson, readText } from '../lib/util.js'

/** 检查清单，供前端渲染选择器。 */
export function checkCatalog() {
  return Object.entries(CHECKS).map(([name, def]) => ({
    name,
    desc: def.desc || '',
    needsParam: Boolean(def.needsParam),
    destructive: Boolean(def.destructive),
  }))
}

const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low', 'info']

/**
 * 协议补全：用户只写域名时自动补 https://。
 * 唯一例外是本地地址带非 443 端口（localhost:8080 / 127.0.0.1:3000），按 http 处理，
 * 否则本地靶场和开发服务一律连不上。公网域名不做这种猜测。
 */
export function normalizeUrl(raw) {
  const text = String(raw ?? '').trim()
  if (!text) return ''
  if (/^https?:\/\//i.test(text)) return text
  const m = text.match(/^([^/:?#]+)(?::(\d+))?([/?#].*)?$/)
  if (m) {
    const port = m[2] ? Number(m[2]) : null
    const localHost = /^(localhost|127\.\d+\.\d+\.\d+|0\.0\.0\.0|\[?::1\]?)$/i.test(m[1])
    if (localHost && port && port !== 443) return `http://${text}`
  }
  return `https://${text}`
}

export function createBridge({ cwd, onLog = null, onStage = null } = {}) {
  const bus = new EventEmitter()
  if (typeof onLog === 'function') bus.on('log', onLog)
  if (typeof onStage === 'function') bus.on('stage', onStage)

  let rt = null
  let running = ''

  const push = (line, level = 'info') => {
    bus.emit('log', { at: new Date().toISOString(), level, line: String(line) })
  }
  const log = (msg) => push(msg)

  async function getRuntime() {
    if (rt && !rt.disposed) return rt
    push(`初始化运行时 · cwd=${cwd}`)
    rt = await createRuntime({ cwd, log })
    push(`运行时就绪 v${VERSION} · guard=${rt.guard.mode}`)
    return rt
  }

  function guardBusy(name) {
    if (running) throw new Error(`正在执行「${running}」，请等它结束或先停止`)
    running = name
  }
  const releaseBusy = () => {
    running = ''
  }

  async function loadDecorated() {
    const r = await getRuntime()
    const raw = await readFindings(r.paths.findingsFile)
    const tri = await new TriageStore(triageFile(r.paths)).load()
    const list = enrichAttack(tri.apply(dedupeFindings(raw)))
    list.sort((a, b) => SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity))
    return { r, list, tri }
  }

  const actions = {
    /** 握手：版本、检查清单、状态枚举。前端启动时调一次。 */
    async hello() {
      return {
        version: VERSION,
        cwd,
        checks: checkCatalog(),
        triageStates: STATES,
        severityOrder: SEVERITY_ORDER,
        killChain: KILL_CHAIN,
      }
    },

    async status() {
      const r = await getRuntime()
      const raw = r.status()
      const snap = raw.guard || {}
      return {
        ...raw,
        running,
        // 归一化一份 scope 摘要，前端不必了解 guard.snapshot 的原始结构
        scope: {
          mode: snap.mode || 'unknown',
          name: snap.name || '',
          targets: Array.isArray(snap.targets) ? snap.targets.length : 0,
          hosts: Array.isArray(snap.targets) ? snap.targets.map((t) => t.host) : [],
          authorization: snap.authorization?.state?.valid ?? null,
        },
      }
    },

    // ── 作用域 ────────────────────────────────────────────────────────
    async scopeGet() {
      const r = await getRuntime()
      const scope = await readJson(r.paths.scopeFile, null)
      return { file: r.paths.scopeFile, exists: Boolean(scope), scope }
    },

    async scopeCreate({ host, mode = 'guard', schemes = ['https'], ports = [443], reference = 'AUTH-0001' } = {}) {
      if (!host) throw new Error('缺少 host')
      const r = await getRuntime()
      const tpl = scopeTemplate({ host, reference })
      tpl.mode = mode
      tpl.targets = [
        {
          host,
          include: [`*.${host}`],
          schemes,
          ports,
          paths: ['*'],
          note: '由桌面控制台生成',
        },
      ]
      tpl.exclude = []
      const normalized = normalizeScope(tpl)
      await r.writeScope(normalized)
      push(`已写入 scope：${r.paths.scopeFile}（${host} / ${mode}）`)
      return { file: r.paths.scopeFile, scope: normalized }
    },

    /** 直接落盘用户手改过的 scope JSON。 */
    async scopeSave({ scope } = {}) {
      if (!scope) throw new Error('缺少 scope')
      const r = await getRuntime()
      const normalized = normalizeScope(scope)
      await r.writeScope(normalized)
      push('scope 已更新')
      return { file: r.paths.scopeFile, scope: normalized }
    },

    async scopeCheck({ url } = {}) {
      const target = normalizeUrl(url)
      if (!target) throw new Error('缺少 url')
      const r = await getRuntime()
      try {
        r.guard.assert(target)
        return { allowed: true, url: target }
      } catch (error) {
        return { allowed: false, url: target, reason: error.message, code: error.code || '' }
      }
    },

    // ── 评估 ──────────────────────────────────────────────────────────
    async assess({ url, mode = 'standard' } = {}) {
      const target = normalizeUrl(url)
      if (!target) throw new Error('缺少 url')
      guardBusy('assess')
      try {
        const r = await getRuntime()
        push(`ASSESS ${target} mode=${mode}`)
        bus.emit('stage', { name: 'assess', state: 'start', url: target, mode })
        const result = await runAssessment(r, { url: target, mode, options: { log } })
        push(`评估完成：${result.findings.length} 条发现 · ${result.elapsedMs}ms`)
        bus.emit('stage', { name: 'assess', state: 'done', findings: result.findings.length })
        return {
          url: result.url,
          mode: result.mode,
          elapsedMs: result.elapsedMs,
          stages: result.stages,
          count: result.findings.length,
        }
      } finally {
        releaseBusy()
      }
    },

    /**
     * 批量评估：串行逐个跑，不并发——同一账本并发写会互相打断，
     * 而且真的并发打多个目标对客户站点不友好。
     * 每个目标先过 guard，超范围的标 skipped，一个请求都不发。
     */
    async assessBatch({ urls = [], mode = 'standard' } = {}) {
      const source = Array.isArray(urls) ? urls : String(urls).split(/\r?\n/)
      const list = [...new Set(source.map((s) => normalizeUrl(s)).filter(Boolean))]
      if (!list.length) throw new Error('至少需要一个目标')
      if (list.length > 200) throw new Error(`一次最多 200 个目标，当前 ${list.length} 个`)

      guardBusy('assessBatch')
      try {
        const r = await getRuntime()
        const results = []
        for (let i = 0; i < list.length; i += 1) {
          const url = list[i]
          const seq = i + 1
          const base = { index: seq, total: list.length, url }
          bus.emit('stage', { name: 'batch', state: 'item', ...base })

          // 超范围不请求，只如实记录
          try {
            r.guard.assert(url)
          } catch (error) {
            const row = { ...base, ok: false, skipped: true, reason: error.message, count: 0 }
            results.push(row)
            push(`[${seq}/${list.length}] 跳过 ${url} · ${error.message}`, 'warn')
            bus.emit('stage', { name: 'batch', state: 'item-done', ...row })
            continue
          }

          try {
            const one = await runAssessment(r, { url, mode, options: { log } })
            const row = {
              ...base,
              ok: true,
              count: one.findings.length,
              elapsedMs: one.elapsedMs,
              stages: one.stages.length,
            }
            results.push(row)
            push(`[${seq}/${list.length}] 完成 ${url} · ${one.findings.length} 条 · ${Math.round(one.elapsedMs / 1000)}s`)
            bus.emit('stage', { name: 'batch', state: 'item-done', ...row })
          } catch (error) {
            const row = { ...base, ok: false, error: error.message, count: 0 }
            results.push(row)
            push(`[${seq}/${list.length}] 失败 ${url} · ${error.message}`, 'error')
            bus.emit('stage', { name: 'batch', state: 'item-done', ...row })
          }
        }

        const done = results.filter((x) => x.ok).length
        const skipped = results.filter((x) => x.skipped).length
        const failed = results.length - done - skipped
        push(`批量完成：${list.length} 个目标 · ${done} 完成 / ${skipped} 跳过 / ${failed} 失败`)
        return { total: list.length, done, skipped, failed, results }
      } finally {
        releaseBusy()
      }
    },

    async probe({ url, checks = [], param = '', token = '', concurrency, requests, delay } = {}) {
      const target = normalizeUrl(url)
      if (!target) throw new Error('缺少 url')
      const list = Array.isArray(checks) ? checks : String(checks).split(',').map((s) => s.trim()).filter(Boolean)
      if (!list.length) throw new Error('至少要选一个检查')
      guardBusy('probe')
      try {
        const r = await getRuntime()
        const args = { url: target }
        if (param) args.param = param
        if (token) args.token = token
        if (concurrency) args.concurrency = Number(concurrency)
        if (requests) args.requests = Number(requests)
        if (delay) args.delay = Number(delay)
        push(`PROBE ${list.join(',')} → ${target}`)
        const results = []
        for (const name of list) {
          const started = Date.now()
          const one = await runCheck(name, r.probeCtx, args)
          const count = (one.findings || []).length
          results.push({ check: name, ok: Boolean(one.ok), findings: count, error: one.error || '', elapsedMs: Date.now() - started })
          push(`  ${one.ok ? '✓' : '✗'} ${name.padEnd(16)} ${count} 条${one.error ? ` · ${one.error}` : ''}`)
          if (count) await r.addFindings(one.findings)
        }
        const total = results.reduce((n, x) => n + x.findings, 0)
        push(`探针完成：${total} 条发现`)
        return { results, total }
      } finally {
        releaseBusy()
      }
    },

    // ── 发现与分级 ────────────────────────────────────────────────────
    async findings() {
      const { list, tri } = await loadDecorated()
      const bySeverity = Object.fromEntries(SEVERITY_ORDER.map((s) => [s, list.filter((f) => f.severity === s).length]))
      return { total: list.length, bySeverity, triage: tri.summary(list), findings: list }
    },

    async triageSet({ id, state, note = '' } = {}) {
      if (!id || !state) throw new Error('缺少 id / state')
      const { tri } = await loadDecorated()
      tri.set(id, state, note)
      await tri.save()
      push(`分级更新 ${id} → ${state}`)
      return { id, state }
    },

    // ── 4.2 能力 ──────────────────────────────────────────────────────
    async hardening({ layer } = {}) {
      const { list } = await loadDecorated()
      const result = buildHardening(list)
      if (layer) result.items = result.byLayer[layer] || []
      return result
    },

    async attackmap() {
      const { list } = await loadDecorated()
      return { overview: attackOverview(list), total: list.length }
    },

    async ioc({ format = 'json' } = {}) {
      const { list } = await loadDecorated()
      const pkg = buildIocPackage(list, { generatedAt: new Date().toISOString() })
      const text = format === 'text' ? iocText(pkg) : format === 'csv' ? iocCsv(pkg) : null
      return { package: pkg, format, text }
    },

    async replay({ action = '', target = '', marker = '', har = '' } = {}) {
      guardBusy('replay')
      try {
        const r = await getRuntime()
        let records = []
        if (har) {
          const raw = await readText(har, '')
          const parsed = raw ? JSON.parse(raw) : { log: { entries: [] } }
          records = (parsed.log?.entries || []).map((e) => ({
            action: 'har',
            target: e.request?.url,
            method: e.request?.method,
            headers: Object.fromEntries((e.request?.headers || []).map((h) => [h.name, h.value])),
            body: e.request?.postData?.text || '',
          }))
        } else {
          const ledgerText = await readText(r.paths.auditFile, '')
          records = parseLedgerText(ledgerText)
        }
        const result = await replayLedger(r.http, { records, filter: { action, target }, marker })
        push(`重放 ${result.total} 条`)
        return result
      } finally {
        releaseBusy()
      }
    },

    // ── 报告 ──────────────────────────────────────────────────────────
    async report({ formats = ['md', 'json'], title = '', preview = false } = {}) {
      const { r, list } = await loadDecorated()
      const payload = {
        meta: { title: title || `评估报告 ${new Date().toLocaleString('zh-CN')}` },
        findings: list,
        stats: {},
      }
      if (preview) return { preview: buildMarkdown(payload) }
      const files = await writeReports({ dir: path.join(r.paths.dataDir, 'reports'), formats, payload })
      push(`报告已生成：${files.length} 个文件`)
      return { files, dir: path.join(r.paths.dataDir, 'reports') }
    },

    /** 账本自检：桌面版用它证明证据链没被改过。 */
    async ledgerVerify() {
      const r = await getRuntime()
      const result = await r.ledger.verify()
      return result
    },
  }

  async function invoke(name, params = {}) {
    const fn = actions[name]
    // 未知 action 属于调用方错误，但用业务失败表达而不是抛异常：
    // HTTP 层保持 200，让前端统一走 ok=false 分支。
    if (!fn) return { ok: false, error: `未知操作：${name}`, code: 'UNKNOWN_ACTION' }
    try {
      const data = await fn(params)
      return { ok: true, data }
    } catch (error) {
      push(`错误 [${name}]：${error.message}`, 'error')
      return { ok: false, error: error.message, code: error.code || '' }
    }
  }

  async function dispose() {
    if (rt) await rt.dispose().catch(() => {})
    rt = null
  }

  return {
    invoke,
    bus,
    dispose,
    checkCatalog,
    get running() {
      return running
    },
    get dataDir() {
      return rt?.paths?.dataDir || path.join(cwd, '.peel')
    },
  }
}