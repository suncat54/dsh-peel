'use strict'

/* Peel Console — 渲染进程
 *
 * 这一层只负责呈现与交互，不含任何扫描逻辑；所有能力都通过 transport 走 bridge。
 * 桌面模式用 window.peel（IPC），Web 模式用 fetch + EventSource，两者接口一致。
 *
 * 安全注意：发现标题、目标 URL、证据内容都来自目标站，属于不可信输入。
 * 所有插入 DOM 的动态文本一律过 esc()，不使用未转义的 innerHTML 拼接。 */

// ── 基础工具 ────────────────────────────────────────────────
const $ = (sel, root = document) => root.querySelector(sel)
const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel))

function esc(value) {
  return String(value === null || value === undefined ? '' : value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;')
}

function debounce(fn, ms = 200) {
  let t
  return (...args) => {
    clearTimeout(t)
    t = setTimeout(() => fn(...args), ms)
  }
}

let toastTimer
function toast(message, isError = false) {
  const box = $('#toast')
  box.textContent = String(message)
  box.className = 'toast' + (isError ? ' err' : '')
  box.hidden = false
  clearTimeout(toastTimer)
  toastTimer = setTimeout(() => {
    box.hidden = true
  }, isError ? 4200 : 2200)
}

// ── 传输层 ──────────────────────────────────────────────────
function createTransport() {
  if (window.peel && window.peel.isDesktop) {
    return {
      kind: 'desktop',
      invoke: (action, params) => window.peel.invoke(action, params),
      onLog: (cb) => window.peel.onLog(cb),
      onStage: (cb) => window.peel.onStage(cb),
      info: () => window.peel.info(),
      openPath: (p) => window.peel.openPath(p),
      pickFile: (f) => window.peel.pickFile(f),
      readFile: async (p) => {
        try {
          return await window.peel.readTextFile(p)
        } catch (error) {
          return { ok: false, error: String(error?.message || error) }
        }
      },
    }
  }

  const token = new URLSearchParams(location.search).get('token') || ''
  // token 失效时给出可操作的提示，而不是一堆 401
  const tokenMissing = {
    ok: false,
    error: '控制台缺少访问 token：请使用启动时终端里打印的完整链接（含 ?token=…）打开本页。',
    code: 'NO_TOKEN',
  }
  return {
    kind: 'web',
    token,
    async invoke(action, params) {
      if (!token) return tokenMissing
      const res = await fetch('/api/invoke', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'x-peel-token': token },
        body: JSON.stringify({ action, params: params || {} }),
      })
      const json = await res.json().catch(() => ({ ok: false, error: '响应解析失败' }))
      if (res.status === 401) return tokenMissing
      if (!res.ok && json.ok !== false) return { ok: false, error: json.error || `HTTP ${res.status}` }
      return json
    },
    onLog(cb) {
      if (!token) return () => {}
      const es = new EventSource(`/api/logs?token=${encodeURIComponent(token)}`)
      es.onmessage = (event) => {
        try {
          cb(JSON.parse(event.data))
        } catch {
          /* 忽略坏帧 */
        }
      }
      return () => es.close()
    },
    onStage: () => () => {},
    info: async () => ({ home: '(web 模式)', dataDir: '', version: '', platform: 'web', electron: '', node: '' }),
    openPath: async () => {},
    pickFile: async () => '',
    // Web 模式没有本地文件权限，导入走粘贴
    readFile: async () => ({ ok: false, error: 'Web 模式不支持读取本地文件，直接粘贴到输入框' }),
  }
}

const transport = createTransport()

// ── 全局状态 ────────────────────────────────────────────────
const state = {
  hello: null,
  info: null,
  scope: null,
  findings: [],
  summary: { total: 0, bySeverity: {} },
  filter: { sev: 'all', q: '' },
  picked: new Set(),
  assessMode: 'standard',
  iocFormat: 'json',
  busyCount: 0,
}

// ── 通用调用 ────────────────────────────────────────────────
async function call(action, params = {}, { quiet = false } = {}) {
  state.busyCount += 1
  setLogDot('busy')
  try {
    const res = await transport.invoke(action, params)
    if (!res || res.ok === false) {
      const msg = (res && res.error) || '调用失败'
      if (!quiet) toast(msg, true)
      return null
    }
    return res.data
  } catch (error) {
    if (!quiet) toast(error.message || String(error), true)
    return null
  } finally {
    state.busyCount = Math.max(0, state.busyCount - 1)
    setLogDot(state.busyCount > 0 ? 'busy' : 'live')
  }
}

// ── 日志面板 ────────────────────────────────────────────────
const logBody = $('#logBody')

function appendLog(entry) {
  const line = document.createElement('div')
  const level = entry.level === 'error' ? ' error' : entry.level === 'ok' ? ' ok' : ''
  line.className = `log-line${level}`
  const time = entry.at ? String(entry.at).slice(11, 19) : ''
  line.innerHTML = `<span class="t">${esc(time)}</span>${esc(entry.line)}`
  logBody.appendChild(line)
  while (logBody.childElementCount > 900) logBody.removeChild(logBody.firstChild)
  logBody.scrollTop = logBody.scrollHeight
}

function setLogDot(kind) {
  const dot = $('.log-head .dot')
  dot.className = 'dot' + (kind ? ` ${kind}` : '')
  const label = $('#logStatus')
  label.textContent = kind === 'busy' ? '运行中…' : kind === 'live' ? '就绪' : '待运行'
}

$('#btnClearLog').onclick = () => {
  logBody.replaceChildren()
}
$('#btnToggleLog').onclick = () => {
  const panel = $('#logPanel')
  panel.classList.toggle('collapsed')
  $('#btnToggleLog').textContent = panel.classList.contains('collapsed') ? '展开' : '收起'
}

// ── 视图切换 ────────────────────────────────────────────────
const VIEW_ENTER = {
  overview: renderOverview,
  scope: loadScope,
  findings: loadFindings,
  hardening: loadHardening,
  attackmap: loadAttackmap,
  report: () => {},
  ioc: () => {},
  about: renderAbout,
}

function showView(name) {
  $$('.nav-item').forEach((btn) => btn.classList.toggle('active', btn.dataset.view === name))
  $$('.view').forEach((view) => view.classList.toggle('active', view.dataset.view === name))
  const enter = VIEW_ENTER[name]
  if (enter) enter()
}

$$('.nav-item').forEach((btn) => {
  btn.onclick = () => showView(btn.dataset.view)
})

// ── 作用域状态灯 ────────────────────────────────────────────
function setScopeChip(kind, text) {
  const chip = $('#scopeChip')
  chip.className = `scope-chip ${kind}`
  chip.textContent = text
}

const checkTarget = debounce(async () => {
  const raw = $('#target').value.trim()
  if (!raw) return setScopeChip('unknown', 'scope 未检查')
  const url = normalizeUrl(raw)
  const res = await call('scopeCheck', { url }, { quiet: true })
  if (!res) return
  if (res.allowed) setScopeChip('allowed', '在范围内')
  else setScopeChip('denied', '超出范围')
}, 400)

$('#target').addEventListener('input', checkTarget)
$('#btnCheck').onclick = () => {
  checkTarget()
  toast('已按当前作用域校验')
}

// ── 概览 ────────────────────────────────────────────────────
async function renderOverview() {
  const status = await call('status', {}, { quiet: true })
  if (status) {
    $('#stVersion').textContent = status.version || '—'
    $('#stScope').textContent = status.scope?.mode || '—'
    $('#stRequests').textContent = status.http?.requests ?? '—'
    const env = $('#envList')
    env.innerHTML = [
      ['数据目录', status.dataDir],
      ['作用域文件', status.scopeFile],
      ['配置文件', status.configFile],
      ['请求错误', status.http?.errors ?? 0],
      ['范围拒绝', status.http?.scopeDenied ?? 0],
      ['限速', `${status.http?.requests > 0 ? '生效' : '待命'} · guard=${status.scope?.mode || '-'}`],
    ]
      .map(([k, v]) => `<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`)
      .join('')
  }

  const data = await call('findings', {}, { quiet: true })
  if (!data) return
  state.findings = data.findings || []
  state.summary = { total: data.total || 0, bySeverity: data.bySeverity || {} }
  $('#stFindings').textContent = data.total || 0
  $('#navCount').textContent = data.total ? String(data.total) : ''
  renderSevBars(data.bySeverity || {}, data.total || 0)
}

const SEV_COLOR = {
  critical: '#ff5c5c',
  high: '#f0883e',
  medium: '#d29922',
  low: '#58a6ff',
  info: '#6e7681',
}

function renderSevBars(bySeverity, total) {
  const host = $('#sevBars')
  if (!total) {
    host.innerHTML = '<p class="muted">还没有数据。先跑一次评估。</p>'
    return
  }
  const max = Math.max(1, ...Object.values(bySeverity))
  host.innerHTML = ['critical', 'high', 'medium', 'low', 'info']
    .map((sev) => {
      const n = bySeverity[sev] || 0
      const pct = Math.round((n / max) * 100)
      return `<div class="sev-row">
        <span>${sev}</span>
        <div class="track"><div class="fill" style="width:${pct}%;background:${SEV_COLOR[sev]}"></div></div>
        <b>${n}</b>
      </div>`
    })
    .join('')
}

// ── 作用域 ──────────────────────────────────────────────────
async function loadScope() {
  const data = await call('scopeGet', {}, { quiet: true })
  if (!data) return
  state.scope = data.scope
  $('#scopePath').textContent = data.file || ''
  $('#scopeJson').value = data.scope ? JSON.stringify(data.scope, null, 2) : ''
  if (data.scope?.targets?.[0]?.host) $('#scopeHost').value = data.scope.targets[0].host
  if (data.scope?.mode) $('#scopeMode').value = data.scope.mode
}

$('#btnScopeCreate').onclick = async () => {
  const host = $('#scopeHost').value.trim()
  if (!host) return toast('先填域名', true)
  const schemes = $('#scopeSchemes').value.split(',').map((s) => s.trim()).filter(Boolean)
  const ports = $('#scopePorts').value.split(',').map((s) => Number(s.trim())).filter(Boolean)
  const data = await call('scopeCreate', {
    host,
    mode: $('#scopeMode').value,
    schemes: schemes.length ? schemes : ['https'],
    ports: ports.length ? ports : [443],
    reference: $('#scopeRef').value.trim() || 'AUTH-0001',
  })
  if (!data) return
  state.scope = data.scope
  $('#scopeJson').value = JSON.stringify(data.scope, null, 2)
  $('#scopePath').textContent = data.file
  toast('作用域已写入')
  setScopeChip('unknown', 'scope 未检查')
  checkTarget()
  renderOverview()
}

$('#btnScopeSave').onclick = async () => {
  let parsed
  try {
    parsed = JSON.parse($('#scopeJson').value)
  } catch (error) {
    return toast(`JSON 语法错误：${error.message}`, true)
  }
  const data = await call('scopeSave', { scope: parsed })
  if (!data) return
  state.scope = data.scope
  toast('已保存')
  checkTarget()
}

$('#btnScopeReload').onclick = loadScope

// ── 评估 ────────────────────────────────────────────────────
const MODE_HINT = {
  quick: 'quick：只做指纹与轻量探测，最快，用于快速摸底。',
  standard: 'standard：侦察 → 暴露面模板 → 姿态 → API → 密钥 → 只读探针。',
  deep: 'deep：在 standard 之上加接管、目录与攻击面补强（DOM XSS / 竞态 / 元数据线索），最慢。',
}

$$('#assessMode button').forEach((btn) => {
  btn.onclick = () => {
    $$('#assessMode button').forEach((b) => b.classList.remove('active'))
    btn.classList.add('active')
    state.assessMode = btn.dataset.mode
    $('#modeHint').textContent = MODE_HINT[state.assessMode]
  }
})

function currentTarget() {
  return $('#target').value.trim() || $('#assessUrl').value.trim()
}

$('#btnAssess').onclick = async () => {
  const raw = $('#assessUrl').value.trim() || $('#target').value.trim()
  if (!raw) return toast('先填目标，只写域名也行', true)
  const url = normalizeUrl(raw)
  if (!isHttp(url)) return toast('目标格式不对，应该是域名或 http(s) 地址', true)
  // 把补全后的地址回填，让用户看到实际会打哪里
  if (url !== raw) $('#assessUrl').value = url

  const btn = $('#btnAssess')
  btn.disabled = true
  btn.textContent = '评估中…'
  $('#stageCard').hidden = false
  $('#assessResult').hidden = true
  $('#stageList').innerHTML = '<li><span class="ico run">▸</span><span class="name">running</span><span class="note">阶段推进见下方日志</span></li>'
  $('#logPanel').classList.remove('collapsed')

  const data = await call('assess', { url, mode: state.assessMode })

  btn.disabled = false
  btn.textContent = '开始评估'
  if (!data) {
    $('#stageList').innerHTML = '<li><span class="ico fail">✕</span><span class="name">失败</span><span class="note">详见日志</span></li>'
    return
  }
  renderStages(data.stages || [])
  renderAssessResult(data)
  renderOverview()
}

function renderStages(stages) {
  if (!stages.length) {
    $('#stageList').innerHTML = '<li><span class="ico">·</span><span class="name">无阶段</span></li>'
    return
  }
  $('#stageList').innerHTML = stages
    .map((s) => {
      const ico = s.ok ? '<span class="ico done">✓</span>' : '<span class="ico fail">✕</span>'
      const note = [s.note, s.error].filter(Boolean).join(' · ')
      return `<li>${ico}<span class="name">${esc(s.name)}</span>
        <span class="note">${s.findings || 0} 条 · ${esc(s.elapsedMs || 0)}ms ${esc(note)}</span></li>`
    })
    .join('')
}

function renderAssessResult(data) {
  const box = $('#assessResult')
  box.hidden = false
  box.innerHTML = `
    <h3>结果</h3>
    <dl class="kv">
      <dt>目标</dt><dd>${esc(data.url)}</dd>
      <dt>档位</dt><dd>${esc(data.mode)}</dd>
      <dt>耗时</dt><dd>${esc((data.elapsedMs / 1000).toFixed(1))}s</dd>
      <dt>发现</dt><dd>${esc(data.count)} 条</dd>
    </dl>
    <div class="row-gap">
      <button class="btn sm" id="btnGotoFindings">查看发现</button>
      <button class="btn ghost sm" id="btnGotoHardening">看加固清单</button>
    </div>`
  $('#btnGotoFindings').onclick = () => showView('findings')
  $('#btnGotoHardening').onclick = () => showView('hardening')
}

function isHttp(text) {
  return /^https?:\/\//i.test(String(text).trim())
}

const LOCAL_HOST_RE = /^(localhost|127\.\d+\.\d+\.\d+|0\.0\.0\.0|\[?::1\]?)$/i

/**
 * 协议补全：只写域名时自动补 https://。
 * 本地地址带非 443 端口按 http（localhost:8080、127.0.0.1:3000），公网不做猜测。
 */
function normalizeUrl(raw) {
  const text = String(raw ?? '').trim()
  if (!text) return ''
  if (isHttp(text)) return text
  const m = text.match(/^([^/:?#]+)(?::(\d+))?([/?#].*)?$/)
  if (m) {
    const port = m[2] ? Number(m[2]) : null
    if (LOCAL_HOST_RE.test(m[1]) && port && port !== 443) return `http://${text}`
  }
  return `https://${text}`
}

/** 多行文本 → 目标数组：去注释、去序号、补协议、去重。 */
function parseTargets(raw) {
  const seen = new Set()
  const out = []
  for (const line of String(raw || '').split(/\r?\n/)) {
    const clean = line
      .replace(/#.*$/, '')
      .replace(/^\s*(?:\d+[.)]|[-*])\s+/, '')
      .trim()
    if (!clean) continue
    const url = normalizeUrl(clean)
    if (!isHttp(url) || seen.has(url)) continue
    seen.add(url)
    out.push(url)
  }
  return out
}

// ── 批量评估 ────────────────────────────────────────────────
function renderBatchResult(data) {
  const box = $('#batchResult')
  box.hidden = false
  const rows = (data.results || [])
    .map((r) => {
      const cls = r.skipped ? 'batch-skip' : r.ok ? 'batch-ok' : 'batch-fail'
      const label = r.skipped ? '跳过' : r.ok ? '完成' : '失败'
      const detail = r.skipped
        ? r.reason || '超出作用域'
        : r.ok
          ? `${r.count} 条 · ${(r.elapsedMs / 1000).toFixed(1)}s`
          : r.error || ''
      return `<tr><td class="mono">${esc(r.url)}</td><td><span class="${cls}">${label}</span></td><td>${esc(detail)}</td></tr>`
    })
    .join('')
  box.innerHTML = `
    <div class="table-wrap">
      <table class="grid">
        <thead><tr><th>目标</th><th>状态</th><th>结果</th></tr></thead>
        <tbody>${rows}</tbody>
      </table>
    </div>
    <p class="hint">「跳过」表示目标不在授权清单内，guard 没有对它发出任何请求。</p>`
}

$('#btnBatchFile').onclick = async () => {
  if (transport.kind === 'web') return toast('Web 模式读不了本地文件，直接粘贴到框里', true)
  const file = await transport.pickFile([{ name: '目标列表', extensions: ['txt', 'csv', 'list', 'lst'] }])
  if (!file) return
  const res = await transport.readFile(file)
  if (!res?.ok) return toast(res?.error || '读取失败', true)
  const list = parseTargets(res.text)
  if (!list.length) return toast('文件里没识别到目标', true)
  $('#batchInput').value = list.join('\n')
  $('#batchStat').textContent = `已导入 ${list.length} 个目标`
}

$('#btnBatchRun').onclick = async () => {
  const list = parseTargets($('#batchInput').value)
  if (!list.length) return toast('先填目标，一行一个', true)
  if (list.length > 200) return toast(`一次最多 200 个，当前 ${list.length} 个`, true)

  const btn = $('#btnBatchRun')
  btn.disabled = true
  btn.textContent = `批量中 1/${list.length}`
  $('#batchStat').textContent = `正在跑 ${list.length} 个目标 · 档位 ${state.assessMode}`
  $('#logPanel').classList.remove('collapsed')

  const data = await call('assessBatch', { urls: list, mode: state.assessMode })

  btn.disabled = false
  btn.textContent = '批量评估'
  if (!data) {
    $('#batchStat').textContent = '批量执行失败，详见下方日志'
    return
  }
  $('#batchStat').textContent = `${data.done} 完成 · ${data.skipped} 跳过 · ${data.failed} 失败`
  renderBatchResult(data)
  renderOverview()
}

// ── 探针 ────────────────────────────────────────────────────
const PRESETS = {
  只读基线: ['headers', 'headers2', 'cors', 'clickjacking', 'csrf', 'methods', 'cdn'],
  注入面: ['xss', 'sqli', 'nosqli', 'ssti', 'cmdi', 'xxe', 'lfi', 'traversal', 'crlf'],
  访问控制: ['authbypass', 'bypass-matrix', 'idor', 'jwt'],
  '业务逻辑 v4.2': ['race', 'ratelimit', 'param-pollution', 'http-verb'],
  '客户端 v4.2': ['domxss', 'second-order'],
  '云与暴露 v4.2': ['bucket', 'metadata'],
}

function renderProbeUI() {
  const checks = state.hello?.checks || []

  const presetHost = $('#probePresets')
  presetHost.innerHTML = Object.keys(PRESETS)
    .map((name) => `<button class="preset" data-preset="${esc(name)}">${esc(name)}</button>`)
    .join('')
  $$('.preset', presetHost).forEach((btn) => {
    btn.onclick = () => {
      const list = PRESETS[btn.dataset.preset] || []
      state.picked = new Set(list)
      syncChecks()
    }
  })

  const grid = $('#checkGrid')
  grid.innerHTML = checks
    .map((c) => {
      const flags = []
      if (c.needsParam) flags.push('<span class="dot-y" title="需要参数"></span>')
      if (c.destructive) flags.push('<span class="dot-r" title="破坏性，默认关闭"></span>')
      return `<button class="chip${c.destructive ? ' destructive' : ''}" data-check="${esc(c.name)}" title="${esc(c.desc)}">
        ${esc(c.name)}${flags.join('')}
      </button>`
    })
    .join('')

  $$('.chip', grid).forEach((chip) => {
    chip.onclick = () => {
      const name = chip.dataset.check
      if (state.picked.has(name)) state.picked.delete(name)
      else state.picked.add(name)
      syncChecks()
    }
  })
  syncChecks()
}

function syncChecks() {
  $$('#checkGrid .chip').forEach((chip) => {
    chip.classList.toggle('on', state.picked.has(chip.dataset.check))
  })
  const n = state.picked.size
  $('#probePicked').textContent = n ? `已选 ${n} 项` : '未选择'
}

$('#btnProbe').onclick = async () => {
  const raw = $('#probeUrl').value.trim() || $('#target').value.trim()
  if (!raw) return toast('先填目标，只写域名也行', true)
  const url = normalizeUrl(raw)
  if (!isHttp(url)) return toast('目标格式不对，应该是域名或 http(s) 地址', true)
  if (url !== raw) $('#probeUrl').value = url
  const checks = Array.from(state.picked)
  if (!checks.length) return toast('至少选一个检查', true)

  const btn = $('#btnProbe')
  btn.disabled = true
  btn.textContent = '运行中…'

  const data = await call('probe', {
    url,
    checks,
    param: $('#probeParam').value.trim(),
  })

  btn.disabled = false
  btn.textContent = '运行选中检查'
  if (!data) return

  const box = $('#probeResult')
  box.hidden = false
  box.innerHTML = `
    <h3>结果 <span class="muted">共 ${esc(data.total)} 条发现</span></h3>
    <table class="grid">
      <thead><tr><th>检查</th><th>状态</th><th>发现</th><th>耗时</th></tr></thead>
      <tbody>
        ${data.results
          .map(
            (r) => `<tr><td class="mono">${esc(r.check)}</td>
              <td>${r.ok ? '<span class="conf confirmed">ok</span>' : `<span class="conf">${esc(r.error || 'fail')}</span>`}</td>
              <td>${esc(r.findings)}</td><td class="mono">${esc(r.elapsedMs)}ms</td></tr>`,
          )
          .join('')}
      </tbody>
    </table>`
  renderOverview()
}

// ── 发现 ────────────────────────────────────────────────────
async function loadFindings() {
  const data = await call('findings', {}, { quiet: true })
  if (!data) return
  state.findings = data.findings || []
  $('#navCount').textContent = data.total ? String(data.total) : ''
  renderFindings()
}

function renderFindings() {
  const { sev, q } = state.filter
  const rows = state.findings.filter((f) => {
    if (sev !== 'all' && f.severity !== sev) return false
    if (!q) return true
    const hay = `${f.title} ${f.target} ${f.check} ${f.parameter || ''}`.toLowerCase()
    return hay.includes(q.toLowerCase())
  })

  const tbody = $('#findTable tbody')
  tbody.innerHTML = rows
    .map(
      (f, index) => `<tr data-index="${index}">
        <td><span class="sev ${esc(f.severity)}">${esc(f.severity)}</span></td>
        <td><span class="conf ${esc(f.confidence)}">${esc(f.confidence || '-')}</span></td>
        <td>${esc(f.title)}</td>
        <td class="mono">${esc(f.check)}</td>
        <td class="mono">${esc(f.target)}</td>
        <td><span class="state-chip ${esc(f.triage?.state || 'open')}">${esc(f.triage?.state || 'open')}</span></td>
      </tr>`,
    )
    .join('')

  $('#findEmpty').hidden = rows.length > 0

  $$('#findTable tbody tr').forEach((tr) => {
    tr.onclick = () => openDrawer(rows[Number(tr.dataset.index)])
  })
}

$$('#sevFilter button').forEach((btn) => {
  btn.onclick = () => {
    $$('#sevFilter button').forEach((b) => b.classList.remove('active'))
    btn.classList.add('active')
    state.filter.sev = btn.dataset.sev
    renderFindings()
  }
})

$('#findSearch').addEventListener(
  'input',
  debounce((event) => {
    state.filter.q = event.target.value.trim()
    renderFindings()
  }, 160),
)

$('#btnReloadFindings').onclick = loadFindings

// ── 发现详情抽屉 ────────────────────────────────────────────
let currentFinding = null

function openDrawer(finding) {
  if (!finding) return
  currentFinding = finding
  $('#drawerMask').hidden = false
  $('#drawer').hidden = false

  $('#dSev').className = `sev-tag ${finding.severity}`
  $('#dSev').textContent = finding.severity
  $('#dTitle').textContent = finding.title

  const attack = finding.attack || {}
  const parts = []

  parts.push(`<div class="sec"><h4>基本信息</h4>
    <dl class="kv">
      <dt>检查项</dt><dd>${esc(finding.check)}</dd>
      <dt>置信度</dt><dd>${esc(finding.confidence || '-')}</dd>
      <dt>目标</dt><dd>${esc(finding.target)}</dd>
      ${finding.parameter ? `<dt>参数</dt><dd>${esc(finding.parameter)}</dd>` : ''}
      ${finding.payload ? `<dt>载荷</dt><dd>${esc(finding.payload)}</dd>` : ''}
      ${finding.cvss ? `<dt>CVSS</dt><dd>${esc(finding.cvss.score)} · ${esc(finding.cvss.vector || '')}</dd>` : ''}
    </dl></div>`)

  if (attack.chain && attack.chain.length) {
    parts.push(`<div class="sec"><h4>攻击链</h4>
      <div class="chain-flow">
        ${attack.chain.map((s) => `<span>${esc(s.stage)}</span>`).join('<b class="arrow">→</b>')}
      </div>
      ${attack.technique ? `<p style="margin-top:9px" class="muted">${esc(attack.technique)}</p>` : ''}
    </div>`)
  }

  if (attack.detection && attack.detection.length) {
    parts.push(`<div class="sec"><h4>检测点</h4><ul>${attack.detection.map((d) => `<li>${esc(d)}</li>`).join('')}</ul></div>`)
  }

  if (attack.counter && attack.counter.length) {
    parts.push(`<div class="sec"><h4>反制</h4><ul>${attack.counter.map((d) => `<li>${esc(d)}</li>`).join('')}</ul></div>`)
  }

  if (finding.remediation) {
    parts.push(`<div class="sec"><h4>修复建议</h4><p>${esc(finding.remediation)}</p></div>`)
  }

  if (finding.evidence && Object.keys(finding.evidence).length) {
    let json
    try {
      json = JSON.stringify(finding.evidence, null, 2)
    } catch {
      json = String(finding.evidence)
    }
    parts.push(`<div class="sec"><h4>证据</h4><pre>${esc(json)}</pre></div>`)
  }

  if (finding.refs && finding.refs.length) {
    parts.push(`<div class="sec"><h4>参考</h4><ul>${finding.refs.map((r) => `<li>${esc(r)}</li>`).join('')}</ul></div>`)
  }

  $('#dBody').innerHTML = parts.join('')

  const states = state.hello?.triageStates || ['open', 'confirmed', 'false-positive', 'fixed', 'accepted']
  $('#dFoot').innerHTML = `<span class="muted" style="margin-right:6px">标记</span>` +
    states
      .map(
        (s) =>
          `<button class="btn ghost xs${finding.triage?.state === s ? ' primary' : ''}" data-state="${esc(s)}">${esc(s)}</button>`,
      )
      .join('')

  $$('#dFoot button[data-state]').forEach((btn) => {
    btn.onclick = async () => {
      const next = btn.dataset.state
      const ok = await call('triageSet', { id: finding.id, state: next })
      if (!ok) return
      finding.triage = { state: next }
      toast(`已标记 ${next}`)
      renderFindings()
      closeDrawer()
    }
  })
}

function closeDrawer() {
  $('#drawerMask').hidden = true
  $('#drawer').hidden = true
  currentFinding = null
}

$('#btnCloseDrawer').onclick = closeDrawer
$('#drawerMask').onclick = closeDrawer
document.addEventListener('keydown', (event) => {
  if (event.key === 'Escape' && !$('#drawer').hidden) closeDrawer()
})

// ── 加固 ────────────────────────────────────────────────────
const LAYER_LABEL = { code: '代码层', gateway: '网关 / 边缘层', infra: '基础设施层', process: '流程 / 流水线层' }
let hardeningData = null

async function loadHardening() {
  const data = await call('hardening', {}, { quiet: true })
  if (!data) return
  hardeningData = data
  renderHardening()
}

function renderHardening() {
  const host = $('#hardeningBody')
  if (!hardeningData || !hardeningData.items?.length) {
    host.innerHTML = '<p class="empty">暂无整改项。先跑评估或探针。</p>'
    return
  }
  const layer = $('#layerFilter button.active')?.dataset.layer || 'all'
  const order = ['code', 'gateway', 'infra', 'process'].filter((l) => layer === 'all' || l === layer)

  host.innerHTML = order
    .map((key) => {
      const items = hardeningData.byLayer?.[key] || []
      if (!items.length) return ''
      return `<div class="layer-group">
        <h4>${esc(LAYER_LABEL[key])} · ${items.length} 项</h4>
        ${items
          .map(
            (item) => `<div class="hard-item p-${esc(item.priority)}">
              <div class="hd">
                <span class="sev ${esc(item.priority === 'critical' ? 'critical' : item.priority)}">${esc(item.priority)}</span>
                <b>${esc(item.title)}</b>
                <span class="ref">${esc(item.ref)}</span>
              </div>
              <ul>${item.actions.map((a) => `<li>${esc(a)}</li>`).join('')}</ul>
              <div class="linked">关联 ${item.linked.length} 条发现：${item.linked
                .slice(0, 3)
                .map((l) => esc(l.check))
                .join(', ')}${item.linked.length > 3 ? ' …' : ''}</div>
            </div>`,
          )
          .join('')}
      </div>`
    })
    .join('')
}

$$('#layerFilter button').forEach((btn) => {
  btn.onclick = () => {
    $$('#layerFilter button').forEach((b) => b.classList.remove('active'))
    btn.classList.add('active')
    renderHardening()
  }
})
$('#btnReloadHardening').onclick = loadHardening

// ── 攻击链 ──────────────────────────────────────────────────
async function loadAttackmap() {
  const data = await call('attackmap', {}, { quiet: true })
  const host = $('#chainBody')
  if (!data) return
  if (!data.overview?.length) {
    host.innerHTML = '<p class="empty">暂无数据。先跑评估或探针。</p>'
    return
  }
  host.innerHTML = data.overview
    .map(
      (stage) => `<div class="chain-stage">
        <div class="cs-head">
          <b>${esc(stage.stage)}</b>
          ${(stage.tactics || []).map((t) => `<span class="tactic">${esc(t)}</span>`).join('')}
          <span class="cnt">${stage.count} 条</span>
        </div>
        <ul>${stage.findings
          .slice(0, 12)
          .map((f) => `<li><span class="sev ${esc(f.severity)}">${esc(f.severity)}</span> ${esc(f.title)}</li>`)
          .join('')}</ul>
        ${stage.findings.length > 12 ? `<p class="muted" style="margin-top:8px">另有 ${stage.findings.length - 12} 条未展开</p>` : ''}
      </div>`,
    )
    .join('')
}

// ── IOC ─────────────────────────────────────────────────────
$$('#iocFormat button').forEach((btn) => {
  btn.onclick = () => {
    $$('#iocFormat button').forEach((b) => b.classList.remove('active'))
    btn.classList.add('active')
    state.iocFormat = btn.dataset.fmt
  }
})

$('#btnBuildIoc').onclick = async () => {
  const data = await call('ioc', { format: state.iocFormat }, { quiet: true })
  if (!data) return
  const text = data.text || JSON.stringify(data.package, null, 2)
  $('#iocOut').textContent = text
  const c = data.package?.count || {}
  toast(`已生成：域名 ${c.domains || 0} · 路径 ${c.paths || 0} · 指纹 ${c.fingerprints || 0}`)
}

$('#btnCopyIoc').onclick = async () => {
  const text = $('#iocOut').textContent
  if (!text) return toast('先生成', true)
  await copyText(text)
}

async function copyText(text) {
  try {
    await navigator.clipboard.writeText(text)
    toast('已复制')
  } catch {
    // file:// 或权限受限时的兜底
    const area = document.createElement('textarea')
    area.value = text
    area.style.position = 'fixed'
    area.style.opacity = '0'
    document.body.appendChild(area)
    area.select()
    try {
      document.execCommand('copy')
      toast('已复制')
    } catch {
      toast('复制失败，请手动选择', true)
    }
    document.body.removeChild(area)
  }
}

// ── 报告 ────────────────────────────────────────────────────
$('#btnPreview').onclick = async () => {
  const data = await call('report', { preview: true, title: $('#reportTitle').value.trim() }, { quiet: true })
  if (!data) return
  const box = $('#reportPreview')
  box.hidden = false
  box.textContent = data.preview || '(空)'
}

$('#btnWriteReport').onclick = async () => {
  const formats = $$('#report input[type="checkbox"]:checked').map((c) => c.value)
  if (!formats.length) return toast('至少选一种格式', true)
  const data = await call('report', { formats, title: $('#reportTitle').value.trim() })
  if (!data) return
  $('#reportOut').textContent = `已生成 ${data.files.length} 个文件 → ${data.dir}`
  toast('报告已生成')
}

// ── 关于 ────────────────────────────────────────────────────
async function renderAbout() {
  const info = state.info || (await transport.info())
  state.info = info
  $('#aboutList').innerHTML = [
    ['运行模式', transport.kind],
    ['界面版本', state.hello?.version || '—'],
    ['应用版本', info.version || '—'],
    ['Electron', info.electron || '—'],
    ['Node', info.node || '—'],
    ['工作目录', info.home || '—'],
    ['数据目录', info.dataDir || '—'],
  ]
    .map(([k, v]) => `<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`)
    .join('')
}

// ── 顶栏快捷评估 ────────────────────────────────────────────
$('#btnQuick').onclick = () => {
  const raw = $('#target').value.trim()
  if (raw) $('#assessUrl').value = normalizeUrl(raw)
  showView('assess')
  $('#btnAssess').click()
}

// ── 启动 ────────────────────────────────────────────────────
async function boot() {
  $('#modeBadge').textContent = transport.kind
  transport.onLog(appendLog)
  // 批量执行时用阶段事件刷新按钮进度（Web 模式没这个事件，靠日志）
  transport.onStage((ev) => {
    if (ev?.name !== 'batch' || ev.state !== 'item') return
    const btn = $('#btnBatchRun')
    if (btn?.disabled) btn.textContent = `批量中 ${ev.index}/${ev.total}`
  })
  setLogDot('')

  const hello = await call('hello', {}, { quiet: true })
  if (hello) {
    state.hello = hello
    $('#ver').textContent = `v${hello.version}`
    renderProbeUI()
  }

  // 预填目标：如果作用域里已有 host
  const scope = await call('scopeGet', {}, { quiet: true })
  if (scope?.scope?.targets?.[0]?.host) {
    const host = scope.scope.targets[0].host
    const schemes = scope.scope.targets[0].schemes || ['https']
    const url = `${schemes[0]}://${host}`
    if (!$('#target').value) $('#target').value = url
    if (!$('#assessUrl').value) $('#assessUrl').value = url
    if (!$('#probeUrl').value) $('#probeUrl').value = url
    setScopeChip('allowed', `scope: ${host}`)
  } else {
    setScopeChip('denied', '未配置作用域')
  }

  appendLog({ at: new Date().toISOString(), line: `Peel Console 已就绪（${transport.kind} 模式）` })
  renderOverview()

  // 默认落在一处有意义的位置：没 scope 就先引导配置
  if (!scope?.exists) {
    showView('scope')
    toast('还没有作用域，先在「作用域」页生成一份')
  }
}

boot()