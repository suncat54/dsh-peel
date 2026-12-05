/**
 * REA 桥（MCP stdio 客户端）
 *
 * REA 是逆向工程 MCP 服务（morluto/rea，npm 包 rea-agents），提供二进制、制品、Web/JS、
 * 运行时调试与证据链工具。它和"网页资产梳理"是两条腿：
 *   - peel 负责对外部资产做授权范围内的抓取与验证（scrapling + http）；
 *   - REA 负责把拿到的客户端程序（APK / Electron / 固件 / PE）拆开看接口与密钥。
 *
 * 集成方式：只用 MCP 协议（JSON-RPC over stdio），不 import 它的任何源码，
 * 因此与上游许可证解耦；上游升级不会破坏本仓库，本仓库也不分发上游代码。
 *
 * 能力集（按 REA 的公开工具名映射，工具改名时用 `peel_rea action=tools` 核对）：
 *   二进制     open_binary / binary_overview / list_procedures / list_strings / analyze_function
 *              procedure_pseudo_code / xrefs / read_bytes / search_bytes
 *   制品       inspect_artifact / extract_artifact / inspect_apk_signature / inspect_pe_imports
 *   制品(续)   inspect_macho / inspect_elf_dependencies / inspect_uefi_firmware
 *   Web/JS     analyze_javascript_application / analyze_web_bundle / inspect_web_page
 *   证据       list_unknowns / export_evidence_bundle / compare_bundles
 *
 * 协议要点：
 *   → {"jsonrpc":"2.0","id":1,"method":"initialize","params":{...}}
 *   ← {"jsonrpc":"2.0","id":1,"result":{...}}
 *   → {"jsonrpc":"2.0","method":"notifications/initialized"}
 *   → {"jsonrpc":"2.0","id":2,"method":"tools/list"}
 *   → {"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"...","arguments":{...}}}
 * 消息按行分隔（MCP stdio transport）。
 */
import fs from 'node:fs'
import path from 'node:path'
import { spawn, spawnSync } from 'node:child_process'
import { truncate } from './util.js'

export const MCP_PROTOCOL_VERSION = '2024-11-05'

/** 按关键字分类工具；顺序即优先级（先匹配先归类）。 */
const TOOL_CATEGORIES = [
  ['web', /(web|browser|javascript|electron|cdp|dom|page|webmcp|mini_program|wxapkg)/i],
  ['debug', /(debug|gdb|rizin|frida|trace|instrument|breakpoint|observe_native|native_ui|adb|cutter|jeb)/i],
  ['evidence', /(evidence|unknown|compare|reconstruction|coverage|correlate|find_changed_behavior)/i],
  [
    'devenv',
    /(build_(computer|capture|environment|task|consent)|checkpoint|measure_build|process_(scenario|captures)|guidance|workflow|analysis_settings|analysis_view|reset_investigation)/i,
  ],
  [
    'artifact',
    /(artifact|apk|ipa|macho|elf|dwarf|firmware|uefi|bundle|archive|plist|wasm|model|sqlite|pcap|deb_|nupkg|vsix|asar|interface_builder|asset|keyed|signature|fuses|flutter|dart|il2cpp|managed|inspect_|decode_|identify_|audit_release|devicetree|entropy|shortcut|crash|nvs|pyc|oci|yara|maven|packet|signal|ntfs|api_contract|android|apple|harmony|application_graph|java)/i,
  ],
  [
    'binary',
    /(binary|procedure|function|segment|symbol|string|disassembl|decompil|pseudo|instruction|xref|call_(graph|path)|native|data_type|bookmark|comment|address|load_image|swift|objc|erlang|beam|evm|gpu|kernel|name|document|architecture|bytes|objdump|navigation)/i,
  ],
]

export function categorizeTool(name) {
  const value = String(name || '')
  for (const [category, pattern] of TOOL_CATEGORIES) {
    if (pattern.test(value)) return category
  }
  return 'other'
}

export class McpError extends Error {
  constructor(message, code = 'MCP_ERROR', detail = {}) {
    super(message)
    this.name = 'McpError'
    this.code = code
    this.detail = detail
  }
}

export class McpStdioClient {
  constructor({ command, args = [], env = {}, cwd = process.cwd(), timeoutMs = 45000, name = 'peel', via = '' } = {}) {
    this.command = command
    this.args = args
    this.via = via
    this.env = env
    this.cwd = cwd
    this.timeoutMs = timeoutMs
    this.clientName = name
    this.child = null
    this.nextId = 1
    this.pending = new Map()
    this.buffer = ''
    this.serverInfo = null
    this.capabilities = null
    this.availableTools = []
    this.log = []
    this.closed = false
    // Windows 的 .cmd 包装器必须经 shell 启动（Node 20+ 不再隐式支持）
    this.shell = process.platform === 'win32' && /\.(cmd|bat)$/i.test(command)
  }

  _record(line) {
    this.log.push(truncate(String(line), 500))
    if (this.log.length > 200) this.log.shift()
  }

  async connect() {
    if (this.child) return this
    const child = spawn(this.command, this.args, {
      cwd: this.cwd,
      env: { ...process.env, ...this.env },
      stdio: ['pipe', 'pipe', 'pipe'],
      windowsHide: true,
      shell: this.shell,
    })
    this.child = child

    child.on('error', (error) => {
      const code = error.code === 'ENOENT' ? 'REA_MISSING' : 'REA_SPAWN'
      this._failAll(new McpError(`无法启动 REA：${error.message}`, code))
    })
    child.on('exit', (code, signal) => {
      this.closed = true
      const tail = this.log
        .filter((l) => l.startsWith('[stderr]'))
        .slice(-3)
        .join(' | ')
      this._failAll(
        new McpError(`REA 进程退出 code=${code} signal=${signal || '-'}${tail ? ` :: ${truncate(tail, 400)}` : ''}`, 'REA_EXITED'),
      )
    })
    child.stdout.setEncoding('utf8')
    child.stdout.on('data', (chunk) => this._onData(chunk))
    child.stderr.setEncoding('utf8')
    child.stderr.on('data', (chunk) => this._record(`[stderr] ${chunk}`))
    child.stdin.on('error', () => {})

    const init = await this.request('initialize', {
      protocolVersion: MCP_PROTOCOL_VERSION,
      capabilities: { roots: { listChanged: false }, tools: {} },
      clientInfo: { name: this.clientName, version: '2.0.0' },
    })
    this.serverInfo = init?.serverInfo || null
    this.capabilities = init?.capabilities || null
    this.notify('notifications/initialized', {})
    return this
  }

  _onData(chunk) {
    this.buffer += chunk
    let idx
    while ((idx = this.buffer.indexOf('\n')) >= 0) {
      const line = this.buffer.slice(0, idx).trim()
      this.buffer = this.buffer.slice(idx + 1)
      if (!line) continue
      this._record(line)
      let msg
      try {
        msg = JSON.parse(line)
      } catch {
        continue
      }
      if (msg.id !== undefined && this.pending.has(msg.id)) {
        const { resolve, reject, timer } = this.pending.get(msg.id)
        this.pending.delete(msg.id)
        clearTimeout(timer)
        if (msg.error) reject(new McpError(msg.error.message || 'MCP 调用失败', 'MCP_RPC', msg.error))
        else resolve(msg.result)
      }
    }
  }

  _failAll(error) {
    for (const [id, { reject, timer }] of this.pending) {
      clearTimeout(timer)
      this.pending.delete(id)
      reject(error)
    }
  }

  _write(message) {
    if (!this.child || this.closed) throw new McpError('REA 未连接', 'REA_NOT_CONNECTED')
    this.child.stdin.write(`${JSON.stringify(message)}\n`)
  }

  request(method, params = {}, { timeoutMs } = {}) {
    const id = this.nextId++
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id)
        reject(new McpError(`MCP 请求超时：${method}`, 'MCP_TIMEOUT'))
      }, timeoutMs || this.timeoutMs)
      this.pending.set(id, { resolve, reject, timer })
      try {
        this._write({ jsonrpc: '2.0', id, method, params })
      } catch (error) {
        clearTimeout(timer)
        this.pending.delete(id)
        reject(error)
      }
    })
  }

  notify(method, params = {}) {
    try {
      this._write({ jsonrpc: '2.0', method, params })
    } catch {
      /* 通知失败不致命 */
    }
  }

  async listTools() {
    const res = await this.request('tools/list', {})
    this.availableTools = Array.isArray(res?.tools) ? res.tools : []
    return this.availableTools
  }

  async callTool(name, args = {}, opts = {}) {
    const res = await this.request('tools/call', { name, arguments: args }, opts)
    return normalizeToolResult(res)
  }

  // ── 能力封装 ───────────────────────────────────────────────────────
  async openBinary(target, opts = {}) {
    return this.callTool('open_binary', { path: target, ...opts }, { timeoutMs: Math.max(this.timeoutMs, 120000) })
  }

  async binaryOverview() {
    return this.callTool('binary_overview', {}, { timeoutMs: Math.max(this.timeoutMs, 120000) })
  }

  async listProcedures() {
    return this.callTool('list_procedures', {}, { timeoutMs: Math.max(this.timeoutMs, 120000) })
  }

  async listStrings() {
    return this.callTool('list_strings', {}, { timeoutMs: Math.max(this.timeoutMs, 120000) })
  }

  async analyzeFunction(procedure) {
    return this.callTool('analyze_function', { procedure, detail: 'summary' }, { timeoutMs: Math.max(this.timeoutMs, 180000) })
  }

  async pseudo(procedure) {
    return this.callTool('procedure_pseudo_code', { procedure }, { timeoutMs: Math.max(this.timeoutMs, 180000) })
  }

  async xrefs(address) {
    return this.callTool('xrefs', { address }, { timeoutMs: Math.max(this.timeoutMs, 120000) })
  }

  async inspectArtifact(target) {
    return this.callTool('inspect_artifact', { path: target }, { timeoutMs: Math.max(this.timeoutMs, 180000) })
  }

  async extractArtifact(target, outputRoot) {
    return this.callTool('extract_artifact', { path: target, output_root: outputRoot }, { timeoutMs: Math.max(this.timeoutMs, 300000) })
  }

  async webApp(inputPath, extra = {}) {
    return this.callTool(
      'analyze_javascript_application',
      { input_path: inputPath, detail: 'summary', ...extra },
      { timeoutMs: Math.max(this.timeoutMs, 300000) },
    )
  }

  async webBundle(cdpEndpoint, targetId, extra = {}) {
    return this.callTool(
      'analyze_web_bundle',
      { cdp_endpoint: cdpEndpoint, target_id: targetId, detail: 'summary', ...extra },
      { timeoutMs: Math.max(this.timeoutMs, 300000) },
    )
  }

  async listUnknowns() {
    return this.callTool('list_unknowns', {}, { timeoutMs: Math.max(this.timeoutMs, 60000) })
  }

  async exportEvidence(outPath) {
    return this.callTool('export_evidence_bundle', { path: outPath }, { timeoutMs: Math.max(this.timeoutMs, 120000) })
  }

  /**
   * 三段式分诊：打开 → 概览 → 取样本（函数/字符串）。
   * 任一子步骤失败只记录，不中断，返回结构化的部分结果。
   */
  async triage(target) {
    const out = { target, opened: false, overview: '', procedures: [], strings: [], errors: [] }
    try {
      const opened = await this.openBinary(target)
      out.opened = !opened.isError
      out.openMessage = truncate(opened.text, 400)
      if (opened.isError) out.errors.push(`open_binary: ${truncate(opened.text, 200)}`)
    } catch (error) {
      out.errors.push(`open_binary: ${error.message}`)
      return out
    }
    for (const [key, fn, map] of [
      ['overview', () => this.binaryOverview(), (r) => truncate(r.text, 4000)],
      ['procedures', () => this.listProcedures(), (r) => parseLines(r.text, 40)],
      ['strings', () => this.listStrings(), (r) => parseLines(r.text, 30)],
    ]) {
      try {
        const res = await fn()
        if (res.isError) {
          out.errors.push(`${key}: ${truncate(res.text, 200)}`)
          continue
        }
        out[key] = map(res)
      } catch (error) {
        out.errors.push(`${key}: ${error.message}`)
      }
    }
    return out
  }

  async manifest() {
    const tools = this.availableTools.length ? this.availableTools : await this.listTools()
    const out = { total: tools.length, categories: {} }
    for (const tool of tools) {
      const category = categorizeTool(tool.name)
      out.categories[category] = out.categories[category] || []
      out.categories[category].push(String(tool.name || ''))
    }
    return out
  }

  async close() {
    if (this.closed) return
    this.closed = true
    try {
      this.child?.stdin.end()
    } catch {
      /* ignore */
    }
    await new Promise((resolve) => {
      const t = setTimeout(() => {
        try {
          this.child?.kill('SIGKILL')
        } catch {
          /* ignore */
        }
        resolve()
      }, 1500)
      this.child?.once('exit', () => {
        clearTimeout(t)
        resolve()
      })
    })
  }

  describe() {
    return {
      command: this.command,
      args: this.args,
      via: this.via,
      shell: this.shell,
      connected: Boolean(this.child) && !this.closed,
      serverInfo: this.serverInfo,
      capabilities: this.capabilities,
      tools: this.availableTools.length,
      recent: this.log.slice(-5),
    }
  }
}

function parseLines(text, limit) {
  return String(text || '')
    .split('\n')
    .map((l) => l.trim())
    .filter(Boolean)
    .slice(0, limit)
}

export function normalizeToolResult(result) {
  if (!result) return { text: '', structured: null, isError: true }
  const content = Array.isArray(result.content) ? result.content : []
  const text = content
    .map((c) => (c.type === 'text' ? c.text : c.type === 'image' ? `[image ${c.mimeType || ''}]` : ''))
    .filter(Boolean)
    .join('\n')
  return {
    text,
    structured: result.structuredContent || null,
    isError: Boolean(result.isError),
  }
}

/**
 * 解析 REA 启动方式，优先级：
 *   1. cfg.rea.command（+ cfg.rea.args）
 *   2. PEEL_REA_COMMAND / REA_MCP_COMMAND / REA_COMMAND
 *   3. REA_AGENTS_ENTRY 指向的 rea.mjs（用兼容版本的 node 直接跑）
 *   4. 常见全局安装位置里的 rea-agents/scripts/rea.mjs
 *   5. PATH 上的 `rea`
 *
 * 注意：REA 对 Node 版本有硬要求（22.x >= 22.23.4 / 24.x >= 24.22.1 / 26.12.1+），
 * 宿主自带的 node 可能差一个 patch 版本，所以入口模式要单独挑解释器：
 * cfg.rea.node → REA_NODE → ~/rea/node-vX 目录下的 node → 当前 node。
 */
export function resolveReaCommand(cfg = {}, env = process.env) {
  const configured = cfg.rea?.command || env.PEEL_REA_COMMAND || env.REA_MCP_COMMAND || env.REA_COMMAND || ''
  const configuredArgs = Array.isArray(cfg.rea?.args) && cfg.rea.args.length ? cfg.rea.args : ['mcp']
  const timeoutMs = cfg.rea?.timeoutMs || 45000
  if (configured) return { command: configured, args: configuredArgs, timeoutMs, via: 'config' }

  const entry = findReaEntry(env)
  if (entry) {
    const node = pickReaNode(cfg, env, entry)
    return { command: node.command, args: [entry, 'mcp'], timeoutMs, via: `rea-agents-entry:${node.via}` }
  }
  return { command: 'rea', args: ['mcp'], timeoutMs, via: 'path' }
}

export function findReaEntry(env = process.env) {
  const candidates = []
  if (env.REA_AGENTS_ENTRY) candidates.push(env.REA_AGENTS_ENTRY)
  const appData = env.APPDATA || ''
  const prefixes = [
    appData ? path.join(appData, 'npm', 'node_modules') : '',
    env.ProgramFiles ? path.join(env.ProgramFiles, 'nodejs', 'node_modules') : '',
    '/usr/local/lib/node_modules',
    '/usr/lib/node_modules',
  ].filter(Boolean)
  for (const prefix of prefixes) candidates.push(path.join(prefix, 'rea-agents', 'scripts', 'rea.mjs'))
  for (const candidate of candidates) {
    try {
      if (candidate && fs.existsSync(candidate)) return candidate
    } catch {
      /* ignore */
    }
  }
  return ''
}

/** REA 当前的 Node 版本区间。 */
export function isSupportedReaNode(version) {
  const parts = String(version || '')
    .replace(/^v/, '')
    .split('.')
    .map((n) => Number(n))
  if (parts.some((n) => !Number.isFinite(n))) return false
  const [major, minor, patch] = parts
  if (major === 22) return minor > 23 || (minor === 23 && patch >= 4)
  if (major === 24) return minor > 22 || (minor === 22 && patch >= 1)
  if (major >= 26) return true
  return false
}

function nodeVersion(binary) {
  try {
    const res = spawnSync(binary, ['-p', 'process.versions.node'], { encoding: 'utf8', timeout: 8000, windowsHide: true })
    if (res.status !== 0) return ''
    return String(res.stdout || '').trim()
  } catch {
    return ''
  }
}

/** 在 %USERPROFILE%\rea 下找 node-v* 目录，取版本最高的可执行文件。 */
export function findBundledReaNode(env = process.env) {
  const roots = [env.REA_NODE_ROOT, env.USERPROFILE ? path.join(env.USERPROFILE, 'rea') : ''].filter(Boolean)
  const found = []
  for (const root of roots) {
    let entries = []
    try {
      entries = fs.readdirSync(root, { withFileTypes: true })
    } catch {
      continue
    }
    for (const entry of entries) {
      if (!entry.isDirectory() || !/^node-v\d+\.\d+\.\d+/i.test(entry.name)) continue
      const exe = path.join(root, entry.name, process.platform === 'win32' ? 'node.exe' : 'bin/node')
      if (!fs.existsSync(exe)) continue
      const m = entry.name.match(/node-v(\d+\.\d+\.\d+)/i)
      found.push({ exe, version: m ? m[1] : '' })
    }
  }
  found.sort((a, b) => {
    const pa = a.version.split('.').map(Number)
    const pb = b.version.split('.').map(Number)
    for (let i = 0; i < 3; i += 1) if (pa[i] !== pb[i]) return pb[i] - pa[i]
    return 0
  })
  return found
}

/** 选一个能跑 REA 的解释器；全都不满足时退回当前 node 并标 `unsupported:true`。 */
export function pickReaNode(cfg = {}, env = process.env, entry = '') {
  const explicit = cfg.rea?.node || env.REA_NODE || env.PEEL_REA_NODE || ''
  const candidates = []
  if (explicit) candidates.push({ command: explicit, via: 'config-node' })
  for (const bundled of findBundledReaNode(env)) candidates.push({ command: bundled.exe, via: 'bundled-node' })
  candidates.push({ command: process.execPath, via: 'host-node' })

  for (const candidate of candidates) {
    if (!fs.existsSync(candidate.command) && candidate.via !== 'host-node') continue
    const version = nodeVersion(candidate.command)
    if (version && isSupportedReaNode(version)) {
      return { ...candidate, version }
    }
  }
  return { command: process.execPath, via: 'host-node', version: process.versions.node, unsupported: true, entry }
}

/**
 * 一次性的 REA 调用：连接 → 调一个工具 → 断开。
 * 长会话交给 `withRea()`，避免每次重开进程（Ghidra 冷启动很贵）。
 */
export async function callReaOnce(cfg, tool, args = {}, { env = process.env } = {}) {
  const { command, args: cmdArgs, timeoutMs, via } = resolveReaCommand(cfg, env)
  const client = new McpStdioClient({ command, args: cmdArgs, timeoutMs, via })
  try {
    await client.connect()
    if (tool === '__list__') {
      const tools = await client.listTools()
      return { ok: true, via, tools: tools.map((t) => ({ name: t.name, description: t.description })) }
    }
    if (tool === '__manifest__') {
      await client.listTools()
      return { ok: true, via, ...(await client.manifest()) }
    }
    const result = await client.callTool(tool, args)
    return { ok: !result.isError, via, ...result }
  } finally {
    await client.close().catch(() => {})
  }
}

export async function withRea(cfg, fn, { env = process.env } = {}) {
  const { command, args, timeoutMs, via } = resolveReaCommand(cfg, env)
  const client = new McpStdioClient({ command, args, timeoutMs, via })
  try {
    await client.connect()
    await client.listTools().catch(() => {})
    return await fn(client, { via })
  } finally {
    await client.close().catch(() => {})
  }
}