#!/usr/bin/env node
/**
 * 假 REA MCP 服务：只为测试协议与能力封装，不依赖上游安装。
 *
 * 用 ndjson 收发 JSON-RPC；工具名与真实 REA 对齐（open_binary / binary_overview /
 * list_procedures / list_strings / analyze_function / procedure_pseudo_code /
 * xrefs / inspect_artifact / export_evidence_bundle / analyze_javascript_application），
 * 另加一个 `fail_me` 用于验证错误路径。
 */
import readline from 'node:readline'

const TOOLS = [
  'open_binary',
  'binary_overview',
  'list_procedures',
  'list_strings',
  'analyze_function',
  'procedure_pseudo_code',
  'xrefs',
  'inspect_artifact',
  'extract_artifact',
  'export_evidence_bundle',
  'list_unknowns',
  'analyze_javascript_application',
  'analyze_web_bundle',
  'fail_me',
]

const send = (obj) => process.stdout.write(`${JSON.stringify(obj)}\n`)

function callResult(name, args = {}) {
  const text = (value) => ({ content: [{ type: 'text', text: value }], isError: false })
  switch (name) {
    case 'open_binary':
      return text(`opened ${args.path || '(none)'} format=ELF64 arch=x86_64`)
    case 'binary_overview':
      return text('image_base=0x400000 segments=4 functions=137 strings=402')
    case 'list_procedures':
      return text('main\n_start\nhelper\nparse_config')
    case 'list_strings':
      return text('https://api.example.com/v1\nAKIAIOSFODNN7EXAMPLE\n--version')
    case 'analyze_function':
      return text(`int ${args.procedure || 'main'}(int argc, char **argv) { return 0; }`)
    case 'procedure_pseudo_code':
      return text(`undefined ${args.procedure || 'main'}() { return 0; }`)
    case 'xrefs':
      return text(`${args.address || '0x0'} <- 0x401000, 0x402200`)
    case 'inspect_artifact':
      return text(JSON.stringify({ path: args.path, entries: 3, kinds: ['native', 'json'] }))
    case 'extract_artifact':
      return text(`extracted 3 files to ${args.output_root || '(tmp)'}`)
    case 'export_evidence_bundle':
      return text(`evidence written to ${args.path || '(default)'}`)
    case 'list_unknowns':
      return text('[]')
    case 'analyze_javascript_application':
      return text('routes: /api/users, /api/login; ipc: window.peel.getToken')
    case 'analyze_web_bundle':
      return text(`bundle ok for ${args.target_id || 'target'} @ ${args.cdp_endpoint || 'cdp'}`)
    case 'fail_me':
      return { content: [{ type: 'text', text: 'intentional failure' }], isError: true }
    default:
      return { content: [{ type: 'text', text: `unknown tool ${name}` }], isError: true }
  }
}

const rl = readline.createInterface({ input: process.stdin })
rl.on('line', (line) => {
  const trimmed = line.trim()
  if (!trimmed) return
  let msg
  try {
    msg = JSON.parse(trimmed)
  } catch {
    return
  }
  const { id, method, params } = msg
  if (method === 'initialize') {
    send({
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion: '2024-11-05',
        capabilities: { tools: { listChanged: false } },
        serverInfo: { name: 'fake-rea', version: '0.0.1' },
      },
    })
    return
  }
  if (method === 'notifications/initialized') return
  if (method === 'tools/list') {
    send({
      jsonrpc: '2.0',
      id,
      result: { tools: TOOLS.map((name) => ({ name, description: `fake ${name}`, inputSchema: { type: 'object' } })) },
    })
    return
  }
  if (method === 'tools/call') {
    const name = params?.name
    send({ jsonrpc: '2.0', id, result: callResult(name, params?.arguments || {}) })
    return
  }
  send({ jsonrpc: '2.0', id, error: { code: -32601, message: `method not found: ${method}` } })
})