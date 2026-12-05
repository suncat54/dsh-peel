import test from 'node:test'
import assert from 'node:assert/strict'
import path from 'node:path'
import { promises as fs } from 'node:fs'
import { fileURLToPath } from 'node:url'

import { McpStdioClient, resolveReaCommand, findReaEntry, withRea, callReaOnce, normalizeToolResult } from '../lib/rea.js'
import { tempDir } from './helpers.mjs'

const here = path.dirname(fileURLToPath(import.meta.url))
const fake = path.join(here, 'fake-mcp-server.mjs')

function makeClient(extra = {}) {
  return new McpStdioClient({
    command: process.execPath,
    args: [fake],
    timeoutMs: 15000,
    ...extra,
  })
}

test('MCP 握手：initialize + tools/list', async () => {
  const client = makeClient()
  try {
    await client.connect()
    assert.equal(client.serverInfo?.name, 'fake-rea')
    assert.equal(client.capabilities?.tools?.listChanged, false)
    const tools = await client.listTools()
    assert.equal(tools.length, 14)
    assert.ok(tools.some((t) => t.name === 'open_binary'))
  } finally {
    await client.close()
  }
})

test('tools/call 返回文本与 isError', async () => {
  const client = makeClient()
  try {
    await client.connect()
    const opened = await client.openBinary('/tmp/sample.bin')
    assert.equal(opened.isError, false)
    assert.match(opened.text, /opened \/tmp\/sample\.bin/)
    const failed = await client.callTool('fail_me', {})
    assert.equal(failed.isError, true)
    assert.match(failed.text, /intentional failure/)
  } finally {
    await client.close()
  }
})

test('能力封装：overview / procedures / strings / analyze / xrefs / inspect', async () => {
  const client = makeClient()
  try {
    await client.connect()
    assert.match((await client.binaryOverview()).text, /functions=137/)
    assert.match((await client.listProcedures()).text, /parse_config/)
    assert.match((await client.listStrings()).text, /api\.example\.com/)
    assert.match((await client.analyzeFunction('main')).text, /int main/)
    assert.match((await client.pseudo('main')).text, /undefined main/)
    assert.match((await client.xrefs('0x401000')).text, /0x401000/)
    const inspected = await client.inspectArtifact('/tmp/a.zip')
    assert.match(inspected.text, /entries/)
    assert.match((await client.webApp('/tmp/app.asar')).text, /\/api\/users/)
    assert.match((await client.webBundle('http://127.0.0.1:9222', 'T1')).text, /bundle ok/)
    assert.match((await client.exportEvidence('/tmp/ev.json')).text, /evidence written/)
  } finally {
    await client.close()
  }
})

test('triage 三段式：打开→概览→样本，局部失败不中断', async () => {
  const client = makeClient()
  try {
    await client.connect()
    const t = await client.triage('/tmp/sample.bin')
    assert.equal(t.opened, true)
    assert.match(t.overview, /functions=137/)
    assert.deepEqual(t.procedures, ['main', '_start', 'helper', 'parse_config'])
    assert.equal(t.strings.length, 3)
    assert.deepEqual(t.errors, [])
  } finally {
    await client.close()
  }
})

test('manifest 按类别归档', async () => {
  const client = makeClient()
  try {
    await client.connect()
    await client.listTools()
    const m = await client.manifest()
    assert.equal(m.total, 14)
    assert.ok(m.categories.binary.includes('open_binary'))
    assert.ok(m.categories.web.includes('analyze_web_bundle'))
    assert.ok(m.categories.evidence.includes('list_unknowns'))
  } finally {
    await client.close()
  }
})

test('normalizeToolResult 提取多段文本', () => {
  const r = normalizeToolResult({ content: [{ type: 'text', text: 'a' }, { type: 'image', mimeType: 'image/png' }, { type: 'text', text: 'b' }] })
  assert.equal(r.text, 'a\n[image image/png]\nb')
  assert.equal(r.isError, false)
})

test('resolveReaCommand：配置优先、入口次之、PATH 兜底', async () => {
  const viaConfig = resolveReaCommand({ rea: { command: 'C:\\rea\\rea.cmd', args: ['mcp', '--x'], timeoutMs: 1000 } }, {})
  assert.equal(viaConfig.via, 'config')
  assert.equal(viaConfig.command, 'C:\\rea\\rea.cmd')
  assert.deepEqual(viaConfig.args, ['mcp', '--x'])

  const dir = await tempDir('peel-rea-entry-')
  const entry = path.join(dir, 'rea.mjs')
  await fs.writeFile(entry, '// fake')
  const viaEntry = resolveReaCommand({}, { REA_AGENTS_ENTRY: entry, USERPROFILE: '/nonexistent' })
  assert.match(viaEntry.via, /^rea-agents-entry/)
  assert.equal(viaEntry.command, process.execPath)
  assert.equal(viaEntry.args[0], entry)
  await fs.rm(dir, { recursive: true, force: true })

  const viaPath = resolveReaCommand({}, { APPDATA: '/nonexistent' })
  assert.equal(viaPath.via, 'path')
  assert.equal(viaPath.command, 'rea')
})

test('findReaEntry 对不存在的路径返回空串', () => {
  assert.equal(findReaEntry({ REA_AGENTS_ENTRY: '/nope/rea.mjs', APPDATA: '/nope' }), '')
})

test('withRea 结束后关闭子进程', async () => {
  let closedAfter = null
  const result = await withRea({ rea: { command: process.execPath, args: [fake], timeoutMs: 15000 } }, async (client, meta) => {
    const res = await client.listProcedures()
    return { text: res.text, via: meta.via, closed: client.closed }
  })
  closedAfter = result.closed
  assert.equal(closedAfter, false)
  assert.equal(result.via, 'config')
  assert.match(result.text, /main/)
})

test('callReaOnce __manifest__ 返回分类', async () => {
  const res = await callReaOnce({ rea: { command: process.execPath, args: [fake], timeoutMs: 15000 } }, '__manifest__')
  assert.equal(res.ok, true)
  assert.ok(res.categories.artifact.includes('inspect_artifact'))
})