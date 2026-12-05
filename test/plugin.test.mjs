import test from 'node:test'
import assert from 'node:assert/strict'
import path from 'node:path'
import { promises as fs } from 'node:fs'

import { apply, name, inject } from '../index.js'
import { tempDir } from './helpers.mjs'

/** 最小宿主替身：只实现插件真正调用到的四个接口。 */
function fakeCtx() {
  const tools = new Map()
  const sections = []
  const disposers = []
  return {
    tools,
    sections,
    disposers,
    systemPrompt: {
      section(definition) {
        sections.push(definition)
        return () => {}
      },
      async assemble() {
        return { sections: [], contexts: [] }
      },
    },
    toolsRegistry: null,
    effect(fn) {
      const disposer = fn()
      if (typeof disposer === 'function') disposers.push(disposer)
      return typeof disposer === 'function' ? disposer : () => {}
    },
    on() {
      return () => {}
    },
    get() {
      return undefined
    },
    async teardown() {
      for (const dispose of disposers.reverse()) {
        try {
          await dispose()
        } catch {
          /* 卸载容错 */
        }
      }
    },
  }
}

function attachRegistry(ctx) {
  ctx.toolsRegistry = {
    register(definition) {
      ctx.tools.set(definition.name, definition)
      return () => ctx.tools.delete(definition.name)
    },
  }
  // apply 里用的是 ctx.tools.register
  ctx.tools.register = ctx.toolsRegistry.register
  return ctx
}

const TOOL_NAMES = [
  'peel_status',
  'peel_scope',
  'peel_recon',
  'peel_probe',
  'peel_fetch',
  'peel_rea',
  'peel_toggle',
  'peel_scan',
  'peel_exploit',
  'peel_rev',
  'peel_cluster',
  'peel_crawl',
  'peel_import',
  'peel_audit',
  'peel_cve',
  'peel_triage',
  'peel_export',
  'peel_report',
  'peel_ledger',
  'peel_clean',
  'peel_doctor',
]

test('插件导出契约', () => {
  assert.equal(name, 'dsh-peel')
  assert.deepEqual(inject, ['systemPrompt', 'tools'])
})

test('注册十个工具 + peel:brief 段', async () => {
  const cwd = await tempDir('peel-plugin-')
  const ctx = attachRegistry(fakeCtx())
  apply(ctx, { cwd, overrides: { scopeMode: 'open' }, persistInject: false })
  for (const toolName of TOOL_NAMES) assert.ok(ctx.tools.get(toolName), `缺少工具 ${toolName}`)
  assert.ok(ctx.sections.some((s) => s.name === 'peel:brief'))
  const brief = ctx.sections.find((s) => s.name === 'peel:brief').text()
  assert.match(brief, /peel_probe/)
  await fs.rm(cwd, { recursive: true, force: true })
})

test('工具 execute 走通：status/scope/ledger/report', async () => {
  const cwd = await tempDir('peel-plugin-run-')
  const ctx = attachRegistry(fakeCtx())
  apply(ctx, { cwd, overrides: { scopeMode: 'open' }, persistInject: false })
  try {
    const status = await ctx.tools.get('peel_status').execute({})
    assert.match(status.text, /PEEL v\d+\.\d+\.\d+/)

    const init = await ctx.tools.get('peel_scope').execute({ action: 'init', host: 'fixture.test' })
    assert.match(init.text, /peel\.scope\.json/)

    const check = await ctx.tools.get('peel_scope').execute({ action: 'check', url: 'https://fixture.test/api' })
    assert.match(check.text, /^ALLOW/)

    const ledger = await ctx.tools.get('peel_ledger').execute({ action: 'verify' })
    assert.match(ledger.text, /^OK/)

    const report = await ctx.tools.get('peel_report').execute({ preview: true })
    assert.match(report.text, /## 摘要/)
  } finally {
    await ctx.teardown()
    await fs.rm(cwd, { recursive: true, force: true })
  }
})

test('工具异常被包装为文本而不是抛出', async () => {
  const cwd = await tempDir('peel-plugin-err-')
  const ctx = attachRegistry(fakeCtx())
  apply(ctx, { cwd, overrides: { scopeMode: 'open' }, persistInject: false })
  const res = await ctx.tools.get('peel_probe').execute({ check: 'nope', url: 'https://x.test/' })
  assert.match(res.text, /ERROR|未知检查/)
  await fs.rm(cwd, { recursive: true, force: true })
})

test('enabled=false 时完全不注册', async () => {
  const ctx = attachRegistry(fakeCtx())
  apply(ctx, { enabled: false })
  assert.equal(ctx.tools.size, 0)
  assert.equal(ctx.sections.length, 0)
})

test('默认 guard + 无清单：网络工具直接拒绝，不发请求', async () => {
  const cwd = await tempDir('peel-plugin-guard-')
  const ctx = attachRegistry(fakeCtx())
  apply(ctx, { cwd })
  try {
    const res = await ctx.tools.get('peel_scan').execute({ url: 'https://example.test' })
    assert.match(res.text, /未配置授权清单/)
    const probe = await ctx.tools.get('peel_probe').execute({ check: 'headers', url: 'https://example.test' })
    assert.match(probe.text, /未配置授权清单/)
  } finally {
    await ctx.teardown()
    await fs.rm(cwd, { recursive: true, force: true })
  }
})