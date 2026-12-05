import test from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'

import { startFixture } from './fixture-server.mjs'
import { makeRuntime, tempDir } from './helpers.mjs'
import { ScraplingBridge } from '../lib/scrapling.js'

function hasPython() {
  const candidates = process.platform === 'win32' ? ['py', 'python3', 'python'] : ['python3', 'python']
  return candidates.some((bin) => spawnSync(bin, ['--version'], { encoding: 'utf8' }).status === 0)
}

test('worker status 协议可用', async (t) => {
  if (!hasPython()) return t.skip('没有 Python，跳过 worker 测试')
  const { rt } = await makeRuntime({ scrapling: { timeoutMs: 20000 } })
  try {
    const status = await rt.scrapling.probe()
    assert.equal(status.ok, true, JSON.stringify(status))
    assert.ok('scrapling' in status)
    assert.match(String(status.python), /^3\./)
  } finally {
    await rt.dispose()
  }
})

test('worker 抓取 fixture（无 scrapling 时走 urllib）', async (t) => {
  if (!hasPython()) return t.skip('没有 Python，跳过 worker 测试')
  const fx = await startFixture()
  const { rt } = await makeRuntime({ scrapling: { timeoutMs: 30000 } })
  try {
    const res = await rt.scrapling.fetch(`${fx.base}/`)
    assert.equal(res.ok, true, JSON.stringify(res))
    assert.equal(res.status, 200)
    assert.match(res.title, /Peel Fixture/)
    assert.ok(res.links.length >= 1)
    assert.ok(res.text.length > 10)
  } finally {
    await rt.dispose()
    await fx.close()
  }
})

test('worker 对非法 URL 返回结构化错误', async (t) => {
  if (!hasPython()) return t.skip('没有 Python，跳过 worker 测试')
  const bridge = new ScraplingBridge({ scrapling: { timeoutMs: 20000 } })
  const res = await bridge.fetch('not-a-url')
  assert.equal(res.ok, false)
  assert.equal(res.code, 'BAD_URL')
})

test('worker 暴露 ops 与 engines', async (t) => {
  if (!hasPython()) return t.skip('没有 Python，跳过 worker 测试')
  const bridge = new ScraplingBridge({ scrapling: { timeoutMs: 20000 } })
  const status = await bridge.probe({ refresh: true })
  assert.equal(status.ok, true)
  for (const op of ['fetch', 'crawl', 'extract', 'session', 'screenshot', 'status']) {
    assert.ok(status.ops.includes(op), `缺少 op ${op}`)
  }
  assert.equal(typeof status.engines, 'object')
})

test('extract：离线选择器（scrapling 或正则兜底）', async (t) => {
  if (!hasPython()) return t.skip('没有 Python，跳过 worker 测试')
  const bridge = new ScraplingBridge({ scrapling: { timeoutMs: 20000 } })
  const html = "<div class='x'><a href='/a'>A</a></div><div class='x'><a href='/b'>B</a></div>"
  const res = await bridge.extract(html, { links: 'a::attr(href)', texts: '.x', one: { selector: 'a', all: false } })
  assert.equal(res.ok, true, JSON.stringify(res))
  assert.deepEqual(res.extracted.links, ['/a', '/b'])
  assert.equal(res.extracted.texts.length, 2)
  assert.equal(res.extracted.one, 'A')
})

test('fetch markdown 字段可直接喂模型', async (t) => {
  if (!hasPython()) return t.skip('没有 Python，跳过 worker 测试')
  const fx = await startFixture()
  const bridge = new ScraplingBridge({ scrapling: { timeoutMs: 30000 } })
  try {
    const res = await bridge.fetch(`${fx.base}/`, { markdown: true, selectors: { title: 'title' } })
    assert.equal(res.ok, true, JSON.stringify(res))
    assert.equal(typeof res.markdown, 'string')
    assert.match(res.markdown, /fixture/i)
    assert.ok(res.extracted.title.length >= 1)
  } finally {
    await fx.close()
  }
})

test('screenshot：无浏览器时返回结构化错误而不是抛异常', async (t) => {
  if (!hasPython()) return t.skip('没有 Python，跳过 worker 测试')
  const bridge = new ScraplingBridge({ scrapling: { timeoutMs: 20000 } })
  const res = await bridge.screenshot('http://127.0.0.1:1/', { outPath: '' })
  assert.equal(res.ok, false)
  assert.ok(['SCRAPLING_MISSING', 'SCREENSHOT_UNSUPPORTED', 'SCREENSHOT_FAILED'].includes(res.code), res.code)
})

test('Python 缺失时报 PYTHON_MISSING 而不是崩溃', async () => {
  const bridge = new ScraplingBridge({ scrapling: { python: 'definitely-not-a-python-binary', timeoutMs: 5000 } })
  const res = await bridge.probe()
  assert.equal(res.ok, false)
  assert.equal(res.code, 'PYTHON_MISSING')
})