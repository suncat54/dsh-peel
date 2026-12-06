import test from 'node:test'
import assert from 'node:assert/strict'

import { startFixture } from './fixture-server.mjs'
import { makeRuntime } from './helpers.mjs'
import { runCheck, CHECKS } from '../lib/probe.js'
import { analyzeDomXss } from '../lib/attack.js'

async function setup(overrides = {}) {
  const fx = await startFixture()
  try {
    const { rt } = await makeRuntime(overrides)
    return { fx, rt }
  } catch (error) {
    await fx.close()
    throw error
  }
}

test('新攻击面检查已注册', () => {
  for (const name of ['race', 'ratelimit', 'param-pollution', 'domxss', 'second-order', 'http-verb', 'bypass-matrix', 'headers2', 'bucket', 'metadata', 'cdn']) {
    assert.ok(CHECKS[name], `缺少 ${name}`)
  }
})

test('ratelimit：连续请求未见 429/503', async () => {
  const { fx, rt } = await setup()
  try {
    const r = await runCheck('ratelimit', rt.probeCtx, { url: `${fx.base}/ratelimit`, requests: 8 })
    assert.equal(r.ok, true)
    assert.ok(r.findings.some((f) => /未见速率限制/.test(f.title)))
  } finally {
    await rt.dispose()
    await fx.close()
  }
})

test('race：并发多份全部成功', async () => {
  const { fx, rt } = await setup()
  try {
    const r = await runCheck('race', rt.probeCtx, { url: `${fx.base}/race?t=1`, concurrency: 6 })
    assert.equal(r.ok, true)
    assert.equal(r.observed.succeeded, 6)
    assert.ok(r.findings.length >= 1)
  } finally {
    await rt.dispose()
    await fx.close()
  }
})

test('param-pollution：末值优先被识别', async () => {
  const { fx, rt } = await setup()
  try {
    const r = await runCheck('param-pollution', rt.probeCtx, { url: `${fx.base}/hpp`, param: 'q', valueA: 'peelA', valueB: 'peelB' })
    assert.equal(r.ok, true)
    assert.ok(r.findings.some((f) => /参数污染/.test(f.title)))
  } finally {
    await rt.dispose()
    await fx.close()
  }
})

test('domxss：脚本 sink + source 邻近被提取', () => {
  const hits = analyzeDomXss('function go(){ const u=location.hash; document.innerHTML=u; }')
  assert.ok(hits.some((h) => h.sink === 'innerHTML' && h.source))
})

test('domxss：页面外链 JS 线索', async () => {
  const { fx, rt } = await setup()
  try {
    const r = await runCheck('domxss', rt.probeCtx, { url: `${fx.base}/dom-page` })
    assert.equal(r.ok, true)
    assert.ok(r.findings.some((f) => /DOM XSS/.test(f.title)))
  } finally {
    await rt.dispose()
    await fx.close()
  }
})

test('second-order：标记写入后在列表页回显', async () => {
  const { fx, rt } = await setup()
  try {
    await runCheck('second-order', rt.probeCtx, {
      url: `${fx.base}/second-seed?mark=PEEL2ND`,
      param: 'mark',
      probePaths: ['/second-list'],
    })
    const r = await runCheck('second-order', rt.probeCtx, {
      url: `${fx.base}/second-seed?mark=PEEL2ND`,
      param: 'mark',
      probePaths: ['/second-list'],
    })
    assert.equal(r.ok, true)
    assert.ok(r.findings.some((f) => /二次注入/.test(f.title)))
  } finally {
    await rt.dispose()
    await fx.close()
  }
})

test('http-verb：覆盖头把 GET 翻 DELETE 返回 2xx', async () => {
  const { fx, rt } = await setup()
  try {
    const r = await runCheck('http-verb', rt.probeCtx, { url: `${fx.base}/verb` })
    assert.equal(r.ok, true)
    assert.ok(r.findings.some((f) => /覆盖头/.test(f.title)))
  } finally {
    await rt.dispose()
    await fx.close()
  }
})

test('bypass-matrix：403 被变体绕到 2xx', async () => {
  const { fx, rt } = await setup()
  try {
    const r = await runCheck('bypass-matrix', rt.probeCtx, { url: `${fx.base}/admin` })
    assert.equal(r.ok, true)
    assert.ok(r.findings.some((f) => /绕过矩阵|绕到 2xx/.test(f.title)))
  } finally {
    await rt.dispose()
    await fx.close()
  }
})

test('headers2：缺 CSP / 缺 Cookie 标记被分解报告', async () => {
  const { fx, rt } = await setup()
  try {
    const r = await runCheck('headers2', rt.probeCtx, { url: `${fx.base}/` })
    assert.equal(r.ok, true)
    assert.ok(r.findings.some((f) => /Content-Security-Policy|Cookie/.test(f.title)))
    assert.ok(typeof r.observed.score === 'number')
  } finally {
    await rt.dispose()
    await fx.close()
  }
})

test('cdn：Cloudflare 响应头被指纹识别', async () => {
  const { fx, rt } = await setup()
  try {
    const r = await runCheck('cdn', rt.probeCtx, { url: `${fx.base}/cloudflare-page` })
    assert.equal(r.ok, true)
    assert.ok(r.observed.cdn.includes('cloudflare'))
  } finally {
    await rt.dispose()
    await fx.close()
  }
})

test('bucket：默认不开 external，只派生候选不发请求', async () => {
  const { rt } = await setup()
  try {
    const r = await runCheck('bucket', rt.probeCtx, { url: 'https://example.test' })
    assert.equal(r.ok, true)
    assert.equal(r.observed.externalChecked, false)
    assert.ok(r.observed.names.length > 0)
  } finally {
    await rt.dispose()
  }
})
