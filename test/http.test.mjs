import test from 'node:test'
import assert from 'node:assert/strict'

import { startFixture } from './fixture-server.mjs'
import { makeRuntime } from './helpers.mjs'
import { HttpClient, tcpCheck, ScopeAccessError } from '../lib/http.js'
import { ScopeGuard, normalizeScope } from '../lib/scope.js'
import { DEFAULT_CONFIG } from '../lib/config.js'

test('HTTP 基础请求与标题', async () => {
  const fx = await startFixture()
  const { rt } = await makeRuntime()
  try {
    const res = await rt.http.get(`${fx.base}/`)
    assert.equal(res.status, 200)
    assert.match(res.text, /Peel Fixture/)
    assert.equal(res.truncated, false)
    assert.ok(rt.http.summary().requests >= 1)
  } finally {
    await rt.dispose()
    await fx.close()
  }
})

test('跟随重定向与禁止跟随', async () => {
  const fx = await startFixture()
  const { rt } = await makeRuntime()
  try {
    const followed = await rt.http.get(`${fx.base}/redirect?next=/`)
    assert.equal(followed.status, 200)
    const raw = await rt.http.get(`${fx.base}/redirect?next=/`, { redirect: false })
    assert.equal(raw.status, 302)
    assert.equal(raw.headers.location, '/')
  } finally {
    await rt.dispose()
    await fx.close()
  }
})

test('Cookie 罐记录 Set-Cookie', async () => {
  const fx = await startFixture()
  const { rt } = await makeRuntime()
  try {
    await rt.http.get(`${fx.base}/`)
    assert.match(rt.http.jar.header(fx.base), /sid=abc/)
  } finally {
    await rt.dispose()
    await fx.close()
  }
})

test('响应体截断', async () => {
  const fx = await startFixture()
  const { rt } = await makeRuntime({ http: { maxBodyBytes: 1024 } })
  try {
    const res = await rt.http.get(`${fx.base}/`)
    assert.equal(res.truncated, true)
    assert.ok(res.length <= 1024, `length=${res.length}`)
  } finally {
    await rt.dispose()
    await fx.close()
  }
})

test('作用域外请求抛 ScopeAccessError', async () => {
  const fx = await startFixture()
  const cfg = { ...DEFAULT_CONFIG, cwd: process.cwd(), http: { ...DEFAULT_CONFIG.http } }
  const guard = new ScopeGuard(normalizeScope({ targets: [{ host: 'example.com' }] }))
  const client = new HttpClient(cfg, { guard })
  try {
    await assert.rejects(() => client.get(`${fx.base}/`), ScopeAccessError)
    assert.equal(client.summary().scopeDenied, 1)
  } finally {
    await fx.close()
  }
})

test('tcpCheck 识别开放/关闭端口', async () => {
  const fx = await startFixture()
  try {
    const open = await tcpCheck('127.0.0.1', fx.port, 1000)
    assert.equal(open.open, true)
    const closed = await tcpCheck('127.0.0.1', 1, 500)
    assert.equal(closed.open, false)
  } finally {
    await fx.close()
  }
})

test('重定向到域外时被作用域拦截', async () => {
  const fx = await startFixture()
  const cfg = { ...DEFAULT_CONFIG, cwd: process.cwd() }
  const guard = new ScopeGuard(
    normalizeScope({ targets: [{ host: '127.0.0.1' }] }),
    { mode: 'guard' },
  )
  const client = new HttpClient(cfg, { guard })
  try {
    // /redirect?next=//evil.peel.test/ 会跳到域外
    const res = await client.get(`${fx.base}/redirect?next=${encodeURIComponent('//evil.peel.test/')}`, { redirect: true })
    assert.equal(res.status, 302)
    assert.ok(res.redirectBlocked)
    assert.match(res.redirectBlocked, /evil\.peel\.test/)
  } finally {
    await fx.close()
  }
})

test('dry-run：不联网，返回计划响应', async () => {
  const { rt } = await makeRuntime({ dryRun: true })
  try {
    const res = await rt.http.get('http://127.0.0.1:1/nope')
    assert.equal(res.dryRun, true)
    assert.equal(res.status, 0)
    assert.equal(res.text, '')
    assert.equal(res.length, 0)
  } finally {
    await rt.dispose()
  }
})