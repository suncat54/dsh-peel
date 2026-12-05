import test from 'node:test'
import assert from 'node:assert/strict'
import {
  stableStringify,
  chainHash,
  matchHost,
  matchPath,
  cidrContains,
  redact,
  truncate,
  unique,
  createLimiter,
  RateLimiter,
  severityRank,
  fingerprint,
} from '../lib/util.js'
import { mutatePayload, pathVariants } from '../lib/evade.js'

test('stableStringify 固定键序', () => {
  assert.equal(stableStringify({ b: 1, a: { d: 2, c: 3 } }), '{"a":{"c":3,"d":2},"b":1}')
})

test('chainHash 对同正文稳定、对改正文敏感', () => {
  const a = chainHash('GENESIS', { x: 1 })
  const b = chainHash('GENESIS', { x: 1 })
  const c = chainHash('GENESIS', { x: 2 })
  assert.equal(a, b)
  assert.notEqual(a, c)
})

test('matchHost：子域/apex/CIDR/精确', () => {
  assert.equal(matchHost('example.com', 'example.com'), true)
  assert.equal(matchHost('example.com', 'a.example.com'), false)
  assert.equal(matchHost('*.example.com', 'a.example.com'), true)
  assert.equal(matchHost('*.example.com', 'a.b.example.com'), true)
  assert.equal(matchHost('*.example.com', 'example.com'), false)
  assert.equal(matchHost('10.0.0.0/8', '10.1.2.3'), true)
  assert.equal(matchHost('10.0.0.0/8', '11.1.2.3'), false)
  assert.equal(cidrContains('192.168.1.0/24', '192.168.1.200'), true)
})

test('matchPath 支持一级与任意深度', () => {
  assert.equal(matchPath('/api/*', '/api/users'), true)
  assert.equal(matchPath('/api/*', '/api/users/1'), false)
  assert.equal(matchPath('/api/**', '/api/users/1'), true)
  assert.equal(matchPath('*', '/anything'), true)
})

test('mutatePayload 生成去重变体且保留原文', () => {
  const variants = mutatePayload("1' UNION SELECT 1", ['case', 'comment', 'double-url'])
  assert.equal(variants[0].label, 'raw')
  assert.ok(variants.length >= 3)
  const texts = new Set(variants.map((v) => v.text))
  assert.equal(texts.size, variants.length)
  assert.ok(variants.some((v) => v.label === 'comment' && v.text.includes('/**/')))
})

test('pathVariants 覆盖常见绕过形态', () => {
  const labels = pathVariants('/admin').map((v) => v.label)
  for (const need of ['dot-segment', 'semicolon', 'encoded-dot', 'trailing-slash']) {
    assert.ok(labels.includes(need), `缺少 ${need}`)
  }
  assert.equal(new Set(pathVariants('/admin').map((v) => v.text)).size, pathVariants('/admin').length)
})

test('evade 与 util 的分层：编码器在 evade 侧', () => {
  assert.equal(typeof mutatePayload, 'function')
  assert.equal(typeof pathVariants, 'function')
})

test('redact 打码常见凭证', () => {
  const s = redact('Authorization: Bearer abc123\npassword=hunter2\nsk-abcdefghijklmnop')
  assert.ok(!s.includes('hunter2'))
  assert.ok(!s.includes('abc123'))
  assert.ok(s.includes('***'))
})

test('redact 覆盖代理授权 / API Key / access_token / Set-Cookie', () => {
  const s = redact(
    'Proxy-Authorization: Basic dXNlcjpwYXNz\nX-API-Key: kebab-secret\nX-Auth-Token: tok-9876\naccess_token=tok-abc\nSet-Cookie: session=sid-xyz',
  )
  assert.ok(!s.includes('dXNlcjpwYXNz'))
  assert.ok(!s.includes('kebab-secret'))
  assert.ok(!s.includes('tok-9876'))
  assert.ok(!s.includes('tok-abc'))
  assert.ok(!s.includes('sid-xyz'))
  assert.ok(s.includes('***'))
})

test('truncate 标注裁剪长度', () => {
  assert.equal(truncate('abcdef', 3).startsWith('abc'), true)
  assert.ok(truncate('abcdef', 3).includes('truncated'))
})

test('createLimiter 不超并发', async () => {
  const limit = createLimiter(2)
  let active = 0
  let peak = 0
  await Promise.all(
    Array.from({ length: 10 }, () =>
      limit(async () => {
        active += 1
        peak = Math.max(peak, active)
        await new Promise((r) => setTimeout(r, 5))
        active -= 1
      }),
    ),
  )
  assert.ok(peak <= 2, `peak=${peak}`)
})

test('RateLimiter 超出窗口返回等待', () => {
  const rl = new RateLimiter({ count: 2, windowMs: 200 })
  assert.equal(rl.take('h'), 0)
  assert.equal(rl.take('h'), 0)
  assert.ok(rl.take('h') > 0)
})

test('severityRank / fingerprint 单调且稳定', () => {
  assert.ok(severityRank('critical') > severityRank('low'))
  assert.equal(fingerprint('a', 'b'), fingerprint('a', 'b'))
  assert.notEqual(fingerprint('a', 'b'), fingerprint('a', 'c'))
  assert.equal(unique([1, 1, 2]).length, 2)
})