import test from 'node:test'
import assert from 'node:assert/strict'

import { normalizeScope, loadScope, ScopeGuard, ScopeError, scopeTemplate } from '../lib/scope.js'

function guard(raw = {}, opts = {}) {
  return new ScopeGuard(normalizeScope(raw), opts)
}

test('normalizeScope 支持字符串目标与 URL 简写', () => {
  const s = normalizeScope({ targets: ['example.com', 'https://api.example.com/v1/*'] })
  assert.equal(s.targets[0].host, 'example.com')
  assert.equal(s.targets[1].host, 'api.example.com')
  assert.deepEqual(s.targets[1].schemes, ['https'])
  assert.deepEqual(s.targets[1].paths, ['/v1/*'])
})

test('guard 允许范围内主机与路径', () => {
  const g = guard({ targets: [{ host: 'example.com', include: ['*.example.com'], paths: ['/api/*'] }] })
  assert.equal(g.check('https://example.com/api/users').allowed, true)
  assert.equal(g.check('https://a.example.com/api/users').allowed, true)
  assert.equal(g.check('https://a.example.com/admin').allowed, false)
  assert.equal(g.check('https://other.com/api/users').allowed, false)
})

test('exclude 优先于 include', () => {
  const g = guard({ targets: [{ host: 'example.com', include: ['*.example.com'] }], exclude: ['pay.example.com'] })
  assert.equal(g.check('https://pay.example.com/').allowed, false)
  assert.equal(g.check('https://pay.example.com/').reason.startsWith('excluded'), true)
})

test('端口限制生效', () => {
  const g = guard({ targets: [{ host: 'example.com', ports: [443] }] })
  assert.equal(g.check('https://example.com/').allowed, true)
  assert.equal(g.check('http://example.com:8080/').allowed, false)
})

test('授权过期后拒绝', () => {
  const g = guard({
    targets: [{ host: 'example.com' }],
    authorization: { expiresAt: '2020-01-01', reference: 'AUTH-1' },
  })
  const v = g.check('https://example.com/')
  assert.equal(v.allowed, false)
  assert.equal(v.reason, 'authorization-expired')
})

test('open 模式不做匹配', () => {
  const g = guard({ targets: [] }, { mode: 'open' })
  assert.equal(g.check('https://anything.test/x').allowed, true)
  assert.equal(g.isOpen, true)
})

test('assert 越界抛 ScopeError', () => {
  const g = guard({ targets: [{ host: 'example.com' }] })
  assert.throws(() => g.assert('https://evil.test/'), ScopeError)
})

test('consume 触发请求预算', () => {
  const g = guard({ targets: [{ host: 'example.com' }], limits: { maxRequests: 3 } })
  g.consume(1)
  g.consume(1)
  g.consume(1)
  assert.throws(() => g.consume(1), /请求数超过授权上限/)
})

test('空 scope 在 guard 模式下拒绝一切', () => {
  const g = guard({})
  assert.equal(g.check('https://example.com/').allowed, false)
  assert.equal(g.check('https://example.com/').reason, 'empty-scope')
})

test('拒绝非 http/https 协议', () => {
  const g = guard({ targets: [{ host: 'example.com' }] })
  assert.equal(g.check('file:///etc/passwd').allowed, false)
  assert.equal(g.check('file:///etc/passwd').reason, 'non-http-scheme:file')
  assert.equal(g.check('gopher://example.com/').allowed, false)
})

test('非法 URL 被拒绝', () => {
  const g = guard({ targets: [{ host: 'example.com' }] })
  assert.equal(g.check('not a url').allowed, false)
  assert.equal(g.check('not a url').reason, 'invalid-url')
})

test('scopeTemplate 结构完整', () => {
  const t = scopeTemplate({ host: 'acme.test', reference: 'AUTH-9' })
  assert.equal(t.targets[0].host, 'acme.test')
  assert.ok(t.authorization.expiresAt)
  assert.ok(t.limits.maxRequests > 0)
  assert.equal(t.mode, 'guard')
})

test('loadScope 缺失文件时给空清单', async () => {
  const s = await loadScope('/definitely/not/here.json')
  assert.equal(s.targets.length, 0)
})