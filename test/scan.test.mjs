import test from 'node:test'
import assert from 'node:assert/strict'

import { startFixture } from './fixture-server.mjs'
import { makeRuntime } from './helpers.mjs'
import { runTemplates, TEMPLATES, templateMatches, matcherTest } from '../lib/templates.js'
import { fuzzPaths, fuzzParams, fuzzMethods, fuzzSubdomains, dictionaryStats } from '../lib/fuzz.js'

test('模板库规模与结构', () => {
  assert.ok(TEMPLATES.length >= 30, `templates=${TEMPLATES.length}`)
  const ids = new Set(TEMPLATES.map((t) => t.id))
  assert.equal(ids.size, TEMPLATES.length, 'id 必须唯一')
  for (const t of TEMPLATES) {
    assert.ok(t.matchers?.length, `${t.id} 缺 matchers`)
    assert.ok(['critical', 'high', 'medium', 'low', 'info'].includes(t.severity), `${t.id} severity 非法`)
    assert.ok(t.path.startsWith('/'), `${t.id} path 必须以 / 开头`)
  }
  assert.equal(dictionaryStats().dirs > 100, true)
})

test('matcher 引擎', () => {
  const res = { status: 200, text: '[core]\nfilemode', length: 20, headers: { 'content-type': 'application/zip' } }
  assert.equal(matcherTest({ type: 'status', value: [200, 204] }, res), true)
  assert.equal(matcherTest({ type: 'word', value: '[CORE]' }, res), true)
  assert.equal(matcherTest({ type: 'regex', value: '^\\[core\\]' }, res), true)
  assert.equal(matcherTest({ type: 'header', name: 'content-type', contains: ['zip'] }, res), true)
  assert.equal(matcherTest({ type: 'length', gt: 10 }, res), true)
  assert.equal(matcherTest({ type: 'status', value: 404 }, res), false)
  assert.equal(templateMatches({ matchers: [{ type: 'status', value: 200 }, { type: 'word', value: 'nope' }] }, res), false)
})

test('runTemplates 命中 fixture 的暴露点', async () => {
  const fx = await startFixture()
  const { rt } = await makeRuntime()
  try {
    const res = await runTemplates({ http: rt.http, base: fx.base, threads: 8 })
    const ids = res.findings.map((f) => f.check.replace('template:', ''))
    for (const need of ['git-config', 'git-head', 'env-file', 'spring-actuator-env', 'swagger-ui', 'openapi-json', 'package-json', 'backup-zip', 'phpinfo', 'graphql-introspection']) {
      assert.ok(ids.includes(need), `未命中 ${need}；实际命中：${ids.join(',')}`)
    }
    assert.equal(res.errors.length, 0)
    assert.ok(res.tested >= 30)
  } finally {
    await rt.dispose()
    await fx.close()
  }
})

test('模板按 tag / id 过滤', async () => {
  const fx = await startFixture()
  const { rt } = await makeRuntime()
  try {
    const only = TEMPLATES.filter((t) => t.id === 'env-file')
    const res = await runTemplates({ http: rt.http, base: fx.base, templates: only })
    assert.equal(res.tested, 1)
    assert.equal(res.findings.length, 1)
  } finally {
    await rt.dispose()
    await fx.close()
  }
})

test('fuzzPaths 找到 .env 与目录', async () => {
  const fx = await startFixture()
  const { rt } = await makeRuntime()
  try {
    const res = await fuzzPaths({ http: rt.http, base: fx.base, words: ['admin', '.env', 'nope'], extensions: [''], depth: 1, threads: 6 })
    const paths = res.hits.map((h) => h.path)
    assert.ok(paths.includes('/.env'), paths.join(','))
    assert.ok(paths.includes('/admin'), paths.join(','))
    assert.ok(res.tested >= 3)
  } finally {
    await rt.dispose()
    await fx.close()
  }
})

test('fuzzParams 识别响应变化', async () => {
  const fx = await startFixture()
  const { rt } = await makeRuntime()
  try {
    const res = await fuzzParams({ http: rt.http, url: `${fx.base}/paramtest?x=1`, params: ['debug', 'nope'], threads: 4 })
    const names = res.params.map((p) => p.param)
    assert.ok(names.includes('debug'), JSON.stringify(res.params))
    assert.ok(!names.includes('nope'))
  } finally {
    await rt.dispose()
    await fx.close()
  }
})

test('fuzzMethods 覆盖 5 个动词', async () => {
  const fx = await startFixture()
  const { rt } = await makeRuntime()
  try {
    const res = await fuzzMethods({ http: rt.http, url: `${fx.base}/paramtest` })
    assert.equal(res.methods.length, 5)
    assert.ok(res.methods.every((m) => 'method' in m))
  } finally {
    await rt.dispose()
    await fx.close()
  }
})

test('fuzzSubdomains 无网络时不抛错（空结果可接受）', async () => {
  const res = await fuzzSubdomains({ domain: 'invalid.peel.test', words: ['www', 'api'], threads: 2 })
  assert.equal(res.domain, 'invalid.peel.test')
  assert.ok(Array.isArray(res.hosts))
})