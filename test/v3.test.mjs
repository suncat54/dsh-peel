import test from 'node:test'
import assert from 'node:assert/strict'
import path from 'node:path'
import { promises as fs } from 'node:fs'

import { startFixture } from './fixture-server.mjs'
import { makeRuntime, tempDir } from './helpers.mjs'
import { runTemplates, loadTemplates } from '../lib/templates.js'
import { runExploit } from '../lib/exploit.js'
import { auditConfig } from '../lib/baseline.js'
import { crawlSite } from '../lib/crawler.js'
import { parseHar } from '../lib/har.js'
import { assertReportable, buildMarkdown, authorizationGaps } from '../lib/report.js'
import { curlFor, attachFromResponse, evidenceScore } from '../lib/evidence.js'
import { finding } from '../lib/probe.js'
import { DEFAULT_CONFIG, deepMerge } from '../lib/config.js'

test('模板命中带 request/response/repro/sha256', async () => {
  const fx = await startFixture()
  const { rt } = await makeRuntime()
  try {
    const only = (await import('../lib/templates.js')).TEMPLATES.filter((t) => t.id === 'git-config')
    const res = await runTemplates({ http: rt.http, base: fx.base, templates: only })
    assert.equal(res.findings.length, 1)
    const ev = res.findings[0].evidence
    assert.ok(ev.request.url.includes('/.git/config'))
    assert.equal(ev.response.status, 200)
    assert.match(ev.response.sha256, /^[0-9a-f]{64}$/)
    assert.match(ev.repro, /^curl /)
    assert.ok(evidenceScore(res.findings[0]) >= 4)
  } finally {
    await rt.dispose()
    await fx.close()
  }
})

test('proofOnly：命令注入只回显固定 token，不取数据', async () => {
  const fx = await startFixture()
  const { rt } = await makeRuntime()
  try {
    assert.equal(rt.cfg.probe.proofOnly, true)
    const res = await runExploit('cmdi', rt.probeCtx, { url: `${fx.base}/exec?cmd=x`, param: 'cmd' })
    assert.equal(res.ok, true, JSON.stringify(res.attempts))
    assert.ok(res.attempts.some((a) => String(a.payload).includes('echo peel-ok')))
    assert.match(res.output, /peel-ok/)
    assert.equal(res.finding.evidence.proofOnly, true)
    assert.match(res.finding.evidence.note, /proof-only/)
  } finally {
    await rt.dispose()
    await fx.close()
  }
})

test('proofOnly：LFI 只取单行，SQLi 不取元数据', async () => {
  const fx = await startFixture()
  const { rt } = await makeRuntime()
  try {
    const lfi = await runExploit('lfi', rt.probeCtx, { url: `${fx.base}/file?name=x`, param: 'name' })
    assert.equal(lfi.ok, true)
    assert.equal(String(lfi.content).split('\n').length, 1)
    assert.ok(String(lfi.content).length <= 200)

    const sqli = await runExploit('sqli', rt.probeCtx, { url: `${fx.base}/union?id=1`, param: 'id' })
    assert.equal(sqli.ok, true)
    assert.deepEqual(sqli.data, {})
    assert.equal(sqli.finding.evidence.proofOnly, true)
  } finally {
    await rt.dispose()
    await fx.close()
  }
})

test('auditConfig：默认 fail-closed 通过，open/明文凭据不通过', () => {
  const goodCfg = deepMerge({}, DEFAULT_CONFIG)
  const good = auditConfig({
    cfg: goodCfg,
    configText: '{"http":{"proxy":""}}',
    scopeText: '{"authorization":{"reference":"AUTH-1","expiresAt":"2030-01-01"}}',
  })
  assert.equal(good.ok, true, JSON.stringify(good.failed))
  assert.ok(good.score >= 90)

  const badCfg = deepMerge({}, DEFAULT_CONFIG)
  badCfg.scopeMode = 'open'
  badCfg.http.ratePerSecond = 0
  badCfg.http.insecureTLS = true
  badCfg.probe.safeOnly = false
  const bad = auditConfig({
    cfg: badCfg,
    configText: '{"http":{"proxy":"http://user:pass@127.0.0.1:8080"},"probe":{"identities":{"a":{"cookies":"sid=abc"}}}}',
    scopeText: '',
  })
  assert.equal(bad.ok, false)
  const failed = bad.failed.map((c) => c.id)
  for (const id of ['scope-mode', 'authorization', 'rate-limit', 'safe-only', 'tls-verify', 'proxy-credentials', 'cookies-on-disk']) {
    assert.ok(failed.includes(id), `${id} 未命中：${failed.join(',')}`)
  }
})

test('crawlSite：跟同源链接并抽表单/接口', async () => {
  const fx = await startFixture()
  const { rt } = await makeRuntime()
  try {
    const res = await crawlSite({ http: rt.http, seed: `${fx.base}/`, maxPages: 20, depth: 2 })
    assert.ok(res.total >= 3, `pages=${res.total}`)
    assert.ok(res.urls.some((u) => u.includes('/search')))
    assert.ok(res.forms.length >= 1)
    assert.ok(res.endpoints.length >= 1, `endpoints=${res.endpoints.length}`)
    assert.equal(res.errors.length, 0)
  } finally {
    await rt.dispose()
    await fx.close()
  }
})

test('parseHar：host/参数/接口/密钥', () => {
  const har = {
    log: {
      entries: [
        {
          startedDateTime: '2026-01-01T00:00:00Z',
          request: { method: 'GET', url: 'https://api.demo.test/v1/users?id=1', headers: [] },
          response: {
            status: 200,
            headers: [{ name: 'content-type', value: 'application/json' }],
            content: { mimeType: 'application/json', text: '{"next":"/v1/orders","key":"AKIAIOSFODNN7EXAMPLE"}', size: 60 },
          },
        },
        {
          request: { method: 'POST', url: 'https://api.demo.test/v1/login?debug=1', headers: [] },
          response: { status: 401, headers: [], content: { mimeType: 'text/plain', text: 'no', size: 2 } },
        },
      ],
    },
  }
  const res = parseHar(har)
  assert.equal(res.total, 2)
  assert.deepEqual(res.hosts, ['api.demo.test'])
  assert.ok(res.params.includes('id'))
  assert.ok(res.params.includes('debug'))
  assert.ok(res.endpoints.some((e) => e.includes('/v1/orders')))
  assert.ok(res.secrets.some((s) => s.type === 'aws-key'))
  assert.equal(res.statuses['200'], 1)
})

test('报告授权强制：guard 缺授权即拒绝，open 只告警', () => {
  const guardScope = { mode: 'guard', authorization: {} }
  assert.deepEqual(authorizationGaps(guardScope), ['authorization.reference', 'authorization.expiresAt'])
  assert.throws(() => assertReportable({ scope: guardScope }), /缺少授权字段/)
  assert.doesNotThrow(() => assertReportable({ scope: { mode: 'open' } }))
  assert.doesNotThrow(() => assertReportable({ scope: { mode: 'guard', authorization: { reference: 'A', expiresAt: '2030-01-01' } } }))

  const md = buildMarkdown({ meta: { title: 't' }, findings: [], scope: { mode: 'open', targets: [], exclude: [], authorization: { state: { valid: true } } } })
  assert.match(md, /open.*未做目标校验/)
})

test('evidence 工具函数：脱敏与 curl', () => {
  const f = finding({ check: 'x', title: 't', severity: 'low', target: 'https://a.test/' })
  attachFromResponse(f, { url: 'https://a.test/x', headers: { Cookie: 'sid=secret' }, res: { status: 200, text: 'hello', body: Buffer.from('hello'), headers: {}, length: 5 } })
  assert.equal(f.evidence.request.headers.Cookie, '***')
  assert.match(f.evidence.repro, /Cookie: <REDACTED>/)
  assert.equal(f.evidence.response.sha256.length, 64)
  assert.equal(curlFor({ url: 'https://a.test/', method: 'POST', body: "a'b" }).includes("'\\''"), true)
})

test('外部模板：合法加载、非法跳过', async () => {
  const dir = await tempDir('peel-tpl-')
  await fs.writeFile(
    path.join(dir, 'ok.json'),
    JSON.stringify({ id: 'ext-demo', name: '外部模板', severity: 'high', path: '/.env', matchers: [{ type: 'status', value: 200 }, { type: 'word', value: 'APP_KEY' }] }),
  )
  await fs.writeFile(path.join(dir, 'bad.json'), JSON.stringify({ id: 'broken' }))
  const loaded = loadTemplates(dir)
  assert.equal(loaded.templates.length, 1)
  assert.equal(loaded.errors.length, 1)
  assert.equal(loaded.templates[0].tags.includes('external'), true)
  await fs.rm(dir, { recursive: true, force: true })
})