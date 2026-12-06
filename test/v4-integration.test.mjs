import test from 'node:test'
import assert from 'node:assert/strict'

import { withFixture } from './helpers.mjs'
import { runSuite, CHECKS } from '../lib/probe.js'
import { auditApi } from '../lib/openapi.js'
import { scanUrl } from '../lib/secrets.js'
import { runAssessment } from '../lib/workflow.js'
import { summarizeAssessment } from '../lib/workflow.js'

const NEW_CHECKS = ['cors', 'clickjacking', 'csrf', 'hostheader', 'cachepoison', 'methods', 'sourcemap', 'ssti', 'nosqli', 'crlf']

test('新检查都已注册', () => {
  for (const name of NEW_CHECKS) assert.ok(CHECKS[name], `缺少 ${name}`)
})

test('cors：反射来源 + 凭据 → high', async () => {
  await withFixture(async ({ fixture, rt }) => {
    const r = await runSuite(['cors'], rt.probeCtx, { url: `${fixture.base}/cors-reflect` })
    assert.equal(r.results[0].ok, true)
    assert.ok(r.findings.some((f) => f.check === 'cors' && f.severity === 'high'))
  })
})

test('clickjacking / csrf / methods / hostheader / cachepoison', async () => {
  await withFixture(async ({ fixture, rt }) => {
    const click = await runSuite(['clickjacking'], rt.probeCtx, { url: `${fixture.base}/` })
    assert.ok(click.findings.some((f) => f.check === 'clickjacking'))
    const csrf = await runSuite(['csrf'], rt.probeCtx, { url: `${fixture.base}/` })
    assert.ok(csrf.findings.some((f) => f.check === 'csrf'))
    const methods = await runSuite(['methods'], rt.probeCtx, { url: `${fixture.base}/` })
    assert.ok(methods.findings.some((f) => /TRACE/.test(f.title)))
    const host = await runSuite(['hostheader'], rt.probeCtx, { url: `${fixture.base}/hostheader` })
    assert.ok(host.findings.length >= 1)
    const cache = await runSuite(['cachepoison'], rt.probeCtx, { url: `${fixture.base}/cache-reflect` })
    assert.ok(cache.findings.some((f) => f.check === 'cachepoison'))
  })
})

test('sourcemap / ssti / nosqli / crlf', async () => {
  await withFixture(async ({ fixture, rt }) => {
    const map = await runSuite(['sourcemap'], rt.probeCtx, { url: `${fixture.base}/sm-app` })
    assert.ok(map.findings.some((f) => f.check === 'sourcemap'))
    const ssti = await runSuite(['ssti'], rt.probeCtx, { url: `${fixture.base}/ssti?name=x`, param: 'name' })
    assert.ok(ssti.findings.some((f) => f.check === 'ssti'))
    const nosql = await runSuite(['nosqli'], rt.probeCtx, { url: `${fixture.base}/nosqli?id=1`, param: 'id' })
    assert.ok(nosql.findings.some((f) => f.check === 'nosqli'))
    const crlf = await runSuite(['crlf'], rt.probeCtx, { url: `${fixture.base}/crlf?q=1`, param: 'q' })
    assert.ok(crlf.findings.some((f) => f.check === 'crlf'))
  })
})

test('secrets：页面 + JS 命中 AWS key', async () => {
  await withFixture(async ({ fixture, rt }) => {
    const res = await scanUrl({ http: rt.http, url: `${fixture.base}/` })
    assert.ok(res.secrets.some((s) => s.rule === 'aws-access-key-id'))
    assert.ok(res.findings.some((f) => f.check === 'secrets'))
  })
})

test('api：OpenAPI 发现 + 匿名可访问 + GraphQL 内省', async () => {
  await withFixture(async ({ fixture, rt }) => {
    const res = await auditApi({ http: rt.http, base: fixture.base })
    assert.ok(res.discovery.found.some((s) => /openapi\.json/.test(s.url)))
    assert.ok(res.findings.some((f) => f.check === 'api-authz'))
    assert.ok(res.findings.some((f) => f.check === 'graphql'))
  })
})

test('assess quick：流水线完整且产出发现', async () => {
  await withFixture(async ({ fixture, rt }) => {
    const res = await runAssessment(rt, { url: fixture.base, mode: 'quick' })
    const names = res.stages.map((s) => s.name)
    assert.ok(names.includes('fingerprint'))
    assert.ok(names.includes('nuclei'))
    assert.ok(names.includes('dns'))
    assert.equal(res.stages.find((s) => s.name === 'dns').note.includes('IP'), true)
    assert.ok(res.findings.length > 0)
    assert.match(summarizeAssessment(res), /ASSESS/)
  })
})