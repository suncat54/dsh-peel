import test from 'node:test'
import assert from 'node:assert/strict'
import path from 'node:path'
import { promises as fs } from 'node:fs'

import { startFixture } from './fixture-server.mjs'
import { makeRuntime, tempDir } from './helpers.mjs'
import {
  isCdnIp,
  isCdnCname,
  classifyHost,
  bodySimilarity,
  scoreAgainstBaseline,
  discoverOrigins,
  summarizeOrigins,
} from '../lib/origin.js'
import { detectWaf, testBypass, bypassVariants, WAF_SIGNATURES } from '../lib/waf.js'
import { clusterSites, siteSignature, pairScore, summarizeClusters, watchDomains, hostsFromCrtRows } from '../lib/cluster.js'

// ── origin ──────────────────────────────────────────────────────────────
test('CDN 判定：IP 段与 CNAME 后缀', () => {
  assert.equal(isCdnIp('104.16.1.1'), true)
  assert.equal(isCdnIp('203.0.113.5'), false)
  assert.equal(isCdnCname('x.cdn.cloudflare.net'), true)
  assert.equal(isCdnCname('origin.demo.test'), false)
  const c = classifyHost('www.demo.test', { a: ['104.16.0.1'], cname: [] })
  assert.equal(c.cdn, true)
  assert.match(c.reason, /^ip:/)
  const direct = classifyHost('origin.demo.test', { a: ['203.0.113.9'], cname: [] })
  assert.equal(direct.cdn, false)
})

test('基线比对：同页高分、异页低分', () => {
  const base = { title: 'Demo', text: '<title>Demo</title><p>hello world</p>', favicon: '' }
  const same = { status: 200, text: '<title>Demo</title><p>hello world</p>', length: 40, headers: {} }
  const diff = { status: 200, text: '<title>Other</title><p>totally different content</p>', length: 40, headers: {} }
  assert.ok(bodySimilarity(base.text, same.text) > 0.9)
  assert.ok(scoreAgainstBaseline(same, base).score > 0.9)
  assert.ok(scoreAgainstBaseline(diff, base).score < 0.3)
})

test('discoverOrigins：排除 CDN，验证直连 IP', async () => {
  const page = '<html><head><title>Demo Site</title></head><body><p>hello origin world</p></body></html>'
  const http = {
    async get(url) {
      return { url, status: 200, text: page, length: page.length, headers: { server: 'nginx' } }
    },
    async request(url, opts = {}) {
      if (opts.headers?.Host === 'demo.test') {
        return { url, status: 200, text: page, length: page.length, headers: { server: 'nginx' } }
      }
      return { url, status: 404, text: 'nope', length: 4, headers: {} }
    },
  }
  const resolver = async (host) => {
    if (host === 'demo.test') return { host, a: ['104.16.0.1'], aaaa: [], cname: [] }
    if (host === 'origin.demo.test') return { host, a: ['203.0.113.9'], aaaa: [], cname: [] }
    return { host, a: [], aaaa: [], cname: [] }
  }
  const res = await discoverOrigins({
    domain: 'demo.test',
    http,
    resolver,
    candidates: ['origin.demo.test'],
    useCrt: false,
    ports: [80],
    threads: 2,
  })
  assert.equal(res.domain, 'demo.test')
  assert.equal(res.candidates.find((c) => c.host === 'demo.test').cdn, true)
  assert.equal(res.origins.length, 1)
  assert.equal(res.origins[0].ip, '203.0.113.9')
  assert.ok(res.origins[0].score >= 0.55)
  assert.match(summarizeOrigins(res), /origins\s+: 1/)
})

// ── waf ─────────────────────────────────────────────────────────────────
test('WAF 指纹库覆盖主流厂商', () => {
  const ids = WAF_SIGNATURES.map((s) => s.id)
  for (const need of ['cloudflare', 'akamai', 'imperva', 'modsecurity', 'safedog', 'safeline', 'aliyun-waf', 'tencent-waf']) {
    assert.ok(ids.includes(need), need)
  }
})

test('detectWaf：命中 Cloudflare', async () => {
  const fx = await startFixture()
  const { rt } = await makeRuntime()
  try {
    const res = await detectWaf({ http: rt.http, url: `${fx.base}/waf` })
    assert.equal(res.ok, true)
    assert.equal(res.waf.id, 'cloudflare')
    assert.ok(res.blocked >= 3, JSON.stringify(res.probes))
    assert.match(res.verdict, /Cloudflare/)
  } finally {
    await rt.dispose()
    await fx.close()
  }
})

test('bypassVariants：包含实体/全角编码且去重', () => {
  const variants = bypassVariants('<script>alert(1)</script>', { bypass: ['double-url', 'case'] })
  assert.ok(variants.length >= 4)
  assert.ok(variants.some((v) => v.label === 'html-entity'))
  assert.ok(variants.some((v) => v.label === 'fullwidth'))
  assert.equal(new Set(variants.map((v) => v.text)).size, variants.length)
})

test('testBypass：实体编码通过 fixture 的规则', async () => {
  const fx = await startFixture()
  const { rt } = await makeRuntime()
  try {
    const res = await testBypass({ http: rt.http, url: `${fx.base}/waf?q=1`, param: 'q', payload: '<script>alert(1)</script>' })
    assert.equal(res.raw.blocked, true)
    assert.equal(res.ok, true, JSON.stringify(res.results.slice(0, 6)))
    assert.ok(res.winners.some((w) => ['html-entity', 'fullwidth', 'unicode', 'case', 'comment'].includes(w.label)))
  } finally {
    await rt.dispose()
    await fx.close()
  }
})

// ── cluster ─────────────────────────────────────────────────────────────
test('siteSignature：抽到同款 JS 与 favicon', async () => {
  const fx = await startFixture()
  const { rt } = await makeRuntime()
  try {
    const sig = await siteSignature({ http: rt.http, url: `${fx.base}/clone-a` })
    assert.equal(sig.title, 'Clone Shop')
    assert.ok(sig.scripts.includes('app.js'))
    assert.ok(sig.favicon.length >= 8)
  } finally {
    await rt.dispose()
    await fx.close()
  }
})

test('clusterSites：同模板归簇，异站分开', async () => {
  const fx = await startFixture()
  const { rt } = await makeRuntime()
  try {
    const res = await clusterSites({
      http: rt.http,
      urls: [`${fx.base}/clone-a`, `${fx.base}/clone-b`, `${fx.base}/other`],
      threshold: 0.6,
    })
    assert.equal(res.sites.length, 3)
    assert.equal(res.errors.length, 0)
    assert.equal(res.clusters[0].size, 2)
    assert.ok(res.clusters.some((c) => c.size === 1))
    assert.ok(res.clusters[0].sharedScripts.includes('app.js'))
    assert.ok(res.pairs[0].score > 0.6)
    assert.match(summarizeClusters(res), /clusters=2/)
  } finally {
    await rt.dispose()
    await fx.close()
  }
})

test('pairScore：favicon/脚本/标题加权', () => {
  const a = { favicon: 'aa', core: { scripts: ['a.js', 'b.js'], title: 'x', generator: '' } }
  const b = { favicon: 'aa', core: { scripts: ['a.js'], title: 'x', generator: '' } }
  const score = pairScore(a, b)
  assert.ok(score >= 0.5 && score <= 1)
})

test('watchDomains：增量与状态持久化', async () => {
  const dir = await tempDir('peel-watch-')
  const stateFile = path.join(dir, 'crt.json')
  const rows1 = [{ name_value: 'a.demo.test\nb.demo.test' }, { name_value: '*.wild.demo.test' }]
  const first = await watchDomains({ domain: 'demo.test', stateFile, rows: rows1 })
  assert.equal(first.firstRun, true)
  assert.equal(first.total, 3)
  assert.equal(first.added.length, 3)

  const rows2 = [{ name_value: 'a.demo.test\nb.demo.test\nnew.demo.test' }]
  const second = await watchDomains({ domain: 'demo.test', stateFile, rows: rows2 })
  assert.equal(second.added.length, 1)
  assert.deepEqual(second.added, ['new.demo.test'])
  assert.equal(second.firstRun, false)

  const saved = JSON.parse(await fs.readFile(stateFile, 'utf8'))
  assert.equal(saved.hosts.length, 3)
  await fs.rm(dir, { recursive: true, force: true })
})

test('hostsFromCrtRows：去通配与重复', () => {
  const hosts = hostsFromCrtRows([{ name_value: '*.demo.test\ndemo.test\ndemo.test' }], 'demo.test')
  assert.deepEqual(hosts, ['demo.test'])
})