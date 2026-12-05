import test from 'node:test'
import assert from 'node:assert/strict'
import path from 'node:path'
import { promises as fs } from 'node:fs'

import { startFixture } from './fixture-server.mjs'
import { makeRuntime, tempDir } from './helpers.mjs'
import { withCvss, cvssBand, sortByCvss, CVSS_MAP } from '../lib/cvss.js'
import { TriageStore, partition, STATES } from '../lib/triage.js'
import { detectVulns, cmpVersion } from '../lib/vulndb.js'
import { formLogin, saveAuth, loadAuthFile, applyAuth } from '../lib/auth.js'
import { exportBundle, readBundleFindings, diffFindings, summarizeDiff } from '../lib/bundle.js'
import { saveExchange } from '../lib/evidence.js'
import { finding } from '../lib/probe.js'
import { buildMarkdown } from '../lib/report.js'

test('cvss：映射、分级与排序', () => {
  const f = withCvss(finding({ check: 'sqli', title: 't', severity: 'medium', target: 'u' }))
  assert.equal(f.cvss.score, CVSS_MAP.sqli.score)
  assert.ok(f.cvss.vector.startsWith('CVSS:3.1'))
  assert.equal(cvssBand(9.8), 'critical')
  const sorted = sortByCvss([withCvss(finding({ check: 'headers', title: 'h', severity: 'low', target: 'a' })), f])
  assert.equal(sorted[0].check, 'sqli')
})

test('triage：状态写入、合并与分区', async () => {
  const dir = await tempDir('peel-triage-')
  const store = await new TriageStore(path.join(dir, 'triage.json')).load()
  const findings = [
    finding({ check: 'xss', title: 'a', severity: 'high', target: 'u1' }),
    finding({ check: 'sqli', title: 'b', severity: 'high', target: 'u2' }),
    finding({ check: 'cors', title: 'c', severity: 'low', target: 'u3' }),
  ]
  store.set(findings[0].id, 'confirmed', '手工复现')
  store.set(findings[1].id, 'false-positive', '测试用例')
  store.set(findings[2].id, 'fixed')
  await store.save()
  const reloaded = await new TriageStore(path.join(dir, 'triage.json')).load()
  const applied = reloaded.apply(findings)
  const parts = partition(applied)
  assert.equal(parts.main.length, 1)
  assert.equal(parts.falsePositives.length, 1)
  assert.equal(parts.fixed.length, 1)
  assert.equal(applied[0].triage.note, '手工复现')
  assert.deepEqual(STATES.length, 5)
  await fs.rm(dir, { recursive: true, force: true })
})

test('报告：误报进附录，CVSS 入正文', () => {
  const f1 = withCvss({ ...finding({ check: 'sqli', title: 'SQL 注入', severity: 'high', target: 'https://a.test/x' }), triage: { state: 'confirmed', note: '' } })
  const f2 = withCvss({ ...finding({ check: 'cors', title: 'CORS', severity: 'low', target: 'https://a.test/' }), triage: { state: 'false-positive', note: '浏览器限制' } })
  const md = buildMarkdown({ meta: { title: 't' }, findings: [f1, f2], scope: { mode: 'open', targets: [], exclude: [], authorization: { state: { valid: true } } } })
  assert.match(md, /CVSS/)
  assert.match(md, /附录 A：误报/)
  assert.match(md, /浏览器限制/)
  assert.ok(md.indexOf('SQL 注入') < md.indexOf('附录 A'))
})

test('vulndb：jQuery / Jenkins / Shiro 指纹', async () => {
  const fx = await startFixture()
  const { rt } = await makeRuntime()
  try {
    const jq = await detectVulns({ http: rt.http, url: `${fx.base}/jquery-demo`, extraPaths: [] })
    assert.ok(jq.some((f) => f.check === 'cve:jquery'), JSON.stringify(jq.map((f) => f.check)))
    const jk = await detectVulns({ http: rt.http, url: `${fx.base}/jenkins`, extraPaths: [] })
    assert.ok(jk.some((f) => f.check === 'cve:jenkins'))
    const shiro = await detectVulns({ http: rt.http, url: `${fx.base}/shiro`, extraPaths: [] })
    assert.ok(shiro.some((f) => f.check === 'cve:shiro'))
    assert.equal(cmpVersion('3.4.1', '3.5.0'), -1)
  } finally {
    await rt.dispose()
    await fx.close()
  }
})

test('auth：表单登录、保存与回灌', async () => {
  const fx = await startFixture()
  const { rt } = await makeRuntime()
  const dir = await tempDir('peel-auth-')
  try {
    const res = await formLogin({ http: rt.http, url: `${fx.base}/login`, user: 'admin', pass: 'admin' })
    assert.equal(res.ok, true, JSON.stringify(res))
    const file = await saveAuth(dir, { url: `${fx.base}/login`, cookies: res.cookies, label: 'test' })
    const data = await loadAuthFile(file)
    assert.equal(data.label, 'test')
    const count = applyAuth(rt.http, { cookies: { '127.0.0.1:1': { sid: 'abc' } } })
    assert.equal(count, 1)
  } finally {
    await rt.dispose()
    await fx.close()
    await fs.rm(dir, { recursive: true, force: true })
  }
})

test('bundle：导出目录 + manifest + diff', async () => {
  const dir = await tempDir('peel-bundle-')
  const dataDir = path.join(dir, '.peel')
  await fs.mkdir(dataDir, { recursive: true })
  const findingsFile = path.join(dataDir, 'findings.jsonl')
  const auditFile = path.join(dataDir, 'audit.jsonl')
  const f1 = withCvss(finding({ check: 'xss', title: 'x', severity: 'high', target: 'https://a.test/1' }))
  const f2 = withCvss(finding({ check: 'sqli', title: 's', severity: 'critical', target: 'https://a.test/2' }))
  await fs.writeFile(findingsFile, `${JSON.stringify(f1)}\n`)
  await fs.writeFile(auditFile, '{"seq":1}\n')

  const outDir = path.join(dir, 'bundleA')
  const res = await exportBundle({
    outDir,
    payload: { tool: { name: 'dsh-peel', version: '3.1.0' }, meta: { title: 't', generatedAt: '2026-01-01T00:00:00Z' }, findings: [f1], scope: { mode: 'open', targets: [], exclude: [], authorization: { state: { valid: true } } } },
    findings: [f1],
    triage: {},
    paths: { findingsFile, auditFile },
    formats: ['md', 'json'],
    ledger: { ok: true, records: 1, lastHash: 'abc' },
  })
  assert.ok(res.files.length >= 2)
  const manifest = JSON.parse(await fs.readFile(res.manifestFile, 'utf8'))
  assert.equal(manifest.ledger.verified, true)
  assert.ok(manifest.files.some((f) => f.path === 'report.md'))
  assert.match(manifest.manifestSha256, /^[0-9a-f]{64}$/)

  // 第二个包：f2 是新发现，f1 已修
  const outDirB = path.join(dir, 'bundleB')
  await fs.mkdir(outDirB, { recursive: true })
  await fs.writeFile(path.join(outDirB, 'findings.jsonl'), `${JSON.stringify(f2)}\n`)
  const diff = diffFindings(await readBundleFindings(outDir), await readBundleFindings(outDirB))
  assert.equal(diff.counts.added, 1)
  assert.equal(diff.counts.fixed, 1)
  assert.match(summarizeDiff(diff), /added=1 fixed=1/)
  await fs.rm(dir, { recursive: true, force: true })
})

test('evidence：原始交换归档到文件', async () => {
  const dir = await tempDir('peel-ev-')
  const f = finding({ check: 'xss', title: 'x', severity: 'high', target: 'https://a.test/x' })
  f.evidence = {
    request: { method: 'GET', url: 'https://a.test/x?q=1', headers: { Cookie: '***' }, body: '' },
    response: { status: 200, length: 5, sha256: 'a'.repeat(64), excerpt: 'hello', contentType: 'text/html', server: 'nginx' },
  }
  const file = await saveExchange(dir, f)
  const text = await fs.readFile(file, 'utf8')
  assert.match(text, /GET https:\/\/a\.test\/x\?q=1/)
  assert.match(text, /sha256: a{64}/)
  assert.equal(f.evidence.artifact, file)
  await fs.rm(dir, { recursive: true, force: true })
})