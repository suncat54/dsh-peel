import test from 'node:test'
import assert from 'node:assert/strict'
import os from 'node:os'
import path from 'node:path'
import { promises as fs } from 'node:fs'

import { parseYaml, normalizeTemplate, matcherTest, matchersTest, extractValues, expandPayloads, filterTemplates, runNuclei, loadNucleiDir, buildRequests } from '../lib/nuclei.js'
import { builtinNucleiTemplates, NUCLEI_TEMPLATE_YAML } from '../lib/nuclei-pack.js'
import { scanText, maskSecret, shannonEntropy, scanDir } from '../lib/secrets.js'
import { parseSpf, parseDmarc, analyzeCaa, buildDnsQuery, parseDnsHeader } from '../lib/dnsx.js'
import { gradeTls } from '../lib/tlsx.js'
import { versionSatisfies, scanProject, buildCycloneDX, compareVersions } from '../lib/sca.js'
import { scanText as sastScan } from '../lib/sast.js'
import { parseSpec, auditSpec, listOperations } from '../lib/openapi.js'
import { matchTakeover, classifyChain } from '../lib/takeover.js'
import { parseSecurityTxt } from '../lib/wellknown.js'
import { tempDir } from './helpers.mjs'
import { startFixture } from './fixture-server.mjs'

test('yaml 子集：映射/序列/块标量/行内数组', () => {
  const value = parseYaml(`
id: demo
info:
  name: 测试
  severity: high
  tags: a,b, c
  description: |
    第一行
    第二行
requests:
  - method: GET
    path:
      - "{{BaseURL}}/x"
    matchers-condition: and
    matchers:
      - type: status
        status:
          - 200
          - 302
`)
  assert.equal(value.id, 'demo')
  assert.equal(value.info.name, '测试')
  assert.deepEqual(value.info.tags, 'a,b, c')
  assert.match(value.info.description, /第一行\n第二行/)
  assert.equal(value.requests[0].path[0], '{{BaseURL}}/x')
  assert.deepEqual(value.requests[0].matchers[0].status, [200, 302])
})

test('内置模板包：解析零错误、id 唯一、severity 合法', () => {
  const pack = builtinNucleiTemplates()
  assert.equal(pack.errors.length, 0, JSON.stringify(pack.errors))
  assert.equal(pack.templates.length, NUCLEI_TEMPLATE_YAML.length)
  const ids = new Set()
  for (const t of pack.templates) {
    assert.ok(!ids.has(t.id), `重复 id ${t.id}`)
    ids.add(t.id)
    assert.ok(['critical', 'high', 'medium', 'low', 'info'].includes(t.severity), `${t.id} severity=${t.severity}`)
    assert.ok(t.requests.length > 0)
  }
})

test('matcher：word/status/regex/negative/dsize', () => {
  const res = { status: 200, length: 11, headers: { server: 'nginx/1.24' }, text: 'hello peel world' }
  assert.equal(matcherTest({ type: 'word', words: ['peel'] }, res), true)
  assert.equal(matcherTest({ type: 'word', words: ['peel', 'nope'], condition: 'and' }, res), false)
  assert.equal(matcherTest({ type: 'word', words: ['nope'], negative: true }, res), true)
  assert.equal(matcherTest({ type: 'status', status: [200] }, res), true)
  assert.equal(matcherTest({ type: 'regex', regex: ['hello\\s+peel'] }, res), true)
  assert.equal(matcherTest({ type: 'dsize', dsize: [11] }, res), true)
  assert.equal(matcherTest({ type: 'word', part: 'header', words: ['nginx'] }, res), true)
  assert.equal(matchersTest([{ type: 'status', status: [200] }, { type: 'word', words: ['peel'] }], res, 'and'), true)
})

test('extractor：regex / kval / json', () => {
  const res = { status: 200, length: 20, headers: { 'x-version': '1.2.3' }, text: '<title>Hi</title> token=abc123' }
  const values = extractValues(
    [
      { type: 'regex', name: 'token', regex: ['token=([a-z0-9]+)'] },
      { type: 'kval', name: 'version', kval: ['x-version'] },
      { type: 'json', name: 'j', json: ['data.id'] },
    ],
    res,
  )
  assert.deepEqual(values.token, ['abc123'])
  assert.deepEqual(values.version, ['1.2.3'])
})

test('payload：batteringram / pitchfork / clusterbomb', () => {
  const req = { payloads: { u: ['a', 'b'], p: ['1', '2'] } }
  assert.equal(expandPayloads({ ...req, attack: 'batteringram' }).length, 2)
  assert.equal(expandPayloads({ ...req, attack: 'pitchfork' }).length, 2)
  assert.equal(expandPayloads({ ...req, attack: 'clusterbomb' }).length, 4)
})

test('filterTemplates：tag/severity/exclude', () => {
  const pack = builtinNucleiTemplates().templates
  const only = filterTemplates(pack, { tags: ['log4j'] })
  assert.ok(only.length >= 1)
  assert.ok(only.every((t) => t.tags.includes('log4j')))
  const noDos = filterTemplates(pack, { excludeTags: ['oast'] })
  assert.ok(noDos.every((t) => !t.tags.includes('oast')))
})

test('nuclei：对 fixture 跑内置模板，命中 .env 与 .git/config', async () => {
  const fx = await startFixture()
  const { createRuntime } = await import('../lib/runtime.js')
  const cwd = await tempDir()
  const rt = await createRuntime({ cwd, overrides: { scopeMode: 'open', audit: { enabled: false } }, env: {} })
  try {
    const templates = filterTemplates(builtinNucleiTemplates().templates, { severities: ['critical', 'high', 'medium'] })
    const res = await runNuclei({ http: rt.http, base: fx.base, templates, threads: 6 })
    const ids = new Set(res.findings.map((f) => f.template))
    assert.ok(ids.has('exposure-env-file'), JSON.stringify([...ids]))
    assert.ok(ids.has('exposure-git-config'), JSON.stringify([...ids]))
    assert.ok(res.tested > 0)
  } finally {
    await rt.dispose()
    await fx.close()
    await fs.rm(cwd, { recursive: true, force: true })
  }
})

test('secrets：产品前缀 + 打码 + 占位符过滤', () => {
  const text = [
    'const k="AKIAIOSFODNN7EXAMPLE";',
    'aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY',
    'api_key = "YOUR_API_KEY_HERE"',
    `const gh="ghp_${'a'.repeat(36)}";`,
    '-----BEGIN RSA PRIVATE KEY-----\\nMIIEowIBAAKCAQEA\\n-----END RSA PRIVATE KEY-----',
  ].join('\n')
  const hits = scanText(text, { source: 'x.js' })
  assert.ok(hits.some((h) => h.rule === 'aws-access-key-id'))
  assert.ok(hits.some((h) => h.rule === 'aws-secret-key'))
  assert.ok(hits.some((h) => h.rule === 'private-key'))
  assert.ok(!hits.some((h) => h.rule === 'generic-secret'))
  const masked = maskSecret('AKIAIOSFODNN7EXAMPLE')
  assert.ok(masked.startsWith('AKIA'))
  assert.ok(masked.includes('*'))
  assert.ok(!masked.includes('IOSFODNN7'))
  assert.ok(shannonEntropy('aaaaaaaa') < 1)
})

test('secrets：目录扫描', async () => {
  const dir = await tempDir()
  await fs.writeFile(path.join(dir, 'app.js'), 'const s="sk-' + 'x'.repeat(24) + '";\nconst aws="AKIAIOSFODNN7EXAMPLE";')
  try {
    const res = await scanDir(dir)
    assert.equal(res.scanned, 1)
    assert.ok(res.secrets.length >= 1)
  } finally {
    await fs.rm(dir, { recursive: true, force: true })
  }
})

test('DNS 解析器：SPF / DMARC / CAA / 报文头', () => {
  const spf = parseSpf([['v=spf1 include:_spf.google.com -all']])
  assert.equal(spf.policy, 'fail')
  assert.equal(spf.lookups, 1)
  assert.equal(parseSpf([['v=spf1 +all']]).policy, 'pass-all')
  assert.ok(parseSpf([['v=spf1 +all']]).issues.length > 0)
  const dmarc = parseDmarc([['v=DMARC1; p=none; rua=mailto:a@b.c']], 'x.test')
  assert.equal(dmarc.policy, 'none')
  assert.ok(dmarc.issues.some((i) => /p=none/.test(i)))
  assert.equal(analyzeCaa([]).present, false)
  const header = parseDnsHeader(buildDnsQuery('example.com'))
  assert.equal(header.valid, true)
  assert.equal(header.qdcount, 1)
})

test('TLS 评级：弱协议/过期/主机名不匹配会降级', () => {
  const good = gradeTls({ versions: { 'TLSv1': false, 'TLSv1.1': false, 'TLSv1.2': true, 'TLSv1.3': true }, cert: { daysLeft: 200, signatureAlgorithm: 'sha256WithRSAEncryption', publicKey: { type: 'rsa', bits: 2048 } }, cipher: { name: 'TLS_AES_128_GCM_SHA256' } })
  assert.equal(good.grade, 'A+')
  const bad = gradeTls({ versions: { 'TLSv1': true, 'TLSv1.1': true, 'TLSv1.2': true, 'TLSv1.3': false }, cert: { expired: true, hostnameError: 'mismatch', selfSigned: true, signatureAlgorithm: 'sha1WithRSAEncryption', publicKey: { type: 'rsa', bits: 1024 } }, cipher: { name: 'RC4-SHA' } })
  assert.ok(['D', 'E', 'F'].includes(bad.grade), bad.grade)
  assert.ok(bad.notes.length >= 4)
})

test('SCA：版本范围 + 清单解析 + SBOM', async () => {
  assert.equal(versionSatisfies('4.17.20', '<4.17.21'), true)
  assert.equal(versionSatisfies('4.17.21', '<4.17.21'), false)
  assert.equal(versionSatisfies('1.5.0', '^1.6.0'), false)
  assert.equal(versionSatisfies('0.2.5', '^0.2.3'), true)
  assert.equal(compareVersions('1.10.0', '1.9.9'), 1)
  const dir = await tempDir()
  await fs.writeFile(path.join(dir, 'package-lock.json'), JSON.stringify({ lockfileVersion: 3, packages: { 'node_modules/lodash': { version: '4.17.20' }, 'node_modules/jsonwebtoken': { version: '8.5.1' } } }))
  await fs.writeFile(path.join(dir, 'requirements.txt'), 'PyYAML==5.3\n')
  try {
    const res = await scanProject(dir)
    assert.ok(res.components.length >= 3)
    assert.ok(res.hits.some((h) => h.id === 'CVE-2021-23337'))
    assert.ok(res.hits.some((h) => h.id === 'CVE-2020-14343'))
    assert.ok(res.sbom.components.length >= 3)
    assert.ok(res.sbom.vulnerabilities.length >= 2)
  } finally {
    await fs.rm(dir, { recursive: true, force: true })
  }
  const bom = buildCycloneDX([{ ecosystem: 'npm', name: '@scope/pkg', version: '1.0.0', manifest: 'package.json' }])
  assert.equal(bom.bomFormat, 'CycloneDX')
  assert.match(bom.components[0].purl, /pkg:npm\/@scope%2Fpkg@1\.0\.0/)
})

test('SAST：JS / Python 规则命中', () => {
  const js = 'el.innerHTML = q\ncp.exec("ping " + q)\njwt.decode(t)\nfetch(req.query.url)'
  const jsHits = sastScan(js, { file: 'a.js' })
  assert.ok(jsHits.some((h) => h.rule === 'js-innerhtml'))
  assert.ok(jsHits.some((h) => h.rule === 'js-exec-concat'))
  assert.ok(jsHits.some((h) => h.rule === 'js-jwt-decode'))
  const py = 'data = pickle.loads(x)\nyaml.load(open("a.yml"))\napp.run(debug=True)'
  const pyHits = sastScan(py, { file: 'a.py' })
  assert.ok(pyHits.some((h) => h.rule === 'py-pickle'))
  assert.ok(pyHits.some((h) => h.rule === 'py-yaml-load'))
  assert.ok(pyHits.some((h) => h.rule === 'py-flask-debug'))
})

test('OpenAPI：解析/操作统计/未认证识别', () => {
  const spec = parseSpec(JSON.stringify({ openapi: '3.0.1', paths: { '/a': { get: {} }, '/b': { post: { security: [] } } } }))
  assert.equal(spec.ok, true)
  const audit = auditSpec(spec.spec, { base: 'https://x.test' })
  assert.equal(audit.stats.operations, 2)
  assert.equal(audit.stats.unauthenticated, 2)
  const yaml = parseSpec('openapi: 3.0.1\ninfo:\n  title: T\n  version: "1"\npaths:\n  /x:\n    get:\n      security: []\n')
  assert.equal(yaml.ok, true)
  assert.equal(listOperations(yaml.spec).length, 1)
})

test('接管指纹：CNAME + 未认领页面', () => {
  const hit = matchTakeover({ cnameChain: ['foo.github.io'], body: "There isn't a GitHub Pages site here.", status: 404 })
  assert.ok(hit.some((m) => m.service === 'GitHub Pages' && m.bodyHit))
  assert.equal(classifyChain(['foo.github.io'], 'normal page', 200).verdict, 'cname-only')
  assert.equal(classifyChain([], 'x', 404).verdict, 'none')
})

test('security.txt：字段/过期解析', () => {
  const parsed = parseSecurityTxt('Contact: mailto:security@example.com\nExpires: 2020-01-01T00:00:00Z\n')
  assert.equal(parsed.present, true)
  assert.deepEqual(parsed.contact, ['mailto:security@example.com'])
  assert.equal(parsed.expired, true)
})

test('nuclei：外部模板目录装载', async () => {
  const dir = await tempDir()
  await fs.mkdir(path.join(dir, 'tpl'), { recursive: true })
  await fs.writeFile(
    path.join(dir, 'tpl', 'x.yaml'),
    'id: custom-x\ninfo:\n  name: X\n  severity: low\nrequests:\n  - method: GET\n    path:\n      - "{{BaseURL}}/x"\n    matchers:\n      - type: status\n        status:\n          - 200\n',
  )
  await fs.writeFile(path.join(dir, 'tpl', 'bad.yaml'), 'not: [valid')
  try {
    const res = await loadNucleiDir(path.join(dir, 'tpl'))
    assert.equal(res.templates.length, 1)
    assert.equal(res.templates[0].id, 'custom-x')
    assert.equal(res.errors.length, 1)
  } finally {
    await fs.rm(dir, { recursive: true, force: true })
  }
})

test('nuclei：带 payload 的请求构造', () => {
  const t = normalizeTemplate({
    id: 'p',
    info: { name: 'p', severity: 'low' },
    requests: [{ method: 'GET', path: ['{{BaseURL}}/{{p}}'], payloads: { p: ['a', 'b'] }, attack: 'batteringram', matchers: [{ type: 'status', status: [200] }] }],
  })
  const reqs = buildRequests(t, 'https://x.test')
  assert.deepEqual(reqs.map((r) => r.url), ['https://x.test/a', 'https://x.test/b'])
})