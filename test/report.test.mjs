import test from 'node:test'
import assert from 'node:assert/strict'
import path from 'node:path'
import { promises as fs } from 'node:fs'

import { buildMarkdown, buildJson, buildSarif, writeReports, appendFindings, readFindings, mergeFindings } from '../lib/report.js'
import { dedupeFindings, finding } from '../lib/probe.js'
import { tempDir } from './helpers.mjs'

const sample = [
  finding({
    check: 'xss',
    title: '反射型 XSS',
    severity: 'high',
    confidence: 'confirmed',
    target: 'https://a.test/search?q=1',
    parameter: 'q',
    payload: '<script>alert(1)</script>',
    evidence: { status: 200, context: 'html' },
    remediation: '输出编码',
  }),
  finding({
    check: 'headers',
    title: '缺少 HSTS',
    severity: 'low',
    confidence: 'confirmed',
    target: 'https://a.test/',
    remediation: '加 HSTS',
  }),
]

test('markdown 报告包含等级表与发现', () => {
  const md = buildMarkdown({
    meta: { title: 'T', client: 'ACME', generatedAt: '2026-01-01T00:00:00.000Z', scopeName: 'eng' },
    findings: sample,
    scope: { mode: 'guard', targets: [{ host: 'a.test' }], exclude: [], authorization: { reference: 'AUTH-1', expiresAt: '2030-01-01', state: { valid: true } } },
    audit: { records: 2, lastHash: 'abc', verify: 'ok' },
    stats: { requests: 5, errors: 0, scopeDenied: 0 },
  })
  assert.match(md, /## 摘要/)
  assert.match(md, /\| high \| 1 \|/)
  assert.match(md, /反射型 XSS/)
  assert.match(md, /AUTH-1/)
  assert.match(md, /请求统计/)
})

test('json 报告结构稳定', () => {
  const j = buildJson({ findings: sample })
  assert.equal(j.schema, 'peel.report/1')
  assert.equal(j.findings.length, 2)
  assert.equal(j.findings[0].severity, 'high', '按严重度排序')
})

test('sarif 2.1.0 含规则与结果', () => {
  const s = buildSarif({ findings: sample })
  assert.equal(s.version, '2.1.0')
  assert.equal(s.runs.length, 1)
  assert.equal(s.runs[0].tool.driver.rules.length, 2)
  assert.equal(s.runs[0].results[0].level, 'error')
  assert.equal(s.runs[0].results[0].ruleId, 'xss')
})

test('writeReports 落盘所有格式', async () => {
  const dir = await tempDir('peel-report-')
  const files = await writeReports({
    dir,
    formats: ['md', 'json', 'sarif', 'html'],
    payload: { meta: { title: 't' }, findings: sample, scope: { mode: 'open' } },
    stamp: '2026-01-01T00-00-00-000Z',
  })
  assert.equal(files.length, 4)
  for (const f of files) assert.ok((await fs.stat(f)).size > 10)
  await fs.rm(dir, { recursive: true, force: true })
})

test('findings.jsonl 追加/读取/去重', async () => {
  const dir = await tempDir('peel-findings-')
  const file = path.join(dir, 'findings.jsonl')
  await appendFindings(file, sample)
  await appendFindings(file, [sample[0]])
  const rows = await readFindings(file)
  assert.equal(rows.length, 3)
  assert.equal(mergeFindings([], rows).length, 2)
  await fs.rm(dir, { recursive: true, force: true })
})

test('dedupeFindings 保留 confirmed', () => {
  const a = finding({ check: 'xss', title: 't', severity: 'medium', confidence: 'tentative', target: 'u', parameter: 'q' })
  const b = finding({ check: 'xss', title: 't', severity: 'medium', confidence: 'confirmed', target: 'u', parameter: 'q' })
  const out = dedupeFindings([a, b])
  assert.equal(out.length, 1)
  assert.equal(out[0].confidence, 'confirmed')
})