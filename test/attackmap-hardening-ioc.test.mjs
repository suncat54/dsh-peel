import test from 'node:test'
import assert from 'node:assert/strict'

import { enrichAttack, attackOverview, mapAttack } from '../lib/attackmap.js'
import { buildHardening, summarizeHardening } from '../lib/hardening.js'
import { buildIocPackage, iocText, iocCsv, extractIocs } from '../lib/ioc.js'

const SAMPLE = [
  {
    id: 'f1',
    check: 'sqli',
    title: '布尔注入',
    severity: 'high',
    confidence: 'confirmed',
    target: 'https://target.test/item?id=1',
    parameter: 'id',
    payload: "' AND '1'='1",
    tags: ['sqli'],
    evidence: { techs: ['mysql'], server: 'nginx/1.20' },
  },
  {
    id: 'f2',
    check: 'headers2',
    title: '未设置 CSP',
    severity: 'medium',
    confidence: 'confirmed',
    target: 'https://target.test/',
    tags: ['headers', 'csp'],
    evidence: {},
  },
  {
    id: 'f3',
    check: 'ssrf',
    title: '元数据可达',
    severity: 'critical',
    confidence: 'likely',
    target: 'http://169.254.169.254/latest/meta-data/',
    tags: ['ssrf', 'metadata'],
    evidence: {},
  },
]

test('mapAttack：注入类落到利用阶段并给检测点与反制', () => {
  const m = mapAttack(SAMPLE[0])
  assert.ok(m.chain.some((s) => s.id === 'exploit'))
  assert.ok(m.detection.length > 0)
  assert.ok(m.counter.length > 0)
  assert.ok(/T1190|T1059/.test(m.technique))
})

test('enrichAttack / attackOverview：按阶段聚合', () => {
  const enriched = enrichAttack(SAMPLE)
  assert.ok(enriched[0].attack)
  const overview = attackOverview(enriched)
  const exploit = overview.find((s) => s.id === 'exploit')
  assert.ok(exploit && exploit.count >= 1)
})

test('buildHardening：分层生成整改项并关联发现', () => {
  const hard = buildHardening(SAMPLE)
  assert.ok(hard.items.length >= 2)
  const layers = hard.items.map((i) => i.layer)
  assert.ok(layers.includes('code'))
  assert.ok(hard.byLayer.code.length >= 1)
  const sqli = hard.items.find((i) => /参数化/.test(i.title))
  assert.ok(sqli.linked.some((l) => l.id === 'f1'))
  assert.ok(/ASVS|CWE/.test(sqli.ref))
})

test('summarizeHardening：输出分层计数', () => {
  const hard = buildHardening(SAMPLE)
  const text = summarizeHardening(hard)
  assert.ok(/加固清单/.test(text))
  assert.ok(/代码层/.test(text))
})

test('extractIocs：域名/路径/指纹/载荷哈希提取', () => {
  const iocs = extractIocs(SAMPLE)
  assert.ok(iocs.domains.includes('target.test'))
  assert.ok(iocs.paths.includes('/item'))
  assert.ok(iocs.fingerprints.some((f) => /nginx|mysql/.test(f)))
  assert.ok(iocs.payloads[0].sha256)
})

test('buildIocPackage / text / csv 导出', () => {
  const pkg = buildIocPackage(SAMPLE, { target: 'target.test' })
  assert.equal(pkg.schema, 'peel-ioc/1.0')
  assert.ok(pkg.count.domains >= 1)
  const text = iocText(pkg)
  assert.ok(/domain\t/.test(text))
  const csv = iocCsv(pkg)
  assert.ok(csv.startsWith('"type","value"'))
})
