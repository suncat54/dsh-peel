/**
 * v4.1 深度验证层测试
 *
 * 覆盖：
 *   - diff.js：归一化 / 上下文判定 / 置信度打分 / 噪声地板
 *   - probe.js 新增检查：cmdi / xxe / lfi / java
 * 全部跑在进程内靶场上，不依赖外网。
 */
import test from 'node:test'
import assert from 'node:assert/strict'
import os from 'node:os'
import path from 'node:path'
import { promises as fs } from 'node:fs'

import { startFixture } from './fixture-server.mjs'
import { makeRuntime } from './helpers.mjs'
import { runCheck } from '../lib/probe.js'
import {
  compareToBaseline,
  diceSimilarity,
  gradeConfidence,
  normalizeForCompare,
  reflectionContext,
  sampleBaseline,
} from '../lib/diff.js'
import { JAVA_FINGERPRINTS, fingerprintHit, summarizeJava } from '../lib/java.js'
import { dictionaryStats, loadWordlistDir, resolveWordlist } from '../lib/wordlists.js'
import { TEMPLATES } from '../lib/templates.js'
import { scanText, structuralCheck } from '../lib/secrets.js'
import { scanTextDeep, taintScan } from '../lib/sast.js'
import { detectTyposquat, typosquatFindings } from '../lib/sca.js'

async function setup() {
  const fx = await startFixture()
  const { rt } = await makeRuntime()
  await rt.ensureOast()
  return { fx, rt }
}

test('diff：归一化去掉时间戳/长随机串，保留结构', () => {
  const a = 'user 1234567890 action=view item=req-6f1c2f0e-1111-4a2b-8c3d-9e0f1a2b3c4d status=ok'
  const b = 'user 9876543210 action=view item=req-0a1b2c3d-2222-4b3c-9d4e-af5b6c7d8e9f status=ok'
  const na = normalizeForCompare(a)
  assert.ok(na.includes('‹ts›'), na)
  assert.ok(na.includes('‹uuid›'), na)
  // 只有易变 token 不同 → 归一化后视为同一个页面（否则每次刷新都会被判成"差异"）
  assert.equal(diceSimilarity(a, b), 1)
  // 结构不同仍然要被识别出来
  assert.ok(diceSimilarity('a b c d e f', 'a b c d e f') === 1)
  assert.ok(diceSimilarity('orders payments invoices', 'login password reset') < 0.2)
})

test('diff：回显上下文判定（文本 / 属性 / 注释 / 脚本）', () => {
  const payload = '<script>alert(1)</script>'
  const inText = reflectionContext(`<div>you searched: ${payload}</div>`, payload)
  assert.equal(inText.context, 'html-text')
  assert.equal(inText.executable, true)

  const attrPayload = '"><img src=x onerror=alert(1)>'
  const inAttr = reflectionContext(`<a href="${attrPayload}">x</a>`, attrPayload)
  assert.equal(inAttr.context, 'attr-double')
  assert.equal(inAttr.executable, true)

  const comment = reflectionContext(`<!-- ${payload} -->`, payload)
  assert.equal(comment.context, 'comment')
  assert.equal(comment.executable, false)

  const inScript = reflectionContext(`<script>var q = 1; ${payload}</script>`, payload)
  assert.equal(inScript.context, 'script-block')
  assert.equal(inScript.executable, true)

  const encoded = reflectionContext('<div>&lt;script&gt;alert(1)&lt;/script&gt;</div>', payload)
  assert.equal(encoded.context, 'encoded')
  assert.equal(encoded.executable, false)
})

test('diff：置信度分级由信号决定', () => {
  const strong = gradeConfidence({ marker: true, control: true, repeats: 2 })
  assert.equal(strong.level, 'confirmed')
  const weak = gradeConfidence({ echo: { raw: true, executable: false, context: 'html-text' }, noise: 1 })
  assert.equal(weak.level, 'tentative')
  const refuted = gradeConfidence({ refuted: true })
  assert.equal(refuted.level, 'tentative')
  const noisy = gradeConfidence({ control: true, repeats: 2, noise: 0.4 })
  assert.ok(noisy.score < gradeConfidence({ control: true, repeats: 2, noise: 1 }).score)
})

test('diff：基线噪声地板与差异判定', async () => {
  const { fx, rt } = await setup()
  try {
    const baseline = await sampleBaseline(rt.probeCtx, `${fx.base}/`, { samples: 2 })
    assert.equal(baseline.noise.minSimilarity, 1)
    const same = await rt.probeCtx.http.get(`${fx.base}/`)
    assert.equal(compareToBaseline(baseline, same).above, false)
    const other = await rt.probeCtx.http.get(`${fx.base}/item?id=1`)
    assert.equal(compareToBaseline(baseline, other).above, true)
  } finally {
    await rt.dispose()
    await fx.close()
  }
})

test('cmdi：算术展开被求值才算命令注入', async () => {
  const { fx, rt } = await setup()
  try {
    const r = await runCheck('cmdi', rt.probeCtx, { url: `${fx.base}/cmd?c=1`, param: 'c', delaySeconds: 1 })
    assert.equal(r.ok, true, JSON.stringify(r))
    const hit = r.findings.find((f) => /命令注入/.test(f.title))
    assert.ok(hit, JSON.stringify(r.findings))
    assert.equal(hit.severity, 'critical')
    assert.equal(hit.evidence.arithmeticEvaluated, true)
  } finally {
    await rt.dispose()
    await fx.close()
  }
})

test('xxe：文件读取特征命中', async () => {
  const { fx, rt } = await setup()
  try {
    const r = await runCheck('xxe', rt.probeCtx, { url: `${fx.base}/xxe` })
    assert.equal(r.ok, true, JSON.stringify(r))
    assert.ok(r.findings.some((f) => /XXE 文件读取/.test(f.title)), JSON.stringify(r.findings))
  } finally {
    await rt.dispose()
    await fx.close()
  }
})

test('xxe：外部实体回连（OAST）', async () => {
  const { fx, rt } = await setup()
  try {
    const r = await runCheck('xxe', rt.probeCtx, { url: `${fx.base}/xxe`, body: '<?xml version="1.0"?><peel>&xxe;</peel>' })
    assert.equal(r.ok, true, JSON.stringify(r))
    assert.ok(r.findings.some((f) => /带外回传/.test(f.title)), JSON.stringify(r.findings))
  } finally {
    await rt.dispose()
    await fx.close()
  }
})

test('lfi：wrapper / 穿越写法读到文件', async () => {
  const { fx, rt } = await setup()
  try {
    const r = await runCheck('lfi', rt.probeCtx, { url: `${fx.base}/file?name=x`, param: 'name' })
    assert.equal(r.ok, true, JSON.stringify(r))
    const hit = r.findings[0]
    assert.ok(hit, JSON.stringify(r))
    assert.match(hit.title, /本地文件包含/)
    assert.equal(hit.severity, 'critical')
  } finally {
    await rt.dispose()
    await fx.close()
  }
})

test('java：指纹命中 Actuator/Jolokia/Nacos/Shiro/Fastjson', async () => {
  const { fx, rt } = await setup()
  try {
    const r = await runCheck('java', rt.probeCtx, { url: `${fx.base}/` })
    assert.equal(r.ok, true, JSON.stringify(r))
    const titles = r.findings.map((f) => f.title).join(' | ')
    for (const needle of ['Actuator', 'Jolokia', 'Nacos', 'Shiro', 'Fastjson']) {
      assert.match(titles, new RegExp(needle), `缺少 ${needle}：${titles}`)
    }
    assert.match(summarizeJava(r.observed), /shiro=present/)
    assert.ok(r.observed.hits.length >= 4)
  } finally {
    await rt.dispose()
    await fx.close()
  }
})

test('java：指纹表自身可被 matcher 驱动', () => {
  const envFp = JAVA_FINGERPRINTS.find((f) => f.id === 'spring-actuator-env')
  assert.ok(fingerprintHit(envFp, { status: 200, text: '{"propertySources":[]}', headers: {} }))
  assert.equal(fingerprintHit(envFp, { status: 404, text: 'nope', headers: {} }), false)
})

test('词表：扩容 + 外部字典并入', async () => {
  const stats = dictionaryStats()
  assert.ok(stats.dirs > 400, `dirs=${stats.dirs}`)
  assert.ok(stats.java > 100, `java=${stats.java}`)
  assert.ok(resolveWordlist('java').includes('jolokia/list'))
  assert.ok(stats.creds >= 10)

  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'peel-words-'))
  await fs.writeFile(path.join(dir, 'dirs.txt'), '# 注释\ncustom-admin\ncustom-api\n')
  await fs.writeFile(path.join(dir, 'passwords.lst'), 'hunter2\n')
  try {
    const loaded = await loadWordlistDir(dir)
    assert.deepEqual(loaded.lists.dirs, ['custom-admin', 'custom-api'])
    assert.ok(resolveWordlist('dirs').includes('custom-admin'))
    assert.ok(resolveWordlist('passwords').includes('hunter2'))
    assert.equal(loaded.errors.length, 0)
  } finally {
    await fs.rm(dir, { recursive: true, force: true })
  }
})

test('模板：Java / 中间件覆盖面已扩充', () => {
  const ids = new Set(TEMPLATES.map((t) => t.id))
  assert.equal(ids.size, TEMPLATES.length, 'id 必须唯一')
  for (const id of ['jolokia-list', 'spring-gateway-routes', 'nacos-console', 'druid-console', 'h2-console', 'docker-registry', 'rabbitmq-api']) {
    assert.ok(ids.has(id), `缺少模板 ${id}`)
  }
  assert.ok(TEMPLATES.length >= 50, `templates=${TEMPLATES.length}`)
})

test('secrets：结构校验 + 示例值降级 + 环境变量引用不误报', () => {
  const good = structuralCheck('jwt', 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc')
  assert.equal(good.ok, false, '第三段长度不足应判为结构异常')
  const jwt = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U'
  assert.equal(structuralCheck('jwt', jwt).ok, true)

  const text = [
    'aws_access_key_id = "AKIAIOSFODNN7EXAMPLE"',
    'db_password = "${DB_PASSWORD}"',
    'token = "<insert-token-here>"',
    `github = "ghp_9fK2mQ7xT1vR4bN8cL3pW6yZ0sD5hJ2kE8uA"`,
  ].join('\n')
  const hits = scanText(text, { source: 'app.js' })
  const aws = hits.find((h) => h.rule === 'aws-access-key-id')
  assert.ok(aws, '示例 key 仍应被发现')
  assert.equal(aws.confidence, 'tentative')
  assert.ok(aws.tags.includes('example-value'))
  const gh = hits.find((h) => h.rule === 'github-token')
  assert.equal(gh.confidence, 'confirmed')
  assert.ok(!hits.some((h) => h.rule === 'generic-secret' && /\$\{DB_PASSWORD\}/.test(h.masked)))
})

test('sast：同文件污点追踪 source → sink', () => {
  const code = [
    'const express = require("express")',
    'app.get("/x", (req, res) => {',
    '  const term = req.query.term',
    '  const sql = "SELECT * FROM t WHERE a = " + term',
    '  db.query(sql, (e, rows) => res.json(rows))',
    '})',
  ].join('\n')
  const hits = taintScan(code, { file: 'app.js', language: 'javascript' })
  const flow = hits.find((h) => h.rule === 'taint-flow' && /SQL/.test(h.title))
  assert.ok(flow, JSON.stringify(hits))
  assert.equal(flow.cwe, 'CWE-89')
  assert.equal(flow.flow.source.var, 'sql')
  assert.deepEqual(flow.flow.source.origin, ['term'], '应记录污点来源链')
  assert.ok(scanTextDeep(code, { file: 'app.js' }).some((h) => h.rule === 'js-sql-concat' || h.rule === 'taint-flow'))
})

test('sca：拼写欺骗初筛', () => {
  const list = [
    { ecosystem: 'npm', name: 'express', version: '4.18.0', manifest: 'package.json' },
    { ecosystem: 'npm', name: 'expres', version: '1.0.0', manifest: 'package.json' },
    { ecosystem: 'pypi', name: 'reqeusts', version: '0.0.1', manifest: 'requirements.txt' },
  ]
  const hits = detectTyposquat(list)
  assert.equal(hits.length, 2)
  assert.ok(hits.some((h) => h.name === 'expres' && h.suspectOf === 'express' && h.kind === 'typo'))
  assert.ok(hits.some((h) => h.name === 'reqeusts' && h.suspectOf === 'requests'))
  const findings = typosquatFindings(hits, { root: '/repo' })
  assert.equal(findings[0].confidence, 'tentative')
  assert.equal(findings.length, 2)
})