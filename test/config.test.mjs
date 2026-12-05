import test from 'node:test'
import assert from 'node:assert/strict'
import path from 'node:path'
import { promises as fs } from 'node:fs'
import os from 'node:os'

import { loadConfig, envOverrides, validateConfig, deepMerge, ConfigError, DEFAULT_CONFIG, resolveDataPaths } from '../lib/config.js'

test('deepMerge 递归合并且不污染原对象', () => {
  const base = { a: { b: 1, c: 2 }, d: 3 }
  const out = deepMerge(base, { a: { c: 9 } })
  assert.deepEqual(out, { a: { b: 1, c: 9 }, d: 3 })
  assert.equal(base.a.c, 2)
})

test('envOverrides 解析布尔与数字', () => {
  const o = envOverrides({ PEEL_TIMEOUT_MS: '1234', PEEL_QUIET: 'true', PEEL_SCOPE_MODE: 'open' })
  assert.equal(o.http.timeoutMs, 1234)
  assert.equal(o.quiet, true)
  assert.equal(o.scopeMode, 'open')
})

test('envOverrides 拒绝非法枚举', () => {
  assert.throws(() => envOverrides({ PEEL_SCOPE_MODE: 'wild' }), ConfigError)
})

test('validateConfig 报出字段路径', () => {
  const cfg = deepMerge({}, DEFAULT_CONFIG)
  cfg.http.concurrency = 0
  try {
    validateConfig(cfg)
    assert.fail('应当抛错')
  } catch (error) {
    assert.equal(error.path, 'http.concurrency')
  }
})

test('loadConfig 读取文件并合并环境与覆盖', async () => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'peel-cfg-'))
  await fs.writeFile(path.join(dir, 'peel.config.json'), JSON.stringify({ http: { timeoutMs: 2222 } }))
  const cfg = await loadConfig({ cwd: dir, env: { PEEL_QUIET: 'true' }, overrides: { http: { retries: 7 } } })
  assert.equal(cfg.http.timeoutMs, 2222)
  assert.equal(cfg.http.retries, 7)
  assert.equal(cfg.quiet, true)
  assert.ok(cfg.configFile.endsWith('peel.config.json'))
  await fs.rm(dir, { recursive: true, force: true })
})

test('loadConfig 对坏 JSON 抛 ConfigError', async () => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'peel-cfg-bad-'))
  await fs.writeFile(path.join(dir, 'peel.config.json'), '{oops')
  await assert.rejects(() => loadConfig({ cwd: dir, env: {} }), ConfigError)
  await fs.rm(dir, { recursive: true, force: true })
})

test('resolveDataPaths 落在 cwd 下', () => {
  const cfg = { cwd: '/tmp/x', dataDir: '.peel', audit: { file: 'audit.jsonl' }, report: { dir: 'reports' }, scopeFile: 'peel.scope.json' }
  const p = resolveDataPaths(cfg)
  assert.ok(p.auditFile.endsWith('audit.jsonl'))
  assert.ok(p.reportDir.endsWith('reports'))
  assert.ok(p.scopeFile.endsWith('peel.scope.json'))
})

test('默认 dryRun 关闭且无风险告警', () => {
  const cfg = validateConfig(deepMerge({}, DEFAULT_CONFIG))
  assert.equal(cfg.dryRun, false)
  assert.deepEqual(cfg.__warnings, [])
})

test('PEEL_DRY_RUN 环境变量解析为布尔', () => {
  assert.equal(envOverrides({ PEEL_DRY_RUN: 'true' }).dryRun, true)
  assert.equal(envOverrides({ PEEL_DRY_RUN: 'false' }).dryRun, false)
})

test('危险旋钮进入 __warnings', () => {
  const cfg = deepMerge(deepMerge({}, DEFAULT_CONFIG), {
    scopeMode: 'open',
    preset: 'intense',
    probe: { safeOnly: false, proofOnly: false },
    http: { insecureTLS: true, ratePerSecond: 0 },
  })
  validateConfig(cfg)
  const joined = cfg.__warnings.join(' | ')
  assert.ok(joined.includes('scopeMode=open'))
  assert.ok(joined.includes('preset=intense'))
  assert.ok(joined.includes('safeOnly=false'))
  assert.ok(joined.includes('proofOnly=false'))
  assert.ok(joined.includes('insecureTLS=true'))
  assert.ok(joined.includes('ratePerSecond=0'))
})