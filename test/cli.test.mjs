import test from 'node:test'
import assert from 'node:assert/strict'
import path from 'node:path'
import { spawnSync } from 'node:child_process'
import { promises as fs } from 'node:fs'
import { fileURLToPath } from 'node:url'

import { tempDir } from './helpers.mjs'

const here = path.dirname(fileURLToPath(import.meta.url))
const bin = path.resolve(here, '..', 'bin', 'peel.js')

function run(args, cwd) {
  return spawnSync(process.execPath, [bin, ...args], { cwd, encoding: 'utf8', env: { ...process.env, PEEL_AUDIT: 'false' } })
}

test('peel init 生成 scope 与配置', async () => {
  const cwd = await tempDir('peel-cli-')
  const res = run(['init', '--host', 'fixture.test'], cwd)
  assert.equal(res.status, 0, res.stderr)
  const scope = JSON.parse(await fs.readFile(path.join(cwd, 'peel.scope.json'), 'utf8'))
  assert.equal(scope.targets[0].host, 'fixture.test')
  assert.ok(await fs.stat(path.join(cwd, 'peel.config.json')))
  await fs.rm(cwd, { recursive: true, force: true })
})

test('guard 模式按清单放行/拦截，open 需显式开启', async () => {
  const cwd = await tempDir('peel-cli-scope-')
  run(['init', '--host', 'fixture.test'], cwd)
  const ok = run(['scope', 'check', 'https://fixture.test/api/x'], cwd)
  assert.equal(ok.status, 0, ok.stdout + ok.stderr)
  assert.match(ok.stdout, /allowed/)

  const denied = run(['scope', 'check', 'https://evil.test/'], cwd)
  assert.equal(denied.status, 3)
  assert.match(denied.stdout, /"allowed": false/)

  const open = run(['scope', 'check', 'https://evil.test/', '--scope-mode', 'open'], cwd)
  assert.equal(open.status, 0)
  assert.match(open.stdout, /"allowed": true/)
  await fs.rm(cwd, { recursive: true, force: true })
})

test('peel report --preview 在无发现时给出说明', async () => {
  const cwd = await tempDir('peel-cli-report-')
  run(['init', '--host', 'fixture.test'], cwd)
  const res = run(['report', '--preview'], cwd)
  assert.equal(res.status, 0, res.stderr)
  assert.match(res.stdout, /未发现可确认问题/)
  await fs.rm(cwd, { recursive: true, force: true })
})

test('peel ledger verify 对新账本返回 ok', async () => {
  const cwd = await tempDir('peel-cli-ledger-')
  run(['init', '--host', 'fixture.test'], cwd)
  const res = run(['ledger', 'verify'], cwd)
  assert.equal(res.status, 0, res.stdout + res.stderr)
  assert.match(res.stdout, /"ok": true/)
  await fs.rm(cwd, { recursive: true, force: true })
})

test('peel audit-config：未初始化失败，init 后通过', async () => {
  const cwd = await tempDir('peel-cli-audit-')
  const before = run(['audit-config'], cwd)
  assert.equal(before.status, 1, before.stdout + before.stderr)
  assert.match(before.stdout, /FAIL/)

  run(['init', '--host', 'fixture.test'], cwd)
  const after = run(['audit-config'], cwd)
  assert.equal(after.status, 0, after.stdout)
  assert.match(after.stdout, /PASS/)
  await fs.rm(cwd, { recursive: true, force: true })
})

test('peel export 生成交付包与 manifest', async () => {
  const cwd = await tempDir('peel-cli-export-')
  run(['init', '--host', 'fixture.test'], cwd)
  const res = run(['export', '--out', 'bundle'], cwd)
  assert.equal(res.status, 0, res.stdout + res.stderr)
  const manifest = JSON.parse(await fs.readFile(path.join(cwd, 'bundle', 'manifest.json'), 'utf8'))
  assert.ok(manifest.files.some((f) => f.path === 'report.md'))
  assert.ok(manifest.files.some((f) => f.path === 'report.json'))
  assert.match(manifest.manifestSha256, /^[0-9a-f]{64}$/)
  await fs.rm(cwd, { recursive: true, force: true })
})

test('未知命令退出码 2', async () => {
  const cwd = await tempDir('peel-cli-unknown-')
  const res = run(['nonsense'], cwd)
  assert.equal(res.status, 2)
  await fs.rm(cwd, { recursive: true, force: true })
})