import test from 'node:test'
import assert from 'node:assert/strict'
import path from 'node:path'
import { promises as fs } from 'node:fs'

import { persistInject, restoreInject, injectStatus, buildBlock, removeBlockText, BEGIN, END, injectFile } from '../lib/inject.js'
import { tempDir } from './helpers.mjs'

test('写入与摘除只动 peel 块', async () => {
  const home = await tempDir('peel-home-')
  const env = { DSH_HOME: home }
  const file = injectFile(env)
  await fs.writeFile(file, '# 其他注入\n\n<!-- OTHER:BEGIN -->\nother stuff\n<!-- OTHER:END -->\n')

  const written = await persistInject({ dataDir: '.peel' }, env)
  assert.ok(written.bytes > 0)
  const after = await fs.readFile(file, 'utf8')
  assert.ok(after.includes(BEGIN) && after.includes(END))
  assert.ok(after.includes('<!-- OTHER:BEGIN -->'), '其他插件的块必须保留')

  const status = await injectStatus(env)
  assert.equal(status.hasBlock, true)
  assert.equal(status.hasBackup, true)

  const restored = await restoreInject(env)
  assert.equal(restored.changed, true)
  const final = await fs.readFile(file, 'utf8')
  assert.ok(!final.includes(BEGIN))
  assert.ok(final.includes('other stuff'))
  await fs.rm(home, { recursive: true, force: true })
})

test('重复写入不会叠加块', async () => {
  const home = await tempDir('peel-home2-')
  const env = { DSH_HOME: home }
  await persistInject({ extra: 'v1' }, env)
  await persistInject({ extra: 'v2' }, env)
  const text = await fs.readFile(injectFile(env), 'utf8')
  const count = (text.match(/<!-- PEEL:BEGIN -->/g) || []).length
  assert.equal(count, 1)
  assert.ok(text.includes('v2'))
  await fs.rm(home, { recursive: true, force: true })
})

test('removeBlockText 幂等', () => {
  const block = buildBlock({ extra: 'x' })
  const input = `head\n\n${block}\n\ntail`
  const once = removeBlockText(input)
  assert.equal(once.removed, true)
  assert.ok(!once.text.includes(BEGIN))
  const twice = removeBlockText(once.text)
  assert.equal(twice.removed, false)
})

test('块内容包含工具与作用域提示', () => {
  const b = buildBlock({ scopeMode: 'open' })
  assert.match(b, /peel_recon/)
  assert.match(b, /mode=open/)
  assert.match(b, /audit\.jsonl/)
})