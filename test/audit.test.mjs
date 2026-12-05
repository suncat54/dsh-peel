import test from 'node:test'
import assert from 'node:assert/strict'

import { Ledger } from '../lib/audit.js'
import { tempDir } from './helpers.mjs'
import path from 'node:path'
import { promises as fs } from 'node:fs'

test('账本写入后可校验，链尾连续', async () => {
  const dir = await tempDir('peel-ledger-')
  const ledger = new Ledger({ file: path.join(dir, 'audit.jsonl') })
  await ledger.init()
  await ledger.log('a', { n: 1 })
  await ledger.log('b', { n: 2 })
  await ledger.log('c', { n: 3 })
  const res = await ledger.verify()
  assert.equal(res.ok, true)
  assert.equal(res.records, 3)
  const tail = await ledger.tail(2)
  assert.equal(tail.length, 2)
  assert.equal(tail[1].action, 'c')
  await fs.rm(dir, { recursive: true, force: true })
})

test('篡改一行会被 verify 抓到', async () => {
  const dir = await tempDir('peel-ledger-tamper-')
  const file = path.join(dir, 'audit.jsonl')
  const ledger = new Ledger({ file })
  await ledger.init()
  await ledger.log('a', { n: 1 })
  await ledger.log('b', { n: 2 })
  const text = await fs.readFile(file, 'utf8')
  const lines = text.trim().split('\n')
  const rec = JSON.parse(lines[1])
  rec.detail = { n: 999 }
  lines[1] = JSON.stringify(rec)
  await fs.writeFile(file, `${lines.join('\n')}\n`)
  const res = await ledger.verify()
  assert.equal(res.ok, false)
  assert.ok(res.errors.some((e) => /hash mismatch/.test(e)))
  await fs.rm(dir, { recursive: true, force: true })
})

test('删行会被 seq 校验抓到', async () => {
  const dir = await tempDir('peel-ledger-seq-')
  const file = path.join(dir, 'audit.jsonl')
  const ledger = new Ledger({ file })
  await ledger.init()
  for (const i of [1, 2, 3]) await ledger.log(`x${i}`, { i })
  const lines = (await fs.readFile(file, 'utf8')).trim().split('\n')
  await fs.writeFile(file, `${[lines[0], lines[2]].join('\n')}\n`)
  const res = await ledger.verify()
  assert.equal(res.ok, false)
  await fs.rm(dir, { recursive: true, force: true })
})

test('禁用时不落盘', async () => {
  const dir = await tempDir('peel-ledger-off-')
  const ledger = new Ledger({ file: path.join(dir, 'nope.jsonl'), enabled: false })
  await ledger.init()
  const rec = await ledger.log('x', {})
  assert.equal(rec, null)
  assert.equal(ledger.stats().records, 0)
  await fs.rm(dir, { recursive: true, force: true })
})