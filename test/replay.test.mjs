import test from 'node:test'
import assert from 'node:assert/strict'

import { startFixture } from './fixture-server.mjs'
import { makeRuntime } from './helpers.mjs'
import { requestFromLedgerRecord, requestsFromHar, diffReplay, parseLedgerText, replayLedger } from '../lib/replay.js'

test('requestFromLedgerRecord：还原方法/URL/头/体', () => {
  const req = requestFromLedgerRecord({ seq: 7, ts: 't', action: 'probe', target: 'https://a.test/x', method: 'POST', body: 'a=1' })
  assert.equal(req.url, 'https://a.test/x')
  assert.equal(req.method, 'POST')
  assert.equal(req.seq, 7)
})

test('requestsFromHar：读 entries', () => {
  const har = {
    log: {
      entries: [
        { request: { method: 'GET', url: 'https://a.test/y', headers: [{ name: 'X-A', value: '1' }] } },
      ],
    },
  }
  const [req] = requestsFromHar(har)
  assert.equal(req.method, 'GET')
  assert.equal(req.headers['X-A'], '1')
})

test('diffReplay：状态变化 / 长度差 / 相似度 / 标记', () => {
  const before = { status: 200, length: 10, text: 'hello peel' }
  const after = { status: 404, length: 3, text: 'nope' }
  const d = diffReplay(before, after, { marker: 'peel' })
  assert.equal(d.statusChanged, true)
  assert.equal(d.lengthDelta, -7)
  assert.equal(d.markerPresent, false)
  assert.ok(d.similarity >= 0)
})

test('parseLedgerText：解析 JSONL，坏行跳过', () => {
  const rows = parseLedgerText('{"seq":1,"action":"probe","target":"https://a.test"}\nnot-json\n')
  assert.equal(rows.length, 1)
  assert.equal(rows[0].action, 'probe')
})

test('replayLedger：按 action/target 过滤并重放', async () => {
  const fx = await startFixture()
  try {
    const { rt } = await makeRuntime()
    const records = [
      { seq: 1, action: 'probe', target: `${fx.base}/ratelimit`, method: 'GET' },
      { seq: 2, action: 'http.error', target: 'https://example.com', method: 'GET' },
    ]
    const result = await replayLedger(rt.http, { records, filter: { action: 'probe' } })
    assert.equal(result.total, 1)
    assert.equal(result.results[0].replay.status, 200)
    await rt.dispose()
  } finally {
    await fx.close()
  }
})
