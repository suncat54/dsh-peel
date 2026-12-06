/**
 * 批量评估 + 协议补全的端到端自检。
 *
 * 用法（靶场先起好）：
 *   node demo-lab/start-fixture.mjs 38190
 *   node demo-lab/batch-test.mjs
 */
import { createBridge, normalizeUrl } from '../desktop/bridge.mjs'

const CASES = [
  'example.com',
  'https://example.com/a',
  'http://example.com',
  'localhost:8080',
  '127.0.0.1:38190',
  '127.0.0.1',
  'a.b.example.com:8443',
  'HTTP://UPPER.example.com',
]

console.log('=== 协议补全 ===')
for (const raw of CASES) {
  console.log(`  ${raw.padEnd(26)} → ${normalizeUrl(raw)}`)
}

console.log('\n=== 批量评估（1 个合法 + 2 个超范围） ===')
const bridge = createBridge({
  cwd: process.argv[2] || '.',
  onLog: (e) => console.log(`  · ${e.line}`),
  onStage: (ev) => {
    if (ev.name === 'batch') console.log(`  [stage] ${ev.state} ${ev.index || ''}/${ev.total || ''} ${ev.url || ''}`)
  },
})

const res = await bridge.invoke('assessBatch', {
  urls: ['127.0.0.1:38190', 'http://127.0.0.1:9999', 'example.invalid'],
  mode: 'quick',
})

console.log('\n=== 结果 ===')
if (!res.ok) {
  console.log('FAIL', res.error)
} else {
  console.log(`total=${res.data.total} done=${res.data.done} skipped=${res.data.skipped} failed=${res.data.failed}`)
  for (const row of res.data.results) {
    const label = row.skipped ? 'SKIP' : row.ok ? 'OK  ' : 'FAIL'
    console.log(`  ${label} ${row.url}  ${row.ok ? `${row.count} findings` : row.reason || row.error || ''}`)
  }
}

await bridge.dispose()
process.exit(0)