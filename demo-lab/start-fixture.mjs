/**
 * 本地靶场启动器（演示用）。
 * 用法：node demo-lab/start-fixture.mjs [端口]
 * 起一个故意存在漏洞的 HTTP 服务，只在 127.0.0.1 上监听。
 */
import { startFixture } from '../test/fixture-server.mjs'

const port = Number(process.argv[2] || 38190)
const fx = await startFixture({ port, host: '127.0.0.1' })
console.log(`FIXTURE_READY ${fx.base}`)
console.log('靶场已启动，Ctrl+C 停止。')

process.on('SIGINT', async () => {
  await fx.close()
  process.exit(0)
})