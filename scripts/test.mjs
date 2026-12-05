#!/usr/bin/env node
/**
 * 跨版本测试入口。
 *
 * `node --test "test/*.test.mjs"` 的 glob 支持是 Node 21+ 才稳定的，
 * 而本仓库声明 node >=18。这里自己枚举文件再交给 test runner，
 * 保证 18/20/22/24 行为一致。
 */
import { spawn } from 'node:child_process'
import { readdirSync } from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const testDir = path.join(root, 'test')

const files = readdirSync(testDir)
  .filter((name) => name.endsWith('.test.mjs'))
  .sort()
  .map((name) => path.join(testDir, name))

if (!files.length) {
  console.error('没有找到测试文件（test/*.test.mjs）')
  process.exit(2)
}

const args = ['--test', ...files]
if (process.argv.includes('--watch')) args.splice(1, 0, '--watch')

const child = spawn(process.execPath, args, { stdio: 'inherit', cwd: root })
child.on('error', (error) => {
  console.error(`启动测试失败：${error.message}`)
  process.exit(1)
})
child.on('exit', (code, signal) => {
  if (signal) {
    console.error(`测试被 ${signal} 终止`)
    process.exit(1)
  }
  process.exit(code ?? 1)
})