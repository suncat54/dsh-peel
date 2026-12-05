/** 测试公共工具：临时目录 + 启动 fixture 的 runtime。 */
import os from 'node:os'
import path from 'node:path'
import { createHmac } from 'node:crypto'
import { promises as fs } from 'node:fs'
import { startFixture } from './fixture-server.mjs'
import { createRuntime } from '../lib/runtime.js'

export async function tempDir(prefix = 'peel-test-') {
  return fs.mkdtemp(path.join(os.tmpdir(), prefix))
}

export async function makeRuntime(overrides = {}) {
  const cwd = await tempDir()
  const rt = await createRuntime({
    cwd,
    overrides: { scopeMode: 'open', audit: { enabled: true }, quiet: false, ...overrides },
    env: {},
  })
  return { rt, cwd }
}

export async function withFixture(fn) {
  const fixture = await startFixture()
  const { rt, cwd } = await makeRuntime()
  try {
    return await fn({ fixture, rt, cwd })
  } finally {
    await rt.dispose()
    await fixture.close()
    await fs.rm(cwd, { recursive: true, force: true }).catch(() => {})
  }
}

export function jwtHS256(secret = 'secret', payload = { sub: '1', role: 'admin' }) {
  const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url')
  const head = b64({ alg: 'HS256', typ: 'JWT' })
  const body = b64(payload)
  const sig = createHmac('sha256', secret).update(`${head}.${body}`).digest('base64url')
  return `${head}.${body}.${sig}`
}