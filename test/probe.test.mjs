import test from 'node:test'
import assert from 'node:assert/strict'

import { startFixture } from './fixture-server.mjs'
import { makeRuntime, jwtHS256 } from './helpers.mjs'
import { runCheck, CHECKS, similarity, withParam, decodeJwt, forgeJwtNone, crackJwtSecret } from '../lib/probe.js'

async function setup(overrides = {}) {
  const fx = await startFixture()
  try {
    const { rt } = await makeRuntime(overrides)
    await rt.ensureOast()
    return { fx, rt }
  } catch (error) {
    await fx.close()
    throw error
  }
}

test('检查注册表完整', () => {
  for (const name of ['xss', 'sqli', 'ssrf', 'idor', 'authbypass', 'jwt', 'traversal', 'upload', 'openredirect', 'graphql', 'creds', 'headers']) {
    assert.ok(CHECKS[name], `缺少 ${name}`)
  }
})

test('headers：缺安全头 + Cookie 标记', async () => {
  const { fx, rt } = await setup()
  try {
    const r = await runCheck('headers', rt.probeCtx, { url: `${fx.base}/` })
    assert.equal(r.ok, true)
    assert.ok(r.findings.length >= 2)
    assert.ok(r.findings.some((f) => f.check === 'headers'))
    assert.ok(r.findings.some((f) => f.check === 'cookie-flags'))
  } finally {
    await rt.dispose()
    await fx.close()
  }
})

test('xss：原样回显被确认', async () => {
  const { fx, rt } = await setup()
  try {
    const r = await runCheck('xss', rt.probeCtx, { url: `${fx.base}/search?q=1`, param: 'q' })
    assert.equal(r.ok, true)
    assert.equal(r.findings[0].severity, 'high')
    assert.equal(r.findings[0].confidence, 'confirmed')
  } finally {
    await rt.dispose()
    await fx.close()
  }
})

test('sqli：布尔差异 + 时间盲注', async () => {
  const { fx, rt } = await setup()
  try {
    const r = await runCheck('sqli', rt.probeCtx, { url: `${fx.base}/item?id=1`, param: 'id', delaySeconds: 1 })
    assert.equal(r.ok, true)
    assert.ok(r.findings.some((f) => /布尔型/.test(f.title)))
    assert.ok(r.findings.some((f) => /时间盲注/.test(f.title)))
  } finally {
    await rt.dispose()
    await fx.close()
  }
})

test('ssrf：OAST 回连命中', async () => {
  const { fx, rt } = await setup()
  try {
    const r = await runCheck('ssrf', rt.probeCtx, { url: `${fx.base}/proxy?url=x`, param: 'url' })
    assert.equal(r.ok, true)
    assert.ok(r.findings.some((f) => /回连/.test(f.title)), JSON.stringify(r.observed))
  } finally {
    await rt.dispose()
    await fx.close()
  }
})

test('idor：两身份同正文判越权', async () => {
  const { fx, rt } = await setup()
  try {
    const r = await runCheck('idor', rt.probeCtx, {
      url: `${fx.base}/api/user?id=1`,
      param: 'id',
      identities: { a: { cookies: 'sid=a' }, b: { cookies: 'sid=b' } },
    })
    assert.equal(r.ok, true)
    assert.ok(r.findings.length >= 1)
    assert.match(r.findings[0].title, /越权/)
  } finally {
    await rt.dispose()
    await fx.close()
  }
})

test('authbypass：403 被头部/路径绕过', async () => {
  const { fx, rt } = await setup()
  try {
    const r = await runCheck('authbypass', rt.probeCtx, { url: `${fx.base}/admin` })
    assert.equal(r.ok, true)
    assert.ok(r.findings.length >= 1, '应当命中至少一种绕过')
    assert.ok(r.observed.attempts.length > 5)
  } finally {
    await rt.dispose()
    await fx.close()
  }
})

test('traversal：读到 passwd 特征', async () => {
  const { fx, rt } = await setup()
  try {
    const r = await runCheck('traversal', rt.probeCtx, { url: `${fx.base}/download?file=x`, param: 'file' })
    assert.equal(r.ok, true)
    assert.equal(r.findings[0].severity, 'critical')
  } finally {
    await rt.dispose()
    await fx.close()
  }
})

test('openredirect：Location 指向域外', async () => {
  const { fx, rt } = await setup()
  try {
    const r = await runCheck('openredirect', rt.probeCtx, { url: `${fx.base}/redirect?next=/`, param: 'next' })
    assert.equal(r.ok, true)
    assert.equal(r.findings[0].severity, 'medium')
  } finally {
    await rt.dispose()
    await fx.close()
  }
})

test('graphql：内省开启时报告 schema 可读', async () => {
  const { fx, rt } = await setup()
  try {
    const r = await runCheck('graphql', rt.probeCtx, { url: `${fx.base}/graphql` })
    assert.equal(r.ok, true)
    assert.equal(r.findings[0].check, 'graphql')
    assert.equal(r.findings[0].confidence, 'confirmed')
    assert.ok(r.observed.typeCount >= 1)
  } finally {
    await rt.dispose()
    await fx.close()
  }
})

test('upload：默认被 safeOnly 拦住（fail-closed）', async () => {
  const { fx, rt } = await setup({ probe: { safeOnly: true } })
  try {
    const r = await runCheck('upload', rt.probeCtx, { url: `${fx.base}/upload` })
    assert.equal(r.ok, false)
    assert.equal(r.code, 'SAFE_ONLY')
  } finally {
    await rt.dispose()
    await fx.close()
  }
})

test('upload：显式 safeOnly=false 才执行', async () => {
  const { fx, rt } = await setup({ probe: { safeOnly: false } })
  try {
    const r = await runCheck('upload', rt.probeCtx, { url: `${fx.base}/upload`, field: 'file' })
    assert.equal(r.ok, true, JSON.stringify(r))
    assert.ok(r.findings.some((f) => /回读/.test(f.title)))
  } finally {
    await rt.dispose()
    await fx.close()
  }
})

test('upload：safeOnly=false 时上传并回读 marker', async () => {
  const { fx, rt } = await setup({ probe: { safeOnly: false } })
  try {
    const r = await runCheck('upload', rt.probeCtx, { url: `${fx.base}/upload`, field: 'file' })
    assert.equal(r.ok, true, JSON.stringify(r))
    assert.ok(r.observed.accepted)
    assert.ok(r.findings.some((f) => /回读/.test(f.title)))
  } finally {
    await rt.dispose()
    await fx.close()
  }
})

test('creds：弱口令命中', async () => {
  const { fx, rt } = await setup({ probe: { safeOnly: false } })
  try {
    const r = await runCheck('creds', rt.probeCtx, { url: `${fx.base}/login`, creds: [['admin', 'admin']] })
    assert.equal(r.ok, true)
    assert.ok(r.findings.length === 1)
    assert.equal(r.findings[0].severity, 'critical')
  } finally {
    await rt.dispose()
    await fx.close()
  }
})

test('jwt：弱密钥可爆破、alg=none 可伪造', async () => {
  const { fx, rt } = await setup()
  try {
    const token = jwtHS256('secret')
    const crack = await crackJwtSecret(token)
    assert.equal(crack.found, true)
    assert.equal(crack.secret, 'secret')
    const forged = forgeJwtNone(token)
    assert.equal(decodeJwt(forged).header.alg, 'none')
    const r = await runCheck('jwt', rt.probeCtx, { token })
    assert.equal(r.ok, true)
    assert.ok(r.findings.some((f) => /弱密钥/.test(f.title)))
  } finally {
    await rt.dispose()
    await fx.close()
  }
})

test('withParam 替换而非追加', () => {
  assert.equal(withParam('https://a.test/x?id=1', 'id', '2'), 'https://a.test/x?id=2')
})

test('similarity 对整页替换敏感', () => {
  assert.ok(similarity('a b c d', 'a b c d') === 1)
  assert.ok(similarity('a b c d', 'w x y z') < 0.2)
})