import test from 'node:test'
import assert from 'node:assert/strict'

import { withFixture } from './helpers.mjs'
import { runAssessment, ASSESSMENT_READONLY_CHECKS } from '../lib/assessment.js'

test('一键评估：串联指纹/收录/暴露面/无参数只读探测', async () => {
  await withFixture(async ({ fixture, rt }) => {
    const res = await runAssessment(rt, { url: `${fixture.base}/` })

    assert.equal(res.base, new URL(`${fixture.base}/`).origin)
    assert.ok(res.elapsedMs >= 0)

    // 指纹与收录不报错
    assert.ok(res.steps.fingerprint, '应有指纹步骤')
    assert.equal(res.steps.fingerprint.error, undefined)
    assert.ok(res.steps.crawl, '应有收录步骤')
    assert.ok(res.steps.crawl.total >= 0)

    // 暴露面模板跑过
    assert.ok(res.steps.templates.tested >= 0)

    // 只跑登记的无参数只读检查
    const ran = res.steps.probes.map((p) => p.check)
    assert.deepEqual(ran, ASSESSMENT_READONLY_CHECKS)
    for (const p of res.steps.probes) {
      assert.ok(typeof p.ok === 'boolean')
      assert.ok(Array.isArray(p.findings))
    }

    // 破坏性检查不进入自动评估
    assert.ok(!ran.includes('upload'))
    assert.ok(!ran.includes('creds'))

    // 命令级强制收敛
    assert.equal(rt.cfg.probe.safeOnly, true)
    assert.equal(rt.cfg.probe.proofOnly, true)

    assert.ok(res.summary.total >= 0)
    assert.ok(Array.isArray(res.findings))
  })
})

test('评估强制收敛：即便配置放开，也保持 safeOnly/proofOnly', async () => {
  await withFixture(async ({ fixture, rt }) => {
    rt.cfg.probe.safeOnly = false
    rt.cfg.probe.proofOnly = false
    await runAssessment(rt, { url: `${fixture.base}/` })
    assert.equal(rt.cfg.probe.safeOnly, true)
    assert.equal(rt.cfg.probe.proofOnly, true)
  })
})

test('缺少 url 时抛错', async () => {
  await withFixture(async ({ rt }) => {
    await assert.rejects(() => runAssessment(rt, {}), /缺少 url/)
  })
})
