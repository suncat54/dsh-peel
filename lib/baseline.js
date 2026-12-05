/**
 * 配置基线评审（v3）
 *
 * 上线前跑一遍：确认默认姿态是 fail-closed、没有把凭据写进配置、限速还在。
 * 返回 {ok, score, checks[]}；任一 high 不通过即 ok=false。
 */

const LEVELS = { high: 3, medium: 2, low: 1 }

function check(id, level, ok, detail, fix) {
  return { id, level, ok: Boolean(ok), detail, fix: ok ? '' : fix }
}

/**
 * @param {object} opts {cfg, configText, scopeText, scopeFile}
 */
export function auditConfig({ cfg, configText = '', scopeText = '', scopeFile = '' } = {}) {
  const checks = []
  const open = cfg.scopeMode === 'open'
  checks.push(
    check('scope-mode', 'high', !open, open ? 'scopeMode=open：不做目标校验' : 'scopeMode=guard', '改回 guard，并把目标写进 peel.scope.json'),
  )
  checks.push(
    check(
      'authorization',
      'high',
      Boolean(scopeText && /"reference"\s*:\s*"[^"]+"/.test(scopeText) && /"expiresAt"\s*:\s*"[^"]+"/.test(scopeText)),
      scopeText ? '已配置 authorization.reference/expiresAt' : '缺少 scope 文件或授权字段',
      '在 peel.scope.json 填 authorization.reference 与 expiresAt（报告会引用）',
    ),
  )
  checks.push(
    check('rate-limit', 'medium', Number(cfg.http.ratePerSecond) > 0, `ratePerSecond=${cfg.http.ratePerSecond}`, '设为 1–20；0 表示不限速，只应在隔离靶场使用'),
  )
  checks.push(
    check('preset', 'medium', cfg.preset !== 'intense', `preset=${cfg.preset}`, 'intense 不限速、高并发，仅限隔离靶场；默认用 balanced'),
  )
  checks.push(
    check('concurrency', 'medium', Number(cfg.http.concurrency) <= 32, `concurrency=${cfg.http.concurrency}`, '生产窗口建议 ≤16'),
  )
  checks.push(
    check('safe-only', 'high', cfg.probe.safeOnly !== false, `safeOnly=${cfg.probe.safeOnly}`, '保持 true；破坏性检查需显式关闭并记录窗口'),
  )
  checks.push(
    check('proof-only', 'low', cfg.probe.proofOnly !== false, `proofOnly=${cfg.probe.proofOnly}`, '保持 true：利用只证明存在，不取业务数据'),
  )
  checks.push(
    check('tls-verify', 'high', cfg.http.insecureTLS !== true, `insecureTLS=${cfg.http.insecureTLS}`, '关闭 insecureTLS；自签靶场用单独 profile'),
  )
  checks.push(
    check(
      'proxy-credentials',
      'high',
      !/https?:\/\/[^\s:@/]+:[^\s@/]+@/i.test(configText),
      '配置文件里没有明文代理口令',
      '代理口令改用环境变量 PEEL_PROXY，不要把 user:pass 写进仓库',
    ),
  )
  checks.push(
    check(
      'cookies-on-disk',
      'high',
      !/"cookies"\s*:\s*"[^"]+"/i.test(configText),
      '配置文件里没有明文 Cookie',
      'Cookie/Token 放本地未跟踪文件或环境变量，报告里只留身份标签',
    ),
  )
  checks.push(check('audit-ledger', 'medium', cfg.audit?.enabled !== false, `audit.enabled=${cfg.audit?.enabled}`, '保持账本开启，交付时跑 peel ledger verify'))
  checks.push(check('hash-chain', 'low', cfg.audit?.hashChain !== false, `hashChain=${cfg.audit?.hashChain}`, '保持哈希链，改行/删行才能被发现'))

  const failed = checks.filter((c) => !c.ok)
  const score = Math.max(0, 100 - failed.reduce((sum, c) => sum + LEVELS[c.level] * 10, 0))
  return {
    ok: !failed.some((c) => c.level === 'high'),
    score,
    checks,
    failed,
    scopeFile,
  }
}

export function summarizeAudit(result) {
  const lines = [`config audit  score=${result.score}  ${result.ok ? 'PASS' : 'FAIL'}`]
  for (const c of result.checks) lines.push(`${c.ok ? 'ok  ' : 'FAIL'} ${c.id.padEnd(18)} [${c.level}] ${c.detail}${c.ok ? '' : ` → ${c.fix}`}`)
  return lines.join('\n')
}