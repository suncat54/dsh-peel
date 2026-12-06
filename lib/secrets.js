/**
 * 凭据与密钥扫描（gitleaks / trufflehog 思路的白帽子集）
 *
 * 原则：
 *   1. 只发现、不验证、不使用。扫描结果只用于"该轮换了"的提醒。
 *   2. 输出默认打码（前 4 + 后 4），避免把密钥二次写进报告/模型上下文。
 *   3. 规则分三类：产品固定前缀（高置信）、连接串/私钥（高置信）、关键词 + 熵（中置信）。
 *
 * 适用对象：目标页面/JS、source map、以及本地仓库/目录（甲方代码审计）。
 */
import fs from 'node:fs/promises'
import path from 'node:path'
import { fingerprint, nowIso } from './util.js'

// ── 规则集 ───────────────────────────────────────────────────────────────
const R = (id, name, severity, regex, opts = {}) => ({
  id,
  name,
  severity,
  regex,
  group: opts.group || 0,
  entropy: opts.entropy || 0,
  keywords: opts.keywords || [],
  allow: opts.allow || [],
  tags: opts.tags || [],
})

export const SECRET_RULES = [
  R('aws-access-key-id', 'AWS Access Key ID', 'critical', /\b(AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b/g, { tags: ['cloud'] }),
  R('aws-secret-key', 'AWS Secret Access Key', 'critical', /(?:aws_secret_access_key|aws_secret|secret_access_key)\s*[:=]\s*["']?([A-Za-z0-9/+=]{40})["']?/gi, { group: 1, entropy: 3.5, tags: ['cloud'] }),
  R('gcp-api-key', 'Google API Key', 'high', /\bAIza[0-9A-Za-z_-]{35}\b/g, { tags: ['cloud'] }),
  R('gcp-oauth-secret', 'Google OAuth Client Secret', 'high', /\bGOCSPX-[0-9A-Za-z_-]{28}\b/g, { tags: ['cloud'] }),
  R('gcp-service-account', 'Google 服务账号私钥', 'critical', /"type"\s*:\s*"service_account"[\s\S]{0,400}?"private_key"\s*:\s*"-----BEGIN PRIVATE KEY-----/g, { tags: ['cloud', 'private-key'] }),
  R('azure-storage-key', 'Azure Storage 连接串', 'critical', /DefaultEndpointsProtocol=https?;AccountName=[^;]{3,64};AccountKey=([A-Za-z0-9+/=]{40,})/g, { group: 1, tags: ['cloud'] }),
  R('aliyun-access-key', '阿里云 AccessKey ID', 'critical', /\bLTAI[0-9A-Za-z]{12,20}\b/g, { tags: ['cloud'] }),
  R('tencent-secret-id', '腾讯云 SecretId', 'high', /\bAKID[0-9A-Za-z]{32}\b/g, { tags: ['cloud'] }),
  R('github-token', 'GitHub Token', 'critical', /\bgh[pousr]_[A-Za-z0-9]{36,255}\b/g, { tags: ['scm'] }),
  R('github-fine-grained', 'GitHub Fine-grained Token', 'critical', /\bgithub_pat_[A-Za-z0-9_]{60,255}\b/g, { tags: ['scm'] }),
  R('gitlab-token', 'GitLab Token', 'critical', /\bglpat-[A-Za-z0-9_-]{20,64}\b/g, { tags: ['scm'] }),
  R('bitbucket-app-password', 'Bitbucket App Password', 'high', /\bATBB[A-Za-z0-9]{8,}[A-Za-z0-9_-]{20,}/g, { tags: ['scm'] }),
  R('slack-token', 'Slack Token', 'critical', /\bxox[baprs]-[0-9A-Za-z-]{10,}/g, { tags: ['im'] }),
  R('slack-webhook', 'Slack Webhook', 'high', /https:\/\/hooks\.slack\.com\/services\/T[A-Za-z0-9_]+\/B[A-Za-z0-9_]+\/[A-Za-z0-9_]{20,}/g, { tags: ['im'] }),
  R('discord-webhook', 'Discord Webhook', 'high', /https:\/\/(?:ptb\.|canary\.)?discord(?:app)?\.com\/api\/webhooks\/\d{17,20}\/[A-Za-z0-9_-]{60,}/g, { tags: ['im'] }),
  R('telegram-bot-token', 'Telegram Bot Token', 'high', /\b\d{8,10}:AA[0-9A-Za-z_-]{33}\b/g, { tags: ['im'] }),
  R('stripe-secret', 'Stripe Secret Key', 'critical', /\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{20,}\b/g, { tags: ['payment'] }),
  R('stripe-webhook-secret', 'Stripe Webhook Secret', 'high', /\bwhsec_[0-9A-Za-z]{20,}\b/g, { tags: ['payment'] }),
  R('paypal-client-secret', 'PayPal Client Secret', 'high', /(?:paypal[_-]?(?:client[_-]?)?secret)\s*[:=]\s*["']?([A-Za-z0-9_-]{40,})/gi, { group: 1, tags: ['payment'] }),
  R('twilio-api-key', 'Twilio API Key', 'high', /\bSK[0-9a-fA-F]{32}\b/g, { tags: ['saas'] }),
  R('twilio-account-sid', 'Twilio Account SID', 'medium', /\bAC[0-9a-fA-F]{32}\b/g, { tags: ['saas'] }),
  R('sendgrid-key', 'SendGrid API Key', 'high', /\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b/g, { tags: ['email'] }),
  R('mailgun-key', 'Mailgun API Key', 'high', /\bkey-[0-9a-zA-Z]{32}\b/g, { tags: ['email'] }),
  R('mailchimp-key', 'Mailchimp API Key', 'high', /\b[0-9a-f]{32}-us\d{1,2}\b/g, { tags: ['email'] }),
  R('npm-token', 'npm Token', 'high', /\bnpm_[A-Za-z0-9]{36}\b/g, { tags: ['package'] }),
  R('pypi-token', 'PyPI Token', 'high', /\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,}/g, { tags: ['package'] }),
  R('rubygems-key', 'RubyGems API Key', 'medium', /\brubygems_[A-Za-z0-9]{48}\b/g, { tags: ['package'] }),
  R('heroku-key', 'Heroku API Key', 'high', /\b(?:HRKU|heroku)-[0-9a-fA-F-]{36}\b/g, { tags: ['cloud'] }),
  R('digitalocean-token', 'DigitalOcean Token', 'high', /\bdo[op]_v1_[a-f0-9]{64}\b/g, { tags: ['cloud'] }),
  R('shopify-token', 'Shopify Access Token', 'high', /\bshp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}\b/g, { tags: ['ecommerce'] }),
  R('openai-key', 'OpenAI API Key', 'critical', /\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,200}\b/g, { tags: ['ai'] }),
  R('anthropic-key', 'Anthropic API Key', 'critical', /\bsk-ant-[A-Za-z0-9_-]{20,200}\b/g, { tags: ['ai'] }),
  R('huggingface-token', 'HuggingFace Token', 'high', /\bhf_[A-Za-z0-9]{30,40}\b/g, { tags: ['ai'] }),
  R('replicate-token', 'Replicate Token', 'high', /\br8_[A-Za-z0-9]{30,40}\b/g, { tags: ['ai'] }),
  R('groq-key', 'Groq API Key', 'high', /\bgsk_[A-Za-z0-9]{40,}\b/g, { tags: ['ai'] }),
  R('notion-token', 'Notion Integration Token', 'high', /\bsecret_[A-Za-z0-9]{43}\b/g, { tags: ['saas'] }),
  R('netlify-token', 'Netlify Token', 'high', /\bnfp_[A-Za-z0-9]{40}\b/g, { tags: ['cloud'] }),
  R('vercel-token', 'Vercel Token', 'high', /\bvercel_[A-Za-z0-9]{24,}\b/g, { tags: ['cloud'] }),
  R('mapbox-token', 'Mapbox Token', 'medium', /\bpk\.[A-Za-z0-9]{60,}\b/g, { tags: ['saas'] }),
  R('datadog-key', 'Datadog API Key', 'high', /\bdd(?:api|app|og)_[A-Za-z0-9]{32,40}\b/g, { tags: ['saas'] }),
  R('sentry-dsn', 'Sentry DSN', 'medium', /https:\/\/[0-9a-f]{32}@[A-Za-z0-9.-]+\/\d+/g, { tags: ['saas'] }),
  R('postman-key', 'Postman API Key', 'high', /\bPMAK-[A-Za-z0-9]{24,}/g, { tags: ['saas'] }),
  R('atlassian-token', 'Atlassian API Token', 'high', /\bATATT3xFfGF0[A-Za-z0-9_-]{20,}/g, { tags: ['saas'] }),
  R('firebase-server-key', 'Firebase Server Key', 'high', /\bAAAA[A-Za-z0-9_-]{7}:[A-Za-z0-9_-]{140}\b/g, { tags: ['cloud'] }),
  R('jwt', 'JWT（可能含敏感声明）', 'medium', /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g, { tags: ['token'] }),
  R('private-key', '私钥文件块', 'critical', /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----[\s\S]{0,4000}?-----END (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----/g, { tags: ['private-key'] }),
  R('basic-auth-url', 'URL 内嵌 Basic 认证', 'high', /\b[a-z][a-z0-9+.-]*:\/\/[^\s/:@]+:[^\s/@]{3,}@[^\s/]+/gi, { tags: ['credential'] }),
  R('db-uri', '数据库连接串（含口令）', 'high', /\b(?:mysql|postgres(?:ql)?|mongodb(?:\+srv)?|redis|amqp|mssql|clickhouse):\/\/[^\s"'<>]{6,}/gi, { tags: ['database'] }),
  R('smtp-uri', 'SMTP 连接串', 'medium', /\bsmtp:\/\/[^\s"'<>]{6,}/gi, { tags: ['email'] }),
  R('cloudinary-url', 'Cloudinary 带签名 URL', 'medium', /cloudinary:\/\/[0-9]+:[A-Za-z0-9_-]+@[a-z0-9-]+/g, { tags: ['cloud'] }),
  R('algolia-key', 'Algolia Admin Key', 'high', /(?:algolia[_-]?(?:admin[_-]?)?(?:api[_-]?)?key)\s*[:=]\s*["']([A-Za-z0-9]{32})["']/gi, { group: 1, tags: ['saas'] }),
  R('wechat-appsecret', '微信 AppSecret', 'high', /(?:appsecret|app_secret)\s*[:=]\s*["']([a-f0-9]{32})["']/gi, { group: 1, tags: ['saas'] }),
  R('aliyun-secret', '阿里云 AccessKeySecret', 'high', /(?:access[_-]?key[_-]?secret|accessKeySecret)\s*[:=]\s*["']([A-Za-z0-9]{30})["']/gi, { group: 1, tags: ['cloud'] }),
  R('vault-token', 'HashiCorp Vault Token', 'critical', /\bhvs\.[A-Za-z0-9_-]{20,}\b/g, { tags: ['cloud', 'secret-manager'] }),
  R('terraform-cloud-token', 'Terraform Cloud Token', 'high', /\b[A-Za-z0-9]{14}\.atlasv1\.[A-Za-z0-9_-]{40,}\b/g, { tags: ['ci'] }),
  R('doppler-token', 'Doppler Token', 'high', /\bdp\.(?:pt|st|sa)\.[A-Za-z0-9]{40,}\b/g, { tags: ['secret-manager'] }),
  R('cloudflare-token', 'Cloudflare API Token', 'high', /(?:cloudflare|cf)[_-]?(?:api[_-]?)?(?:token|key)\s*[:=]\s*["']([A-Za-z0-9_-]{37,})["']/gi, { group: 1, tags: ['cloud'] }),
  R('linear-key', 'Linear API Key', 'high', /\blin_api_[A-Za-z0-9]{30,}\b/g, { tags: ['saas'] }),
  R('openrouter-key', 'OpenRouter Key', 'high', /\bsk-or-v1-[A-Za-z0-9]{40,}\b/g, { tags: ['ai'] }),
  R('perplexity-key', 'Perplexity Key', 'high', /\bpplx-[A-Za-z0-9]{40,}\b/g, { tags: ['ai'] }),
  R('sentry-auth-token', 'Sentry Auth Token', 'high', /\bsntrys_[A-Za-z0-9_-]{30,}\b/g, { tags: ['saas'] }),
  R('grafana-token', 'Grafana API Token', 'high', /\bglsa_[A-Za-z0-9]{28,}_[A-Fa-f0-9]{6,8}\b/g, { tags: ['monitor'] }),
  R('slack-app-token', 'Slack App Token', 'high', /\bxapp-\d-[A-Z0-9]{5,}-\d+-[a-z0-9]{10,}\b/g, { tags: ['im'] }),
  R('discord-bot-token', 'Discord Bot Token', 'high', /\b[MN][A-Za-z\d]{23}\.[\w-]{6}\.[\w-]{27}\b/g, { tags: ['im'] }),
  R('azure-sas', 'Azure SAS 令牌', 'high', /[?&]sv=\d{4}-\d{2}-\d{2}&[^\s"']{0,80}?sig=[A-Za-z0-9%]{30,}/g, { tags: ['cloud'] }),
  R('jdbc-uri', 'JDBC 连接串（可能含口令）', 'medium', /\bjdbc:[a-z0-9]+:\/\/[^\s"'<>]{6,}/gi, { tags: ['database'] }),
  R('kubernetes-token', 'Kubernetes ServiceAccount Token', 'high', /\beyJhbGciOiJSUzI1NiIsImtpZCI6[A-Za-z0-9_.-]{20,}\.[A-Za-z0-9_-]{40,}\.[A-Za-z0-9_-]{20,}/g, { tags: ['cloud', 'k8s'] }),
]

const GENERIC_KEYWORD = /(?:api[_-]?key|apikey|secret[_-]?key|client[_-]?secret|access[_-]?token|auth[_-]?token|private[_-]?key|password|passwd|pwd|credential)\s*[:=]\s*["']([^"'\s]{10,120})["']/gi

const PLACEHOLDER = /^(?:x{3,}|x+|\*{3,}|\.{3,}|<[^>]+>|\$\{[^}]+\}|%\([^)]+\)s|example|sample|dummy|test|changeme|change_me|your[_-]|placeholder|redacted|todo|none|null|undefined|123456|password1?|admin|secret|token)$/i

/** 文档示例值：与真实密钥同形但一定是假的，直接压掉，避免污染报告。 */
const KNOWN_EXAMPLE_VALUES = [
  /AKIAIOSFODNN7EXAMPLE/i,
  /wJalrXUtnFEMI\/K7MDENG\/bPxRfiCYEXAMPLEKEY/i,
  /^x{6,}$/i,
  /(?:abcdefghijklmnopqrstuvwxyz|0123456789){2,}/i,
  /^your[-_ ]?(?:api|secret|access)/i,
  /REPLACE_?ME/i,
  /^\.\.\.+$/,
]

/** 环境变量引用 / 模板占位：`${DB_PASS}`、`process.env.X`、`os.environ[...]` 都不是硬编码密钥。 */
const ENV_REFERENCE = /^(?:\$\{[^}]+\}|%[A-Z_]+%|\{\{[^}]+\}\}|process\.env\.[A-Z0-9_]+|os\.environ(?:\[[^\]]+\]|\.[A-Z0-9_]+)|ENV\[[^\]]+\]|System\.getenv\([^)]*\))$/

const TEST_PATH = /(?:^|[\\/])(?:test|tests|spec|specs|fixture|fixtures|example|examples|sample|samples|mock|mocks|__mocks__|docs?)(?:[\\/]|$)/i

function isEnvReference(value = '') {
  const v = String(value)
  return ENV_REFERENCE.test(v) || /^<[^>]*>$/.test(v) || /^\{\{.*\}\}$/.test(v)
}

/**
 * 示例值 / 测试路径信号：不直接丢弃（可能真有人把示例值抄进生产配置），
 * 而是把置信度压到 tentative 并打标签，让报告使用者自己判断。
 */
function exampleSignal(value = '', source = '') {
  if (KNOWN_EXAMPLE_VALUES.some((re) => re.test(String(value)))) return 'example-value'
  if (TEST_PATH.test(String(source))) return 'test-path'
  return ''
}

/**
 * 结构校验：用"格式自证"提升或降低置信度，不发起任何外部请求。
 * 返回 {ok:boolean, notes:string[]}；ok=false 时把置信度降一档。
 */
export function structuralCheck(ruleId = '', value = '') {
  const v = String(value)
  const notes = []
  let ok = true
  switch (ruleId) {
    case 'aws-secret-key':
      ok = /^[A-Za-z0-9/+=]{40}$/.test(v)
      notes.push(ok ? '符合 AWS Secret 40 位 base64 结构' : 'AWS Secret 长度/字符集不符')
      break
    case 'github-token':
    case 'github-fine-grained':
      ok = v.length >= 40
      notes.push(`前缀与长度符合 GitHub token（${v.length}）`)
      break
    case 'private-key':
    case 'gcp-service-account':
      ok = /BEGIN [A-Z ]*PRIVATE KEY-----/.test(v) && /END [A-Z ]*PRIVATE KEY-----/.test(v)
      notes.push(ok ? 'PEM 头尾完整' : 'PEM 头尾不完整')
      break
    case 'jwt':
    case 'kubernetes-token': {
      const parts = v.split('.')
      ok = parts.length === 3 && parts.every((p) => p.length >= 10)
      if (ok) {
        try {
          const header = JSON.parse(Buffer.from(parts[0].replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8'))
          notes.push(`JWT header.alg=${header.alg}`)
        } catch {
          ok = false
          notes.push('JWT header 无法解码')
        }
      } else notes.push('JWT 段数/段长不符合 JWT 结构')
      break
    }
    case 'db-uri':
    case 'jdbc-uri':
    case 'basic-auth-url': {
      ok = /:\/\/[^/\s]+@/.test(v) || /(?:password|pwd)=/i.test(v)
      notes.push(ok ? '连接串内含口令/凭据段' : '连接串未含凭据，可能只是主机地址')
      break
    }
    default:
      notes.push(`按规则 ${ruleId} 命中`)
  }
  return { ok, notes }
}

export function shannonEntropy(text) {
  const s = String(text || '')
  if (!s) return 0
  const freq = new Map()
  for (const ch of s) freq.set(ch, (freq.get(ch) || 0) + 1)
  let h = 0
  for (const n of freq.values()) {
    const p = n / s.length
    h -= p * Math.log2(p)
  }
  return h
}

export function maskSecret(value) {
  const s = String(value || '')
  if (s.length <= 8) return '*'.repeat(s.length)
  return `${s.slice(0, 4)}${'*'.repeat(Math.min(12, Math.max(4, s.length - 8)))}${s.slice(-4)}`
}

function isPlaceholder(value) {
  if (!value) return true
  const v = String(value).trim()
  if (v.length < 6) return true
  if (PLACEHOLDER.test(v)) return true
  if (/^[A-Za-z0-9+/=_-]{6,}$/.test(v) && shannonEntropy(v) < 2.2) return true
  return false
}

function lineIndex(text) {
  const starts = [0]
  for (let i = 0; i < text.length; i += 1) if (text[i] === '\n') starts.push(i + 1)
  return (index) => {
    let lo = 0
    let hi = starts.length - 1
    while (lo <= hi) {
      const mid = (lo + hi) >> 1
      if (starts[mid] <= index) lo = mid + 1
      else hi = mid - 1
    }
    return hi + 1
  }
}

/**
 * 扫描一段文本。
 * @param {string} text
 * @param {object} opts { source, rules, minEntropy, maxFindings, tags }
 */
export function scanText(text, { source = '', rules = SECRET_RULES, minEntropy = 3.3, maxFindings = 200, generic = true } = {}) {
  const body = String(text || '')
  if (!body) return []
  const results = []
  const seen = new Set()
  const lineOf = lineIndex(body)
  const push = (rule, value, index, confidence = 'confirmed', extra = {}) => {
    if (results.length >= maxFindings) return
    if (!value || isPlaceholder(value)) return
    if (isEnvReference(value)) return
    if (rule.entropy && shannonEntropy(value) < rule.entropy) return
    if ((rule.allow || []).some((re) => re.test(value))) return
    const key = `${rule.id}:${value}`
    if (seen.has(key)) return
    seen.add(key)
    const check = structuralCheck(rule.id, value)
    const example = exampleSignal(value, source)
    const baseConfidence = check.ok ? confidence : confidence === 'confirmed' ? 'likely' : 'tentative'
    results.push({
      rule: rule.id,
      name: rule.name,
      severity: rule.severity,
      confidence: example ? 'tentative' : baseConfidence,
      source,
      line: lineOf(index),
      length: value.length,
      entropy: Number(shannonEntropy(value).toFixed(2)),
      checks: example ? [...check.notes, `命中 ${example} 特征，需人工确认是否真实有效`] : check.notes,
      masked: rule.id === 'private-key' || rule.id === 'gcp-service-account' ? '[私钥内容已隐藏]' : maskSecret(value),
      tags: example ? [...rule.tags, example] : rule.tags,
      ...extra,
    })
  }

  for (const rule of rules) {
    const re = new RegExp(rule.regex.source, rule.regex.flags.includes('g') ? rule.regex.flags : `${rule.regex.flags}g`)
    let m
    let guard = 0
    while ((m = re.exec(body)) && guard < 500) {
      guard += 1
      const value = m[rule.group] ?? m[1] ?? m[0]
      push(rule, value, m.index)
      if (m.index === re.lastIndex) re.lastIndex += 1
    }
  }

  if (generic) {
    const re = new RegExp(GENERIC_KEYWORD.source, GENERIC_KEYWORD.flags)
    let m
    let guard = 0
    while ((m = re.exec(body)) && guard < 500) {
      guard += 1
      const value = m[1]
      if (shannonEntropy(value) >= minEntropy && value.length >= 12) {
        push(
          {
            id: 'generic-secret',
            name: '疑似硬编码凭据（关键词 + 高熵）',
            severity: 'medium',
            entropy: minEntropy,
            allow: [],
            tags: ['generic'],
          },
          value,
          m.index,
          'likely',
        )
      }
      if (m.index === re.lastIndex) re.lastIndex += 1
    }
  }
  return results
}

export function toFindings(secrets = [], { target = '', check = 'secrets' } = {}) {
  return secrets.map((s) => ({
    id: fingerprint(check, target || s.source, s.rule, s.masked),
    check,
    title: `${s.name} 暴露`,
    severity: s.severity,
    confidence: s.confidence,
    target: target || s.source,
    parameter: '',
    payload: s.masked,
    evidence: {
      rule: s.rule,
      masked: s.masked,
      line: s.line,
      length: s.length,
      entropy: s.entropy,
      checks: s.checks || [],
      source: s.source,
      note: '仅发现，未验证、未使用；请立即轮换并清理历史提交',
    },
    remediation: '把密钥移入密钥管理/KMS，轮换已泄露的值，清理构建产物与 Git 历史，并加 pre-commit 扫描。',
    refs: ['https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_password'],
    tags: ['secrets', ...(s.tags || [])],
    at: nowIso(),
  }))
}

/**
 * 扫描一个页面：内联脚本、外链 JS、source map。
 */
export async function scanUrl({ http, url, maxAssets = 15, maxBytes = 512 * 1024, minEntropy = 3.3 } = {}) {
  const page = await http.get(url, { maxBodyBytes: maxBytes })
  const source = page.url
  const found = scanText(page.text, { source, minEntropy })
  const assets = []
  const scriptUrls = [...new Set(
    [...String(page.text || '').matchAll(/<script[^>]+src=["']([^"']+)["']/gi)]
      .map((m) => {
        try {
          return new URL(m[1], page.url).href
        } catch {
          return ''
        }
      })
      .filter(Boolean),
  )].slice(0, maxAssets)

  for (const scriptUrl of scriptUrls) {
    let scriptOrigin = ''
    try {
      scriptOrigin = new URL(scriptUrl).origin
    } catch {
      continue
    }
    // 只抓同源脚本：CDN/第三方脚本既不在授权范围，也不该把第三方内容算进目标发现
    if (scriptOrigin !== new URL(page.url).origin) {
      assets.push({ url: scriptUrl, skipped: 'cross-origin' })
      continue
    }
    let res
    try {
      res = await http.get(scriptUrl, { maxBodyBytes: maxBytes })
    } catch (error) {
      if (error.code === 'SCOPE_DENIED' || error.code === 'SCOPE_BUDGET') throw error
      assets.push({ url: scriptUrl, error: error.code || error.message })
      continue
    }
    const hits = scanText(res.text, { source: scriptUrl, minEntropy })
    found.push(...hits)
    assets.push({ url: scriptUrl, status: res.status, bytes: res.length, secrets: hits.length })
    // source map：既扫密钥，也把"map 可下载"当作独立风险
    const mapMatch = String(res.text || '').match(/\/\/[#@]\s*sourceMappingURL=([^\s*]+)/)
    if (mapMatch) {
      const mapUrl = new URL(mapMatch[1], scriptUrl).href
      try {
        const mapRes = await http.get(mapUrl, { maxBodyBytes: maxBytes })
        if (mapRes.status === 200 && /"sources"/.test(mapRes.text || '')) {
          found.push({
            rule: 'exposed-source-map',
            name: 'Source Map 公开可下载（可还原源码）',
            severity: 'medium',
            confidence: 'confirmed',
            source: mapUrl,
            line: 1,
            length: mapRes.length,
            entropy: 0,
            masked: mapUrl,
            tags: ['sourcemap'],
          })
          found.push(...scanText(mapRes.text, { source: mapUrl, minEntropy }))
        }
      } catch {
        /* map 取不到就算了 */
      }
    }
  }

  return {
    url: page.url,
    status: page.status,
    assets,
    secrets: found,
    findings: toFindings(found, { target: page.url }),
  }
}

const TEXT_EXT = new Set(['.js', '.mjs', '.cjs', '.jsx', '.ts', '.tsx', '.json', '.map', '.yml', '.yaml', '.env', '.ini', '.conf', '.config', '.properties', '.xml', '.html', '.htm', '.php', '.py', '.rb', '.go', '.java', '.cs', '.sh', '.ps1', '.sql', '.md', '.txt', '.log', '.tf', '.tfvars', '.gradle', '.lock'])

/**
 * 扫描本地目录（代码审计 / 交付物自检）。
 */
export async function scanDir(dir, { maxFiles = 2000, maxBytes = 1024 * 1024, minEntropy = 3.3, extensions = null } = {}) {
  const root = path.resolve(dir)
  const secrets = []
  const files = []
  const skipped = []
  const walk = async (current, depth) => {
    if (files.length >= maxFiles || depth > 6) return
    let entries = []
    try {
      entries = await fs.readdir(current, { withFileTypes: true })
    } catch (error) {
      skipped.push({ file: current, error: error.message })
      return
    }
    for (const entry of entries) {
      if (files.length >= maxFiles) return
      if (['node_modules', '.git', 'dist', 'build', 'vendor', '.peel'].includes(entry.name)) continue
      const full = path.join(current, entry.name)
      if (entry.isDirectory()) {
        await walk(full, depth + 1)
        continue
      }
      if (!entry.isFile()) continue
      const ext = path.extname(entry.name).toLowerCase()
      if (extensions ? !extensions.includes(ext) : !TEXT_EXT.has(ext) && !/^\.env/.test(entry.name)) continue
      let stat
      try {
        stat = await fs.stat(full)
      } catch {
        continue
      }
      if (stat.size > maxBytes) {
        skipped.push({ file: full, reason: `超过 ${maxBytes} 字节` })
        continue
      }
      files.push({ file: full, size: stat.size, ext })
      try {
        const text = await fs.readFile(full, 'utf8')
        const hits = scanText(text, { source: path.relative(root, full), minEntropy })
        secrets.push(...hits)
      } catch (error) {
        skipped.push({ file: full, error: error.message })
      }
    }
  }
  await walk(root, 0)
  return {
    root,
    scanned: files.length,
    secrets,
    findings: toFindings(secrets, { target: root }),
    skipped,
  }
}

export function summarizeSecrets(result = {}) {
  const secrets = result.secrets || []
  const byRule = {}
  for (const s of secrets) byRule[s.rule] = (byRule[s.rule] || 0) + 1
  return [
    `secrets: scanned=${result.scanned ?? result.assets?.length ?? 1} hits=${secrets.length}${result.root ? ` root=${result.root}` : ''}${result.url ? ` url=${result.url}` : ''}`,
    Object.keys(byRule).length ? `byRule=${JSON.stringify(byRule)}` : 'no hits',
    ...secrets.slice(0, 40).map((s) => `[${s.severity}] ${s.rule}  ${s.masked}  @${s.source}:${s.line}`),
  ].join('\n')
}