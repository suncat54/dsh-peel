/**
 * 配置层：默认值 → 文件 → 环境变量 → 调用方覆盖，四层深合并 + 类型校验。
 *
 * 设计目标：
 *  - 任何一层缺失都能跑（零配置即可 doctor）；
 *  - 非法值在启动时就报出 `path`，而不是在请求中途抛出莫名的 TypeError；
 *  - `redactConfig()` 供工具输出使用，避免把 proxy 口令、OAST token 打回模型上下文。
 */
import fs from 'node:fs'
import path from 'node:path'
import { readJson, redact } from './util.js'

export const VERSION = '4.2.0'

export const DEFAULT_CONFIG = Object.freeze({
  /** 运行预设：balanced（默认，10 req/s）/ stealth / intense（显式选择才不限速）。 */
  preset: 'balanced',
  /** guard = 默认：必须有授权清单，清单外一律拒绝；open 需要显式开启。 */
  scopeMode: 'guard',
  scopeFile: 'peel.scope.json',
  dataDir: '.peel',

  audit: {
    enabled: true,
    file: 'audit.jsonl',
    hashChain: true,
    maxBytes: 8 * 1024 * 1024,
  },

  http: {
    timeoutMs: 15000,
    retries: 2,
    concurrency: 8,
    maxRedirects: 10,
    maxBodyBytes: 1024 * 1024,
    proxy: '',
    insecureTLS: false,
    ignoreRobots: true,
    verifyRedirectScope: true,
    /** 10 req/s 是默认上限；0 需显式设置并会被 audit-config 标红。 */
    ratePerSecond: 10,
    jitterMs: 0,
    userAgent: '',
    headers: {},
  },

  recon: {
    wordlist: ['www', 'api', 'dev', 'test', 'staging', 'admin', 'portal', 'mail', 'vpn', 'git'],
    dirWordlist: [
      'admin',
      'api',
      'login',
      'backup',
      'config',
      'debug',
      '.git/config',
      '.env',
      'robots.txt',
      'sitemap.xml',
      'server-status',
      'actuator/env',
      'swagger-ui.html',
    ],
    extensions: ['.json', '.bak', '.zip', '.sql', '.log'],
    crtsh: true,
    dnsServers: [],
    maxSubdomains: 2000,
    probeConcurrency: 8,
    ports: [],
  },

  probe: {
    /** 带外回连域名；留空则只用本地 OAST 回调服务器。 */
    oastDomain: '',
    delaySeconds: 5,
    timeBudgetMs: 60000,
    markerName: 'peel-check',
    /** true = 拦截 upload/creds 这类破坏性检查（白帽默认）。 */
    safeOnly: true,
    /** true = 利用只证明存在（回显固定 token），不取业务数据；取数据需显式关闭。 */
    proofOnly: true,
    /** true = 为带 request/response 的 finding 归档原始交换到 .peel/evidence。 */
    saveEvidence: false,
    /** true = 尝试用 Scrapling 截图作为证据（需要 scrapling + 浏览器）。 */
    screenshot: false,
    identities: {
      a: { headers: {}, cookies: '' },
      b: { headers: {}, cookies: '' },
    },
  },

  evade: {
    enabled: true,
    headerProfiles: ['chrome', 'firefox'],
    jitterMs: 0,
    encodings: ['case', 'comment', 'double-url', 'unicode'],
    chunked: false,
  },

  scrapling: {
    python: '',
    module: 'peel_scrapling',
    engine: 'auto',
    headless: true,
    timeoutMs: 45000,
    userAgent: '',
    proxy: '',
    /** 交给 scrapling 的 robots 开关；默认 false（授权评估场景）。 */
    obeyRobots: false,
  },

  rea: {
    command: '',
    args: [],
    /** 专门跑 REA 的 node（REA 对 Node 小版本有硬要求）。留空自动挑。 */
    node: '',
    timeoutMs: 45000,
    serverName: 'rea',
  },

  report: {
    dir: 'reports',
    formats: ['md', 'json'],
    title: 'Security Assessment Report',
    client: '',
    auditor: '',
  },

  /** 高强度扫描：模板库 + Fuzz + 回显利用。 */
  scan: {
    templates: true,
    fuzz: true,
    exploit: true,
    paramLimit: 60,
    pathDepth: 2,
    threads: 32,
    templateTimeoutMs: 8000,
  },

  /** 内置逆向（不依赖 REA）。 */
  rev: {
    enabled: true,
    strings: 200,
    minStringLength: 4,
    maxBytes: 268435456,
    externalTools: true,
    outDir: 'rev',
  },

  /** nuclei 兼容模板引擎：默认只跑内置包，排除 DoS/爆破类 tag。 */
  nuclei: {
    enabled: true,
    templatesDir: '',
    tags: [],
    excludeTags: ['dos', 'fuzz', 'intrusive', 'bruteforce', 'brute-force'],
    severities: ['critical', 'high', 'medium', 'low', 'info'],
    maxRequests: 0,
    stopAtFirstMatch: true,
  },

  /** 密钥扫描：只在授权页面/本地仓库上跑，不验证、不使用。 */
  secrets: {
    enabled: true,
    minEntropy: 3.3,
    maxFindings: 200,
    maxAssets: 15,
  },

  /** DNS 姿态：axfr 默认关闭（更安静）；doh 走 Cloudflare DoH 判断 DNSSEC 验证状态。 */
  dns: {
    servers: [],
    timeoutMs: 5000,
    axfr: false,
    doh: false,
    dkimSelectors: ['default', 'google', 'selector1', 'selector2', 'k1', 's1', 'dkim'],
  },

  tls: {
    port: 443,
    timeoutMs: 8000,
    checkVersions: true,
  },

  api: {
    maxOps: 20,
    specPaths: [],
    graphqlPaths: ['/graphql', '/api/graphql', '/v1/graphql'],
  },

  /** 供应链：默认离线内置库；online 时查 OSV（只查本地清单里的包）。 */
  sca: {
    enabled: true,
    online: false,
    maxFiles: 2000,
    advisories: true,
  },

  sast: {
    enabled: true,
    maxFiles: 500,
    maxBytes: 1048576,
  },

  /** 一站式评估：quick / standard / deep。 */
  assess: {
    mode: 'standard',
    wordLimit: 120,
    oast: false,
  },

  features: {
    rea: true,
    scrapling: true,
    recon: true,
  },

  /** true = 只打印/记录将要发出的请求，不真正联网（授权前核对范围用）。 */
  dryRun: false,

  quiet: false,
})

/**
 * 预设：只调"强度相关"的旋钮，不动授权与作用域。
 *   balanced 10 req/s、并发 8（默认）
 *   stealth  2 req/s、并发 4、抖动 500ms
 *   intense  不限速、不限请求数、高并发（仅隔离靶场，需显式选择）
 */
export const PRESETS = {
  intense: { http: { ratePerSecond: 0, concurrency: 64, jitterMs: 0, retries: 2 }, scan: { threads: 64 } },
  balanced: { http: { ratePerSecond: 10, concurrency: 8, jitterMs: 0, retries: 1 }, scan: { threads: 16 } },
  stealth: { http: { ratePerSecond: 2, concurrency: 4, jitterMs: 500, retries: 1 }, scan: { threads: 4 } },
}

export function applyPreset(cfg) {
  const preset = PRESETS[cfg.preset] || PRESETS.balanced
  // 显式写在文件/环境里的值优先：只有当它等于默认值时才被预设覆盖。
  const defaults = DEFAULT_CONFIG
  if (cfg.http.ratePerSecond === defaults.http.ratePerSecond) cfg.http.ratePerSecond = preset.http.ratePerSecond
  if (cfg.http.concurrency === defaults.http.concurrency) cfg.http.concurrency = preset.http.concurrency
  if (cfg.http.jitterMs === defaults.http.jitterMs) cfg.http.jitterMs = preset.http.jitterMs
  if (cfg.http.retries === defaults.http.retries) cfg.http.retries = preset.http.retries
  if (cfg.scan.threads === defaults.scan.threads) cfg.scan.threads = preset.scan.threads
  return cfg
}

const ENV_MAP = {
  PEEL_PRESET: ['preset', 'string', ['intense', 'balanced', 'stealth']],
  PEEL_TEMPLATES: ['scan.templates', 'boolean'],
  PEEL_FUZZ: ['scan.fuzz', 'boolean'],
  PEEL_EXPLOIT: ['scan.exploit', 'boolean'],
  PEEL_FEATURE_REA: ['features.rea', 'boolean'],
  PEEL_FEATURE_SCRAPLING: ['features.scrapling', 'boolean'],
  PEEL_SCOPE_MODE: ['scopeMode', 'string', ['guard', 'open']],
  PEEL_SCOPE_FILE: ['scopeFile', 'string'],
  PEEL_DATA_DIR: ['dataDir', 'string'],
  PEEL_QUIET: ['quiet', 'boolean'],
  PEEL_OAST_DOMAIN: ['probe.oastDomain', 'string'],
  PEEL_PROBE_SAFE_ONLY: ['probe.safeOnly', 'boolean'],
  PEEL_DELAY_SECONDS: ['probe.delaySeconds', 'number'],
  PEEL_PROXY: ['http.proxy', 'string'],
  PEEL_TIMEOUT_MS: ['http.timeoutMs', 'number'],
  PEEL_CONCURRENCY: ['http.concurrency', 'number'],
  PEEL_RATE: ['http.ratePerSecond', 'number'],
  PEEL_INSECURE_TLS: ['http.insecureTLS', 'boolean'],
  PEEL_IGNORE_ROBOTS: ['http.ignoreRobots', 'boolean'],
  PEEL_USER_AGENT: ['http.userAgent', 'string'],
  PEEL_PYTHON: ['scrapling.python', 'string'],
  PEEL_SCRAPLING_ENGINE: ['scrapling.engine', 'string'],
  PEEL_REA_COMMAND: ['rea.command', 'string'],
  PEEL_REA_NODE: ['rea.node', 'string'],
  PEEL_AUDIT: ['audit.enabled', 'boolean'],
  PEEL_EVADE: ['evade.enabled', 'boolean'],
  PEEL_DRY_RUN: ['dryRun', 'boolean'],
  PEEL_NUCLEI: ['nuclei.enabled', 'boolean'],
  PEEL_NUCLEI_DIR: ['nuclei.templatesDir', 'string'],
  PEEL_SECRETS: ['secrets.enabled', 'boolean'],
  PEEL_SECRETS_ENTROPY: ['secrets.minEntropy', 'number'],
  PEEL_SCA_ONLINE: ['sca.online', 'boolean'],
  PEEL_SAST: ['sast.enabled', 'boolean'],
  PEEL_ASSESS_MODE: ['assess.mode', 'string', ['quick', 'standard', 'deep']],
  PEEL_DNS_AXFR: ['dns.axfr', 'boolean'],
  PEEL_DNS_DOH: ['dns.doh', 'boolean'],
  PEEL_TLS_PORT: ['tls.port', 'number'],
}

export class ConfigError extends Error {
  constructor(message, pathName) {
    super(pathName ? `${pathName}: ${message}` : message)
    this.name = 'ConfigError'
    this.path = pathName
  }
}

const isPlainObject = (v) => v !== null && typeof v === 'object' && !Array.isArray(v)

export function deepMerge(base, patch) {
  if (!isPlainObject(patch)) return patch === undefined ? base : patch
  const out = isPlainObject(base) ? { ...base } : {}
  for (const [k, v] of Object.entries(patch)) {
    if (v === undefined) continue
    if (isPlainObject(v)) {
      // 关键：递归时用新对象，避免把 DEFAULT_CONFIG 的嵌套对象地址共享出去
      // （否则调用方改一次 cfg.http.concurrency，默认值就被永久污染）。
      out[k] = deepMerge(isPlainObject(out[k]) ? out[k] : {}, v)
    } else if (Array.isArray(v)) {
      out[k] = [...v]
    } else {
      out[k] = v
    }
  }
  return out
}

export function setByPath(obj, dotted, value) {
  const keys = dotted.split('.')
  let cur = obj
  while (keys.length > 1) {
    const k = keys.shift()
    if (!isPlainObject(cur[k])) cur[k] = {}
    cur = cur[k]
  }
  cur[keys[0]] = value
  return obj
}

export function getByPath(obj, dotted, fallback) {
  let cur = obj
  for (const k of dotted.split('.')) {
    if (cur === null || cur === undefined) return fallback
    cur = cur[k]
  }
  return cur === undefined ? fallback : cur
}

function coerce(raw, type, name) {
  if (type === 'boolean') {
    if (typeof raw === 'boolean') return raw
    const s = String(raw).toLowerCase()
    if (['1', 'true', 'yes', 'on'].includes(s)) return true
    if (['0', 'false', 'no', 'off'].includes(s)) return false
    throw new ConfigError(`期望布尔值，得到 "${raw}"`, name)
  }
  if (type === 'number') {
    const n = Number(raw)
    if (!Number.isFinite(n)) throw new ConfigError(`期望数字，得到 "${raw}"`, name)
    return n
  }
  return String(raw)
}

export function envOverrides(env = process.env) {
  const out = {}
  for (const [key, [target, type, allowed]] of Object.entries(ENV_MAP)) {
    const raw = env[key]
    if (raw === undefined || raw === '') continue
    const value = coerce(raw, type, key)
    if (allowed && !allowed.includes(value)) {
      throw new ConfigError(`只允许 ${allowed.join(' | ')}`, key)
    }
    setByPath(out, target, value)
  }
  return out
}

/** 结构化校验：只查关键项，避免把配置层写成第二个 JSON Schema 实现。 */
export function validateConfig(cfg) {
  const checks = [
    ['preset', (v) => ['intense', 'balanced', 'stealth'].includes(v), 'intense | balanced | stealth'],
    ['scopeMode', (v) => ['guard', 'open'].includes(v), 'guard | open'],
    ['http.timeoutMs', (v) => Number.isFinite(v) && v >= 100 && v <= 600000, '100..600000'],
    ['http.concurrency', (v) => Number.isInteger(v) && v >= 1 && v <= 512, '1..512'],
    ['http.maxRedirects', (v) => Number.isInteger(v) && v >= 0 && v <= 30, '0..30'],
    ['http.maxBodyBytes', (v) => Number.isInteger(v) && v >= 1024, '>=1024'],
    ['http.ratePerSecond', (v) => Number.isFinite(v) && v >= 0, '>=0（0 表示不限速）'],
    ['probe.delaySeconds', (v) => Number.isFinite(v) && v >= 1 && v <= 60, '1..60'],
    ['scrapling.timeoutMs', (v) => Number.isInteger(v) && v >= 1000, '>=1000'],
    ['rea.timeoutMs', (v) => Number.isInteger(v) && v >= 1000, '>=1000'],
    ['scan.threads', (v) => Number.isInteger(v) && v >= 1 && v <= 512, '1..512'],
    ['rev.maxBytes', (v) => Number.isInteger(v) && v >= 1024, '>=1024'],
    ['assess.mode', (v) => ['quick', 'standard', 'deep'].includes(v), 'quick | standard | deep'],
    ['tls.port', (v) => Number.isInteger(v) && v >= 1 && v <= 65535, '1..65535'],
    ['secrets.minEntropy', (v) => Number.isFinite(v) && v >= 0 && v <= 8, '0..8'],
    ['dns.timeoutMs', (v) => Number.isInteger(v) && v >= 500 && v <= 60000, '500..60000'],
  ]
  for (const [name, test, expect] of checks) {
    const value = getByPath(cfg, name)
    if (!test(value)) throw new ConfigError(`期望 ${expect}，得到 ${JSON.stringify(value)}`, name)
  }
  if (!Array.isArray(cfg.report?.formats) || !cfg.report.formats.length) {
    throw new ConfigError('至少要有一种格式', 'report.formats')
  }
  for (const f of cfg.report.formats) {
    if (!['md', 'json', 'sarif', 'html'].includes(f)) throw new ConfigError(`未知格式 ${f}`, 'report.formats')
  }
  if (cfg.probe.safeOnly === false && cfg.scopeMode === 'open') {
    // 允许，但打标记：破坏性检查 + 无范围校验是"红队模式"，报告里要体现。
    cfg.__redteam = true
  }
  // 收集所有抬高风险的旋钮，供 doctor / audit-config / 报告统一标红。
  const warnings = []
  if (cfg.scopeMode === 'open') warnings.push('scopeMode=open：不校验授权清单')
  if (cfg.preset === 'intense') warnings.push('preset=intense：不限速、高并发，仅限隔离靶场')
  if (cfg.probe.safeOnly === false) warnings.push('safeOnly=false：放开 upload/creds 等破坏性检查')
  if (cfg.probe.proofOnly === false) warnings.push('proofOnly=false：利用可取业务数据，而非仅证明存在')
  if (cfg.dns?.axfr) warnings.push('dns.axfr=true：会向权威 NS 发起区域传送探测，请确认授权范围')
  if (cfg.http.insecureTLS) warnings.push('insecureTLS=true：不校验 TLS 证书')
  if (cfg.http.ratePerSecond === 0) warnings.push('ratePerSecond=0：不限速')
  cfg.__warnings = warnings
  return cfg
}

/**
 * 加载顺序（后者覆盖前者）：
 *   1. DEFAULT_CONFIG
 *   2. <cwd>/peel.config.json 或 --config 指定文件
 *   3. 环境变量 PEEL_*
 *   4. overrides（DSH 插件 config / CLI 参数）
 */
export async function loadConfig({ cwd = process.cwd(), file = '', env = process.env, overrides = {} } = {}) {
  let cfg = deepMerge({}, DEFAULT_CONFIG)
  const candidate = file || path.join(cwd, 'peel.config.json')
  const hasFile = Boolean(file) || fs.existsSync(candidate)
  if (hasFile) {
    const raw = await readJson(candidate, null)
    if (raw === null) throw new ConfigError('不是合法 JSON', candidate)
    cfg = deepMerge(cfg, raw)
  }
  cfg = deepMerge(cfg, envOverrides(env))
  cfg = deepMerge(cfg, overrides || {})
  applyPreset(cfg)
  validateConfig(cfg)
  cfg.cwd = cwd
  cfg.configFile = hasFile ? candidate : ''
  return cfg
}

/** 输出用：把口令类字段打码。 */
export function redactConfig(cfg) {
  const clone = JSON.parse(JSON.stringify(cfg))
  if (clone.http?.proxy) clone.http.proxy = redact(clone.http.proxy)
  if (clone.scrapling?.proxy) clone.scrapling.proxy = redact(clone.scrapling.proxy)
  if (clone.probe?.identities) {
    for (const id of Object.values(clone.probe.identities)) {
      if (!id || typeof id !== 'object') continue
      if (id.cookies) id.cookies = '***'
      if (id.headers?.Authorization) id.headers.Authorization = '***'
      if (id.headers?.authorization) id.headers.authorization = '***'
    }
  }
  return clone
}

export function resolveDataPaths(cfg) {
  const root = cfg.cwd || process.cwd()
  const dataDir = path.resolve(root, cfg.dataDir || '.peel')
  return {
    dataDir,
    auditFile: path.join(dataDir, cfg.audit.file || 'audit.jsonl'),
    findingsFile: path.join(dataDir, 'findings.jsonl'),
    cacheDir: path.join(dataDir, 'cache'),
    reportDir: path.resolve(root, cfg.dataDir || '.peel', cfg.report.dir || 'reports'),
    scopeFile: path.resolve(root, cfg.scopeFile || 'peel.scope.json'),
    stateFile: path.join(dataDir, 'state.json'),
  }
}