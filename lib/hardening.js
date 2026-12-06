/**
 * 加固清单生成（v4.2）
 *
 * 输入 findings，输出按"代码 / 网关配置 / 基础设施 / 流程"四层组织的可执行整改项，
 * 每条带优先级、对应发现、参考标准（OWASP/ASVS/CWE）。对标 OWASP 加固手册与 GitHub
 * 上各类 hardening checklist 的结构，但内容由本仓库规则生成。
 */
import { mapFinding } from './compliance.js'

// 整改项规则：check/标签 → 整改建议（分层）
const REMEDIATION_RULES = [
  {
    match: (f) => /xss|domxss/.test(f.check) || (f.tags || []).some((t) => /xss/.test(t)),
    layer: 'code',
    priority: 'high',
    title: '按输出上下文编码，收紧 CSP',
    actions: [
      '模板引擎默认转义；进入 innerHTML/document.write/location 的数据先白名单编码',
      'CSP: default-src \'self\'；script-src 用 nonce/hash，去掉 unsafe-inline/unsafe-eval',
      'postMessage 校验 origin；不可信数据不要进 location/hash 路由',
    ],
    ref: 'ASVS V5.3 / CWE-79',
  },
  {
    match: (f) => /sqli|nosqli/.test(f.check),
    layer: 'code',
    priority: 'critical',
    title: '参数化查询，消除字符串拼接 SQL',
    actions: [
      '全部改用预编译/参数绑定；NoSQL 禁用 $ne/$gt/$regex 等操作符直拼',
      'ORM 关闭原生拼接入口；查询参数做类型白名单',
      '数据库账号最小权限，禁用跨库写权限',
    ],
    ref: 'ASVS V5.2 / CWE-89 / CWE-943',
  },
  {
    match: (f) => /ssrf|metadata/.test(f.check) || (f.tags || []).some((t) => /ssrf|metadata/.test(t)),
    layer: 'infra',
    priority: 'critical',
    title: '出站请求白名单，阻断链路本地与元数据地址',
    actions: [
      '取回 URL 走域名白名单；解析后校验目标 IP，拒绝 169.254.0.0/16、100.100.100.200、::1、内网段',
      '云环境强制 IMDSv2 / 元数据令牌；元数据端点网络隔离',
      '出站统一走代理，记录目的地基线',
    ],
    ref: 'ASVS V5.2.5 / CWE-918',
  },
  {
    match: (f) => /traversal|lfi/.test(f.check),
    layer: 'code',
    priority: 'high',
    title: '文件访问限定基目录，归一化后校验',
    actions: [
      '路径先 resolve 归一化，再判断是否落在允许基目录内',
      '文件后缀/对象名白名单；禁止 ../ 与编码绕过',
      '上传/下载存储与执行目录隔离',
    ],
    ref: 'ASVS V5.4 / CWE-22',
  },
  {
    match: (f) => /cmdi|ssti|xxe|deser/.test(f.check),
    layer: 'code',
    priority: 'critical',
    title: '消除命令/模板/反序列化高危入口',
    actions: [
      '命令调用用参数数组，不拼 shell；模板沙箱禁用表达式执行',
      'XML 解析关闭 DTD 与外部实体；反序列化只对可信数据，优先 JSON',
      '运行账号降权，禁用不必要的系统组件',
    ],
    ref: 'ASVS V5.5 / CWE-78 / CWE-94 / CWE-611 / CWE-502',
  },
  {
    match: (f) => /idor|authbypass|bypass-matrix|csrf/.test(f.check),
    layer: 'code',
    priority: 'high',
    title: '服务端对象级授权，统一鉴权中间件',
    actions: [
      '每个对象访问前校验归属/权限；不要依赖前端隐藏或 ID 不可猜',
      '鉴权在路径归一化之后执行；不信任 X-Forwarded-For/X-Original-URL 等客户端头',
      '状态变更接口加 CSRF Token + SameSite Cookie；关键操作二次确认',
    ],
    ref: 'ASVS V4 / CWE-862 / CWE-863 / CWE-352',
  },
  {
    match: (f) => /jwt|creds|cookie-flags/.test(f.check),
    layer: 'code',
    priority: 'high',
    title: '会话与凭据加固',
    actions: [
      'JWT 强制 RS256/ES256，校验 iss/exp/aud；禁用 alg=none；强密钥并轮换',
      '登录限流、锁定、MFA；会话 Cookie 加 HttpOnly; Secure; SameSite',
      '口令走哈希（argon2/bcrypt），失败计数并告警',
    ],
    ref: 'ASVS V2/V3 / CWE-287 / CWE-384',
  },
  {
    match: (f) => /upload/.test(f.check),
    layer: 'code',
    priority: 'high',
    title: '上传内容白名单与存储隔离',
    actions: [
      '类型按内容嗅探白名单；重命名对象；存储目录不可执行',
      '图片走二次渲染/转码；病毒扫描接入',
      '下载加 Content-Disposition 与正确的 Content-Type',
    ],
    ref: 'ASVS V12.2 / CWE-434',
  },
  {
    match: (f) => /openredirect|hostheader/.test(f.check),
    layer: 'code',
    priority: 'medium',
    title: '跳转与 Host 回链白名单',
    actions: [
      '跳转目标走相对路径或白名单域名；不把输入拼进 Location',
      '回链域名取配置值，忽略 Host/X-Forwarded-Host',
    ],
    ref: 'CWE-601 / CWE-644',
  },
  {
    match: (f) => /cors|clickjacking|cachepoison|methods|headers2|headers/.test(f.check),
    layer: 'gateway',
    priority: 'medium',
    title: '边缘安全策略与响应头基线',
    actions: [
      'CORS 用 Origin 白名单，敏感接口不开 credentials',
      'X-Frame-Options: DENY 或 CSP frame-ancestors',
      '缓存按全键；未键控头不进缓存键；禁用 TRACE',
      '统一下发 HSTS/CSP/X-Content-Type-Options/Referrer-Policy',
    ],
    ref: 'ASVS V14 / CWE-942',
  },
  {
    match: (f) => /sourcemap|exposure|secrets|takeover|bucket/.test(f.check) || (f.tags || []).some((t) => /exposure|secrets|takeover|cloud/.test(t)),
    layer: 'infra',
    priority: 'high',
    title: '收敛暴露面与凭据',
    actions: [
      '生产剥离 source map；下线调试端点/备份包/.git/.env',
      '密钥进 KMS/环境变量，清理历史提交；接入密钥扫描 CI 卡点',
      '子域 CNAME 定期核对；对象存储私有，敏感对象走签名 URL',
    ],
    ref: 'ASVS V14 / CWE-200 / CWE-798',
  },
  {
    match: (f) => /sca|sast|cve|misconfig/.test(f.check),
    layer: 'process',
    priority: 'medium',
    title: '供应链与配置基线进流水线',
    actions: [
      'SBOM + SCA 定期比对漏洞库，高危依赖限期升级',
      'SAST 规则作为合并门禁；EOL 组件列入替换计划',
      '基础设施按加固基线巡检，配置漂移告警',
    ],
    ref: 'ASVS V14.2 / CWE-1104',
  },
  {
    match: (f) => /race|ratelimit|param-pollution|second-order|http-verb|graphql|nosqli/.test(f.check),
    layer: 'code',
    priority: 'medium',
    title: '业务逻辑与输入校验加固',
    actions: [
      '限额/库存用事务 + 乐观锁 + 唯一约束；接口按 IP+账号限流',
      '统一参数解析，多值去重或拒绝；入库内容出库按上下文编码',
      '生产关闭 GraphQL 内省；字段级授权；查询深度与复杂度限流',
    ],
    ref: 'ASVS V11 / CWE-836',
  },
]

const LAYER_ORDER = ['code', 'gateway', 'infra', 'process']
const LAYER_LABEL = { code: '代码层', gateway: '网关/边缘层', infra: '基础设施层', process: '流程/流水线层' }

/**
 * 由 findings 生成加固清单。
 * @param {Array} findings
 */
export function buildHardening(findings = []) {
  const items = []
  const seen = new Set()
  for (const f of findings) {
    for (const rule of REMEDIATION_RULES) {
      if (!rule.match(f)) continue
      const key = `${rule.layer}|${rule.title}`
      const mapped = mapFinding(f)
      items.push({
        id: `hardening-${seen.size + 1}`,
        layer: rule.layer,
        layerLabel: LAYER_LABEL[rule.layer],
        priority: rule.priority,
        title: rule.title,
        actions: rule.actions,
        ref: `${rule.ref}${mapped.owasp.length ? ` / ${mapped.owasp.join(',')}` : ''}`,
        linked: [{ id: f.id, check: f.check, title: f.title, severity: f.severity }],
      })
      seen.add(key)
      break
    }
  }
  // 合并同层同标题，聚合 linked
  const merged = new Map()
  for (const it of items) {
    const prev = merged.get(it.id) || it
    if (merged.has(it.id)) {
      prev.linked.push(...it.linked)
    }
    merged.set(it.id, prev)
  }
  const list = [...merged.values()]
  list.sort((a, b) => LAYER_ORDER.indexOf(a.layer) - LAYER_ORDER.indexOf(b.layer))
  const byLayer = Object.fromEntries(LAYER_ORDER.map((l) => [l, list.filter((i) => i.layer === l)]))
  const counts = { total: list.length, byLayer: Object.fromEntries(LAYER_ORDER.map((l) => [l, byLayer[l].length])) }
  return { items: list, byLayer, counts }
}

export function summarizeHardening(result = {}) {
  const c = result.counts || { total: 0, byLayer: {} }
  return [
    `加固清单：${c.total} 项`,
    ...LAYER_ORDER.map((l) => `  ${LAYER_LABEL[l]}：${c.byLayer[l] || 0}`),
  ].join('\n')
}
