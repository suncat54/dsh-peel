/**
 * 攻击链 / MITRE ATT&CK 风格映射（v4.2）
 *
 * 红队视角：把每条发现放到杀伤链阶段，给出"攻击者怎么用、怎么检测、怎么反制"。
 * 蓝队视角：输出可落地的检测点（日志/监控规则线索）与缓解措施。
 *
 * 映射是建议性的，不代表真实入侵路径；条目与 lib/compliance.js 的 OWASP 映射互补。
 */

// 杀伤链阶段（对标 Lockheed Martin kill chain + MITRE 战术）
export const KILL_CHAIN = {
  recon: { stage: '侦察', tactics: ['TA0043 Reconnaissance'], desc: '收集资产、指纹、子域、暴露面' },
  weaponize: { stage: '武器化', tactics: ['TA0001 Initial Access'], desc: '把可利用入口整理成请求/载荷' },
  deliver: { stage: '投递', tactics: ['TA0001 Initial Access'], desc: '通过输入点/接口/外链投出载荷' },
  exploit: { stage: '利用', tactics: ['TA0002 Execution', 'TA0004 Privilege Escalation'], desc: '触发注入/越权/反序列化等' },
  access: { stage: '立足/提权', tactics: ['TA0004 Privilege Escalation', 'TA0006 Credential Access'], desc: '拿到会话、凭据、更高权限' },
  postex: { stage: '后渗透', tactics: ['TA0005 Stealth', 'TA0007 Discovery', 'TA0010 Exfiltration'], desc: '横向、发现、数据外带' },
  defend: { stage: '防御弱点', tactics: ['TA0005 Stealth'], desc: '配置/日志/监控层面的可被利用缺口' },
}

// check/标签 → 攻击链 + 检测点 + 反制
const ATTACK_MAP = {
  xss: {
    chain: ['deliver', 'exploit'],
    technique: 'T1059.007 JavaScript / T1189 Drive-by Compromise',
    detection: ['WAF/网关记录反射型参数与回显', 'CSP report-uri 收集违规报告', '前端静态扫描 sink'],
    counter: ['输出编码按上下文', 'CSP 收紧 script-src', 'HttpOnly+SameSite 降权会话窃取'],
  },
  domxss: {
    chain: ['deliver', 'exploit'],
    technique: 'T1059.007 DOM 操作',
    detection: ['审查 JS sink 与 source 数据流', '浏览器侧 postMessage origin 校验日志'],
    counter: ['textContent 替代 innerHTML', 'postMessage 校验 origin', '依赖框架自带转义'],
  },
  sqli: {
    chain: ['deliver', 'exploit', 'access'],
    technique: 'T1190 Exploit Public-Facing Application / T1078 Valid Accounts',
    detection: ['数据库慢查询与异常报错日志', 'WAF SQL 特征命中', '参数化查询覆盖率审计'],
    counter: ['参数化查询/ORM 绑定', '最小库账号权限', '错误信息不外泄'],
  },
  nosqli: {
    chain: ['deliver', 'exploit'],
    technique: 'T1190 NoSQL 操作符注入',
    detection: ['请求体里 $ne/$gt/$regex 操作符告警', '查询审计日志'],
    counter: ['白名单类型校验', '驱动层参数绑定', '禁用直接对象拼接'],
  },
  ssrf: {
    chain: ['deliver', 'exploit', 'postex'],
    technique: 'T1190 SSRF / T1046 Network Service Discovery',
    detection: ['出向连接日志：链路本地/元数据地址', 'URL 取回域名白名单', 'DNS 外连基线'],
    counter: ['出站白名单', '阻断 169.254.0.0/16、100.100.100.200', 'IMDSv2'],
  },
  xxe: {
    chain: ['deliver', 'exploit', 'postex'],
    technique: 'T1190 XML External Entity',
    detection: ['XML 解析报错与外部实体回连', '入向 XML 体积/实体计数'],
    counter: ['禁用 DTD/外部实体', '用 JSON 替代 XML 输入'],
  },
  traversal: {
    chain: ['exploit', 'postex'],
    technique: 'T1083 File and Directory Discovery',
    detection: ['路径参数含 ../ 编码序列', '文件访问审计'],
    counter: ['路径归一化后校验基目录', '白名单文件后缀'],
  },
  lfi: {
    chain: ['exploit', 'postex'],
    technique: 'T1083 Local File Inclusion',
    detection: ['文件包含参数访问系统文件特征', '应用日志异常路径'],
    counter: ['关闭远程/本地包含', 'chroot 限制可读目录'],
  },
  cmdi: {
    chain: ['exploit', 'access'],
    technique: 'T1059 Command and Scripting Interpreter',
    detection: ['命令拼接元字符审计', 'OS 进程命令行基线'],
    counter: ['避免 shell 拼接', '参数数组调用', '最小运行权限'],
  },
  ssti: {
    chain: ['exploit'],
    technique: 'T1059 Server Side Template Injection',
    detection: ['模板表达式回显与求值痕迹', '渲染日志异常'],
    counter: ['沙箱模板引擎', '禁止用户输入进表达式'],
  },
  crlf: {
    chain: ['exploit', 'deliver'],
    technique: 'T1138 Application Layer Injection',
    detection: ['响应头注入 \r\n 序列', 'Set-Cookie 异常写入'],
    counter: ['响应头值过滤 CR/LF', '不把输入拼进头'],
  },
  idor: {
    chain: ['exploit', 'access'],
    technique: 'T1078.004 Local Accounts / T1078.003 Domain Accounts',
    detection: ['对象 ID 跨账号访问日志', '越权访问 200/200 对照基线'],
    counter: ['服务端对象级授权校验', '不可预测 ID', '租户隔离中间件'],
  },
  authbypass: {
    chain: ['exploit', 'access'],
    technique: 'T1546.008 Access Control Bypass',
    detection: ['边缘头篡改记录（X-Forwarded-For 等）', '路径规范化前鉴权缺口'],
    counter: ['鉴权落业务层', '路径归一化后判定', '不信任客户端内网头'],
  },
  'bypass-matrix': {
    chain: ['exploit', 'access'],
    technique: 'T1546.008',
    detection: ['403→200 变体请求聚类告警', '编码路径访问审计'],
    counter: ['统一鉴权中间件', '路径大小写/编码归一'],
  },
  jwt: {
    chain: ['access'],
    technique: 'T1552.007 Unsecured Credentials / T1078',
    detection: ['alg=none / 弱密钥签名告警', '令牌结构异常'],
    counter: ['强制 RS256/ES256', '强密钥轮换', '校验 iss/exp/aud'],
  },
  creds: {
    chain: ['access'],
    technique: 'T1110 Brute Force / T1078 Valid Accounts',
    detection: ['登录失败计数与锁定', '异常时段/地点登录'],
    counter: ['限流+锁定+MFA', '强口令策略', '登录告警'],
  },
  upload: {
    chain: ['deliver', 'exploit', 'access'],
    technique: 'T1190 Unrestricted File Upload',
    detection: ['上传文件类型/内容校验日志', '可执行后缀访问记录'],
    counter: ['白名单类型+内容嗅探', '存储隔离/不可执行', '重命名对象'],
  },
  openredirect: {
    chain: ['deliver'],
    technique: 'T1566.002 Phishing Link',
    detection: ['跳转参数外域聚类', 'Referer 钓鱼基线'],
    counter: ['跳转白名单', '中间确认页', '不把输入拼 Location'],
  },
  cors: {
    chain: ['exploit'],
    technique: 'T1552 Cross-Origin Read',
    detection: ['ACAO 反射 Origin + Credentials 组合'],
    counter: ['Origin 白名单', '敏感接口不开 credentials'],
  },
  clickjacking: {
    chain: ['deliver'],
    technique: 'T1059 UI 伪装',
    detection: ['frame-ancestors 配置审计'],
    counter: ['XFO / frame-ancestors', '反帧脚本来兜底'],
  },
  csrf: {
    chain: ['deliver', 'exploit'],
    technique: 'T1190 Cross-Site Request Forgery',
    detection: ['无 Token 的状态变更请求', 'Origin/Referer 校验日志'],
    counter: ['CSRF Token', 'SameSite Cookie', '关键操作二次确认'],
  },
  hostheader: {
    chain: ['exploit'],
    technique: 'T1138 Host Header Injection',
    detection: ['Host/X-Forwarded-Host 异常值', '密码重置链接域名篡改'],
    counter: ['Host 白名单', '回链用配置域名'],
  },
  cachepoison: {
    chain: ['exploit', 'postex'],
    technique: 'T1075 Cache Poisoning',
    detection: ['未键控头被缓存', '缓存命中内容与输入关联'],
    counter: ['按全键缓存', '净化可反射头', '缓存键归一'],
  },
  methods: {
    chain: ['defend'],
    technique: 'T1046 Service Discovery',
    detection: ['OPTIONS/TRACE/危险方法暴露面'],
    counter: ['边缘方法白名单', '禁用 TRACE'],
  },
  sourcemap: {
    chain: ['recon'],
    technique: 'T1592 Gather Victim Host Information',
    detection: ['生产环境 .map 可访问'],
    counter: ['构建产物剥离 source map', '静态资源访问控制'],
  },
  secrets: {
    chain: ['recon', 'access'],
    technique: 'T1552.001 Credentials in Files',
    detection: ['仓库/JS 密钥扫描 CI 卡点', '密钥轮换记录'],
    counter: ['密钥进 KMS/环境变量', '历史提交清理', '前缀告警'],
  },
  takeover: {
    chain: ['recon', 'deliver'],
    technique: 'T1584.006 Compromise Infrastructure: Subdomain',
    detection: ['CNAME 指向已释放服务监控', '证书/解析漂移告警'],
    counter: ['释放前先删 DNS 记录', '托管服务认领核对'],
  },
  exposure: {
    chain: ['recon'],
    technique: 'T1592 Exposure',
    detection: ['敏感路径/备份/调试端点巡检'],
    counter: ['下线调试端点', '访问控制', '备份不外露'],
  },
  sca: {
    chain: ['defend'],
    technique: 'T1190 Vulnerable Dependencies',
    detection: ['SBOM 与漏洞库定期比对', '依赖锁定'],
    counter: ['升级依赖', 'SCA 进 CI', '弃用有漏洞组件'],
  },
  sast: {
    chain: ['defend'],
    technique: 'T1190 Insecure Code',
    detection: ['SAST 规则门禁', '危险 API code review'],
    counter: ['修复高危规则', '安全编码规范'],
  },
  cve: {
    chain: ['exploit'],
    technique: 'T1190 Known Vulnerability',
    detection: ['版本指纹与补丁基线比对'],
    counter: ['及时补丁', '缓解规则 WAF', '下线 EOL 组件'],
  },
  race: {
    chain: ['exploit'],
    technique: 'T1078 Business Logic Race',
    detection: ['并发同请求计数', '库存/限额原子操作监控'],
    counter: ['事务+乐观锁+唯一约束'],
  },
  ratelimit: {
    chain: ['defend', 'access'],
    technique: 'T1110 Credential Stuffing',
    detection: ['请求速率/失败计数基线', '异常突增告警'],
    counter: ['令牌桶限流', '验证码/MFA', '按 IP+账号双维度'],
  },
  'param-pollution': {
    chain: ['exploit'],
    technique: 'T1138 Parameter Pollution',
    detection: ['多值参数解析一致性审计'],
    counter: ['统一参数解析', '多值拒绝/去重'],
  },
  'second-order': {
    chain: ['exploit', 'postex'],
    technique: 'T1074 Stored Injection',
    detection: ['入库内容出库编码审计', '存储点回归用例'],
    counter: ['出库按上下文编码'],
  },
  'http-verb': {
    chain: ['exploit'],
    technique: 'T1546 Access Control Bypass',
    detection: ['方法覆盖头信任审计'],
    counter: ['边缘方法白名单', '忽略覆盖头'],
  },
  bucket: {
    chain: ['recon', 'postex'],
    technique: 'T1530 Data from Cloud Storage',
    detection: ['公开存储审计', '对象访问日志'],
    counter: ['私有 Bucket', '签名 URL', '策略审计'],
  },
  metadata: {
    chain: ['postex', 'access'],
    technique: 'T1552.005 Cloud Instance Metadata',
    detection: ['出向链路本地地址连接', 'SSRF 访问元数据告警'],
    counter: ['IMDSv2', '网络隔离', '出站代理白名单'],
  },
  cdn: {
    chain: ['recon'],
    technique: 'T1592 CDN Fingerprint',
    detection: ['边缘配置基线巡检'],
    counter: ['源站隐藏', '边缘安全策略统一'],
  },
  headers2: {
    chain: ['defend'],
    technique: 'T1075 Hardening Gap',
    detection: ['响应头基线扫描'],
    counter: ['统一安全头中间件'],
  },
  'cookie-flags': {
    chain: ['defend', 'access'],
    technique: 'T1552 Session Cookie',
    detection: ['Cookie 标记基线'],
    counter: ['HttpOnly/Secure/SameSite 全覆盖'],
  },
  graphql: {
    chain: ['recon', 'exploit'],
    technique: 'T1190 GraphQL Exposure',
    detection: ['内省开关', '接口权限对照'],
    counter: ['生产关内省', '字段级授权', '查询深度限流'],
  },
  misconfig: {
    chain: ['defend'],
    technique: 'T1190 Security Misconfiguration',
    detection: ['配置基线扫描'],
    counter: ['加固基线 + 自动化巡检'],
  },
}

/**
 * 给单条发现补攻击链映射。
 * @param {object} f finding
 */
export function mapAttack(f = {}) {
  const key = String(f.check || '').toLowerCase()
  const tag = Array.isArray(f.tags) ? f.tags.map((t) => String(t).toLowerCase()).find((t) => ATTACK_MAP[t]) : ''
  const entry = ATTACK_MAP[key] || (tag && ATTACK_MAP[tag]) || { chain: ['defend'], technique: '', detection: [], counter: [] }
  const chain = entry.chain.map((id) => ({ id, ...KILL_CHAIN[id] }))
  return {
    chain,
    technique: entry.technique,
    detection: entry.detection,
    counter: entry.counter,
  }
}

/**
 * 批量增强：给 findings 挂 attack 字段。
 */
export function enrichAttack(findings = []) {
  return findings.map((f) => ({ ...f, attack: mapAttack(f) }))
}

/**
 * 生成攻击链总览：按阶段聚合发现。
 */
export function attackOverview(findings = []) {
  const byStage = {}
  for (const f of findings) {
    const mapped = f.attack || mapAttack(f)
    for (const step of mapped.chain) {
      if (!byStage[step.id]) byStage[step.id] = { stage: step.stage, tactics: step.tactics, findings: [] }
      byStage[step.id].findings.push({ id: f.id, title: f.title, severity: f.severity, check: f.check })
    }
  }
  return Object.entries(byStage).map(([id, v]) => ({ id, ...v, count: v.findings.length }))
}
