/**
 * 模板库（v2）
 *
 * 不用 YAML/nuclei 格式，直接用 JS 数据描述，零依赖、可单测：
 *   { id, name, severity, tags[], path, method?, headers?, body?, matchers[], remediation }
 *
 * matcher 类型：
 *   status   期望状态码（可数组）
 *   word     正文包含（case-insensitive 可选）
 *   regex    正文正则
 *   header   响应头存在/包含
 *   length   正文长度比较 {gt|lt}
 *
 * 所有模板默认只发一个请求，天然可并发；命中即产 Finding，证据里保留状态码/长度/片段。
 */
import { finding } from './probe.js'
import { createLimiter, normalizeUrl, truncate } from './util.js'
import { attachFromResponse } from './evidence.js'
import fs from 'node:fs'
import path from 'node:path'

const S = (v) => ({ type: 'status', value: v })

export const TEMPLATES = [
  // ── 源码/配置泄露 ──────────────────────────────────────────────────
  {
    id: 'git-config',
    name: 'Git 仓库配置暴露',
    severity: 'high',
    tags: ['exposure', 'scm'],
    path: '/.git/config',
    matchers: [S(200), { type: 'word', value: '[core]' }],
    remediation: '在网关层拒绝 /.git/*，并确认发布包里没有 .git 目录。',
  },
  {
    id: 'git-head',
    name: 'Git HEAD 可读（可尝试源码恢复）',
    severity: 'high',
    tags: ['exposure', 'scm'],
    path: '/.git/HEAD',
    matchers: [S(200), { type: 'regex', value: '^ref:\\s+refs/' }],
    remediation: '同上；若已泄露，轮换仓库内所有凭证。',
  },
  {
    id: 'svn-entries',
    name: 'SVN 元数据暴露',
    severity: 'medium',
    tags: ['exposure', 'scm'],
    path: '/.svn/entries',
    matchers: [S(200), { type: 'regex', value: 'dir|file|12' }],
    remediation: '禁止访问 .svn 目录。',
  },
  {
    id: 'env-file',
    name: '.env 配置文件泄露',
    severity: 'critical',
    tags: ['exposure', 'secret'],
    path: '/.env',
    matchers: [S(200), { type: 'regex', value: '(APP_KEY|DB_PASSWORD|SECRET_KEY|AWS_ACCESS_KEY_ID)\\s*=' }],
    remediation: '删除线上 .env，改用环境变量/密钥管理；泄露后立即轮换。',
  },
  {
    id: 'ds-store',
    name: '.DS_Store 泄露目录结构',
    severity: 'low',
    tags: ['exposure'],
    path: '/.DS_Store',
    matchers: [S(200), { type: 'word', value: 'Bud1' }],
    remediation: '打包时排除 .DS_Store。',
  },
  {
    id: 'idea-workspace',
    name: '.idea 工程文件泄露',
    severity: 'low',
    tags: ['exposure'],
    path: '/.idea/workspace.xml',
    matchers: [S(200), { type: 'word', value: '<project version' }],
    remediation: '禁止访问 IDE 目录。',
  },
  {
    id: 'backup-zip',
    name: '站点备份包可下载',
    severity: 'critical',
    tags: ['exposure', 'backup'],
    path: '/backup.zip',
    matchers: [S([200, 206]), { type: 'header', name: 'content-type', contains: ['zip', 'octet-stream'] }],
    remediation: '备份文件移出 webroot，加鉴权与随机名。',
  },
  {
    id: 'www-zip',
    name: '源码包 www.zip 可下载',
    severity: 'critical',
    tags: ['exposure', 'backup'],
    path: '/www.zip',
    matchers: [S([200, 206]), { type: 'header', name: 'content-type', contains: ['zip', 'octet-stream'] }],
    remediation: '同上。',
  },
  {
    id: 'db-sql',
    name: '数据库导出文件可下载',
    severity: 'critical',
    tags: ['exposure', 'backup'],
    path: '/db.sql',
    matchers: [S(200), { type: 'regex', value: '(CREATE TABLE|INSERT INTO|mysqldump)' }],
    remediation: '导出文件移出 webroot。',
  },
  {
    id: 'composer-json',
    name: 'composer.json 暴露依赖版本',
    severity: 'low',
    tags: ['exposure', 'fingerprint'],
    path: '/composer.json',
    matchers: [S(200), { type: 'word', value: '"require"' }],
    remediation: '禁止直接访问依赖清单，或移除版本号。',
  },
  {
    id: 'package-json',
    name: 'package.json 暴露依赖版本',
    severity: 'low',
    tags: ['exposure', 'fingerprint'],
    path: '/package.json',
    matchers: [S(200), { type: 'regex', value: '"(dependencies|devDependencies)"\\s*:' }],
    remediation: '静态资源与依赖清单分离，避免直接暴露。',
  },
  {
    id: 'docker-compose',
    name: 'docker-compose.yml 暴露',
    severity: 'high',
    tags: ['exposure', 'secret'],
    path: '/docker-compose.yml',
    matchers: [S(200), { type: 'word', value: 'services:' }],
    remediation: '禁止访问编排文件；检查其中硬编码口令。',
  },

  // ── 框架/中间件面板与端点 ─────────────────────────────────────────
  {
    id: 'spring-actuator-env',
    name: 'Spring Actuator /env 暴露',
    severity: 'critical',
    tags: ['spring', 'exposure'],
    path: '/actuator/env',
    matchers: [S(200), { type: 'regex', value: '"(propertySources|activeProfiles)"' }],
    remediation: '关闭或鉴权 actuator；至少排除 env/heapdump/threaddump。',
  },
  {
    id: 'spring-actuator-mappings',
    name: 'Spring Actuator /mappings 暴露路由',
    severity: 'medium',
    tags: ['spring', 'exposure'],
    path: '/actuator/mappings',
    matchers: [S(200), { type: 'word', value: 'dispatcherServlets' }],
    remediation: '同上。',
  },
  {
    id: 'spring-heapdump',
    name: 'Spring Actuator /heapdump 可下载（内存泄露）',
    severity: 'critical',
    tags: ['spring', 'exposure'],
    path: '/actuator/heapdump',
    matchers: [S(200), { type: 'header', name: 'content-type', contains: ['octet-stream'] }],
    remediation: '关闭 heapdump；已泄露则轮换内存中的全部凭证。',
  },
  {
    id: 'swagger-ui',
    name: 'Swagger UI 暴露',
    severity: 'low',
    tags: ['api', 'exposure'],
    path: '/swagger-ui.html',
    matchers: [S([200, 302]), { type: 'regex', value: 'swagger-ui|Swagger UI' }],
    remediation: '生产环境关闭或加鉴权。',
  },
  {
    id: 'openapi-json',
    name: 'OpenAPI 描述文件暴露',
    severity: 'medium',
    tags: ['api', 'exposure'],
    path: '/v3/api-docs',
    matchers: [S(200), { type: 'regex', value: '"(openapi|swagger)"\\s*:' }],
    remediation: '同上；同时检查描述文件里是否含内网地址与测试账号。',
  },
  {
    id: 'graphql-introspection',
    name: 'GraphQL 内省开启',
    severity: 'medium',
    tags: ['api', 'graphql'],
    path: '/graphql',
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ query: '{__schema{types{name}}}' }),
    matchers: [S(200), { type: 'word', value: '__schema' }],
    remediation: '生产关闭 introspection，或按角色限制。',
  },
  {
    id: 'phpinfo',
    name: 'phpinfo() 暴露环境',
    severity: 'medium',
    tags: ['php', 'exposure'],
    path: '/phpinfo.php',
    matchers: [S(200), { type: 'regex', value: 'PHP Version|phpinfo\\(\\)' }],
    remediation: '删除探测文件。',
  },
  {
    id: 'server-status',
    name: 'Apache server-status 暴露',
    severity: 'medium',
    tags: ['apache', 'exposure'],
    path: '/server-status',
    matchers: [S(200), { type: 'regex', value: 'Apache Server Status|Server Version' }],
    remediation: '限制 server-status 仅本机可访问。',
  },
  {
    id: 'tomcat-manager',
    name: 'Tomcat Manager 暴露',
    severity: 'high',
    tags: ['tomcat', 'panel'],
    path: '/manager/html',
    matchers: [S([200, 401, 403]), { type: 'regex', value: 'Tomcat|Manager Application' }],
    remediation: '限制 manager 访问来源，强口令 + 关闭无关应用。',
  },
  {
    id: 'weblogic-console',
    name: 'WebLogic 控制台暴露',
    severity: 'high',
    tags: ['weblogic', 'panel'],
    path: '/console/login/LoginForm.jsp',
    matchers: [S([200, 302]), { type: 'word', value: 'WebLogic' }],
    remediation: '控制台只对管理网开放。',
  },
  {
    id: 'jenkins-script',
    name: 'Jenkins 脚本控制台可达',
    severity: 'critical',
    tags: ['jenkins', 'rce'],
    path: '/script',
    matchers: [S([200, 302]), { type: 'regex', value: 'Jenkins|Groovy' }],
    remediation: '启用安全域与 CSRF，限制 /script 权限。',
  },
  {
    id: 'jenkins-api',
    name: 'Jenkins API 暴露任务列表',
    severity: 'medium',
    tags: ['jenkins', 'exposure'],
    path: '/api/json',
    matchers: [S(200), { type: 'word', value: '"jobs"' }],
    remediation: '匿名读权限收敛。',
  },
  {
    id: 'h2-console',
    name: 'H2 Console 暴露',
    severity: 'high',
    tags: ['java', 'panel'],
    path: '/h2-console',
    matchers: [S([200, 302]), { type: 'regex', value: 'H2 Console|h2-console' }],
    remediation: '关闭 h2 console 或仅本机。',
  },
  {
    id: 'druid-console',
    name: 'Druid 监控台暴露',
    severity: 'medium',
    tags: ['java', 'panel'],
    path: '/druid/index.html',
    matchers: [S(200), { type: 'word', value: 'Druid' }],
    remediation: '加鉴权或下线。',
  },
  {
    id: 'nacos-console',
    name: 'Nacos 控制台暴露',
    severity: 'high',
    tags: ['cloud', 'panel'],
    path: '/nacos/v1/console/health/readiness',
    matchers: [S(200), { type: 'word', value: 'ok' }],
    remediation: '控制台加鉴权，默认口令必须改。',
  },
  {
    id: 'solr-admin',
    name: 'Solr 管理接口暴露',
    severity: 'high',
    tags: ['solr', 'panel'],
    path: '/solr/admin/cores?action=STATUS',
    matchers: [S(200), { type: 'word', value: 'responseHeader' }],
    remediation: '限制 /solr/admin 来源。',
  },
  {
    id: 'elasticsearch-indices',
    name: 'Elasticsearch 未授权访问',
    severity: 'critical',
    tags: ['es', 'unauth'],
    path: '/_cat/indices',
    matchers: [S(200), { type: 'regex', value: '\\b(green|yellow|red)\\b' }],
    remediation: '开启认证与网络隔离。',
  },
  {
    id: 'k8s-api',
    name: 'Kubernetes API 可达',
    severity: 'high',
    tags: ['k8s', 'unauth'],
    path: '/api/v1/namespaces',
    matchers: [S([200, 401, 403]), { type: 'regex', value: '"(kind|items|Status)"' }],
    remediation: 'API Server 仅集群内可达。',
  },

  // ── 调试/危险端点 ─────────────────────────────────────────────────
  {
    id: 'debug-pprof',
    name: 'Go pprof 调试端点暴露',
    severity: 'high',
    tags: ['debug', 'go'],
    path: '/debug/pprof/',
    matchers: [S(200), { type: 'word', value: 'Types of profiles available' }],
    remediation: '生产关闭 net/http/pprof。',
  },
  {
    id: 'trace-actuator',
    name: 'Actuator /trace 或 /httptrace 暴露请求',
    severity: 'medium',
    tags: ['spring', 'debug'],
    path: '/actuator/httptrace',
    matchers: [S(200), { type: 'word', value: 'traces' }],
    remediation: '关闭 trace 类端点。',
  },
  {
    id: 'laravel-telescope',
    name: 'Laravel Telescope 暴露',
    severity: 'high',
    tags: ['php', 'debug'],
    path: '/telescope',
    matchers: [S([200, 302]), { type: 'word', value: 'Telescope' }],
    remediation: '生产禁用 Telescope 或加鉴权。',
  },
  {
    id: 'rails-info',
    name: 'Rails 路由信息暴露',
    severity: 'low',
    tags: ['ruby', 'exposure'],
    path: '/rails/info/routes',
    matchers: [S(200), { type: 'word', value: 'Routes' }],
    remediation: '生产关闭 info 路由。',
  },
  {
    id: 'backup-config',
    name: '配置文件备份可下载',
    severity: 'high',
    tags: ['exposure', 'backup'],
    path: '/config.php.bak',
    matchers: [S(200), { type: 'regex', value: '(password|DB_HOST|database)' }],
    remediation: '禁止 .bak/.old/.swp 下载。',
  },
  {
    id: 'web-config',
    name: 'web.config 可下载',
    severity: 'medium',
    tags: ['iis', 'exposure'],
    path: '/web.config',
    matchers: [S(200), { type: 'word', value: '<configuration' }],
    remediation: 'IIS 禁止直接下载 web.config。',
  },
]

export function matcherTest(matcher, res) {
  const body = res.text || ''
  switch (matcher.type) {
    case 'status': {
      const want = Array.isArray(matcher.value) ? matcher.value : [matcher.value]
      return want.includes(res.status)
    }
    case 'word': {
      const hay = matcher.caseSensitive ? body : body.toLowerCase()
      const needle = matcher.caseSensitive ? matcher.value : String(matcher.value).toLowerCase()
      return hay.includes(needle)
    }
    case 'regex':
      try {
        return new RegExp(matcher.value, matcher.flags || 'i').test(body)
      } catch {
        return false
      }
    case 'header': {
      const value = String(res.headers?.[matcher.name?.toLowerCase()] || '')
      if (!value) return false
      if (matcher.equals) return value === matcher.equals
      return (matcher.contains || []).some((c) => value.toLowerCase().includes(String(c).toLowerCase()))
    }
    case 'length': {
      const len = res.length || 0
      if (matcher.gt !== undefined && !(len > matcher.gt)) return false
      if (matcher.lt !== undefined && !(len < matcher.lt)) return false
      return true
    }
    default:
      return false
  }
}

export function templateMatches(template, res) {
  const matchers = template.matchers || []
  if (!matchers.length) return false
  if (template.condition === 'or') return matchers.some((m) => matcherTest(m, res))
  return matchers.every((m) => matcherTest(m, res))
}

function excerpt(body, matcher) {
  const text = String(body || '')
  const needle = matcher?.type === 'word' ? String(matcher.value) : ''
  const idx = needle ? text.toLowerCase().indexOf(needle.toLowerCase()) : -1
  if (idx >= 0) return text.slice(Math.max(0, idx - 60), idx + needle.length + 60).replace(/\s+/g, ' ')
  return truncate(text.replace(/\s+/g, ' '), 200)
}

/**
 * 跑模板。base 是 https://host[:port]；templates 缺省为全库。
 * @returns {{tested:number, findings:object[], errors:object[], elapsedMs:number}}
 */
export async function runTemplates({ http, base, templates = TEMPLATES, threads = 16, timeoutMs = 8000, ledger = null } = {}) {
  const root = normalizeUrl(base)
  if (!root) throw new Error(`非法 base：${base}`)
  const limit = createLimiter(threads)
  const started = Date.now()
  const findings = []
  const errors = []

  await Promise.all(
    templates.map((tpl) =>
      limit(async () => {
        const url = `${root.origin}${tpl.path}`
        let res
        try {
          res = await http.request(url, {
            method: tpl.method || 'GET',
            headers: tpl.headers || {},
            body: tpl.body,
            timeoutMs,
            redirect: false,
          })
        } catch (error) {
          errors.push({ id: tpl.id, url, error: error.message, code: error.code })
          return
        }
        if (!templateMatches(tpl, res)) return
        const item = finding({
            check: `template:${tpl.id}`,
            title: tpl.name,
            severity: tpl.severity,
            confidence: 'confirmed',
            target: url,
            evidence: {
              status: res.status,
              length: res.length,
              matched: tpl.matchers.map((m) => `${m.type}:${JSON.stringify(m.value ?? m.contains ?? m.name ?? '')}`).join(' & '),
              excerpt: excerpt(res.text, tpl.matchers.find((m) => m.type === 'word' || m.type === 'regex')),
            },
            remediation: tpl.remediation,
            refs: tpl.refs || [],
            tags: ['template', ...(tpl.tags || [])],
          })
        findings.push(attachFromResponse(item, { url, method: tpl.method || 'GET', headers: tpl.headers || {}, body: tpl.body || '', res }))
      }),
    ),
  )

  if (ledger) {
    await ledger.log('scan.templates', { base: root.origin, tested: templates.length, findings: findings.length, errors: errors.length })
  }
  return { tested: templates.length, findings, errors, elapsedMs: Date.now() - started }
}

export function templatesByTag(tag) {
  return TEMPLATES.filter((t) => (t.tags || []).includes(tag))
}

export function templateById(id) {
  return TEMPLATES.find((t) => t.id === id)
}

/**
 * 加载外部模板目录（*.json，单文件或数组）。用于接入团队自维护的指纹库。
 * 校验：id/path/matchers 必填，severity 合法；不合法条目跳过并记录原因。
 */
export function loadTemplates(dir) {
  const out = []
  const errors = []
  let files = []
  try {
    files = fs.readdirSync(dir).filter((f) => f.endsWith('.json'))
  } catch (error) {
    return { templates: [], errors: [{ file: dir, error: error.message }] }
  }
  for (const name of files) {
    const full = path.join(dir, name)
    try {
      const parsed = JSON.parse(fs.readFileSync(full, 'utf8'))
      const items = Array.isArray(parsed) ? parsed : [parsed]
      for (const item of items) {
        if (!item?.id || !item?.path || !Array.isArray(item?.matchers) || !item.matchers.length) {
          errors.push({ file: full, error: '缺 id/path/matchers' })
          continue
        }
        if (!['critical', 'high', 'medium', 'low', 'info'].includes(item.severity || 'medium')) {
          errors.push({ file: full, error: `severity 非法：${item.severity}` })
          continue
        }
        out.push({ severity: 'medium', tags: ['external'], ...item, source: full })
      }
    } catch (error) {
      errors.push({ file: full, error: error.message })
    }
  }
  return { templates: out, errors }
}