/**
 * API 面审计：OpenAPI / Swagger 规范解析 + GraphQL 内省与建议泄漏
 *
 * 白帽取向：
 *   - 先找文档（暴露面），再读规范（攻击面），最后只对"声明要认证"的 GET 做匿名对照；
 *   - 不发送写请求、不爆破参数、不跑 mutation；
 *   - 结论带置信度：规范公开是 confirmed，匿名可访问是 likely（业务可能本就公开）。
 */
import { parseYaml } from './nuclei.js'
import { finding } from './probe.js'
import { nowIso, safeJsonParse, truncate } from './util.js'

export const SPEC_PATHS = [
  '/openapi.json',
  '/swagger.json',
  '/v2/api-docs',
  '/v3/api-docs',
  '/swagger/v1/swagger.json',
  '/api/swagger.json',
  '/api/openapi.json',
  '/api-docs',
  '/docs/swagger.json',
  '/.well-known/openapi.json',
]

const HTTP_METHODS = ['get', 'post', 'put', 'patch', 'delete', 'head', 'options']

export function parseSpec(text) {
  const raw = String(text || '').trim()
  if (!raw) return { ok: false, error: 'empty' }
  if (raw.startsWith('{') || raw.startsWith('[')) {
    const json = safeJsonParse(raw, undefined)
    if (json === undefined) return { ok: false, error: 'invalid-json' }
    return { ok: true, spec: json, format: 'json' }
  }
  try {
    const spec = parseYaml(raw)
    if (spec && typeof spec === 'object') return { ok: true, spec, format: 'yaml' }
    return { ok: false, error: 'yaml-not-object' }
  } catch (error) {
    return { ok: false, error: `yaml:${error.message}` }
  }
}

export function isApiSpec(value) {
  if (!value || typeof value !== 'object') return false
  return Boolean(value.openapi || value.swagger || (value.info && value.paths))
}

export async function discoverSpecs({ http, base, paths = SPEC_PATHS, timeoutMs = 8000 } = {}) {
  const found = []
  const errors = []
  for (const p of paths) {
    const url = new URL(p, base).href
    let res
    try {
      res = await http.get(url, { timeoutMs })
    } catch (error) {
      if (error.code === 'SCOPE_DENIED' || error.code === 'SCOPE_BUDGET') throw error
      errors.push({ url, error: error.code || error.message })
      continue
    }
    if (res.status !== 200) continue
    const parsed = parseSpec(res.text)
    if (parsed.ok && isApiSpec(parsed.spec)) {
      found.push({ url: res.url, status: res.status, format: parsed.format, spec: parsed.spec, bytes: res.length })
      continue
    }
    // 有些网关把 swagger-ui 页面返回 200：只记线索
    if (/swagger-ui|redoc/i.test(res.text || '')) found.push({ url: res.url, status: res.status, format: 'ui', spec: null, bytes: res.length })
  }
  return { base, found, errors }
}

function resolveRef(spec, ref) {
  if (!ref || typeof ref !== 'string' || !ref.startsWith('#/')) return null
  let cur = spec
  for (const part of ref.slice(2).split('/')) {
    if (!cur) return null
    cur = cur[part.replace(/~1/g, '/').replace(/~0/g, '~')]
  }
  return cur || null
}

export function listOperations(spec = {}) {
  const operations = []
  const paths = spec.paths && typeof spec.paths === 'object' ? spec.paths : {}
  for (const [route, item] of Object.entries(paths)) {
    if (!item || typeof item !== 'object') continue
    for (const method of HTTP_METHODS) {
      const op = item[method]
      if (!op || typeof op !== 'object') continue
      const security = op.security !== undefined ? op.security : spec.security
      const parameters = Array.isArray(op.parameters) ? op.parameters.map((p) => (p.$ref ? resolveRef(spec, p.$ref) || p : p)) : []
      operations.push({
        method: method.toUpperCase(),
        path: route,
        operationId: op.operationId || '',
        summary: op.summary || op.description || '',
        security: Array.isArray(security) ? security : [],
        requiresAuth: Array.isArray(security) && security.length > 0,
        parameters: parameters.map((p) => ({ name: p?.name, in: p?.in, required: Boolean(p?.required) })).filter((p) => p.name),
        hasPathParams: /\{[^}]+\}/.test(route),
        deprecated: Boolean(op.deprecated),
        tags: Array.isArray(op.tags) ? op.tags : [],
      })
    }
  }
  return operations
}

export function auditSpec(spec, { base = '', source = '' } = {}) {
  const findings = []
  const operations = listOperations(spec)
  const schemes = spec.components?.securitySchemes || spec.securityDefinitions || {}
  const schemeList = Object.entries(schemes).map(([name, def]) => ({
    name,
    type: def?.type || '',
    scheme: def?.scheme || '',
    in: def?.in || '',
    flow: def?.flows ? Object.keys(def.flows) : def?.flow || '',
  }))
  const unauthenticated = operations.filter((op) => !op.requiresAuth)
  const authOps = operations.filter((op) => op.requiresAuth)
  const servInfo = { title: spec.info?.title || '', version: spec.info?.version || '', openapi: spec.openapi || spec.swagger || '' }
  const servers = (Array.isArray(spec.servers) ? spec.servers.map((s) => s.url) : []).filter(Boolean)

  if (unauthenticated.length && operations.length) {
    findings.push(
      finding({
        check: 'api-openapi',
        title: `OpenAPI 中 ${unauthenticated.length}/${operations.length} 个操作未声明认证`,
        severity: 'medium',
        confidence: 'confirmed',
        target: source || base,
        evidence: {
          spec: servInfo,
          sample: unauthenticated.slice(0, 20).map((op) => `${op.method} ${op.path}`),
          note: '规范未声明 security；是否真的匿名可访问需用 probeOperations 验证',
        },
        remediation: '为每个操作声明 security，或在网关层统一强制认证/鉴权。',
        tags: ['api', 'authz', 'openapi'],
      }),
    )
  }
  const queryKeys = schemeList.filter((s) => s.type === 'apiKey' && s.in === 'query')
  if (queryKeys.length) {
    findings.push(
      finding({
        check: 'api-openapi',
        title: 'API Key 通过查询参数传递',
        severity: 'low',
        confidence: 'confirmed',
        target: source || base,
        evidence: { schemes: queryKeys },
        remediation: '改用 Authorization 头；查询串会进日志、Referer 与浏览器历史。',
        tags: ['api', 'openapi'],
      }),
    )
  }
  const basic = schemeList.filter((s) => String(s.scheme).toLowerCase() === 'basic')
  if (basic.length) {
    findings.push(
      finding({
        check: 'api-openapi',
        title: '使用 HTTP Basic 认证',
        severity: 'low',
        confidence: 'confirmed',
        target: source || base,
        evidence: { schemes: basic },
        remediation: '确保仅在 TLS 下使用，并评估迁移到 OAuth2/OIDC 或签名令牌。',
        tags: ['api', 'openapi'],
      }),
    )
  }
  const implicit = schemeList.filter((s) => /implicit|password/i.test(String(s.flow)))
  if (implicit.length) {
    findings.push(
      finding({
        check: 'api-openapi',
        title: 'OAuth2 使用隐式/密码流',
        severity: 'medium',
        confidence: 'confirmed',
        target: source || base,
        evidence: { schemes: implicit },
        remediation: '改用授权码 + PKCE。',
        tags: ['api', 'oauth', 'openapi'],
      }),
    )
  }
  const httpServers = servers.filter((s) => /^http:\/\//i.test(s))
  if (httpServers.length) {
    findings.push(
      finding({
        check: 'api-openapi',
        title: '规范声明的服务地址为 HTTP',
        severity: 'medium',
        confidence: 'confirmed',
        target: source || base,
        evidence: { servers: httpServers },
        remediation: '改为 HTTPS 并启用 HSTS。',
        tags: ['api', 'openapi', 'tls'],
      }),
    )
  }
  return {
    source,
    base,
    spec: servInfo,
    servers,
    schemes: schemeList,
    stats: { operations: operations.length, authenticated: authOps.length, unauthenticated: unauthenticated.length, schemes: schemeList.length },
    operations,
    unauthenticated,
    findings,
  }
}

function fillPath(route, params = {}) {
  return route.replace(/\{([^}]+)\}/g, (_, name) => encodeURIComponent(params[name] || '1'))
}

/**
 * 对"声明需要认证"的 GET 操作做匿名对照：200/2xx 且返回非空 → 认证控制可能缺失。
 * 只发 GET/HEAD；只读；默认最多 20 个操作。
 */
export async function probeOperations({ http, base, audit, maxOps = 20, timeoutMs = 8000 } = {}) {
  const tested = []
  const findings = []
  const ops = (audit?.operations || []).filter((op) => op.requiresAuth && ['GET', 'HEAD'].includes(op.method)).slice(0, maxOps)
  for (const op of ops) {
    const url = new URL(fillPath(op.path, {}), base).href
    let res
    try {
      res = await http.request(url, { method: op.method, timeoutMs, redirect: false })
    } catch (error) {
      if (error.code === 'SCOPE_DENIED' || error.code === 'SCOPE_BUDGET') throw error
      tested.push({ method: op.method, path: op.path, error: error.code || error.message })
      continue
    }
    const anonymousOk = res.status >= 200 && res.status < 300 && (res.length > 0 || res.status === 204)
    tested.push({ method: op.method, path: op.path, status: res.status, bytes: res.length, anonymousOk })
    if (anonymousOk && res.length > 2) {
      findings.push(
        finding({
          check: 'api-authz',
          title: `声明需认证但匿名可访问：${op.method} ${op.path}`,
          severity: 'high',
          confidence: 'likely',
          target: res.url,
          evidence: { operationId: op.operationId, status: res.status, bytes: res.length, security: op.security, excerpt: truncate(String(res.text || '').replace(/\s+/g, ' '), 200) },
          remediation: '在服务端逐操作校验令牌与对象级权限（BOLA），不要只依赖网关路径规则。',
          refs: ['https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/'],
          tags: ['api', 'authz', 'bola'],
        }),
      )
    }
  }
  return { tested, findings }
}

const INTROSPECTION_QUERY = 'query PeelIntrospection { __schema { queryType { name } mutationType { name } subscriptionType { name } types { name kind fields { name } } } }'

export async function auditGraphql({ http, url, timeoutMs = 8000, probeSuggestion = true } = {}) {
  const findings = []
  let introspection = null
  let status = 0
  try {
    const res = await http.post(url, JSON.stringify({ query: INTROSPECTION_QUERY }), {
      headers: { 'Content-Type': 'application/json' },
      timeoutMs,
    })
    status = res.status
    const json = safeJsonParse(res.text, null)
    if (json?.data?.__schema) {
      const schema = json.data.__schema
      const types = Array.isArray(schema.types) ? schema.types : []
      introspection = {
        enabled: true,
        queryType: schema.queryType?.name || '',
        mutationType: schema.mutationType?.name || '',
        subscriptionType: schema.subscriptionType?.name || '',
        typeCount: types.length,
        types: types.filter((t) => !String(t.name).startsWith('__')).slice(0, 40).map((t) => t.name),
      }
      findings.push(
        finding({
          check: 'graphql',
          title: 'GraphQL 内省开启（匿名可读 schema）',
          severity: 'medium',
          confidence: 'confirmed',
          target: res.url,
          evidence: { status, typeCount: types.length, queryType: introspection.queryType, mutationType: introspection.mutationType },
          remediation: '生产关闭 introspection，或仅对内部工具开放；同时限制查询深度与复杂度。',
          refs: ['https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/12-API_Testing/01-Testing_GraphQL'],
          tags: ['api', 'graphql'],
        }),
      )
    } else {
      introspection = { enabled: false, status, body: truncate(String(res.text || '').replace(/\s+/g, ' '), 200) }
    }
  } catch (error) {
    if (error.code === 'SCOPE_DENIED' || error.code === 'SCOPE_BUDGET') throw error
    introspection = { enabled: false, error: error.code || error.message }
  }

  let suggestion = null
  if (probeSuggestion && introspection?.enabled) {
    try {
      const res = await http.post(url, JSON.stringify({ query: 'query { peelNonexistentField }' }), {
        headers: { 'Content-Type': 'application/json' },
        timeoutMs,
      })
      const json = safeJsonParse(res.text, null)
      const message = json?.errors?.[0]?.message || ''
      if (/did you mean|suggest/i.test(message)) {
        suggestion = { leaked: true, message: truncate(message, 200) }
        findings.push(
          finding({
            check: 'graphql',
            title: 'GraphQL 字段建议泄漏',
            severity: 'low',
            confidence: 'confirmed',
            target: res.url,
            evidence: suggestion,
            remediation: '关闭字段建议，或对匿名用户统一返回通用错误。',
            tags: ['api', 'graphql'],
          }),
        )
      } else {
        suggestion = { leaked: false, message: truncate(message, 200) }
      }
    } catch {
      suggestion = { leaked: false, error: 'request-failed' }
    }
  }
  return { url, status, introspection, suggestion, findings }
}

export async function auditApi({ http, base, extraSpecPaths = [], maxOps = 20, graphqlPaths = ['/graphql', '/api/graphql', '/v1/graphql'], timeoutMs = 8000, log = () => {} } = {}) {
  const discovery = await discoverSpecs({ http, base, paths: [...extraSpecPaths, ...SPEC_PATHS], timeoutMs })
  const audits = []
  const findings = []
  for (const hit of discovery.found) {
    if (!hit.spec) {
      findings.push(
        finding({
          check: 'api-openapi',
          title: 'Swagger UI / ReDoc 页面公开',
          severity: 'low',
          confidence: 'confirmed',
          target: hit.url,
          evidence: { status: hit.status },
          remediation: '文档页面加认证或限制来源。',
          tags: ['api', 'openapi', 'exposure'],
        }),
      )
      continue
    }
    const audit = auditSpec(hit.spec, { base, source: hit.url })
    findings.push(...audit.findings)
    const probed = await probeOperations({ http, base, audit, maxOps, timeoutMs })
    findings.push(...probed.findings)
    audits.push({ ...audit, probed: probed.tested })
  }
  const graphql = []
  for (const path of graphqlPaths) {
    const url = new URL(path, base).href
    try {
      const res = await http.post(url, JSON.stringify({ query: '{ __typename }' }), { headers: { 'Content-Type': 'application/json' }, timeoutMs })
      const json = safeJsonParse(res.text, null)
      if (json && (json.data || json.errors)) {
        const detail = await auditGraphql({ http, url, timeoutMs })
        graphql.push(detail)
        findings.push(...detail.findings)
      } else if (!graphql.length && res.status === 200) {
        graphql.push({ url, status: res.status, introspection: { enabled: false }, findings: [] })
      }
    } catch (error) {
      if (error.code === 'SCOPE_DENIED' || error.code === 'SCOPE_BUDGET') throw error
    }
  }
  log(`api audit ${base}: specs=${discovery.found.length} operations=${audits.reduce((n, a) => n + a.stats.operations, 0)} findings=${findings.length}`)
  return { base, discovery, audits, graphql, findings, at: nowIso() }
}

export function summarizeApi(result = {}) {
  const audits = result.audits || []
  const ops = audits.reduce((n, a) => n + (a.stats?.operations || 0), 0)
  const lines = [
    `API ${result.base}  specs=${result.discovery?.found?.length || 0} operations=${ops} graphql=${result.graphql?.length || 0} findings=${result.findings?.length || 0}`,
    ...audits.map((a) => `spec ${a.source}  ops=${a.stats.operations} auth=${a.stats.authenticated} unauth=${a.stats.unauthenticated} schemes=${a.stats.schemes}`),
    ...(result.graphql || []).map((g) => `graphql ${g.url}  introspection=${g.introspection?.enabled ? `on(${g.introspection.typeCount} types)` : 'off'}`),
    ...(result.findings || []).slice(0, 30).map((f) => `[${f.severity}] ${f.title}`),
  ]
  return lines.join('\n')
}