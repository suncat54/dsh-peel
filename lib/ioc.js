/**
 * IOC / 蓝队指标导出（v4.2）
 *
 * 把评估发现转成可给监控/EDR/WAF 消费的指标：域名、IP、URL 路径、请求头特征、
 * 组件指纹、可疑字符串与哈希。对标 MISP/STIX 思路的轻量本地格式（JSON +  CSV + 文本），
 * 不依赖外部平台。
 */
import { normalizeUrl, sha256, unique } from './util.js'

/** 从 finding 抽取指标实体。 */
export function extractIocs(findings = []) {
  const domains = new Set()
  const urls = new Set()
  const paths = new Set()
  const headers = new Set()
  const fingerprints = new Set()
  const payloads = new Set()
  const strings = new Set()

  for (const f of findings) {
    const target = f.target || ''
    const u = normalizeUrl(target)
    if (u) {
      domains.add(u.hostname)
      urls.add(u.href.split('#')[0])
      paths.add(u.pathname)
    }
    const ev = f.evidence || {}
    if (ev.techs) for (const t of ev.techs) fingerprints.add(String(t))
    if (ev.server) fingerprints.add(`server:${ev.server}`)
    if (ev.cdn) for (const c of ev.cdn) fingerprints.add(`cdn:${c}`)
    if (ev.allow) for (const m of String(ev.allow).split(',')) if (m.trim()) headers.add(`allow:${m.trim().toUpperCase()}`)
    if (f.parameter) strings.add(`param:${f.parameter}`)
    if (f.payload) payloads.add(truncatePayload(f.payload))
    const raw = JSON.stringify(ev)
    for (const m of raw.match(/[A-Za-z0-9._-]+\.(?:test|com|cn|net|io|org)/g) || []) domains.add(m)
  }

  return {
    domains: [...domains].sort(),
    urls: [...urls].sort(),
    paths: [...paths].sort(),
    headers: [...headers].sort(),
    fingerprints: [...fingerprints].sort(),
    payloads: [...payloads].sort(),
    strings: [...strings].sort(),
  }
}

function truncatePayload(p) {
  const s = String(p || '').slice(0, 200)
  return { preview: s, sha256: sha256(s) }
}

/**
 * 生成 IOC 包。
 * @param {Array} findings
 * @param {object} meta { target, generatedAt, auditor }
 */
export function buildIocPackage(findings = [], meta = {}) {
  const iocs = extractIocs(findings)
  const count = Object.fromEntries(Object.entries(iocs).map(([k, v]) => [k, v.length]))
  return {
    schema: 'peel-ioc/1.0',
    meta: { ...meta, generatedAt: meta.generatedAt || '', source: 'dsh-peel' },
    count,
    iocs,
    findings: findings.map((f) => ({
      id: f.id,
      check: f.check,
      severity: f.severity,
      title: f.title,
      target: f.target,
      tags: f.tags || [],
    })),
  }
}

/** 导出纯文本 IOC（一行一条，便于贴进 WAF/防火墙黑名单）。 */
export function iocText(pkg = {}) {
  const i = pkg.iocs || {}
  const lines = []
  for (const d of i.domains || []) lines.push(`domain\t${d}`)
  for (const p of i.paths || []) lines.push(`path\t${p}`)
  for (const h of i.headers || []) lines.push(`header\t${h}`)
  for (const fp of i.fingerprints || []) lines.push(`fingerprint\t${fp}`)
  return lines.join('\n')
}

/** 导出 CSV。 */
export function iocCsv(pkg = {}) {
  const i = pkg.iocs || {}
  const rows = [['type', 'value']]
  for (const d of i.domains || []) rows.push(['domain', d])
  for (const u of i.urls || []) rows.push(['url', u])
  for (const p of i.paths || []) rows.push(['path', p])
  for (const h of i.headers || []) rows.push(['header', h])
  for (const fp of i.fingerprints || []) rows.push(['fingerprint', fp])
  return rows.map((r) => r.map((c) => `"${String(c).replace(/"/g, '""')}"`).join(',')).join('\n')
}

export function summarizeIoc(pkg = {}) {
  const c = pkg.count || {}
  return `ioc domains=${c.domains || 0} urls=${c.urls || 0} paths=${c.paths || 0} fingerprints=${c.fingerprints || 0}`
}
