/**
 * DNS 姿态审计（dnsx / dnsrecon / spoofcheck 思路）
 *
 * 覆盖：A/AAAA/CNAME/MX/NS/TXT/SOA/CAA、SPF 策略与查询预算、DMARC、DKIM 选择子、
 *       区域传送（AXFR）、泛解析、NS 冗余、DNSSEC 验证状态（DoH，可选）。
 *
 * 全部是只读查询；AXFR 只做"握手级"探测（读第一帧头），不落盘区域数据。
 */
import dns from 'node:dns'
import net from 'node:net'
import { randomBytes } from 'node:crypto'
import { finding } from './probe.js'
import { nowIso, unique } from './util.js'

const RESOLVE_TYPES = ['A', 'AAAA', 'CNAME', 'MX', 'NS', 'TXT', 'SOA', 'CAA', 'SRV']

export const DEFAULT_DKIM_SELECTORS = ['default', 'google', 'selector1', 'selector2', 'k1', 's1', 's2', 'dkim', 'mail', 'smtp']

export function createResolver({ servers = [], timeoutMs = 5000 } = {}) {
  const resolver = new dns.promises.Resolver({ timeout: timeoutMs, tries: 1 })
  if (servers?.length) resolver.setServers(servers)
  return resolver
}

async function safe(promise, fallback) {
  try {
    return await promise
  } catch (error) {
    return fallback === undefined ? { error: error.code || error.message } : fallback
  }
}

/** 查一组记录；失败的记录类型返回 {error}，不抛。 */
export async function queryRecords(host, { servers = [], timeoutMs = 5000, types = RESOLVE_TYPES } = {}) {
  const resolver = createResolver({ servers, timeoutMs })
  const out = { _errors: {} }
  const methodOf = (type) => (type === 'A' ? 'resolve4' : type === 'AAAA' ? 'resolve6' : `resolve${type[0]}${type.slice(1).toLowerCase()}`)
  await Promise.all(
    types.map(async (type) => {
      const fn = resolver[methodOf(type)]
      if (typeof fn !== 'function') {
        out[type] = []
        out._errors[type] = `resolver 不支持 ${type}`
        return
      }
      const res = await safe(fn.call(resolver, host))
      if (Array.isArray(res)) {
        out[type] = res
      } else {
        out[type] = []
        out._errors[type] = res?.error || 'NO_DATA'
      }
    }),
  )
  return out
}

// ── SPF / DMARC / DKIM / CAA 解析 ────────────────────────────────────────
export function txtRecords(records) {
  if (!Array.isArray(records)) return []
  return records.map((r) => (Array.isArray(r) ? r.join('') : String(r)))
}

export function parseSpf(records = []) {
  const txts = txtRecords(records)
  const spf = txts.filter((t) => /^v=spf1\b/i.test(t.trim()))
  if (!spf.length) return { present: false, record: '', policy: '', lookups: 0, issues: ['缺少 SPF 记录'] }
  const record = spf[0].trim()
  const terms = record.split(/\s+/).slice(1)
  const issues = []
  if (spf.length > 1) issues.push('存在多条 SPF 记录（RFC 7208 只允许一条）')
  const all = terms.find((t) => /^[+\-~?]?all$/i.test(t))
  const qualifier = all ? (all.length === 3 ? '+' : all[0]) : ''
  const policy = qualifier === '+' ? 'pass-all' : qualifier === '-' ? 'fail' : qualifier === '~' ? 'softfail' : qualifier === '?' ? 'neutral' : 'none'
  if (policy === 'pass-all') issues.push('+all：任何主机都被允许代发邮件（等于没设防）')
  if (policy === 'neutral') issues.push('?all：未给出明确策略')
  if (policy === 'none') issues.push('未声明 all 机制')
  const lookupMechanisms = terms.filter((t) => /^(include:|a(:|$)|mx(:|$)|ptr(:|$)|exists:|redirect=)/i.test(t.replace(/^[+\-~?]/, '')))
  const lookups = lookupMechanisms.length
  if (lookups > 10) issues.push(`DNS 查询次数 ${lookups} > 10，收件方可能直接判失败`)
  return { present: true, record, policy, qualifier, lookups, mechanisms: terms, issues }
}

export function parseDmarc(records = [], domain = '') {
  const txts = txtRecords(records)
  const dmarc = txts.filter((t) => /^v=DMARC1\b/i.test(t.trim()))
  if (!dmarc.length) return { present: false, domain, policy: '', issues: ['缺少 DMARC 记录'] }
  const record = dmarc[0].trim()
  const tags = {}
  for (const part of record.split(';')) {
    const [k, v] = part.split('=').map((s) => (s || '').trim())
    if (k) tags[k.toLowerCase()] = v || ''
  }
  const issues = []
  const policy = (tags.p || '').toLowerCase()
  if (!policy) issues.push('缺少 p= 策略')
  if (policy === 'none') issues.push('p=none：只监控不拦截，伪造邮件仍可送达')
  if (tags.pct && Number(tags.pct) < 100) issues.push(`pct=${tags.pct}：仅对部分邮件生效`)
  if (!tags.rua) issues.push('未配置 rua：没有聚合报告，无法发现伪造')
  if (dmarc.length > 1) issues.push('存在多条 DMARC 记录')
  return { present: true, domain, policy, tags, issues, record }
}

export function analyzeCaa(records = []) {
  if (!Array.isArray(records) || !records.length) return { present: false, issues: ['未设置 CAA（任何 CA 都可为该域签发证书）'] }
  const tags = records.map((r) => ({ tag: r.critical !== undefined ? `critical=${r.critical}` : '', issue: r.issue || '', issuewild: r.issuewild || '', iodef: r.iodef || '' }))
  return { present: true, tags, issues: [] }
}

export async function analyzeDkim(domain, { selectors = DEFAULT_DKIM_SELECTORS, servers = [], timeoutMs = 5000 } = {}) {
  const resolver = createResolver({ servers, timeoutMs })
  const found = []
  for (const selector of selectors) {
    const host = `${selector}._domainkey.${domain}`
    const res = await safe(resolver.resolveTxt(host))
    const txt = txtRecords(res).join('')
    const keyMatch = txt.match(/p=([A-Za-z0-9+/=]{32,})/)
    if (/v=DKIM1/i.test(txt) && keyMatch) {
      found.push({ selector, host, keyLength: keyMatch[1].length, record: txt.slice(0, 120) })
    }
  }
  return { selectors, found, present: found.length > 0 }
}

// ── 区域传送（只读探测：第一帧头） ───────────────────────────────────────
function encodeName(name) {
  const parts = String(name).replace(/\.$/, '').split('.').filter(Boolean)
  const bufs = parts.map((p) => {
    const b = Buffer.from(p, 'utf8')
    return Buffer.concat([Buffer.from([b.length]), b])
  })
  return Buffer.concat([...bufs, Buffer.from([0])])
}

export function buildDnsQuery(name, type = 252, id = randomBytes(2).readUInt16BE(0)) {
  const header = Buffer.alloc(12)
  header.writeUInt16BE(id, 0)
  header.writeUInt16BE(0x0000, 2)
  header.writeUInt16BE(1, 4)
  header.writeUInt16BE(0, 6)
  header.writeUInt16BE(0, 8)
  header.writeUInt16BE(0, 10)
  const qname = encodeName(name)
  const tail = Buffer.alloc(4)
  tail.writeUInt16BE(type, 0)
  tail.writeUInt16BE(1, 2)
  return Buffer.concat([header, qname, tail])
}

export function parseDnsHeader(buf) {
  if (!buf || buf.length < 12) return { valid: false }
  const flags = buf.readUInt16BE(2)
  return {
    valid: true,
    id: buf.readUInt16BE(0),
    qr: Boolean(flags & 0x8000),
    rcode: flags & 0x0f,
    tc: Boolean(flags & 0x0200),
    qdcount: buf.readUInt16BE(4),
    ancount: buf.readUInt16BE(6),
    nscount: buf.readUInt16BE(8),
    arcount: buf.readUInt16BE(10),
  }
}

/** 对单个 NS 尝试 AXFR：只看第一帧 RCODE/ANCOUNT，不解析区域内容。 */
export async function axfrAttempt({ domain, nameserver, timeoutMs = 4000 } = {}) {
  const query = buildDnsQuery(domain, 252)
  const framed = Buffer.concat([Buffer.from([(query.length >> 8) & 0xff, query.length & 0xff]), query])
  return new Promise((resolve) => {
    const socket = net.connect({ host: nameserver, port: 53 })
    let settled = false
    const done = (result) => {
      if (settled) return
      settled = true
      socket.destroy()
      resolve(result)
    }
    socket.setTimeout(timeoutMs, () => done({ nameserver, ok: false, reason: 'timeout' }))
    socket.on('error', (error) => done({ nameserver, ok: false, reason: error.code || error.message }))
    socket.on('connect', () => socket.write(framed))
    socket.on('data', (chunk) => {
      const payload = chunk.length >= 2 ? chunk.subarray(2) : chunk
      const header = parseDnsHeader(payload)
      if (!header.valid) return done({ nameserver, ok: false, reason: 'bad-frame' })
      const allowed = header.rcode === 0 && header.ancount > 0
      done({ nameserver, ok: true, allowed, rcode: header.rcode, ancount: header.ancount })
    })
    socket.on('close', () => done({ nameserver, ok: false, reason: 'closed' }))
  })
}

export async function probeZoneTransfer({ domain, names, servers = [], timeoutMs = 4000 } = {}) {
  const resolver = createResolver({ servers, timeoutMs })
  const results = []
  for (const ns of (names || []).slice(0, 3)) {
    const ips = await safe(resolver.resolve4(ns), [])
    const list = Array.isArray(ips) ? ips.slice(0, 1) : []
    if (!list.length) {
      results.push({ nameserver: ns, ok: false, reason: 'no-ip' })
      continue
    }
    results.push(await axfrAttempt({ domain, nameserver: list[0], timeoutMs }))
  }
  return { attempted: results.length, allowed: results.filter((r) => r.allowed), results }
}

// ── DNSSEC（DoH，可选）────────────────────────────────────────────────────
export async function dnssecStatus(domain, { timeoutMs = 5000 } = {}) {
  if (typeof fetch !== 'function') return { ok: false, reason: 'no-fetch' }
  try {
    const url = `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(domain)}&type=DS&do=1`
    const controller = new AbortController()
    const timer = setTimeout(() => controller.abort(), timeoutMs)
    const res = await fetch(url, { headers: { Accept: 'application/dns-json' }, signal: controller.signal })
    clearTimeout(timer)
    const json = await res.json()
    return {
      ok: true,
      status: json.Status,
      authenticated: Boolean(json.AD),
      answer: (json.Answer || []).map((a) => a.data),
      note: json.AD ? '解析器验证通过（AD=1）' : 'DS 查询未返回已验证签名；域可能未启用 DNSSEC',
    }
  } catch (error) {
    return { ok: false, reason: error.code || error.message }
  }
}

// ── 汇总 ────────────────────────────────────────────────────────────────
export async function dnsPosture({ domain, servers = [], timeoutMs = 5000, dkimSelectors = DEFAULT_DKIM_SELECTORS, axfr = true, doh = false, log = () => {} } = {}) {
  const started = Date.now()
  const host = String(domain || '').replace(/^https?:\/\//i, '').replace(/[/:].*$/, '')
  if (!host) throw new Error('需要 domain')
  const records = await queryRecords(host, { servers, timeoutMs })
  const txt = txtRecords(records.TXT)
  const spf = parseSpf(records.TXT)
  const dmarcRecords = await safe(createResolver({ servers, timeoutMs }).resolveTxt(`_dmarc.${host}`))
  const dmarc = parseDmarc(dmarcRecords, host)
  const [dkim, caa, wildcard, dnssec, zone] = await Promise.all([
    analyzeDkim(host, { selectors: dkimSelectors, servers, timeoutMs }),
    Promise.resolve(analyzeCaa(records.CAA)),
    probeWildcard(host, { servers, timeoutMs }),
    doh ? dnssecStatus(host, { timeoutMs }) : Promise.resolve({ ok: false, reason: '未启用（dns.doh=false）' }),
    axfr ? probeZoneTransfer({ domain: host, names: records.NS, servers, timeoutMs }) : Promise.resolve({ attempted: 0, allowed: [], results: [] }),
  ])
  const ns = Array.isArray(records.NS) ? records.NS : []
  const mx = Array.isArray(records.MX) ? records.MX : []
  const findings = []

  if (!spf.present) findings.push(finding({ check: 'dns-spf', title: '缺少 SPF 记录', severity: 'medium', confidence: 'confirmed', target: host, evidence: { txt: txt.slice(0, 5) }, remediation: '发布 v=spf1 记录并以 -all 收尾。', tags: ['dns', 'email'] }))
  if (spf.policy === 'pass-all') findings.push(finding({ check: 'dns-spf', title: 'SPF 允许任意主机代发（+all）', severity: 'high', confidence: 'confirmed', target: host, payload: spf.record, evidence: { record: spf.record }, remediation: '改为 -all，并显式列出授权发信源。', tags: ['dns', 'email'] }))
  if (spf.present && spf.policy !== 'pass-all' && spf.policy !== 'fail') findings.push(finding({ check: 'dns-spf', title: `SPF 策略偏弱（${spf.policy}）`, severity: 'low', confidence: 'confirmed', target: host, payload: spf.record, evidence: { record: spf.record, issues: spf.issues }, remediation: '收口到 -all。', tags: ['dns', 'email'] }))
  if (spf.lookups > 10) findings.push(finding({ check: 'dns-spf', title: 'SPF DNS 查询超预算', severity: 'medium', confidence: 'confirmed', target: host, payload: spf.record, evidence: { lookups: spf.lookups }, remediation: '合并 include、使用 SPF flattening。', tags: ['dns', 'email'] }))
  if (!dmarc.present) findings.push(finding({ check: 'dns-dmarc', title: '缺少 DMARC 记录', severity: 'medium', confidence: 'confirmed', target: host, evidence: { domain: host }, remediation: '发布 _dmarc TXT，p=quarantine/reject，并配置 rua。', tags: ['dns', 'email'] }))
  else if (dmarc.policy === 'none') findings.push(finding({ check: 'dns-dmarc', title: 'DMARC 仅监控（p=none）', severity: 'low', confidence: 'confirmed', target: host, payload: dmarc.record, evidence: dmarc.tags, remediation: '观察期后切到 p=quarantine 或 reject。', tags: ['dns', 'email'] }))
  if (dmarc.present && !dmarc.tags?.rua) findings.push(finding({ check: 'dns-dmarc', title: 'DMARC 未配置报告地址', severity: 'info', confidence: 'confirmed', target: host, evidence: { tags: dmarc.tags }, remediation: '添加 rua=mailto:dmarc@…。', tags: ['dns', 'email'] }))
  if (!caa.present) findings.push(finding({ check: 'dns-caa', title: '未设置 CAA', severity: 'low', confidence: 'confirmed', target: host, evidence: { note: '任何 CA 都可签发' }, remediation: '添加 CAA issue 记录，只允许指定 CA。', tags: ['dns', 'tls'] }))
  if (ns.length === 1) findings.push(finding({ check: 'dns-ns', title: '仅一个权威 NS', severity: 'low', confidence: 'confirmed', target: host, evidence: { ns }, remediation: '至少配置两个不同网络的权威 NS。', tags: ['dns'] }))
  if (zone.allowed?.length) findings.push(finding({ check: 'dns-axfr', title: 'DNS 区域传送被允许（AXFR）', severity: 'critical', confidence: 'confirmed', target: host, evidence: { nameservers: zone.allowed, firstFrame: zone.allowed[0] }, remediation: '限制 AXFR 来源，只允许从库服务器。', tags: ['dns', 'exposure'] }))
  if (wildcard.present) findings.push(finding({ check: 'dns-wildcard', title: '存在泛解析', severity: 'info', confidence: 'confirmed', target: host, evidence: wildcard, remediation: '子域枚举需先扣除泛解析结果；评估是否必要。', tags: ['dns'] }))
  if (!mx.length) findings.push(finding({ check: 'dns-mx', title: '未配置 MX（该域不收邮件）', severity: 'info', confidence: 'confirmed', target: host, evidence: { note: '若无收信需求可忽略；否则可能存在邮件劫持面' }, tags: ['dns', 'email'] }))

  const score = scoreDns({ spf, dmarc, caa, ns, zone, wildcard })
  log(`dns posture ${host}: score=${score}`)
  return {
    domain: host,
    records: { A: records.A, AAAA: records.AAAA, CNAME: records.CNAME, MX: mx, NS: ns, TXT: txt, SOA: records.SOA, CAA: records.CAA, SRV: records.SRV },
    recordErrors: records._errors,
    spf,
    dmarc,
    dkim,
    caa,
    wildcard,
    dnssec,
    zoneTransfer: zone,
    findings,
    score,
    elapsedMs: Date.now() - started,
    at: nowIso(),
  }
}

export async function probeWildcard(host, { servers = [], timeoutMs = 5000 } = {}) {
  const resolver = createResolver({ servers, timeoutMs })
  const probe = `peel-wildcard-${randomBytes(4).toString('hex')}.${host}`
  const res = await safe(resolver.resolve4(probe), [])
  return { present: Array.isArray(res) && res.length > 0, probe, ips: Array.isArray(res) ? res : [] }
}

export function scoreDns({ spf, dmarc, caa, ns = [], zone, wildcard } = {}) {
  let score = 100
  if (!spf?.present) score -= 20
  else {
    if (spf.policy === 'pass-all') score -= 25
    else if (spf.policy !== 'fail') score -= 8
    if (spf.lookups > 10) score -= 8
  }
  if (!dmarc?.present) score -= 20
  else if (dmarc.policy === 'none') score -= 8
  if (!caa?.present) score -= 6
  if (ns.length < 2) score -= 5
  if (zone?.allowed?.length) score -= 30
  if (wildcard?.present) score -= 2
  return Math.max(0, Math.min(100, score))
}

export function summarizeDns(result = {}) {
  const r = result.records || {}
  const lines = [
    `DNS ${result.domain}  score=${result.score ?? '-'}  ${Math.round((result.elapsedMs || 0) / 100) / 10}s`,
    `A=${(r.A || []).join(',') || '-'}  AAAA=${(r.AAAA || []).join(',') || '-'}  CNAME=${(r.CNAME || []).join(',') || '-'}`,
    `NS=${(r.NS || []).join(',') || '-'}  MX=${(r.MX || []).map((m) => `${m.exchange || '.'}:${m.priority}`).join(',') || '-'}`,
    `SPF=${result.spf?.present ? `${result.spf.policy} lookups=${result.spf.lookups}` : 'missing'}`,
    `DMARC=${result.dmarc?.present ? `${result.dmarc.policy || '?'} pct=${result.dmarc.tags?.pct || 100}` : 'missing'}`,
    `DKIM=${result.dkim?.found?.length ? result.dkim.found.map((d) => d.selector).join(',') : '未在常见选择子发现'}`,
    `CAA=${result.caa?.present ? 'present' : 'missing'}  Wildcard=${result.wildcard?.present ? 'yes' : 'no'}  AXFR=${result.zoneTransfer?.allowed?.length ? 'ALLOWED' : 'denied/timeout'}`,
    `DNSSEC=${result.dnssec?.ok ? (result.dnssec.authenticated ? 'validated' : 'not-validated') : 'unknown'}`,
    ...result.findings.slice(0, 30).map((f) => `[${f.severity}] ${f.title}`),
  ]
  return unique(lines).join('\n')
}