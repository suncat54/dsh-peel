/**
 * TLS 姿态审计（testssl.sh / sslyze 的核心检查子集）
 *
 * 纯 node:tls 实现，不依赖 openssl 可执行文件：
 *   - 协议版本支持矩阵（TLS 1.0 / 1.1 / 1.2 / 1.3）
 *   - 证书链解析：有效期、SAN、签发者、密钥类型/长度、签名算法
 *   - 主机名校验、自签名识别、到期提醒
 *   - 前向保密与加密套件分级
 *
 * 只做握手，不发起业务请求；对目标无写入。
 */
import tls from 'node:tls'
import crypto from 'node:crypto'
import { finding } from './probe.js'
import { nowIso } from './util.js'

export const TLS_VERSIONS = ['TLSv1', 'TLSv1.1', 'TLSv1.2', 'TLSv1.3']
const WEAK_VERSIONS = new Set(['TLSv1', 'TLSv1.1'])

function connect({ host, port, servername, minVersion, maxVersion, timeoutMs = 8000, alpn = ['h2', 'http/1.1'] }) {
  return new Promise((resolve) => {
    let settled = false
    const done = (result) => {
      if (settled) return
      settled = true
      try {
        socket?.destroy()
      } catch {
        /* ignore */
      }
      resolve(result)
    }
    let socket
    try {
      socket = tls.connect({
        host,
        port,
        servername: servername || host,
        rejectUnauthorized: false,
        minVersion,
        maxVersion,
        ALPNProtocols: alpn,
        timeout: timeoutMs,
      })
    } catch (error) {
      done({ ok: false, code: error.code || 'TLS_INIT', error: error.message })
      return
    }
    socket.setTimeout(timeoutMs, () => done({ ok: false, code: 'TIMEOUT', error: 'handshake timeout' }))
    socket.once('error', (error) => done({ ok: false, code: error.code || 'TLS_ERROR', error: error.message }))
    socket.once('secureConnect', () => {
      const cipher = socket.getCipher()
      const cert = socket.getPeerCertificate(true)
      const result = {
        ok: true,
        protocol: socket.getProtocol(),
        cipher: cipher ? { name: cipher.name, version: cipher.version, standardName: cipher.standardName } : null,
        alpn: socket.alpnProtocol || '',
        authorized: socket.authorized,
        authorizationError: socket.authorizationError ? String(socket.authorizationError) : '',
        cert,
        ephemeral: socket.getEphemeralKeyInfo ? socket.getEphemeralKeyInfo() : null,
      }
      done(result)
    })
  })
}

const oneLine = (value) => String(value || '').replace(/\s*\n\s*/g, ', ').replace(/\s{2,}/g, ' ').trim()

/** 证书分析：把 getPeerCertificate(true) 的链转成稳定结构。 */
export function analyzeCertificate(cert, { host = '', now = new Date() } = {}) {
  if (!cert || !cert.raw) return { present: false }
  let x509 = null
  try {
    x509 = new crypto.X509Certificate(cert.raw)
  } catch {
    x509 = null
  }
  const validFrom = x509 ? x509.validFromDate : new Date(cert.valid_from)
  const validTo = x509 ? x509.validToDate : new Date(cert.valid_to)
  const daysLeft = Math.floor((validTo.getTime() - now.getTime()) / 86400000)
  let sans = []
  try {
    sans = x509 ? String(x509.subjectAltName || '').split(/,\s*/).filter(Boolean) : String(cert.subjectaltname || '').split(/,\s*/).filter(Boolean)
  } catch {
    sans = []
  }
  let publicKey = null
  try {
    const key = x509 ? x509.publicKey : null
    if (key) {
      publicKey = {
        type: key.asymmetricKeyType || 'unknown',
        bits: key.asymmetricKeyDetails?.modulusLength || key.asymmetricKeyDetails?.namedCurve || null,
        curve: key.asymmetricKeyDetails?.namedCurve || null,
      }
    }
  } catch {
    publicKey = null
  }
  let signatureAlgorithm = ''
  try {
    signatureAlgorithm = x509?.signatureAlgorithm || ''
  } catch {
    signatureAlgorithm = ''
  }
  let hostnameError = ''
  try {
    const err = tls.checkServerIdentity(host, cert)
    hostnameError = err ? String(err.message || err.code || err) : ''
  } catch (error) {
    hostnameError = error.message
  }
  const chain = []
  let current = cert
  let guard = 0
  while (current && guard < 10) {
    chain.push({
      subject: current.subject?.CN || '',
      issuer: current.issuer?.CN || '',
      validTo: current.valid_to || '',
      selfSigned: Boolean(current.subject?.CN && current.issuer?.CN && current.subject.CN === current.issuer.CN),
    })
    current = current.issuerCertificate && current.issuerCertificate !== current ? current.issuerCertificate : null
    guard += 1
  }
  const selfSigned = Boolean(cert.subject?.CN && cert.issuer?.CN && cert.subject.CN === cert.issuer.CN)
  return {
    present: true,
    subject: oneLine(x509?.subject || cert.subject?.CN || ''),
    issuer: oneLine(x509?.issuer || cert.issuer?.CN || ''),
    serialNumber: x509?.serialNumber || cert.serialNumber || '',
    validFrom: validFrom.toISOString(),
    validTo: validTo.toISOString(),
    daysLeft,
    expired: daysLeft < 0,
    notYetValid: validFrom.getTime() > now.getTime(),
    sans,
    selfSigned,
    publicKey,
    signatureAlgorithm,
    hostnameError,
    chain,
    fingerprint256: x509?.fingerprint256 || cert.fingerprint256 || '',
  }
}

export function gradeTls({ versions = {}, cert = {}, cipher = {} } = {}) {
  let score = 100
  const notes = []
  for (const v of Object.keys(versions)) {
    if (WEAK_VERSIONS.has(v) && versions[v]) {
      score -= v === 'TLSv1' ? 25 : 15
      notes.push(`${v} 仍启用`)
    }
  }
  if (versions['TLSv1.3'] === false) {
    score -= 5
    notes.push('不支持 TLS 1.3')
  }
  if (cert.expired) {
    score -= 50
    notes.push('证书已过期')
  } else if (cert.daysLeft !== undefined && cert.daysLeft < 30) {
    score -= 10
    notes.push(`证书 ${cert.daysLeft} 天后过期`)
  }
  if (cert.hostnameError) {
    score -= 25
    notes.push('主机名不匹配')
  }
  if (cert.selfSigned) {
    score -= 15
    notes.push('自签名证书')
  }
  if (/sha1|md5/i.test(cert.signatureAlgorithm || '')) {
    score -= 20
    notes.push(`弱签名算法 ${cert.signatureAlgorithm}`)
  }
  if (cert.publicKey?.type === 'rsa' && Number(cert.publicKey.bits) && Number(cert.publicKey.bits) < 2048) {
    score -= 15
    notes.push(`RSA ${cert.publicKey.bits} 位`)
  }
  const c = `${cipher.name || ''} ${cipher.standardName || ''}`
  if (c && !/ecdhe|dhe|chacha|gcm/i.test(c)) {
    score -= 8
    notes.push('套件可能不支持前向保密')
  }
  score = Math.max(0, Math.min(100, score))
  const grade = score >= 95 ? 'A+' : score >= 85 ? 'A' : score >= 75 ? 'B' : score >= 60 ? 'C' : score >= 45 ? 'D' : score >= 30 ? 'E' : 'F'
  return { score, grade, notes }
}

export async function probeTls({ host, port = 443, servername = '', timeoutMs = 8000, checkVersions = true, log = () => {} } = {}) {
  const started = Date.now()
  if (!host) throw new Error('需要 host')
  const findings = []
  const main = await connect({ host, port, servername, timeoutMs })
  if (!main.ok) {
    const f = finding({
      check: 'tls',
      title: `TLS 握手失败（${main.code}）`,
      severity: 'info',
      confidence: 'confirmed',
      target: `${host}:${port}`,
      evidence: { error: main.error, code: main.code },
      remediation: '确认端口是否为 HTTPS；若为 HTTP 站点可忽略。',
      tags: ['tls'],
    })
    return { host, port, ok: false, error: main.code, findings: [f], elapsedMs: Date.now() - started }
  }
  const cert = analyzeCertificate(main.cert, { host })
  const versions = {}
  if (checkVersions) {
    await Promise.all(
      TLS_VERSIONS.map(async (version) => {
        const res = await connect({ host, port, servername, minVersion: version, maxVersion: version, timeoutMs, alpn: ['http/1.1'] })
        versions[version] = Boolean(res.ok)
      }),
    )
  }
  const grade = gradeTls({ versions, cert, cipher: main.cipher || {} })

  if (cert.expired) findings.push(finding({ check: 'tls-cert', title: 'TLS 证书已过期', severity: 'high', confidence: 'confirmed', target: `${host}:${port}`, evidence: { validTo: cert.validTo, daysLeft: cert.daysLeft }, remediation: '立即续签并部署。', tags: ['tls', 'certificate'] }))
  else if (cert.daysLeft !== undefined && cert.daysLeft < 30) findings.push(finding({ check: 'tls-cert', title: `TLS 证书将在 ${cert.daysLeft} 天后过期`, severity: 'medium', confidence: 'confirmed', target: `${host}:${port}`, evidence: { validTo: cert.validTo, daysLeft: cert.daysLeft }, remediation: '提前续签，检查自动续期任务。', tags: ['tls', 'certificate'] }))
  if (cert.hostnameError) findings.push(finding({ check: 'tls-cert', title: '证书与主机名不匹配', severity: 'high', confidence: 'confirmed', target: `${host}:${port}`, evidence: { host, sans: cert.sans, error: cert.hostnameError }, remediation: '签发包含该域名的证书（含 SAN）。', tags: ['tls', 'certificate'] }))
  if (cert.selfSigned) findings.push(finding({ check: 'tls-cert', title: '使用自签名证书', severity: 'medium', confidence: 'confirmed', target: `${host}:${port}`, evidence: { issuer: cert.issuer }, remediation: '生产环境改用受信 CA。', tags: ['tls', 'certificate'] }))
  if (/sha1|md5/i.test(cert.signatureAlgorithm || '')) findings.push(finding({ check: 'tls-cert', title: `证书签名算法偏弱：${cert.signatureAlgorithm}`, severity: 'medium', confidence: 'confirmed', target: `${host}:${port}`, evidence: { signatureAlgorithm: cert.signatureAlgorithm }, remediation: '重签 SHA-256 及以上。', tags: ['tls', 'certificate'] }))
  for (const version of TLS_VERSIONS) {
    if (versions[version] && WEAK_VERSIONS.has(version)) {
      findings.push(finding({ check: 'tls-protocol', title: `仍支持 ${version}`, severity: version === 'TLSv1' ? 'high' : 'medium', confidence: 'confirmed', target: `${host}:${port}`, evidence: { versions }, remediation: '禁用 TLS 1.0/1.1，最低 TLS 1.2。', refs: ['https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html'], tags: ['tls', 'protocol'] }))
    }
  }
  if (checkVersions && versions['TLSv1.3'] === false) findings.push(finding({ check: 'tls-protocol', title: '不支持 TLS 1.3', severity: 'low', confidence: 'confirmed', target: `${host}:${port}`, evidence: { versions }, remediation: '升级网关/运行时以支持 TLS 1.3。', tags: ['tls', 'protocol'] }))
  if (grade.notes.length) findings.push(finding({ check: 'tls-grade', title: `TLS 评级 ${grade.grade}（${grade.notes.join('；')}）`, severity: grade.grade === 'F' ? 'high' : grade.grade === 'E' || grade.grade === 'D' ? 'medium' : 'info', confidence: 'confirmed', target: `${host}:${port}`, evidence: { grade, versions, cipher: main.cipher, cert: { issuer: cert.issuer, validTo: cert.validTo, publicKey: cert.publicKey } }, remediation: '按 notes 逐项收紧。', tags: ['tls'] }))

  log(`tls ${host}:${port} grade=${grade.grade}`)
  return {
    host,
    port,
    ok: true,
    tls: {
      protocol: main.protocol,
      cipher: main.cipher,
      alpn: main.alpn,
      authorized: main.authorized,
      authorizationError: main.authorizationError,
      versions,
      cert,
      grade,
    },
    findings,
    elapsedMs: Date.now() - started,
    at: nowIso(),
  }
}

export function summarizeTls(result = {}) {
  if (!result.ok) return `TLS ${result.host}:${result.port}  FAIL ${result.error}`
  const t = result.tls || {}
  const c = t.cert || {}
  return [
    `TLS ${result.host}:${result.port}  grade=${t.grade?.grade} score=${t.grade?.score}`,
    `protocol=${t.protocol} cipher=${t.cipher?.name || '-'} alpn=${t.alpn || '-'} authorized=${t.authorized}`,
    `versions=${JSON.stringify(t.versions)}`,
    `cert: subject=${c.subject} issuer=${c.issuer} validTo=${c.validTo} daysLeft=${c.daysLeft} key=${c.publicKey?.type}/${c.publicKey?.bits} sig=${c.signatureAlgorithm || '-'} selfSigned=${c.selfSigned}`,
    `SAN=${(c.sans || []).slice(0, 8).join(',')}`,
    ...(t.grade?.notes || []).map((n) => `note: ${n}`),
    ...result.findings.slice(0, 20).map((f) => `[${f.severity}] ${f.title}`),
  ].join('\n')
}