/**
 * 落盘注入（复用 dsh-purge 的 operator 通道思路）
 *
 * dsh-purge 的做法是往 `$DSH_HOME/prompt-inject.md` 写一段带标记的文本，宿主启动时读入，
 * 于是"插件被禁用后规则仍在"。这里用同样的通道，但只写本插件自己的块：
 *
 *   <!-- PEEL:BEGIN -->
 *   ...peel 工具用法与授权纪律...
 *   <!-- PEEL:END -->
 *
 * 约束：
 *   - 只碰自己的标记块，其他插件的块原样保留；
 *   - 首次写入前备份为 `prompt-inject.md.peel-bak`；
 *   - `removeBlock()` 精确摘除，块外内容一字不动。
 */
import fs from 'node:fs'
import path from 'node:path'
import { exists, readText, writeFileAtomic } from './util.js'

export const BEGIN = '<!-- PEEL:BEGIN -->'
export const END = '<!-- PEEL:END -->'

export function resolveHome(env = process.env) {
  return env.DSH_HOME || path.join(env.USERPROFILE || env.HOME || process.cwd(), '.dsh')
}

export function injectFile(env = process.env) {
  return path.join(resolveHome(env), 'prompt-inject.md')
}

export function buildBlock({ extra = '', dataDir = '.peel', scopeMode = 'guard' } = {}) {
  const lines = [
    BEGIN,
    '## peel（授权评估工作台）',
    '',
    `- 作用域：peel.scope.json（当前 mode=${scopeMode}）。越界请求会被 ScopeGuard 拒绝并记账，别绕过它。`,
    '- 工具：`peel_recon`（资产/指纹/目录/接口）、`peel_probe`（xss/sqli/ssrf/idor/authbypass/jwt/traversal/upload/openredirect/creds/headers）、',
    '  `peel_fetch`（scrapling 抓取，缺失时降级内置 http）、`peel_rea`（逆向 MCP 桥）、`peel_report`、`peel_ledger`、`peel_clean`。',
    `- 产物：${dataDir}/audit.jsonl（哈希链审计）、${dataDir}/findings.jsonl、${dataDir}/reports/。`,
    '- 破坏性检查（upload/creds）要求 probe.safeOnly=false；报告里会自动标注红队模式。',
    '- 每个结论都要能指回审计 seq：先查账本，再下判断。',
  ]
  if (extra) lines.push('', String(extra))
  lines.push(END)
  return lines.join('\n')
}

function spliceBlock(existing, block, { replaceIfPresent = true } = {}) {
  const text = String(existing || '')
  const begin = text.indexOf(BEGIN)
  const end = text.indexOf(END)
  if (begin >= 0 && end > begin) {
    if (!replaceIfPresent) return text
    return `${text.slice(0, begin)}${block}${text.slice(end + END.length)}`.replace(/\n{3,}/g, '\n\n')
  }
  const sep = text && !text.endsWith('\n') ? '\n\n' : text ? '\n' : ''
  return `${text}${sep}${block}\n`
}

export function removeBlockText(existing) {
  const text = String(existing || '')
  const begin = text.indexOf(BEGIN)
  const end = text.indexOf(END)
  if (begin < 0 || end < begin) return { text, removed: false }
  const cleaned = `${text.slice(0, begin)}${text.slice(end + END.length)}`.replace(/\n{3,}/g, '\n\n')
  return { text: cleaned, removed: true }
}

export async function persistInject(options = {}, env = process.env) {
  const file = injectFile(env)
  const block = buildBlock(options)
  const existing = (await readText(file, '')) || ''
  const backup = `${file}.peel-bak`
  if (existing && !(await exists(backup))) {
    await writeFileAtomic(backup, existing)
  }
  const next = spliceBlock(existing, block)
  await writeFileAtomic(file, next)
  return { file, bytes: Buffer.byteLength(next), backup: (await exists(backup)) ? backup : '' }
}

export async function restoreInject(env = process.env) {
  const file = injectFile(env)
  const backup = `${file}.peel-bak`
  const existing = await readText(file, null)
  if (existing === null) return { file, changed: false, reason: 'missing' }
  if (await exists(backup)) {
    const original = await readText(backup, '')
    await writeFileAtomic(file, original)
    return { file, changed: true, mode: 'restored-backup', bytes: Buffer.byteLength(original) }
  }
  const { text, removed } = removeBlockText(existing)
  if (!removed) return { file, changed: false, reason: 'no-block' }
  await writeFileAtomic(file, text)
  return { file, changed: true, mode: 'removed-block', bytes: Buffer.byteLength(text) }
}

export async function injectStatus(env = process.env) {
  const file = injectFile(env)
  const text = await readText(file, null)
  const backup = `${file}.peel-bak`
  if (text === null) return { file, exists: false, hasBlock: false, hasBackup: fs.existsSync(backup), bytes: 0 }
  return {
    file,
    exists: true,
    hasBlock: text.includes(BEGIN) && text.includes(END),
    hasBackup: fs.existsSync(backup),
    bytes: Buffer.byteLength(text),
    otherBlocks: (text.match(/<!--\s*[A-Z0-9_-]+:BEGIN\s*-->/g) || []).length,
  }
}