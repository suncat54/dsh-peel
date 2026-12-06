#!/usr/bin/env node
/**
 * 文档检查：
 *   1. Markdown 里指向本地文件的相对链接必须存在；
 *   2. 代码块里出现的 `peel <command>` 必须是真的 CLI 命令；
 *   3. README 的能力表与 CHECKS 注册表一致（防止文档腐化）。
 */
import { readdirSync, readFileSync, statSync, existsSync } from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const skipDirs = new Set(['node_modules', '.git', '.peel', 'reports', 'dist', 'coverage'])

function walk(dir, out = []) {
  for (const entry of readdirSync(dir)) {
    if (skipDirs.has(entry)) continue
    const full = path.join(dir, entry)
    const stat = statSync(full)
    if (stat.isDirectory()) walk(full, out)
    else if (entry.endsWith('.md')) out.push(full)
  }
  return out
}

const files = walk(root)
const problems = []

// 1. 相对链接
for (const file of files) {
  const text = readFileSync(file, 'utf8')
  for (const match of text.matchAll(/\[[^\]]+\]\((?!https?:|#|mailto:)([^)#]+)/g)) {
    const raw = match[1].trim()
    if (!raw || raw.startsWith('data:')) continue
    const target = path.resolve(path.dirname(file), decodeURI(raw))
    if (!existsSync(target)) {
      problems.push(`${path.relative(root, file)}: 链接不存在 → ${raw}`)
    }
  }
}

// 2. CLI 命令
const cliCommands = new Set([
  'init',
  'status',
  'doctor',
  'words',
  'scope',
  'audit',
  'assess',
  'nuclei',
  'secrets',
  'posture',
  'takeover',
  'api',
  'supply',
  'recon',
  'probe',
  'fetch',
  'rea',
  'report',
  'ledger',
  'clean',
  'scan',
  'exploit',
  'rev',
  'preset',
  'waf',
  'cluster',
  'crawl',
  'import',
  'audit-config',
  'cve',
  'triage',
  'login',
  'export',
  'diff',
  'help',
  'version',
])
// 已在 Roadmap 里声明、或已移除但历史 CHANGELOG 仍会提到的命令
const plannedCommands = new Set(['replay'])

for (const file of files) {
  const text = readFileSync(file, 'utf8')
  const candidates = [
    // 行内代码：`peel probe ...`
    ...[...text.matchAll(/`peel\s+([a-z][a-z-]*)/g)].map((m) => ({ cmd: m[1], kind: 'inline' })),
    // 代码块/示例行：以 peel 开头
    ...[...text.matchAll(/^peel\s+([a-z][a-z-]*)/gm)].map((m) => ({ cmd: m[1], kind: 'line' })),
  ]
  for (const { cmd } of candidates) {
    if (cliCommands.has(cmd) || plannedCommands.has(cmd)) continue
    problems.push(`${path.relative(root, file)}: 未知 CLI 命令 "peel ${cmd}"`)
  }
}

// 3. 检查项与文档同步
const probeSource = readFileSync(path.join(root, 'lib', 'probe.js'), 'utf8')
const registry = probeSource.match(/export const CHECKS = \{([\s\S]*?)\n\}/)
const checks = registry ? [...registry[1].matchAll(/^\s{2}([a-z][a-z-]*):\s*\{/gm)].map((m) => m[1]) : []
const cliDoc = readFileSync(path.join(root, 'docs', 'CLI.md'), 'utf8')
for (const check of checks) {
  if (!cliDoc.includes(`\`${check}\``)) problems.push(`docs/CLI.md: 缺少检查项 ${check} 的说明`)
}

if (problems.length) {
  console.error(`发现 ${problems.length} 个文档问题：`)
  for (const p of problems) console.error(`- ${p}`)
  process.exit(1)
}
console.log(`文档检查通过：${files.length} 个 Markdown，${checks.length} 个检查项与文档一致`)