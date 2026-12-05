/**
 * 交付包（v3.1）
 *
 * `peel export` 生成一个可直接交给客户的目录：
 *   report.md / report.json / report.sarif
 *   findings.jsonl、audit.jsonl、triage.json
 *   evidence/（原始交换记录，如启用）
 *   manifest.json（逐文件 sha256 + 账本校验结果 + 工具版本）
 *
 * manifest 是交付物的一部分：客户改任何一份文件，哈希都对不上。
 */
import fs from 'node:fs'
import path from 'node:path'
import { promises as fsp } from 'node:fs'
import { ensureDir, nowIso, sha256, writeJsonAtomic } from './util.js'
import { writeReports } from './report.js'

async function copyIfExists(from, to) {
  try {
    await fsp.mkdir(path.dirname(to), { recursive: true })
    await fsp.copyFile(from, to)
    return true
  } catch {
    return false
  }
}

async function hashTree(root) {
  const out = []
  const walk = async (dir) => {
    let entries = []
    try {
      entries = await fsp.readdir(dir, { withFileTypes: true })
    } catch {
      return
    }
    for (const entry of entries) {
      const full = path.join(dir, entry.name)
      if (entry.isDirectory()) await walk(full)
      else if (entry.isFile()) {
        const buf = await fsp.readFile(full)
        out.push({ path: path.relative(root, full).split(path.sep).join('/'), bytes: buf.length, sha256: sha256(buf) })
      }
    }
  }
  await walk(root)
  return out.sort((a, b) => a.path.localeCompare(b.path))
}

/**
 * @param {object} opts {outDir, payload, findings, triage, paths, formats, ledger, evidenceDir}
 */
export async function exportBundle({ outDir, payload, findings = [], triage = null, paths, formats = ['md', 'json', 'sarif'], ledger = null, evidenceDir = '' }) {
  await ensureDir(outDir)
  const files = await writeReports({ dir: outDir, formats, payload, stamp: 'report' })
  // 交付包里用固定文件名，客户/脚本好引用
  for (const file of files) {
    const ext = path.extname(file)
    const target = path.join(outDir, `report${ext}`)
    try {
      await fsp.rename(file, target)
    } catch {
      /* 保留原名 */
    }
  }

  if (paths?.findingsFile) await copyIfExists(paths.findingsFile, path.join(outDir, 'findings.jsonl'))
  if (paths?.auditFile) await copyIfExists(paths.auditFile, path.join(outDir, 'audit.jsonl'))
  if (triage) await writeJsonAtomic(path.join(outDir, 'triage.json'), triage)
  if (evidenceDir) {
    try {
      await fsp.cp(evidenceDir, path.join(outDir, 'evidence'), { recursive: true, force: true })
    } catch {
      /* 证据目录可选 */
    }
  }

  const manifest = {
    tool: 'dsh-peel',
    version: payload?.tool?.version || payload?.meta?.version || '',
    generatedAt: nowIso(),
    scope: payload?.scope || null,
    counts: {
      findings: findings.length,
      bySeverity: findings.reduce((acc, f) => ((acc[f.severity] = (acc[f.severity] || 0) + 1), acc), {}),
    },
    ledger: ledger
      ? { verified: ledger.ok, records: ledger.records, lastHash: ledger.lastHash }
      : null,
    files: await hashTree(outDir),
  }
  manifest.manifestSha256 = sha256(JSON.stringify(manifest.files))
  const manifestFile = path.join(outDir, 'manifest.json')
  await writeJsonAtomic(manifestFile, manifest)
  // manifest 自身不参与 files 列表，单独给出摘要
  return { outDir, files: manifest.files, manifestFile, manifest }
}

export async function readBundleFindings(dir) {
  try {
    const text = await fsp.readFile(path.join(dir, 'findings.jsonl'), 'utf8')
    return text
      .split('\n')
      .filter(Boolean)
      .map((line) => {
        try {
          return JSON.parse(line)
        } catch {
          return null
        }
      })
      .filter(Boolean)
  } catch {
    return []
  }
}

/** 两次扫描/复测对比：按 finding.id。 */
export function diffFindings(base = [], target = []) {
  const baseMap = new Map(base.map((f) => [f.id, f]))
  const targetMap = new Map(target.map((f) => [f.id, f]))
  const added = target.filter((f) => !baseMap.has(f.id))
  const fixed = base.filter((f) => !targetMap.has(f.id))
  const persist = target.filter((f) => baseMap.has(f.id))
  return { added, fixed, persist, counts: { base: base.length, target: target.length, added: added.length, fixed: fixed.length, persist: persist.length } }
}

export function summarizeDiff(result) {
  const lines = [`diff: base=${result.counts.base} target=${result.counts.target} added=${result.counts.added} fixed=${result.counts.fixed} persist=${result.counts.persist}`]
  for (const f of result.added.slice(0, 20)) lines.push(`  + [${f.severity}] ${f.title} @ ${f.target}`)
  for (const f of result.fixed.slice(0, 20)) lines.push(`  - [${f.severity}] ${f.title} @ ${f.target}`)
  return lines.join('\n')
}