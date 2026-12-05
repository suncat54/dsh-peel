/**
 * 发现分级与复核（v3.1）
 *
 * 自动扫描只能给"线索"，交付前必须人工过一遍。这里维护每条 finding 的处置状态：
 *   open          待复核（默认）
 *   confirmed     已确认（进主报告）
 *   false-positive 误报（进附录，不计入风险）
 *   fixed         已修复（进复测清单）
 *   accepted      接受风险（客户签字）
 *
 * 状态存在 .peel/triage.json，按 finding.id 索引；findings.jsonl 不改写，保持可追溯。
 */
import path from 'node:path'
import { nowIso, readJson, writeJsonAtomic } from './util.js'

export const STATES = ['open', 'confirmed', 'false-positive', 'fixed', 'accepted']

export class TriageStore {
  constructor(file) {
    this.file = file
    this.state = {}
  }

  async load() {
    this.state = (await readJson(this.file, {})) || {}
    return this
  }

  async save() {
    await writeJsonAtomic(this.file, this.state)
    return this.file
  }

  get(id) {
    return this.state[id] || { state: 'open', note: '', at: '' }
  }

  set(id, state, note = '') {
    if (!STATES.includes(state)) throw new Error(`未知状态 ${state}，可选：${STATES.join(', ')}`)
    this.state[id] = { state, note, at: nowIso() }
    return this.state[id]
  }

  /** 把状态合并进 findings（不改原数组）。 */
  apply(findings = []) {
    return findings.map((f) => ({ ...f, triage: this.get(f.id) }))
  }

  summary(findings = []) {
    const counts = Object.fromEntries(STATES.map((s) => [s, 0]))
    for (const f of findings) counts[this.get(f.id).state] += 1
    return counts
  }
}

export function triageFile(paths) {
  return path.join(paths.dataDir, 'triage.json')
}

/** 主报告只收 confirmed/open，误报进附录，fixed 进复测清单。 */
export function partition(findings = []) {
  const main = []
  const falsePositives = []
  const fixed = []
  const accepted = []
  for (const f of findings) {
    const state = f.triage?.state || 'open'
    if (state === 'false-positive') falsePositives.push(f)
    else if (state === 'fixed') fixed.push(f)
    else if (state === 'accepted') accepted.push(f)
    else main.push(f)
  }
  return { main, falsePositives, fixed, accepted }
}

export function summarizeTriage(store, findings) {
  const counts = store.summary(findings)
  return Object.entries(counts)
    .map(([k, v]) => `${k}=${v}`)
    .join('  ')
}