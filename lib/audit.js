/**
 * 审计账本（append-only JSONL + 哈希链）
 *
 * 思路来自 dsh-purge 的 audit.jsonl：每个动作一行，可回溯、可校验。
 * 这里额外做两件事：
 *   1. 哈希链 —— record.hash = sha256(prev + 稳定序列化正文)，删行/改行都能被 verify 抓出来；
 *   2. 取证化 —— 记录 target、action、verdict、evidence 摘要，报告可以直接引用 seq。
 *
 * `quiet` 模式下不落盘（"隐藏痕迹"场景），此时 Ledger.enabled === false，
 * 但内存计数仍然累计，状态工具可读。
 */
import fs from 'node:fs'
import { promises as fsp } from 'node:fs'
import path from 'node:path'
import { chainHash, ensureDir, nowIso, stableStringify, truncate } from './util.js'

export class Ledger {
  constructor({ file, enabled = true, hashChain = true, maxBytes = 8 * 1024 * 1024 } = {}) {
    this.file = file || path.resolve('.peel', 'audit.jsonl')
    this.enabled = Boolean(enabled)
    this.hashChain = Boolean(hashChain)
    this.maxBytes = maxBytes
    this.seq = 0
    this.lastHash = 'GENESIS'
    this.records = 0
    this.queue = Promise.resolve()
    this.errors = []
    this._ready = null
  }

  async init() {
    if (!this.enabled) return this
    await ensureDir(path.dirname(this.file))
    this._ready = (async () => {
      let text = ''
      try {
        text = await fsp.readFile(this.file, 'utf8')
      } catch {
        return
      }
      const lines = text.split('\n').filter(Boolean)
      this.records = lines.length
      if (!lines.length) return
      // 恢复 seq / 链尾（坏行不阻断：只记录错误，verify 会暴露）
      for (let i = lines.length - 1; i >= 0; i -= 1) {
        try {
          const rec = JSON.parse(lines[i])
          this.seq = Number(rec.seq) || i + 1
          this.lastHash = rec.hash || this.lastHash
          break
        } catch (error) {
          this.errors.push(`读账本第 ${i + 1} 行失败：${error.message}`)
        }
      }
    })()
    await this._ready
    return this
  }

  /** 串行写入，避免并发 append 交错破坏链。 */
  append(entry = {}) {
    if (!this.enabled) {
      this.seq += 1
      return Promise.resolve(null)
    }
    this.queue = this.queue.then(async () => {
      await this._ready
      const seq = this.seq + 1
      const body = {
        seq,
        ts: nowIso(),
        ...entry,
      }
      const hash = this.hashChain ? chainHash(this.lastHash, body) : ''
      const record = { ...body, prev: this.hashChain ? this.lastHash : '', hash }
      const line = `${stableStringify(record)}\n`
      try {
        if (this.maxBytes && (await this.sizeSafe()) + line.length > this.maxBytes) {
          await this.rotate()
        }
        await fsp.appendFile(this.file, line)
        this.seq = seq
        this.lastHash = hash || this.lastHash
        this.records += 1
      } catch (error) {
        this.errors.push(`append: ${error.message}`)
      }
      return record
    })
    return this.queue
  }

  async sizeSafe() {
    try {
      return (await fsp.stat(this.file)).size
    } catch {
      return 0
    }
  }

  async rotate() {
    try {
      const stamp = new Date().toISOString().replace(/[:.]/g, '-')
      await fsp.rename(this.file, `${this.file}.${stamp}.1`)
    } catch (error) {
      this.errors.push(`rotate: ${error.message}`)
    }
  }

  /** 全量校验：seq 单调、prev 指向上一条 hash、hash 可复算。 */
  async verify() {
    const res = { ok: true, file: this.file, records: 0, errors: [], lastHash: '' }
    if (!this.enabled) return { ...res, ok: true, skipped: 'ledger-disabled' }
    let text = ''
    try {
      text = await fsp.readFile(this.file, 'utf8')
    } catch {
      return { ...res, empty: true }
    }
    const lines = text.split('\n').filter(Boolean)
    let prev = 'GENESIS'
    for (let i = 0; i < lines.length; i += 1) {
      let rec
      try {
        rec = JSON.parse(lines[i])
      } catch (error) {
        res.ok = false
        res.errors.push(`line ${i + 1}: not JSON (${error.message})`)
        continue
      }
      if (Number(rec.seq) !== i + 1) {
        res.ok = false
        res.errors.push(`line ${i + 1}: seq ${rec.seq} != ${i + 1}`)
      }
      if (this.hashChain) {
        // 注意：正文里既不能带 hash 也不能带 prev —— append 时链哈希只覆盖 body。
        const { hash, prev: recPrev, ...body } = rec
        const expect = chainHash(prev, body)
        if (hash !== expect) {
          res.ok = false
          res.errors.push(`line ${i + 1}: hash mismatch`)
        }
        if (recPrev && recPrev !== prev) {
          res.ok = false
          res.errors.push(`line ${i + 1}: prev mismatch`)
        }
        prev = hash || prev
      }
      res.records += 1
    }
    res.lastHash = prev
    return res
  }

  async tail(n = 20) {
    if (!this.enabled) return []
    try {
      const text = await fsp.readFile(this.file, 'utf8')
      const lines = text.split('\n').filter(Boolean).slice(-n)
      return lines.map((l) => {
        try {
          return JSON.parse(l)
        } catch {
          return { raw: truncate(l, 200), corrupt: true }
        }
      })
    } catch {
      return []
    }
  }

  stats() {
    return {
      enabled: this.enabled,
      file: this.file,
      records: this.records,
      lastHash: this.lastHash,
      errors: this.errors.slice(-5),
    }
  }

  /** 便捷封装：动作 + 目标 + 结论。 */
  async log(action, detail = {}) {
    return this.append({ action, ...detail })
  }

  /** 事件流（供 UI/测试用）。 */
  stream() {
    return fs.createReadStream(this.file, { encoding: 'utf8' })
  }
}

export function createLedger(paths, cfg) {
  return new Ledger({
    file: paths.auditFile,
    enabled: Boolean(cfg.audit?.enabled) && cfg.quiet !== true,
    hashChain: cfg.audit?.hashChain !== false,
    maxBytes: cfg.audit?.maxBytes || 8 * 1024 * 1024,
  })
}