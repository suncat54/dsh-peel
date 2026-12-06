/**
 * Scrapling 桥
 *
 * Scrapling（D4Vinci/Scrapling，BSD-3-Clause）是 Python 侧的抓取/选择器库，
 * 自带 TLS 指纹伪装、隐身浏览器与自适应选择器。这里**不复制它的代码**，只通过进程边界调用：
 *
 *   node ──(stdin: JSON 任务)──▶ python -m peel_scrapling ──(stdout: JSON 结果)──▶ node
 *
 * 能力集（与 worker.py 的 ops 一一对应）：
 *   status      环境/引擎探测（http / stealth / playwright 各自是否可用）
 *   fetch       单页取回：selector 抽取、markdown 转换、cookies、headers、自定义 UA/proxy
 *   crawl       同源 BFS（depth / limit）
 *   extract     离线选择器抽取（不发请求，便于对已保存 HTML 复用）
 *   session     多 URL 复用 Cookie 会话
 *   screenshot  浏览器截图（需要 scrapling + 浏览器；否则结构化报错）
 *
 * 未安装 scrapling 时返回 `SCRAPLING_MISSING` 或 engine=urllib，调用方降级到内置 HttpClient。
 */
import { spawn, spawnSync } from 'node:child_process'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { truncate } from './util.js'

const __dirname = path.dirname(fileURLToPath(import.meta.url))
export const PY_ROOT = path.resolve(__dirname, '..', 'python')

export class ScraplingBridge {
  constructor(cfg, { cwd = process.cwd(), log = () => {} } = {}) {
    this.cfg = cfg.scrapling || {}
    this.cwd = cwd
    this.log = log
    this.pythonOverride = this.cfg.python || process.env.PEEL_PYTHON || ''
    this.module = this.cfg.module || 'peel_scrapling'
    this.timeoutMs = this.cfg.timeoutMs || 45000
    this.lastError = ''
    this.runs = 0
    this._python = ''
    this._capabilities = null
    this._children = new Set()
  }

  /** 收尾：杀掉仍在运行的 worker 子进程，避免句柄拖住进程退出。 */
  dispose() {
    for (const child of this._children) {
      try {
        child.kill('SIGKILL')
      } catch {
        /* ignore */
      }
    }
    this._children.clear()
  }

  /**
   * 挑选可用的解释器。
   * Windows 上 PATH 里的 python.exe 经常是 Microsoft Store 的占位别名（退出码 9009），
   * 所以按 py → python3 → python 顺序探活，而不是盲信 "python"。
   */
  get python() {
    if (this.pythonOverride) return this.pythonOverride
    if (this._python) return this._python
    const candidates = process.platform === 'win32' ? ['py', 'python3', 'python'] : ['python3', 'python']
    for (const candidate of candidates) {
      try {
        const probe = spawnSync(candidate, ['--version'], { encoding: 'utf8', timeout: 5000, windowsHide: true })
        if (probe.status === 0) {
          this._python = candidate
          return candidate
        }
      } catch {
        /* 继续试下一个 */
      }
    }
    this._python = candidates[candidates.length - 1]
    return this._python
  }

  get env() {
    return {
      ...process.env,
      PYTHONPATH: [PY_ROOT, process.env.PYTHONPATH].filter(Boolean).join(path.delimiter),
      PYTHONIOENCODING: 'utf-8',
      PYTHONUNBUFFERED: '1',
    }
  }

  /** 探测 worker 与各引擎是否可用（结果缓存，status 时可强制刷新）。 */
  async probe({ refresh = false } = {}) {
    if (this._capabilities && !refresh) return this._capabilities
    try {
      const res = await this.run({ op: 'status' }, { timeoutMs: Math.min(this.timeoutMs, 15000) })
      // res.python 是解释器版本（worker 报的），pythonBin 是我们挑的可执行名
      this._capabilities = { ...res, pythonBin: this.python }
      return this._capabilities
    } catch (error) {
      this.lastError = error.message
      return { ok: false, error: error.message, code: error.code || 'WORKER_FAILED', python: this.python, pythonBin: this.python }
    }
  }

  /**
   * 执行一次任务。
   * @param {object} task  { op: 'fetch'|'crawl'|'extract'|'session'|'screenshot'|'status', ... }
   */
  run(task, { timeoutMs } = {}) {
    this.runs += 1
    const payload = JSON.stringify(task)
    return new Promise((resolve, reject) => {
      let child
      try {
        child = spawn(this.python, ['-m', this.module], {
          cwd: this.cwd,
          env: this.env,
          stdio: ['pipe', 'pipe', 'pipe'],
          windowsHide: true,
        })
        this._children.add(child)
        child.on('close', () => this._children.delete(child))
      } catch (error) {
        return reject(Object.assign(new Error(`无法启动 Python：${error.message}`), { code: 'PYTHON_MISSING' }))
      }
      let stdout = ''
      let stderr = ''
      let settled = false
      const timer = setTimeout(() => {
        if (settled) return
        settled = true
        try {
          child.kill('SIGKILL')
        } catch {
          /* ignore */
        }
        reject(Object.assign(new Error(`worker 超时 ${timeoutMs || this.timeoutMs}ms`), { code: 'WORKER_TIMEOUT' }))
      }, timeoutMs || this.timeoutMs)

      child.on('error', (error) => {
        if (settled) return
        settled = true
        clearTimeout(timer)
        const code = error.code === 'ENOENT' ? 'PYTHON_MISSING' : 'WORKER_SPAWN'
        reject(Object.assign(new Error(`worker 启动失败：${error.message}`), { code }))
      })
      child.stdout.on('data', (d) => {
        stdout += d
      })
      child.stderr.on('data', (d) => {
        stderr = truncate(stderr + d, 8000)
      })
      child.on('close', (code) => {
        if (settled) return
        settled = true
        clearTimeout(timer)
        if (code !== 0) {
          return reject(
            Object.assign(new Error(`worker 退出码 ${code}: ${truncate(stderr, 400)}`), {
              code: 'WORKER_FAILED',
              stderr: truncate(stderr, 2000),
            }),
          )
        }
        const line = stdout.trim().split('\n').filter(Boolean).pop() || ''
        try {
          resolve(JSON.parse(line))
        } catch {
          reject(Object.assign(new Error(`worker 返回非 JSON: ${truncate(line, 300)}`), { code: 'WORKER_BAD_OUTPUT' }))
        }
      })

      child.stdin.on('error', () => {
        /* worker 提前退出时忽略 EPIPE */
      })
      child.stdin.end(payload)
    })
  }

  /** 把调用方参数收敛成 worker 认识的形状。 */
  _opts(opts = {}) {
    const out = {
      engine: opts.engine || this.cfg.engine || 'auto',
      userAgent: opts.userAgent || this.cfg.userAgent || '',
      proxy: opts.proxy || this.cfg.proxy || '',
      timeoutMs: opts.timeoutMs || this.timeoutMs,
      insecureTls: Boolean(opts.insecureTls || this.cfg.insecureTls),
    }
    if (opts.cookies && typeof opts.cookies === 'object') out.cookies = opts.cookies
    if (opts.headers && typeof opts.headers === 'object') out.headers = opts.headers
    if (opts.markdown) out.markdown = true
    if (opts.selector) out.selector = String(opts.selector)
    if (opts.selectors) out.selectors = opts.selectors
    if (opts.obeyRobots && this.cfg.obeyRobots) out.obeyRobots = true
    if (opts.waitSelector) out.waitSelector = String(opts.waitSelector)
    return out
  }

  /** 抓单页。 */
  async fetch(url, opts = {}) {
    return this.run({
      op: 'fetch',
      url,
      ...this._opts(opts),
      extract: opts.extract || { text: true, html: false, links: true },
    })
  }

  /** 抓单页并转 Markdown（scrapling 有 page.markdown() 时用它，否则 worker 内置轻量转换）。 */
  async markdown(url, opts = {}) {
    const res = await this.fetch(url, { ...opts, markdown: true })
    return res
  }

  /** 站内 BFS 抓取，带同域限制与深度/页数上限。 */
  async crawl(url, opts = {}) {
    return this.run({
      op: 'crawl',
      url,
      depth: opts.depth ?? 1,
      limit: opts.limit ?? 20,
      sameOrigin: opts.sameOrigin !== false,
      ...this._opts(opts),
      timeoutMs: Math.min(this.timeoutMs * 4, (opts.timeoutMs || this.timeoutMs) * 2),
    })
  }

  /** 用选择器在已保存 HTML 上做抽取（离线，不发请求）。 */
  async extract(html, selectors = {}) {
    return this.run({ op: 'extract', html, selectors })
  }

  /** 多 URL 复用同一组 Cookie 顺序取回。 */
  async session(urls, opts = {}) {
    return this.run({
      op: 'session',
      urls,
      limit: opts.limit ?? urls.length,
      ...this._opts(opts),
      timeoutMs: Math.min(this.timeoutMs * 6, (opts.timeoutMs || this.timeoutMs) * urls.length),
    })
  }

  /** 截图；outPath 必须落在调用方自己的数据目录里。 */
  async screenshot(url, { outPath = '', engine = 'stealth', timeoutMs } = {}) {
    return this.run(
      { op: 'screenshot', url, outputPath: outPath, ...this._opts({ engine }) },
      { timeoutMs: timeoutMs || Math.max(this.timeoutMs, 60000) },
    )
  }

  describe() {
    return {
      python: this.python,
      module: this.module,
      engine: this.cfg.engine || 'auto',
      timeoutMs: this.timeoutMs,
      pyRoot: PY_ROOT,
      runs: this.runs,
      lastError: this.lastError,
      capabilities: this._capabilities
        ? {
            scrapling: this._capabilities.scrapling,
            version: this._capabilities.scraplingVersion || '',
            pythonVersion: this._capabilities.python || '',
            engines: this._capabilities.engines || {},
            ops: this._capabilities.ops || [],
          }
        : null,
    }
  }
}

/** 便捷判定：错误是否属于"环境没装"而非"目标坏了"。 */
export function isMissingDependency(error) {
  return ['SCRAPLING_MISSING', 'PYTHON_MISSING', 'WORKER_SPAWN', 'WORKER_FAILED', 'SCREENSHOT_UNSUPPORTED'].includes(
    error?.code,
  )
}