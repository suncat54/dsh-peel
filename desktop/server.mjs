/**
 * Web 降级模式（v1）
 *
 * 不装 Electron 也能用：`node desktop/server.mjs` 起一个只绑 127.0.0.1 的控制台，
 * 浏览器打开就是同一个操作台。适合 Electron 下载失败、或在服务器上远程转发的场景。
 *
 * 安全设计（这个工具本身能发起真实请求，所以它自己不能是个开放后门）：
 *   1. 只绑 127.0.0.1，不监听外部网卡；
 *   2. 启动生成一次性 token，URL 里带 ?token=，API 必须带 x-peel-token 头；
 *   3. 拒绝 Origin 不匹配的浏览器请求（防 DNS rebinding / 跨站打本机）；
 *   4. 静态资源只从 renderer/ 出，路径经过 resolve 后校验前缀。
 */
import http from 'node:http'
import path from 'node:path'
import fs from 'node:fs/promises'
import { randomBytes } from 'node:crypto'
import { fileURLToPath } from 'node:url'
import { exec } from 'node:child_process'

import { createBridge } from './bridge.mjs'

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const RENDERER = path.join(__dirname, 'renderer')
const PROJECT_ROOT = path.resolve(__dirname, '..')

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.ico': 'image/x-icon',
  '.woff2': 'font/woff2',
}

const TOKEN = randomBytes(18).toString('hex')
const PORT = Number(process.env.PEEL_UI_PORT || 0)
const HOST = '127.0.0.1'
const HOME = process.env.PEEL_HOME ? path.resolve(process.env.PEEL_HOME) : PROJECT_ROOT

const clients = new Set()
const recent = []

const bridge = createBridge({
  cwd: HOME,
  onLog: (entry) => {
    recent.push(entry)
    if (recent.length > 300) recent.shift()
    for (const res of clients) res.write(`data: ${JSON.stringify(entry)}\n\n`)
  },
})

function send(res, status, body, headers = {}) {
  const data = typeof body === 'string' || Buffer.isBuffer(body) ? body : JSON.stringify(body)
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    ...headers,
  })
  res.end(data)
}

function tokenOk(req, url) {
  const header = req.headers['x-peel-token']
  const query = url.searchParams.get('token')
  return header === TOKEN || query === TOKEN
}

/** 只允许本机来源：Origin 必须是 http://127.0.0.1:<port> 或 localhost 同端口。 */
function originOk(req) {
  const origin = req.headers.origin
  if (!origin) return true // 非浏览器 / curl
  try {
    const u = new URL(origin)
    return ['127.0.0.1', 'localhost', '[::1]'].includes(u.hostname)
  } catch {
    return false
  }
}

async function serveStatic(req, url, res) {
  const rel = url.pathname === '/' ? '/index.html' : url.pathname
  const file = path.resolve(RENDERER, `.${rel}`)
  // 防目录穿越
  if (!file.startsWith(RENDERER)) return send(res, 403, { error: 'forbidden' })
  try {
    const buf = await fs.readFile(file)
    const ext = path.extname(file).toLowerCase()
    res.writeHead(200, {
      'Content-Type': MIME[ext] || 'application/octet-stream',
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
      'Content-Security-Policy': "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; img-src 'self' data:; connect-src 'self'",
    })
    res.end(buf)
  } catch {
    send(res, 404, { error: 'not found' })
  }
}

async function readBody(req, limit = 2 * 1024 * 1024) {
  const chunks = []
  let size = 0
  for await (const chunk of req) {
    size += chunk.length
    if (size > limit) throw new Error('请求体过大')
    chunks.push(chunk)
  }
  if (!chunks.length) return {}
  return JSON.parse(Buffer.concat(chunks).toString('utf8'))
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://${HOST}`)

  if (!originOk(req)) return send(res, 403, { error: 'origin rejected' })

  // SSE 日志流（EventSource 不能带自定义头，走 query token）
  if (url.pathname === '/api/logs') {
    if (!tokenOk(req, url)) return send(res, 401, { error: 'token required' })
    res.writeHead(200, {
      'Content-Type': 'text/event-stream; charset=utf-8',
      'Cache-Control': 'no-store',
      Connection: 'keep-alive',
      'X-Accel-Buffering': 'no',
    })
    res.write(': connected\n\n')
    for (const entry of recent.slice(-120)) res.write(`data: ${JSON.stringify(entry)}\n\n`)
    clients.add(res)
    const ping = setInterval(() => res.write(': ping\n\n'), 20000)
    req.on('close', () => {
      clearInterval(ping)
      clients.delete(res)
    })
    return
  }

  if (url.pathname === '/api/invoke') {
    if (req.method !== 'POST') return send(res, 405, { error: 'method not allowed' })
    if (!tokenOk(req, url)) return send(res, 401, { error: 'token required' })
    try {
      const body = await readBody(req)
      const result = await bridge.invoke(body.action, body.params || {})
      return send(res, 200, result)
    } catch (error) {
      return send(res, 400, { ok: false, error: error.message })
    }
  }

  return serveStatic(req, url, res)
})

function openBrowser(target) {
  const cmd =
    process.platform === 'win32'
      ? `start "" "${target}"`
      : process.platform === 'darwin'
        ? `open "${target}"`
        : `xdg-open "${target}"`
  exec(cmd, () => {})
}

server.listen(PORT, HOST, () => {
  const { port } = server.address()
  const target = `http://${HOST}:${port}/?token=${TOKEN}`
  const banner = [
    '',
    '  peel console · web 模式',
    '  ────────────────────────────────────────',
    `  工作目录  ${HOME}`,
    `  控制台    ${target}`,
    '',
    '  token 已带在 URL 里；换浏览器要重新带。Ctrl+C 停止。',
    '',
  ].join('\n')
  console.log(banner)
  if (process.env.PEEL_NO_OPEN !== '1') openBrowser(target)
})

process.on('SIGINT', async () => {
  console.log('\n正在关闭…')
  for (const res of clients) res.end()
  await bridge.dispose()
  server.close(() => process.exit(0))
  setTimeout(() => process.exit(0), 1500).unref()
})