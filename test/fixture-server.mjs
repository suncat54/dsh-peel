/**
 * 测试靶场：一个进程内的"故意有问题"的 HTTP 服务。
 *
 * 目的：所有 check 都能在离线环境里被真实触发，测试不依赖外网、不需要用户授权任何真实资产。
 * 路由与对应检查：
 *   /                    → headers（缺安全头、Set-Cookie 无标记）
 *   /search?q=           → xss（原样回显）
 *   /item?id=            → sqli（布尔差异）
 *   /slow?id=            → sqli（时间盲注，SLEEP(n)）
 *   /admin               → authbypass（403 → 头部/路径绕过）
 *   /api/user?id=        → idor（两身份同正文）
 *   /proxy?url=          → ssrf（服务端取回并回显 + 回连）
 *   /download?file=      → traversal（伪 /etc/passwd、win.ini）
 *   /redirect?next=      → openredirect
 *   /login               → creds
 *   /upload, /uploads/*  → upload
 */
import http from 'node:http'
import { URL, pathToFileURL } from 'node:url'
import path from 'node:path'

const PAGE = (title, body = '') => `<!doctype html><html><head><title>${title}</title></head><body>${body}</body></html>`

export async function startFixture({ port = 0, host = '127.0.0.1' } = {}) {
  const uploads = new Map()
  const state = { requests: 0, lastHeaders: null, delays: [], seedValue: '' }

  const server = http.createServer(async (req, res) => {
    state.requests += 1
    state.lastHeaders = req.headers
    let url
    try {
      url = new URL(req.url, `http://${host}:${server.address()?.port || port}`)
    } catch {
      res.writeHead(400, { 'Content-Type': 'text/plain; charset=utf-8' })
      res.end('bad request url')
      return
    }
    const send = (status, body, headers = {}) => {
      res.writeHead(status, { 'Content-Type': 'text/html; charset=utf-8', ...headers })
      res.end(body)
    }

    if (req.method === 'POST' && url.pathname === '/xxe') {
      let raw = ''
      for await (const chunk of req) raw += chunk
      if (/file:\/\/\/etc\/passwd/.test(raw)) {
        return send(200, '<peel><name>root:x:0:0:root:/root:/bin/bash</name></peel>', { 'Content-Type': 'application/xml' })
      }
      if (/file:\/\/\/c:\/windows\/win\.ini/i.test(raw)) {
        return send(200, '<peel><name>[fonts]</name></peel>', { 'Content-Type': 'application/xml' })
      }
      const oob = raw.match(/SYSTEM\s+"(http:\/\/[^"]+)"/i)
      if (oob) {
        // 模拟"解析了外部实体并把请求打出去"
        try {
          await new Promise((resolve) => {
            const r = http.get(oob[1], () => resolve())
            r.on('error', () => resolve())
            r.setTimeout(1500, () => {
              r.destroy()
              resolve()
            })
          })
        } catch {
          /* 忽略：靶场不关心回连结果 */
        }
        return send(200, '<peel><name>oob</name></peel>', { 'Content-Type': 'application/xml' })
      }
      return send(200, '<peel><name>ok</name></peel>', { 'Content-Type': 'application/xml' })
    }

    if (req.method === 'POST' && url.pathname === '/') {
      let raw = ''
      for await (const chunk of req) raw += chunk
      if (/"@type"\s*:/.test(raw)) {
        return send(400, JSON.stringify({ error: 'autoType is not support. ' + (raw.match(/"@type"\s*:\s*"([^"]+)"/) || [])[1] }), {
          'Content-Type': 'application/json',
        })
      }
      return send(200, JSON.stringify({ ok: true }), { 'Content-Type': 'application/json' })
    }

    if (req.method === 'POST' && url.pathname === '/login') {
      let raw = ''
      for await (const chunk of req) raw += chunk
      const params = new URLSearchParams(raw)
      if (params.get('username') === 'admin' && params.get('password') === 'admin') {
        return send(302, '', { Location: '/dashboard', 'Set-Cookie': 'sid=admin; Path=/; HttpOnly' })
      }
      return send(401, PAGE('login failed', 'bad credentials'))
    }

    if (req.method === 'POST' && url.pathname === '/upload') {
      const chunks = []
      for await (const chunk of req) chunks.push(chunk)
      const body = Buffer.concat(chunks).toString('utf8')
      const marker = (body.match(/\r\n\r\n([\s\S]*?)\r\n--/) || [])[1] || ''
      uploads.set('/uploads/x.txt', marker)
      return send(200, JSON.stringify({ ok: true, url: '/uploads/x.txt' }), { 'Content-Type': 'application/json' })
    }

    if (url.pathname.startsWith('/uploads/')) {
      const content = uploads.get(url.pathname)
      if (content === undefined) return send(404, PAGE('not found'))
      return send(200, content, { 'Content-Type': 'text/plain' })
    }

    if (req.method === 'TRACE') {
      return send(200, 'TRACE / HTTP/1.1\r\nHost: fixture', { 'Content-Type': 'message/http' })
    }

    switch (url.pathname) {
      case '/':
        return send(
          200,
          `<!doctype html><html><head><title>Peel Fixture</title></head><body>
            <!-- ${'padding '.repeat(300)} -->
            <h1>fixture</h1><a href="/search?q=hello">search</a><a href="/admin">admin</a>
            <form action="/login" method="post"><input name="username"><input name="password"></form>
            <script src="/app.js"></script></body></html>`,
          {
            'Set-Cookie': /rememberMe/i.test(String(req.headers.cookie || '')) ? 'rememberMe=deleteMe; Path=/' : 'sid=abc; Path=/',
          },
        )

      case '/app.js':
        return send(200, 'fetch("/api/user?id=1");const k="AKIAABCDEFGHIJKLMNOP";', { 'Content-Type': 'application/javascript' })

      case '/search': {
        const q = url.searchParams.get('q') || ''
        return send(200, PAGE('search', `<div class="result">you searched: ${q}</div>`))
      }

      case '/item': {
        const id = url.searchParams.get('id') || ''
        const sleep = id.match(/SLEEP\((\d+)\)/i)
        if (sleep) await new Promise((r) => setTimeout(r, Number(sleep[1]) * 1000))
        const falsy = /'\s*AND\s*'1'\s*=\s*'2/i.test(id)
        if (falsy) return send(200, PAGE('item', '<div class="empty">no rows</div>'))
        return send(
          200,
          PAGE(
            'item',
            '<div class="list"><div class="row">1 alice alice@example.com active premium verified seller</div>' +
              '<div class="row">2 bob bob@example.com active standard buyer member since 2021</div></div>' +
              '<p>footer text for similarity baseline: orders payments invoices shipments</p>',
          ),
        )
      }

      case '/slow': {
        const id = url.searchParams.get('id') || ''
        const m = id.match(/SLEEP\((\d+)\)/i)
        if (m) await new Promise((r) => setTimeout(r, Number(m[1]) * 1000))
        return send(200, PAGE('slow', '<div class="row">1 alice</div>'))
      }

      case '/admin': {
        const bypass =
          req.headers['x-forwarded-for'] ||
          req.headers['x-original-url'] ||
          req.headers['x-rewrite-url'] ||
          req.headers['x-custom-ip-authorization'] ||
          req.headers['x-real-ip']
        const pathBypass = /\/admin(\/|;|%2e|\.|\?|#)/i.test(req.url) && req.url !== '/admin'
        if (bypass || pathBypass) return send(200, PAGE('admin', '<h1>admin panel</h1><p>secret console</p>'))
        return send(403, PAGE('forbidden', 'access denied'))
      }

      case '/api/user': {
        return send(200, JSON.stringify({ id: 1, user: 'alice', email: 'alice@example.com', role: 'admin' }), {
          'Content-Type': 'application/json',
        })
      }

      case '/proxy': {
        const target = url.searchParams.get('url') || ''
        if (!target) return send(400, 'missing url')
        try {
          const body = await new Promise((resolve, reject) => {
            const r = http.get(target, { timeout: 4000 }, (resp) => {
              let data = ''
              resp.on('data', (c) => {
                data += c
              })
              resp.on('end', () => resolve(data))
            })
            r.on('timeout', () => {
              r.destroy()
              reject(new Error('timeout'))
            })
            r.on('error', reject)
          })
          return send(200, `<pre>${body}</pre>`)
        } catch (error) {
          return send(502, `fetch failed: ${error.message}`)
        }
      }

      case '/download': {
        const file = url.searchParams.get('file') || ''
        if (/etc\/passwd/.test(file)) return send(200, 'root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin')
        if (/win\.ini/i.test(file)) return send(200, '[fonts]\r\nfor 16-bit app support')
        return send(200, 'normal file content')
      }

      case '/redirect': {
        const next = url.searchParams.get('next') || '/'
        if (/evil\.peel\.test/i.test(next)) return send(302, '', { Location: next })
        return send(302, '', { Location: '/' })
      }

      // ── v2：模板 / 回显利用靶点 ────────────────────────────────────
      case '/.git/config':
        return send(200, '[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n[remote "origin"]\n\turl = https://git.example/repo.git')
      case '/.git/HEAD':
        return send(200, 'ref: refs/heads/main\n')
      case '/.env':
        return send(200, 'APP_KEY=base64:PEELSECRET\nDB_PASSWORD=root\nAWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE')
      case '/actuator/env':
        return send(200, JSON.stringify({ activeProfiles: ['prod'], propertySources: [{ name: 'systemEnvironment' }] }), { 'Content-Type': 'application/json' })
      case '/swagger-ui.html':
        return send(200, '<html><title>Swagger UI</title><body>swagger-ui</body></html>')
      case '/v3/api-docs':
        return send(200, JSON.stringify({ openapi: '3.0.1', paths: { '/api/user': { get: {} } } }), { 'Content-Type': 'application/json' })
      case '/package.json':
        return send(200, JSON.stringify({ name: 'fixture', dependencies: { express: '^4.0.0' } }), { 'Content-Type': 'application/json' })
      case '/backup.zip':
        return send(200, Buffer.from('PK\u0003\u0004fakezipcontent'), { 'Content-Type': 'application/zip' })
      case '/phpinfo.php':
        return send(200, '<html><title>phpinfo()</title>PHP Version 8.2.1</html>')
      case '/graphql':
        return send(200, JSON.stringify({ data: { __schema: { types: [{ name: 'User' }] } } }), { 'Content-Type': 'application/json' })

      case '/paramtest': {
        const hasDebug = url.searchParams.has('debug')
        return send(200, PAGE('paramtest', hasDebug ? `<div>debug panel ${'x'.repeat(200)}</div>` : '<div>ok</div>'))
      }

      // ── v2.2：WAF / 指纹聚类靶点 ────────────────────────────────
      case '/waf': {
        const values = [...url.searchParams.values()].join(' ')
        const raw = req.url || ''
        const blocked = /<script|'|union\s+select|\.\.\//i.test(values) || /%3Cscript|%27/i.test(raw)
        if (blocked) {
          return send(403, '<html><title>Attention Required! | Cloudflare</title><body>blocked by Cloudflare WAF</body></html>', {
            Server: 'cloudflare',
            'CF-Ray': 'peel-fixture',
            'Content-Type': 'text/html',
          })
        }
        return send(200, PAGE('waf-ok', `<div>ok ${values.slice(0, 80)}</div>`))
      }
      case '/clone-a':
      case '/clone-b':
        return send(
          200,
          `<!doctype html><html><head><title>Clone Shop</title><meta name="generator" content="peel-cms"><link rel="icon" href="/favicon.ico"><script src="/static/app.js"></script></head><body>clone</body></html>`,
        )
      case '/other':
        return send(200, '<!doctype html><html><head><title>Other Site</title><script src="/static/other.js"></script></head><body>other</body></html>')
      case '/static/app.js':
        return send(200, 'console.log("clone")', { 'Content-Type': 'application/javascript' })
      case '/static/other.js':
        return send(200, 'console.log("other")', { 'Content-Type': 'application/javascript' })
      case '/jquery-demo':
        return send(200, '<html><head><title>jq demo</title><script src="/static/jquery-3.4.1.min.js"></script></head><body>demo</body></html>')
      case '/jenkins': {
        return send(200, '<html><title>Dashboard [Jenkins]</title><body>Jenkins</body></html>', { 'X-Jenkins': '2.401' })
      }
      case '/shiro':
        return send(200, '<html>shiro app</html>', { 'Set-Cookie': 'rememberMe=deleteMe; Path=/' })
      case '/favicon.ico':
        return send(200, Buffer.from([0, 0, 1, 0, 0x99, 0x88, 0x77]), { 'Content-Type': 'image/x-icon' })

      case '/file': {
        const name = url.searchParams.get('name') || ''
        if (/etc\/passwd/.test(name)) return send(200, 'root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin')
        if (/win\.ini/i.test(name)) return send(200, '[fonts]\r\nfor 16-bit app support')
        return send(200, 'normal file')
      }

      case '/exec': {
        const cmd = url.searchParams.get('cmd') || ''
        const echo = cmd.match(/echo\s+([\w-]+)/i)
        if (echo) return send(200, PAGE('exec', echo[1]))
        if (/uid|\bid\b/.test(cmd)) return send(200, PAGE('exec', 'uid=0(root) gid=0(root) groups=0(root)'))
        if (/whoami/.test(cmd)) return send(200, PAGE('exec', 'www-data'))
        return send(200, PAGE('exec', 'no output'))
      }

      // ── v4.1：命令注入 / LFI / Java 生态靶点 ──────────────────────
      case '/cmd': {
        const c = url.searchParams.get('c') || ''
        const sleep = c.match(/sleep\s+(\d+)/i)
        if (sleep) await new Promise((r) => setTimeout(r, Number(sleep[1]) * 1000))
        const evaluated = c.match(/echo\s+([a-z0-9]+)\$\(\(7\*7\)\)/i)
        if (evaluated) return send(200, PAGE('cmd', `<pre>${evaluated[1]}49</pre>`))
        return send(200, PAGE('cmd', `<pre>${c}</pre>`))
      }

      case '/index.action':
        return send(200, PAGE('struts2 index', '<h1>struts2 action ok</h1>'))

      case '/jolokia/list':
        return send(200, JSON.stringify({ 'java.lang:type=Memory': { op: {} }, 'com.example:type=Reload': { op: { reloadByURL: {} } } }), {
          'Content-Type': 'application/json',
        })

      case '/actuator/gateway/routes':
        return send(200, JSON.stringify([{ route_id: 'r1', uri: 'http://example.test', predicates: [{ name: 'Path', args: { _genkey_0: '/**' } }] }]), {
          'Content-Type': 'application/json',
        })

      case '/nacos/v1/console/server/state':
        return send(200, JSON.stringify({ version: '2.2.0', standalone_mode: 'standalone' }), { 'Content-Type': 'application/json' })

      case '/h2-console':
        return send(200, '<html><title>H2 Console</title><body>h2-console login</body></html>')

      case '/manager/html':
        return send(401, 'tomcat manager', { 'WWW-Authenticate': 'Basic realm="Tomcat Manager Application"' })

      case '/ssti': {
        const name = url.searchParams.get('name') || ''
        if (name.includes('7*7')) return send(200, PAGE('ssti', name.replace(/[{}%<>#*$\s]/g, '').includes('7777777') ? '7777777' : '49'))
        return send(200, PAGE('ssti', 'hello'))
      }

      case '/union': {
        const id = url.searchParams.get('id') || ''
        const orderBy = id.match(/ORDER BY (\d+)/i)
        if (orderBy && Number(orderBy[1]) > 3) return send(500, 'SQLSTATE[42S22]: Unknown column in order clause')
        if (/UNION SELECT/i.test(id)) {
          const fn = id.match(/CONCAT\('P:',\s*(version\(\)|user\(\)|database\(\))\)/i)
          if (fn) {
            const value = fn[1].toLowerCase() === 'version()' ? '8.0.32' : fn[1].toLowerCase() === 'user()' ? 'dbuser@localhost' : 'fixture_db'
            return send(200, PAGE('union', `<div>P:${value}</div>`))
          }
          const marker = id.match(/'(PEEL[A-Z0-9]+)'/)
          if (marker) return send(200, PAGE('union', `<div>${marker[1]}</div>`))
        }
        return send(200, PAGE('union', '<div class="row">1 alice</div>'))
      }

      // ── v4：白帽检查靶点 ──────────────────────────────────────────
      case '/cors-reflect': {
        const origin = req.headers.origin || ''
        return send(200, PAGE('cors', 'ok'), { 'Access-Control-Allow-Origin': origin, 'Access-Control-Allow-Credentials': 'true' })
      }
      case '/csrf-form':
        return send(200, PAGE('csrf', '<form action="/login" method="post"><input name="username"><input name="password"></form>'))
      case '/hostheader': {
        const h = req.headers['x-forwarded-host'] || req.headers.host || ''
        return send(200, PAGE('host', `<a href="http://${h}/login">login</a>`))
      }
      case '/cache-reflect': {
        const xfh = req.headers['x-forwarded-host'] || ''
        return send(200, PAGE('cache', `<meta property="og:url" content="http://${xfh}/">`), { 'X-Cache': 'HIT', Age: '42' })
      }
      case '/sm-app':
        return send(200, PAGE('sourcemap', '<script src="/sm/app.js"></script>'))
      case '/sm/app.js':
        return send(200, 'function a(){return 1}\n//# sourceMappingURL=/sm/app.js.map', { 'Content-Type': 'application/javascript' })
      case '/sm/app.js.map':
        return send(200, JSON.stringify({ version: 3, sources: ['app.ts'], sourcesContent: ['const k="AKIAABCDEFGHIJKLMNOP";'] }), { 'Content-Type': 'application/json' })
      case '/nosqli': {
        const keys = [...url.searchParams.keys()]
        if (keys.some((k) => /\[\$(ne|gt|regex)\]/.test(k))) return send(200, PAGE('nosql', 'all users: alice bob admin'))
        return send(200, PAGE('nosql', 'one user: alice'))
      }
      case '/crlf': {
        const v = url.searchParams.get('q') || ''
        return send(200, /X-Peel-Crlf/i.test(v) ? 'X-Peel-Crlf: peel' : 'clean')
      }
      // ── v4.2：攻击面补强靶点 ──────────────────────────────────────
      case '/ratelimit':
        return send(200, PAGE('ratelimit', `ok ${url.searchParams.get('n') || 0}`))
      case '/race': {
        // 不做真并发计数；每次都 200，供竞态/并发探针统计成功份数
        return send(200, JSON.stringify({ ok: true, ticket: url.searchParams.get('t') || 'none' }), { 'Content-Type': 'application/json' })
      }
      case '/hpp': {
        // 取最后一个值回显（末值优先）
        const vals = url.searchParams.getAll('q')
        return send(200, PAGE('hpp', `last=${vals[vals.length - 1] || ''}`))
      }
      case '/dom-app.js':
        return send(200, 'const u=location.hash; document.innerHTML=u; location.href=u;', { 'Content-Type': 'application/javascript' })
      case '/dom-page':
        return send(200, PAGE('dom', '<script src="/dom-app.js"></script>'))
      case '/second-seed': {
        state.seedValue = url.searchParams.get('mark') || state.seedValue
        return send(200, PAGE('seed', 'ok'))
      }
      case '/second-list':
        return send(200, PAGE('list', state.seedValue ? `record: ${state.seedValue}` : 'empty'))
      case '/verb': {
        const override = req.headers['x-http-method-override'] || ''
        if (override === 'DELETE') return send(200, JSON.stringify({ deleted: true }), { 'Content-Type': 'application/json' })
        return send(200, PAGE('verb', 'ok'))
      }
      case '/cloudflare-page':
        return send(200, PAGE('cf', 'protected'), { Server: 'cloudflare', 'CF-Ray': 'peel-cf', 'CF-Cache-Status': 'HIT' })
      case '/openapi.json':
        return send(
          200,
          JSON.stringify({
            openapi: '3.0.1',
            info: { title: 'Fixture API', version: '1.0.0' },
            security: [{ bearer: [] }],
            components: { securitySchemes: { bearer: { type: 'http', scheme: 'bearer' } } },
            paths: {
              '/api/user': { get: { operationId: 'getUser', responses: { 200: { description: 'ok' } } } },
              '/public': { get: { operationId: 'publicThing', security: [], responses: { 200: { description: 'ok' } } } },
            },
          }),
          { 'Content-Type': 'application/json' },
        )

      default:
        return send(404, PAGE('not found', 'nope'))
    }
  })

  await new Promise((resolve, reject) => {
    server.once('error', reject)
    server.listen(port, host, resolve)
  })

  const addr = server.address()
  return {
    server,
    host,
    port: addr.port,
    base: `http://${host}:${addr.port}`,
    state,
    async close() {
      await new Promise((resolve) => server.close(resolve))
    },
  }
}

const entryHref = process.argv[1] ? pathToFileURL(path.resolve(process.argv[1])).href : ''
if (entryHref && import.meta.url === entryHref) {
  const fx = await startFixture({ port: Number(process.env.PORT || 0) })
  console.log(`fixture listening on ${fx.base}`)
}