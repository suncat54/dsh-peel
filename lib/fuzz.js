/**
 * Fuzz 字典与跑法（v2）
 *
 * 四类：
 *   subdomains  子域爆破（DNS，不发 HTTP）
 *   paths       目录/文件递归爆破（404 基线 + 扩展名排列 + 软 404 识别）
 *   params      参数发现（追加参数看响应差异）
 *   backups     备份/临时文件排列（.bak/.old/.swp/.zip/~ …）
 *   methods     HTTP 方法探测（Allow / TRACE / PUT）
 *
 * 字典内置、可被配置文件或 CLI 覆盖；不依赖外部 wordlist 文件。
 */
import { createLimiter, normalizeUrl, truncate } from './util.js'
import { resolveHost } from './recon.js'

export const SUBDOMAINS = [
  'www','api','app','admin','portal','manage','manager','console','dashboard','gateway','gw','open','internal','intranet',
  'dev','test','uat','beta','alpha','demo','stage','staging','pre','prod','gray','canary','sandbox','lab','debug',
  'm','mobile','h5','wap','static','assets','cdn','img','image','images','video','media','file','files','upload','download',
  'mail','smtp','pop','imap','webmail','mx','ns1','ns2','dns','vpn','remote','rdp','ssh','ftp','sftp','git','gitlab','gitee',
  'jenkins','ci','cd','build','repo','registry','docker','harbor','k8s','rancher','grafana','prometheus','kibana','elastic',
  'log','logs','monitor','zabbix','nagios','skywalking','zipkin','jaeger','trace','apm','sentry',
  'db','mysql','redis','mongo','es','kafka','rabbitmq','mq','zookeeper','etcd','consul','nacos','eureka',
  'oa','erp','crm','hr','finance','pay','payment','order','shop','mall','store','member','user','account','sso','auth','login',
  'id','passport','oauth','cas','ldap','ad','sso2','api2','api-dev','api-test','api-uat','api-prod','api-internal',
  'old','new','backup','bak','archive','temp','tmp','cache','proxy','lb','nginx','web','web1','web2','host',
  'report','bi','data','bigdata','hadoop','spark','hive','dw','etl','crawler','spider','cron','job','task','worker',
  'status','health','metrics','actuator','swagger','doc','docs','wiki','confluence','jira','wiki2','help','support',
]

export const DIRS = [
  '.git','.svn','.hg','.env','.idea','.vscode','.aws','.ssh','.docker','.kube',
  'admin','administrator','manage','manager','console','dashboard','backend','cms','system','sys','root','super',
  'api','api/v1','api/v2','api/v3','api/internal','api/admin','api/user','api/users','api/login','api/config','api/docs',
  'v1','v2','v3','rest','graphql','rpc','grpc','soap','ws','websocket','socket.io',
  'login','logout','signin','signup','register','auth','oauth','sso','cas','passport','token','jwt',
  'user','users','account','accounts','profile','member','members','customer','customers','order','orders','cart',
  'upload','uploads','download','downloads','file','files','attachment','attachments','media','static','assets','public',
  'backup','backups','bak','old','temp','tmp','cache','data','db','database','sql','dump','export','import',
  'config','configs','conf','configuration','settings','setup','install','installer','update','upgrade','migrate',
  'test','tests','testing','dev','develop','debug','demo','example','examples','sample','sandbox','staging',
  'log','logs','error','errors','trace','debug.log','access.log','error.log',
  'swagger','swagger-ui','swagger-ui.html','swagger-resources','v2/api-docs','v3/api-docs','api-docs','openapi.json',
  'actuator','actuator/env','actuator/health','actuator/info','actuator/mappings','actuator/beans','actuator/configprops',
  'actuator/heapdump','actuator/threaddump','actuator/httptrace','actuator/loggers','actuator/metrics',
  'jenkins','jenkins/script','script','hudson','jira','confluence','gitlab','gitea','gitee','bitbucket',
  'phpmyadmin','pma','myadmin','adminer','adminer.php','dbadmin','mysql','redis','mongo-express','kibana','grafana',
  'druid','druid/index.html','h2-console','console/login/LoginForm.jsp','manager/html','host-manager/html',
  'nacos','nacos/v1/console/health/readiness','eureka','consul','zookeeper','solr','elasticsearch','_cat/indices',
  'wp-admin','wp-login.php','wp-content','wp-includes','wp-json','xmlrpc.php','phpinfo.php','info.php','test.php',
  'server-status','server-info','nginx_status','status','health','healthz','readyz','metrics','prometheus',
  'robots.txt','sitemap.xml','crossdomain.xml','security.txt','.well-known/security.txt','humans.txt','ads.txt',
  'shell','cmd','exec','eval','system','run','webshell','upload.php','shell.php','cmd.php','1.php','test.txt',
  'composer.json','composer.lock','package.json','package-lock.json','yarn.lock','Gemfile','requirements.txt',
  'docker-compose.yml','docker-compose.yaml','Dockerfile','Makefile','web.config','app.config','application.yml',
  'application.properties','bootstrap.yml','config.yml','config.json','settings.py','config.php','database.php',
  'WEB-INF/web.xml','META-INF/context.xml','web.xml','.htaccess','.htpasswd','crossdomain.xml',
]

export const BACKUP_SUFFIXES = [
  '.bak','.backup','.old','.orig','.save','.swp','.swo','.tmp','.temp','.copy','.1','.2','.sql','.zip','.tar.gz','.tgz','.rar','.7z','~','.disabled','.txt',
]

export const PARAMS = [
  'id','uid','user_id','userId','pid','cid','gid','oid','order_id','item_id','product_id','file','filename','path','dir',
  'url','uri','redirect','redirect_url','next','target','dest','destination','return','returnUrl','callback','cb','jsonp',
  'q','query','search','keyword','keywords','s','name','title','page','limit','offset','size','count','start','end',
  'cmd','command','exec','execute','run','shell','code','eval','func','function','method','action','op','operation','do',
  'type','mode','view','template','tpl','theme','lang','language','locale','format','output','render','layout',
  'token','access_token','auth','key','api_key','apikey','secret','sign','signature','nonce','timestamp','ts',
  'email','phone','mobile','username','user','account','password','passwd','pwd','old_password','new_password',
  'data','json','xml','content','body','text','message','msg','value','val','input','param','params','arg','args',
  'debug','test','admin','is_admin','role','group','permission','scope','level','status','state','enabled','active',
  'host','domain','site','server','service','port','ip','addr','address','source','from','to','src','dst',
  'include','require','load','import','module','plugin','class','object','instance','config','setting','option',
  'uid_list','ids','list','array','items','fields','filter','sort','order','orderby','groupby','where','select',
]

export const METHOD_LIST = ['OPTIONS', 'TRACE', 'PUT', 'DELETE', 'PATCH']

const EXT_CANDIDATES = ['', '.php', '.jsp', '.aspx', '.asp', '.json', '.xml', '.txt', '.bak', '.zip', '.tar.gz', '.js', '.html']

function buildPathList(words, extensions, depth) {
  const out = new Set()
  for (const word of words) {
    const clean = String(word).replace(/^\/+|\/+$/g, '')
    if (!clean) continue
    for (const ext of extensions) out.add(`/${clean}${ext}`)
    if (depth > 1 && !clean.includes('/')) {
      for (const child of ['admin', 'api', 'backup', 'config', 'test', 'upload', 'download', 'include', 'logs']) {
        out.add(`/${clean}/${child}`)
      }
    }
    if (out.size > 20000) break
  }
  return [...out]
}

/**
 * 目录/文件递归爆破。
 * 先用随机路径建立基线，再按状态码/长度偏离筛选；返回命中与统计。
 */
export async function fuzzPaths({
  http,
  base,
  words = DIRS,
  extensions = EXT_CANDIDATES,
  depth = 1,
  threads = 32,
  extraPaths = [],
  maxHits = 2000,
} = {}) {
  const root = normalizeUrl(base)
  if (!root) throw new Error(`非法 base：${base}`)
  const baselinePath = `peel-missing-${Date.now().toString(36)}`
  let baseline = { status: 0, length: 0 }
  try {
    const res = await http.get(`${root.origin}/${baselinePath}`, { redirect: false })
    baseline = { status: res.status, length: res.length }
  } catch {
    /* 基线失败就按状态码判断 */
  }
  const paths = [...new Set([...buildPathList(words, extensions, depth), ...extraPaths.map((p) => (p.startsWith('/') ? p : `/${p}`))])]
  const limit = createLimiter(threads)
  const hits = []
  let tested = 0

  await Promise.all(
    paths.slice(0, 20000).map((p) =>
      limit(async () => {
        tested += 1
        let res
        try {
          res = await http.get(`${root.origin}${p}`, { redirect: false })
        } catch (error) {
          if (!/SCOPE_DENIED/.test(error.message)) hits.push({ path: p, error: error.message })
          return
        }
        const soft404 = res.status === 404 && Math.abs(res.length - baseline.length) > 64
        const diff = Math.abs(res.length - baseline.length)
        const interesting =
          (res.status !== baseline.status && res.status < 500) ||
          (res.status < 400 && diff > 32) ||
          (res.status === 401 || res.status === 403) ||
          soft404
        if (interesting && hits.length < maxHits) {
          hits.push({
            path: p,
            url: `${root.origin}${p}`,
            status: res.status,
            length: res.length,
            contentType: res.headers['content-type'] || '',
            title: truncate((res.text.match(/<title[^>]*>([\s\S]*?)<\/title>/i) || [])[1] || '', 60),
            note: soft404 ? '软 404' : '',
          })
        }
      }),
    ),
  )

  return { base: root.origin, baseline, tested, hits: hits.sort((a, b) => (a.path > b.path ? 1 : -1)) }
}

/** 参数发现：追加带标记的参数，看长度/状态是否变化。 */
export async function fuzzParams({ http, url, params = PARAMS, threads = 16, threshold = 24 } = {}) {
  const target = normalizeUrl(url)
  if (!target) throw new Error(`非法 url：${url}`)
  const baseRes = await http.get(target.href)
  const limit = createLimiter(threads)
  const interesting = []
  let tested = 0
  await Promise.all(
    params.map((p) =>
      limit(async () => {
        tested += 1
        const u = new URL(target.href)
        u.searchParams.set(p, `peel${Math.random().toString(36).slice(2, 8)}`)
        let res
        try {
          res = await http.get(u.href)
        } catch {
          return
        }
        const diff = Math.abs(res.length - baseRes.length)
        if (res.status !== baseRes.status || diff > threshold) {
          interesting.push({ param: p, status: res.status, length: res.length, delta: res.length - baseRes.length })
        }
      }),
    ),
  )
  return { url: target.href, baseline: { status: baseRes.status, length: baseRes.length }, tested, params: interesting }
}

/** 备份文件排列：拿已知路径生成 .bak/.old/.zip 等变体。 */
export async function fuzzBackups({ http, base, paths = [], threads = 16 } = {}) {
  const root = normalizeUrl(base)
  if (!root) throw new Error(`非法 base：${base}`)
  const candidates = []
  for (const p of paths) {
    const clean = p.startsWith('/') ? p : `/${p}`
    candidates.push(clean)
    for (const suffix of BACKUP_SUFFIXES) candidates.push(`${clean}${suffix}`)
    candidates.push(`${clean}/`, `${clean}.zip`, `${clean}.tar.gz`)
  }
  const unique = [...new Set(candidates)]
  const limit = createLimiter(threads)
  const hits = []
  await Promise.all(
    unique.map((p) =>
      limit(async () => {
        try {
          const res = await http.get(`${root.origin}${p}`, { redirect: false })
          if (res.status === 200 && res.length > 0) {
            hits.push({ path: p, status: res.status, length: res.length, contentType: res.headers['content-type'] || '' })
          }
        } catch {
          /* ignore */
        }
      }),
    ),
  )
  return { base: root.origin, tested: unique.length, hits }
}

/** HTTP 方法探测：TRACE/PUT/OPTIONS 与 Allow 头。 */
export async function fuzzMethods({ http, url } = {}) {
  const target = normalizeUrl(url)
  if (!target) throw new Error(`非法 url：${url}`)
  const out = []
  for (const method of METHOD_LIST) {
    try {
      const res = await http.request(target.href, { method, redirect: false, timeoutMs: 8000 })
      out.push({ method, status: res.status, allow: res.headers.allow || '', length: res.length })
    } catch (error) {
      out.push({ method, error: error.message })
    }
  }
  return { url: target.href, methods: out }
}

/** 子域爆破（DNS only）。 */
export async function fuzzSubdomains({ domain, words = SUBDOMAINS, threads = 32, dnsServers = [], max = 5000 } = {}) {
  const limit = createLimiter(threads)
  const found = []
  const list = [...new Set(words)].slice(0, max)
  await Promise.all(
    list.map((word) =>
      limit(async () => {
        const fqdn = word.includes('.') ? word : `${word}.${domain}`
        const res = await resolveHost(fqdn, { dnsServers })
        if (res.a.length || res.aaaa.length || res.cname.length) {
          found.push({ host: fqdn, a: res.a, cname: res.cname })
        }
      }),
    ),
  )
  return { domain, tested: list.length, hosts: found.sort((a, b) => a.host.localeCompare(b.host)) }
}

export function dictionaryStats() {
  return {
    subdomains: SUBDOMAINS.length,
    dirs: DIRS.length,
    params: PARAMS.length,
    backups: BACKUP_SUFFIXES.length,
    methods: METHOD_LIST.length,
  }
}