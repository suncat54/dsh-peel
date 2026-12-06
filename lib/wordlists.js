/**
 * 内置词表（精选，来自 SecLists / raft / commoncrawl 常见命名的裁剪版）
 *
 * 原则：少而准。默认流程只用能解释得通的路径，避免把扫描变成噪音制造机。
 * 需要更大字典时用 `words: ["@/path/to/list.txt"]` 或直接传数组；
 * v4.1 起也可以用 `loadWordlistDir(dir)` 把团队字典目录整体并入。
 */
import fs from 'node:fs/promises'
import path from 'node:path'
import { unique } from './util.js'

export const DIRS = [
  'admin', 'administrator', 'admin/login', 'admin/index.php', 'admin.php', 'manage', 'manager', 'management',
  'login', 'signin', 'sign-in', 'logout', 'register', 'signup', 'auth', 'oauth', 'sso', 'cas',
  'api', 'api/v1', 'api/v2', 'api/v3', 'api/docs', 'api/swagger', 'api/health', 'api/status', 'api/config',
  'graphql', 'graphiql', 'api/graphql', 'rest', 'rpc', 'soap', 'services', 'endpoint', 'webhook', 'webhooks',
  'swagger', 'swagger-ui', 'swagger-ui.html', 'swagger.json', 'openapi.json', 'v2/api-docs', 'v3/api-docs',
  'docs', 'documentation', 'redoc', 'api-docs', 'apidoc', 'doc', 'help', 'manual',
  'actuator', 'actuator/env', 'actuator/health', 'actuator/info', 'actuator/metrics', 'actuator/heapdump',
  'actuator/threaddump', 'actuator/mappings', 'actuator/beans', 'actuator/configprops', 'actuator/loggers',
  'env', 'health', 'healthz', 'readyz', 'livez', 'metrics', 'prometheus', 'status', 'info', 'version',
  'debug', 'debug/vars', 'debug/pprof', 'console', 'h2-console', 'jmx-console', 'web-console',
  'jenkins', 'jenkins/script', 'hudson', 'gitlab', 'sonar', 'nexus', 'artifactory', 'harbor',
  'phpmyadmin', 'pma', 'adminer', 'adminer.php', 'myadmin', 'mysql', 'phpMyAdmin',
  'server-status', 'server-info', 'nginx_status', 'balancer-manager', 'status?auto',
  'grafana', 'kibana', 'app/kibana', 'elasticsearch', '_cat/indices', '_cluster/health',
  'solr', 'solr/admin', 'zabbix', 'nagios', 'cacti', 'prometheus/targets',
  'consul', 'consul/ui', 'v1/status/leader', 'nomad', 'vault', 'v1/sys/health',
  'k8s', 'kubernetes', 'api/v1/namespaces', 'swagger-resources', 'configuration/ui',
  '.git', '.git/config', '.git/HEAD', '.git/index', '.git/logs/HEAD', '.svn', '.svn/entries', '.hg',
  '.env', '.env.local', '.env.production', '.env.dev', '.env.bak', '.env.example',
  '.aws/credentials', '.aws/config', '.ssh/id_rsa', '.ssh/known_hosts',
  '.DS_Store', 'Thumbs.db', 'web.config', 'web.config.bak', 'appsettings.json', 'appsettings.Production.json',
  'config', 'config.php', 'config.php.bak', 'config.json', 'config.yml', 'config.yaml', 'configuration.php',
  'settings.py', 'settings.json', 'application.properties', 'application.yml', 'application-prod.yml',
  'backup', 'backups', 'backup.zip', 'backup.tar.gz', 'backup.sql', 'dump.sql', 'db.sql', 'database.sql',
  'data.sql', 'export.sql', 'site.zip', 'www.zip', 'web.zip', 'source.zip', 'src.zip', 'archive.zip',
  'logs', 'log', 'error.log', 'access.log', 'debug.log', 'app.log', 'logs/app.log', 'log.txt',
  'upload', 'uploads', 'files', 'file', 'download', 'downloads', 'attachment', 'attachments', 'media',
  'static', 'assets', 'public', 'resources', 'images', 'img', 'css', 'js', 'fonts',
  'robots.txt', 'sitemap.xml', 'sitemap_index.xml', 'security.txt', '.well-known/security.txt',
  'crossdomain.xml', 'clientaccesspolicy.xml', 'humans.txt', 'ads.txt', 'manifest.json', 'service-worker.js',
  'test', 'tests', 'testing', 'dev', 'development', 'staging', 'stage', 'uat', 'qa', 'demo', 'sandbox',
  'internal', 'private', 'secret', 'tmp', 'temp', 'cache', 'old', 'new', 'v1', 'v2', 'beta', 'alpha',
  'user', 'users', 'account', 'accounts', 'profile', 'dashboard', 'home', 'index', 'main', 'portal',
  'cms', 'wp-admin', 'wp-login.php', 'wp-content', 'wp-json', 'xmlrpc.php', 'wp-config.php',
  'thinkphp', 'index.php', 'index.action', 'index.jsp', 'default.aspx', 'Default.aspx',
  'shell', 'cmd', 'exec', 'system', 'eval', 'upload.php', 'filemanager', 'elfinder', 'ckeditor',
  'phpinfo.php', 'info.php', 'test.php', 'pi.php', 'i.php', 'x.php', '1.php',
  'cgi-bin', 'cgi-bin/test.cgi', 'cgi-bin/status', 'cgi-bin/.%2e/.%2e/.%2e/.%2e/etc/passwd',
  'owa', 'autodiscover', 'ecp', 'rpc', 'mapi', 'exchange', 'powershell',
  'portal', 'webmail', 'mail', 'smtp', 'imap', 'pop3', 'ftp', 'sftp', 'ssh', 'vpn', 'remote',
  'jenkins/script', 'manager/html', 'host-manager/html', 'examples', 'docs/', 'webdav',
  'trace', 'debug.log', 'stacktrace', 'error', 'errors', 'exception', '500', '404',
]

export const PARAMS = [
  'id', 'uid', 'user_id', 'userId', 'account', 'account_id', 'username', 'user', 'email', 'name',
  'page', 'p', 'page_id', 'pageId', 'offset', 'limit', 'count', 'size', 'start', 'end', 'from', 'to',
  'q', 'query', 'search', 'keyword', 'keywords', 's', 'term', 'filter', 'sort', 'order', 'orderby',
  'url', 'uri', 'link', 'href', 'src', 'source', 'target', 'dest', 'destination', 'redirect', 'return',
  'next', 'continue', 'callback', 'returnUrl', 'return_url', 'goto', 'out', 'view', 'file', 'filename',
  'path', 'dir', 'folder', 'template', 'theme', 'lang', 'language', 'locale', 'country', 'currency',
  'token', 'access_token', 'refresh_token', 'auth', 'authorization', 'key', 'api_key', 'apikey',
  'secret', 'sig', 'signature', 'hash', 'nonce', 'state', 'code', 'session', 'sessionid', 'sid',
  'cmd', 'command', 'exec', 'run', 'shell', 'ping', 'host', 'ip', 'domain', 'dns', 'port',
  'format', 'type', 'mode', 'action', 'method', 'op', 'operation', 'do', 'func', 'function', 'call',
  'data', 'payload', 'body', 'content', 'text', 'message', 'msg', 'value', 'val', 'input', 'output',
  'json', 'xml', 'html', 'csrf', 'csrf_token', '_token', 'authenticity_token', 'remember', 'remember_me',
  'debug', 'test', 'admin', 'role', 'roles', 'group', 'groups', 'permission', 'scope', 'field', 'fields',
  'include', 'import', 'export', 'download', 'upload', 'attach', 'attachment', 'image', 'img', 'photo',
  'width', 'height', 'w', 'h', 'color', 'background', 'style', 'css', 'class', 'id[]', 'ids[]',
  'config', 'setting', 'settings', 'option', 'options', 'pref', 'preference', 'profile', 'avatar',
  'status', 'state', 'step', 'stage', 'phase', 'version', 'v', 'build', 'env', 'environment',
  'db', 'database', 'table', 'column', 'row', 'sql', 'query', 'select', 'where', 'join',
  'openid', 'openid.return_to', 'oauth_token', 'client_id', 'client_secret', 'grant_type', 'response_type',
  'webhook', 'callback_url', 'notify_url', 'return_url', 'success_url', 'cancel_url', 'failure_url',
  'latitude', 'longitude', 'lat', 'lng', 'zoom', 'radius', 'address', 'city', 'zip', 'postal',
  'report', 'format_type', 'template_id', 'layout', 'theme_name', 'module', 'component', 'plugin',
]

export const SUBDOMAINS = [
  'www', 'www2', 'www3', 'm', 'mobile', 'wap', 'app', 'apps', 'api', 'api2', 'api-v2', 'gateway',
  'admin', 'administrator', 'manage', 'manager', 'portal', 'console', 'dashboard', 'panel', 'ops',
  'dev', 'development', 'test', 'testing', 'qa', 'uat', 'stage', 'staging', 'preprod', 'prod', 'production',
  'demo', 'sandbox', 'beta', 'alpha', 'preview', 'canary', 'edge', 'old', 'new', 'legacy', 'backup',
  'git', 'gitlab', 'github', 'svn', 'jenkins', 'ci', 'cd', 'build', 'deploy', 'release', 'artifact',
  'nexus', 'registry', 'docker', 'harbor', 'repo', 'mirror', 'packages', 'npm', 'pypi', 'maven',
  'db', 'database', 'mysql', 'postgres', 'redis', 'mongo', 'mongodb', 'elastic', 'elasticsearch',
  'kibana', 'grafana', 'prometheus', 'metrics', 'monitor', 'monitoring', 'status', 'health', 'uptime',
  'log', 'logs', 'logging', 'elk', 'splunk', 'kafka', 'rabbitmq', 'mq', 'queue', 'cache', 'cdn',
  'static', 'assets', 'img', 'images', 'media', 'video', 'file', 'files', 'download', 'uploads',
  'mail', 'smtp', 'imap', 'pop', 'webmail', 'mx', 'mx1', 'mx2', 'email', 'newsletter', 'lists',
  'vpn', 'remote', 'rdp', 'ssh', 'ftp', 'sftp', 'proxy', 'bastion', 'jump', 'gate', 'fw', 'firewall',
  'dns', 'ns1', 'ns2', 'ns3', 'resolver', 'dhcp', 'ntp', 'ldap', 'ad', 'dc', 'dc1', 'dc2', 'sso', 'idp',
  'auth', 'login', 'oauth', 'cas', 'account', 'accounts', 'id', 'profile', 'user', 'users', 'member',
  'pay', 'payment', 'payments', 'billing', 'invoice', 'checkout', 'shop', 'store', 'cart', 'order',
  'crm', 'erp', 'hr', 'oa', 'cms', 'blog', 'forum', 'bbs', 'wiki', 'docs', 'help', 'support', 'ticket',
  'analytics', 'report', 'reports', 'bi', 'data', 'bigdata', 'hadoop', 'spark', 'etl', 'warehouse',
  'iot', 'device', 'devices', 'mqtt', 'ws', 'websocket', 'socket', 'realtime', 'stream', 'push',
  'search', 'solr', 'sphinx', 'es', 'map', 'maps', 'geo', 'location', 'track', 'tracking',
  'internal', 'intranet', 'extranet', 'office', 'partner', 'partners', 'supplier', 'vendor', 'b2b', 'b2c',
  'test1', 'test2', 'dev1', 'dev2', 'app1', 'app2', 'web1', 'web2', 'srv', 'server', 'host', 'node1',
]

export const API_PATHS = [
  '/api', '/api/v1', '/api/v2', '/api/v3', '/api/internal', '/api/admin', '/api/user', '/api/users',
  '/api/auth', '/api/login', '/api/token', '/api/oauth/token', '/api/config', '/api/settings',
  '/api/health', '/api/status', '/api/version', '/api/metrics', '/api/docs', '/api/swagger.json',
  '/api/openapi.json', '/api/schema', '/api/graphql', '/api/export', '/api/import', '/api/upload',
  '/api/files', '/api/download', '/api/search', '/api/query', '/api/webhook', '/api/callback',
]

export const ACTUATOR_PATHS = [
  '/actuator', '/actuator/health', '/actuator/info', '/actuator/env', '/actuator/configprops',
  '/actuator/beans', '/actuator/mappings', '/actuator/metrics', '/actuator/threaddump',
  '/actuator/heapdump', '/actuator/loggers', '/actuator/httptrace', '/actuator/scheduledtasks',
  '/actuator/auditevents', '/actuator/conditions', '/actuator/flyway', '/actuator/liquibase',
  '/actuator/caches', '/actuator/sessions', '/actuator/shutdown', '/actuator/refresh',
  '/env', '/health', '/info', '/metrics', '/trace', '/dump', '/heapdump', '/loggers', '/mappings',
]

export const BACKUP_EXTENSIONS = ['.bak', '.bak1', '.bak2', '.old', '.orig', '.save', '.sav', '.swp', '.swo', '.tmp', '.temp', '.copy', '.backup', '.1', '.2', '~']

export const SENSITIVE_FILES = [
  '.git/config', '.git/HEAD', '.git/index', '.svn/entries', '.hg/requires', '.bzr/README',
  '.env', '.env.local', '.env.production', '.env.staging', '.env.bak', '.env.old',
  '.aws/credentials', '.aws/config', '.ssh/id_rsa', '.ssh/id_dsa', '.ssh/config',
  '.dockercfg', '.npmrc', '.pypirc', '.netrc', '.htpasswd', '.htaccess', '.DS_Store',
  'web.config', 'web.config.bak', 'appsettings.json', 'appsettings.Development.json',
  'config.php', 'config.php.bak', 'config.inc.php', 'configuration.php', 'wp-config.php',
  'database.yml', 'credentials.yml', 'secrets.yml', 'settings.py', 'local_settings.py',
  'application.properties', 'application.yml', 'application-prod.properties',
  'package.json', 'package-lock.json', 'composer.lock', 'yarn.lock', 'pnpm-lock.yaml',
  'Dockerfile', 'docker-compose.yml', 'docker-compose.yaml', '.dockerignore',
  'backup.sql', 'dump.sql', 'db.sql', 'database.sql', 'backup.zip', 'site.zip', 'www.zip',
  'error.log', 'debug.log', 'access.log', 'php_error.log', 'laravel.log',
]

// ── v4.1 扩展：Java 生态 / 中间件 / 云原生 / 现代栈 ─────────────────────
export const DIRS_JAVA = [
  'actuator/gateway/routes', 'actuator/gateway/globalfilters', 'actuator/quartz', 'actuator/startup',
  'actuator/scheduledtasks', 'actuator/httptrace', 'actuator/auditevents', 'actuator/flyway',
  'jolokia', 'jolokia/list', 'jolokia/version', 'jolokia/read', 'jolokia/exec',
  'druid', 'druid/index.html', 'druid/api.html', 'druid/websession.html',
  'nacos', 'nacos/v1/console/server/state', 'nacos/v1/auth/users', 'nacos/v1/cs/configs',
  'sentinel', 'auth/login', 'seata', 'apollo', 'services/config', 'configs',
  'xxl-job-admin', 'xxl-job-admin/toLogin', 'xxl-job-admin/jobinfo',
  'eureka', 'eureka/apps', 'applications', 'instances',
  'h2-console', 'jmx-console', 'web-console', 'invoker/JMXInvokerServlet', 'status?full',
  'manager/html', 'host-manager/html', 'examples/servlets/servlet/HelloWorldExample',
  'console/login/LoginForm.jsp', 'console/j_security_check', 'wls-wsat',
  'index.action', 'login.action', 'struts', 'struts2', 'default.action',
  'dubbo', 'dubbo-admin', 'admin/dubbo', 'provider', 'consumer',
  'skywalking', 'skywalking/graphql', 'zipkin', 'zipkin/api/v2/services',
  'seata-server', 'canal', 'canal/admin', 'emqx', 'api/v5/status',
  'minio', 'minio/login', 'minio/health/live', 'minio/health/ready',
  'rabbitmq', 'api/overview', 'api/queues', 'api/nodes',
  'kong', 'status', 'admin', 'services',
  'harbor', 'api/v2.0/systeminfo', 'api/v2.0/projects',
  'gitlab', 'api/v4/version', 'api/v4/projects', 'users/sign_in',
  'sonar', 'api/system/status', 'api/authentication/validate',
  'nexus', 'service/rest/v1/status', 'service/rest/v1/repositories',
  'jenkins', 'api/json', 'script', 'scriptText', 'computer/(master)/script',
  'grafana', 'api/health', 'api/login/ping', 'login',
  'kibana', 'app/kibana', 'api/status', 'app/monitoring',
  'prometheus', 'api/v1/targets', 'api/v1/status/config', 'graph',
  'elasticsearch', '_cat/indices', '_cluster/health', '_nodes',
  'consul', 'ui', 'v1/status/leader', 'v1/kv/?recurse',
  'vault', 'v1/sys/health', 'v1/sys/seal-status', 'ui/vault/auth',
  'k8s', 'api', 'api/v1/namespaces', 'api/v1/pods', 'apis', 'version',
  'docker', 'v2', 'v2/_catalog', 'v2/_catalog?n=100',
  'swagger-resources', 'configuration/ui', 'configuration/security',
  'v2/api-docs', 'v3/api-docs', 'v3/api-docs/swagger-config', 'swagger-ui/index.html',
  'doc.html', 'knife4j', 'springfox', 'webjars/springfox-swagger-ui',
]

export const DIRS_MIDDLEWARE = [
  'owa', 'ecp', 'autodiscover', 'mapi', 'rpc', 'powershell', 'ews',
  'exchange', 'activesync', 'microsoft-server-activesync',
  'solr', 'solr/admin', 'solr/admin/info/system', 'solr/select',
  'zookeeper', 'hadoop', 'hdfs', 'yarn', 'mapreduce', 'oozie', 'hive', 'spark',
  'kafka', 'kafka-manager', 'cmak', 'topics',
  'zabbix', 'zabbix.php', 'nagios', 'cacti', 'icinga',
  'phpmyadmin', 'pma', 'adminer', 'adminer.php', 'myadmin', 'dbadmin',
  'cpanel', 'webmail', 'roundcube', 'squirrelmail', 'zimbra',
  'cgi-bin', 'cgi-bin/test.cgi', 'cgi-bin/status', 'cgi-bin/admin.cgi',
  'webdav', 'dav', 'remote.php/dav', 'owncloud', 'nextcloud',
  'server-status', 'server-info', 'nginx_status', 'balancer-manager',
  'trace', 'debug', 'debug/vars', 'debug/pprof', 'debug/pprof/goroutine',
  'metrics', 'healthz', 'readyz', 'livez', 'version', 'buildinfo',
]

export const DIRS_CLOUD = [
  'latest/meta-data/', 'latest/meta-data/iam/security-credentials/',
  'metadata/v1/', 'metadata/instance', 'computeMetadata/v1/',
  '2018-06-01/meta-data/', 'openstack/latest/meta_data.json',
  '.aws/credentials', '.aws/config', '.azure/accessTokens.json',
  's3', 'storage', 'blob', 'bucket', 'buckets', 'oss', 'cos',
  'firebase.json', 'firebase-messaging-sw.js', '.firebaserc',
  'amplify-manifest.json', 'amplifyconfiguration.json',
  'static/js/main.js', 'static/js/main.js.map', 'asset-manifest.json',
  '_next/static/', '.next/BUILD_ID', 'build-manifest.json',
  'api/auth/session', 'api/auth/providers', 'api/health',
]

/** 常见弱口令（产品默认 + 通用弱口令），只给授权靶场的口令审计用。 */
export const COMMON_PASSWORDS = [
  'admin', 'administrator', 'admin123', 'admin1234', 'admin888', 'admin@123', 'Admin@123',
  'root', 'root123', 'toor', 'password', 'password1', 'password123', 'passw0rd', 'P@ssw0rd',
  '123456', '1234567', '12345678', '123456789', '1234567890', 'qwerty', 'qwerty123',
  'abc123', 'abcd1234', '1qaz2wsx', '1q2w3e4r', 'zxcvbnm', 'iloveyou', 'letmein',
  'welcome', 'welcome1', 'changeme', 'default', 'test', 'test123', 'guest', 'guest123',
  'tomcat', 'manager', 'weblogic', 'weblogic123', 'nacos', 'nacos123', 'sentinel',
  'minioadmin', 'elastic', 'changeme', 'kibana', 'grafana', 'rabbitmq', 'guest',
  'jenkins', 'sonar', 'admin123!', 'P@ssw0rd!', 'Aa123456', 'Aa123456!',
]

/** 产品默认凭据（product → 默认账号口令对）。破坏性检查需 safeOnly=false。 */
export const DEFAULT_CREDENTIALS = [
  { product: 'Tomcat Manager', username: 'tomcat', password: 'tomcat' },
  { product: 'Tomcat Manager', username: 'admin', password: 'admin' },
  { product: 'WebLogic', username: 'weblogic', password: 'weblogic' },
  { product: 'JBoss', username: 'admin', password: 'admin' },
  { product: 'Nacos', username: 'nacos', password: 'nacos' },
  { product: 'Sentinel', username: 'sentinel', password: 'sentinel' },
  { product: 'XXL-JOB', username: 'admin', password: '123456' },
  { product: 'MinIO', username: 'minioadmin', password: 'minioadmin' },
  { product: 'RabbitMQ', username: 'guest', password: 'guest' },
  { product: 'Grafana', username: 'admin', password: 'admin' },
  { product: 'Kibana', username: 'elastic', password: 'changeme' },
  { product: 'SonarQube', username: 'admin', password: 'admin' },
  { product: 'Jenkins', username: 'admin', password: 'admin' },
  { product: 'Druid', username: 'admin', password: 'admin' },
]

export const ALL_DIRS = unique([...DIRS, ...DIRS_JAVA, ...DIRS_MIDDLEWARE, ...DIRS_CLOUD])

export const WORDLISTS = {
  dirs: ALL_DIRS,
  params: PARAMS,
  subdomains: SUBDOMAINS,
  api: API_PATHS,
  actuator: ACTUATOR_PATHS,
  backups: BACKUP_EXTENSIONS,
  sensitive: SENSITIVE_FILES,
  java: DIRS_JAVA,
  middleware: DIRS_MIDDLEWARE,
  cloud: DIRS_CLOUD,
  passwords: COMMON_PASSWORDS,
  creds: DEFAULT_CREDENTIALS,
}

/** 解析词表名（dirs/params/subdomains/api/actuator/sensitive/java/middleware/cloud/passwords），未知名字返回 []。 */
export function resolveWordlist(name) {
  const key = String(name || '').toLowerCase()
  return WORDLISTS[key] || []
}

export function dictionaryStats() {
  return Object.fromEntries(Object.entries(WORDLISTS).map(([k, v]) => [k, v.length]))
}

// ── 外部字典 ───────────────────────────────────────────────────────────
/**
 * 加载外部字典目录（*.txt / *.lst / *.dic），文件名即词表名。
 * 用途：接团队自维护的字典（如公司资产路径、产品默认口令），不用改代码。
 *
 *   loadWordlistDir('./wordlists')  → { lists: { dirs: [...], passwords: [...] }, errors, stats }
 *
 * 行格式：一行一个词，`#` 开头与空行忽略；随附 `merge: true` 时直接并入内置表。
 */
export async function loadWordlistDir(dir, { merge = true, maxLines = 50000 } = {}) {
  const lists = {}
  const errors = []
  let entries = []
  try {
    entries = await fs.readdir(dir, { withFileTypes: true })
  } catch (error) {
    return { lists, errors: [{ dir, error: error.message }], stats: dictionaryStats() }
  }
  for (const entry of entries) {
    if (!entry.isFile()) continue
    const ext = path.extname(entry.name).toLowerCase()
    if (!['.txt', '.lst', '.dic'].includes(ext)) continue
    const name = path.basename(entry.name, ext).toLowerCase()
    const full = path.join(dir, entry.name)
    try {
      const text = await fs.readFile(full, 'utf8')
      const words = text
        .split(/\r?\n/)
        .map((line) => line.trim())
        .filter((line) => line && !line.startsWith('#'))
        .slice(0, maxLines)
      lists[name] = unique([...(lists[name] || []), ...words])
    } catch (error) {
      errors.push({ file: full, error: error.message })
    }
  }
  if (merge) mergeWordlists(lists)
  return { lists, errors, stats: dictionaryStats() }
}

/** 把外部词表并入 WORDLISTS（同名合并去重）。返回合并后的规模统计。 */
export function mergeWordlists(lists = {}) {
  for (const [name, words] of Object.entries(lists)) {
    if (!Array.isArray(words)) continue
    const key = String(name || '').toLowerCase()
    WORDLISTS[key] = unique([...(WORDLISTS[key] || []), ...words.map((w) => String(w))])
  }
  return dictionaryStats()
}