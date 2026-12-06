/**
 * 轻量 SAST（Semgrep / CodeQL 查询思路的白帽子集）
 *
 * 定位：给"甲方代码仓"和"自己的插件/交付物"做一次低成本体检，不是编译器级数据流分析。
 * 规则以"危险 API + 污点来源"的同行/近邻共现为主，输出带 CWE/OWASP 与修复建议。
 *
 * 支持：JavaScript/TypeScript、Python、PHP、Java、Go。
 */
import fs from 'node:fs/promises'
import path from 'node:path'
import { finding } from './probe.js'
import { nowIso, truncate } from './util.js'

const LANG_BY_EXT = {
  '.js': 'javascript',
  '.mjs': 'javascript',
  '.cjs': 'javascript',
  '.jsx': 'javascript',
  '.ts': 'typescript',
  '.tsx': 'typescript',
  '.py': 'python',
  '.php': 'php',
  '.java': 'java',
  '.go': 'go',
  '.rb': 'ruby',
}

export function detectLanguage(file) {
  return LANG_BY_EXT[path.extname(String(file)).toLowerCase()] || ''
}

const rule = (id, languages, pattern, title, severity, { cwe = '', owasp = '', remediation = '', confidence = 'likely', exclude = null, tags = [] } = {}) => ({
  id,
  languages,
  pattern,
  title,
  severity,
  cwe,
  owasp,
  remediation,
  confidence,
  exclude,
  tags,
})

/**
 * 规则集：pattern 在单行内匹配；exclude 命中则该行不报（降低测试/示例噪音）。
 */
export const SAST_RULES = [
  // ── JavaScript / TypeScript ─────────────────────────────────────────
  rule('js-eval', ['javascript', 'typescript'], /\beval\s*\(/, '使用 eval() 执行动态代码', 'high', { cwe: 'CWE-95', owasp: 'A03:2021', remediation: '改用 JSON.parse、显式分支或沙箱；禁止对用户输入求值。', tags: ['injection'] }),
  rule('js-new-function', ['javascript', 'typescript'], /new\s+Function\s*\(/, 'new Function 动态执行', 'medium', { cwe: 'CWE-95', owasp: 'A03:2021', remediation: '避免动态构造函数。', tags: ['injection'] }),
  rule('js-innerhtml', ['javascript', 'typescript'], /\.(innerHTML|outerHTML)\s*=\s*(?!['"`])/, 'innerHTML 拼接未净化内容（XSS）', 'high', { cwe: 'CWE-79', owasp: 'A03:2021', remediation: '改用 textContent 或经 DOMPurify 净化。', tags: ['xss'] }),
  rule('js-document-write', ['javascript', 'typescript'], /document\.write(ln)?\s*\(/, 'document.write 输出动态内容（XSS）', 'medium', { cwe: 'CWE-79', owasp: 'A03:2021', remediation: '改用 DOM API。', tags: ['xss'] }),
  rule('js-dangerously-html', ['javascript', 'typescript'], /dangerouslySetInnerHTML/, 'React 直接注入 HTML（XSS）', 'medium', { cwe: 'CWE-79', owasp: 'A03:2021', remediation: '净化后再注入，或改用结构化渲染。', tags: ['xss'] }),
  rule('js-exec-concat', ['javascript', 'typescript'], /(?:child_process[\s\S]{0,40})?\b(?:exec|execSync)\s*\(\s*[`'"][^`'"]*[`'"]\s*\+/, '命令执行拼接动态内容', 'critical', { cwe: 'CWE-78', owasp: 'A03:2021', remediation: '改用 execFile/spawn 并传参数数组，禁止 shell 拼接。', tags: ['rce'] }),
  rule('js-shell-true', ['javascript', 'typescript'], /shell\s*:\s*true/, 'spawn 启用 shell', 'high', { cwe: 'CWE-78', owasp: 'A03:2021', remediation: '去掉 shell:true，使用参数数组。', tags: ['rce'] }),
  rule('js-jwt-none', ['javascript', 'typescript'], /algorithms\s*:\s*\[[^\]]*['"]none['"]/, 'JWT 允许 alg=none', 'critical', { cwe: 'CWE-347', owasp: 'A02:2021', remediation: '固定算法白名单，禁止 none。', confidence: 'confirmed', tags: ['auth'] }),
  rule('js-jwt-decode', ['javascript', 'typescript'], /\bjwt\.decode\s*\(/, 'JWT 只解码未验签', 'medium', { cwe: 'CWE-347', owasp: 'A02:2021', remediation: '用 jwt.verify 并校验算法与 issuer/audience。', tags: ['auth'] }),
  rule('js-weak-hash', ['javascript', 'typescript'], /createHash\s*\(\s*['"](?:md5|sha1)['"]/i, '使用 MD5/SHA1 做安全摘要', 'medium', { cwe: 'CWE-327', owasp: 'A02:2021', remediation: '口令用 bcrypt/argon2；完整性用 SHA-256+。', tags: ['crypto'] }),
  rule('js-math-random', ['javascript', 'typescript'], /(?:token|secret|salt|nonce|otp|code)[\w$]*\s*=\s*[\w$.]*Math\.random\s*\(/i, '用 Math.random 生成安全敏感值', 'high', { cwe: 'CWE-338', owasp: 'A02:2021', remediation: '改用 crypto.randomBytes / randomUUID。', tags: ['crypto'] }),
  rule('js-tls-off', ['javascript', 'typescript'], /NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]?0/, '全局关闭 TLS 校验', 'high', { cwe: 'CWE-295', owasp: 'A02:2021', remediation: '移除该环境变量；为自签场景配置 CA。', confidence: 'confirmed', tags: ['tls'] }),
  rule('js-cors-wildcard', ['javascript', 'typescript'], /cors\s*\(\s*\{[^}]*origin\s*:\s*(?:true|['"]\*['"])[^}]*\}/, 'CORS 允许任意来源', 'medium', { cwe: 'CWE-942', owasp: 'A05:2021', remediation: '使用来源白名单。', tags: ['cors'] }),
  rule('js-sql-concat', ['javascript', 'typescript'], /(?:query|execute)\s*\(\s*[`'"][^`'"]*(?:SELECT|INSERT|UPDATE|DELETE)[^`'"]*[`'"]\s*\+/i, 'SQL 语句字符串拼接', 'high', { cwe: 'CWE-89', owasp: 'A03:2021', remediation: '使用参数化查询/ORM 绑定变量。', tags: ['sqli'] }),
  rule('js-ssrf-fetch', ['javascript', 'typescript'], /(?:fetch|axios\.(?:get|post|request)|got|http\.request)\s*\(\s*(?:req\.|request\.|ctx\.request)(?:query|body|params|headers|get\()/, '请求 URL 直接来自请求对象（SSRF）', 'high', { cwe: 'CWE-918', owasp: 'A10:2021', remediation: '对目标做协议/主机白名单与内网地址黑名单。', tags: ['ssrf'] }),
  rule('js-vm-run', ['javascript', 'typescript'], /vm\.(?:runInNewContext|runInContext|runInThisContext|compileFunction)\s*\(/, 'vm 模块执行不可信代码', 'high', { cwe: 'CWE-95', owasp: 'A03:2021', remediation: 'vm 不是安全边界；改用隔离进程/容器。', tags: ['rce'] }),
  rule('js-proto-merge', ['javascript', 'typescript'], /(?:Object\.assign|\.merge|deepMerge|extend)\s*\(\s*[\w$.]+,\s*(?:req\.|request\.|ctx\.request|JSON\.parse)/, '对象合并未过滤 __proto__（原型污染）', 'high', { cwe: 'CWE-1321', owasp: 'A03:2021', remediation: '使用 null 原型对象并过滤 __proto__/constructor/prototype。', tags: ['prototype-pollution'] }),
  rule('js-express-static-parent', ['javascript', 'typescript'], /express\.static\s*\(\s*['"]\.\.?\//, '静态目录指向上级路径', 'medium', { cwe: 'CWE-22', owasp: 'A01:2021', remediation: '静态根目录固定为构建产物目录。', tags: ['path'] }),
  rule('js-open-redirect', ['javascript', 'typescript'], /res\.redirect\s*\(\s*(?:req\.|request\.)/, '重定向目标来自请求参数', 'medium', { cwe: 'CWE-601', owasp: 'A01:2021', remediation: '只允许相对路径或白名单域名。', tags: ['redirect'] }),

  // ── Python ──────────────────────────────────────────────────────────
  rule('py-eval', ['python'], /\b(?:eval|exec)\s*\(/, 'eval/exec 执行动态代码', 'high', { cwe: 'CWE-95', owasp: 'A03:2021', remediation: '改用 ast.literal_eval 或显式分发。', tags: ['injection'] }),
  rule('py-pickle', ['python'], /pickle\.(?:loads?|Unpickler)\s*\(/, 'pickle 反序列化不可信数据', 'critical', { cwe: 'CWE-502', owasp: 'A08:2021', remediation: '改用 JSON/MessagePack，并对来源签名校验。', tags: ['deserialization'] }),
  rule('py-yaml-load', ['python'], /yaml\.load\s*\((?![^)]*Loader\s*=\s*yaml\.SafeLoader)/, 'yaml.load 未指定 SafeLoader', 'high', { cwe: 'CWE-502', owasp: 'A08:2021', remediation: '使用 yaml.safe_load。', tags: ['deserialization'] }),
  rule('py-shell-true', ['python'], /subprocess\.(?:run|call|Popen|check_output)\s*\([\s\S]{0,120}?shell\s*=\s*True/, 'subprocess 启用 shell', 'high', { cwe: 'CWE-78', owasp: 'A03:2021', remediation: '传参数列表并去掉 shell=True。', tags: ['rce'] }),
  rule('py-os-system', ['python'], /\bos\.(?:system|popen)\s*\(/, 'os.system 执行命令', 'medium', { cwe: 'CWE-78', owasp: 'A03:2021', remediation: '改用 subprocess 参数列表。', tags: ['rce'] }),
  rule('py-flask-debug', ['python'], /\.run\s*\([^)]*debug\s*=\s*True/, 'Flask 开启 debug', 'high', { cwe: 'CWE-489', owasp: 'A05:2021', remediation: '生产关闭 debug 与重载器。', confidence: 'confirmed', tags: ['debug'] }),
  rule('py-django-debug', ['python'], /^\s*DEBUG\s*=\s*True\b/m, 'Django DEBUG=True', 'high', { cwe: 'CWE-489', owasp: 'A05:2021', remediation: '生产环境 DEBUG=False，并配置 ALLOWED_HOSTS。', confidence: 'confirmed', tags: ['debug'] }),
  rule('py-render-template-string', ['python'], /render_template_string\s*\(/, 'render_template_string 可能 SSTI', 'high', { cwe: 'CWE-1336', owasp: 'A03:2021', remediation: '改用固定模板文件，禁止拼接用户输入。', tags: ['ssti'] }),
  rule('py-sql-concat', ['python'], /(?:execute|cursor\.execute)\s*\(\s*(?:f["']|["'][^"']*(?:SELECT|INSERT|UPDATE|DELETE)[^"']*["']\s*\+|["'][^"']*%s[^"']*["']\s*%)/i, 'SQL 拼接/格式化', 'high', { cwe: 'CWE-89', owasp: 'A03:2021', remediation: '使用参数化查询。', tags: ['sqli'] }),
  rule('py-requests-user-url', ['python'], /requests\.(?:get|post|put|request)\s*\(\s*(?:request\.|flask\.request)/, '请求 URL 来自请求对象（SSRF）', 'high', { cwe: 'CWE-918', owasp: 'A10:2021', remediation: '做目标白名单与内网地址过滤。', tags: ['ssrf'] }),
  rule('py-weak-hash', ['python'], /hashlib\.(?:md5|sha1)\s*\(/, '使用 MD5/SHA1', 'medium', { cwe: 'CWE-327', owasp: 'A02:2021', remediation: '口令用 bcrypt/argon2；摘要用 SHA-256+。', tags: ['crypto'] }),
  rule('py-random-token', ['python'], /(?:token|secret|otp|code|nonce)[\w]*\s*=\s*['"]?[\w.]*random\.(?:random|randint|choice)\s*\(/i, 'random 生成安全敏感值', 'high', { cwe: 'CWE-338', owasp: 'A02:2021', remediation: '改用 secrets 模块。', tags: ['crypto'] }),
  rule('py-mktemp', ['python'], /tempfile\.mktemp\s*\(/, 'tempfile.mktemp 存在竞态', 'medium', { cwe: 'CWE-377', owasp: 'A01:2021', remediation: '改用 NamedTemporaryFile/mkstemp。', tags: ['race'] }),

  // ── PHP ─────────────────────────────────────────────────────────────
  rule('php-eval', ['php'], /\beval\s*\(/, 'eval 执行动态代码', 'high', { cwe: 'CWE-95', owasp: 'A03:2021', remediation: '移除 eval，改用显式逻辑。', tags: ['injection'] }),
  rule('php-system-input', ['php'], /\b(?:system|exec|shell_exec|passthru|popen|proc_open)\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)/, '命令执行直接使用外部输入', 'critical', { cwe: 'CWE-78', owasp: 'A03:2021', remediation: '使用白名单与 escapeshellarg。', confidence: 'confirmed', tags: ['rce'] }),
  rule('php-include-input', ['php'], /\b(?:include|require)(?:_once)?\s*\(?\s*\$_(?:GET|POST|REQUEST|COOKIE)/, '文件包含使用外部输入（LFI/RFI）', 'critical', { cwe: 'CWE-98', owasp: 'A03:2021', remediation: '改为固定映射表，禁止路径拼接。', confidence: 'confirmed', tags: ['lfi'] }),
  rule('php-unserialize', ['php'], /\bunserialize\s*\(\s*\$/, 'unserialize 处理外部输入', 'critical', { cwe: 'CWE-502', owasp: 'A08:2021', remediation: '改用 JSON；必要时用 allowed_classes 限制。', tags: ['deserialization'] }),
  rule('php-extract', ['php'], /\bextract\s*\(\s*\$_/, 'extract 覆盖变量', 'high', { cwe: 'CWE-621', owasp: 'A04:2021', remediation: '显式取值，禁用 extract。', tags: ['variable-overwrite'] }),
  rule('php-md5', ['php'], /\bmd5\s*\(/, 'MD5 用于安全场景', 'medium', { cwe: 'CWE-327', owasp: 'A02:2021', remediation: '口令用 password_hash。', tags: ['crypto'] }),
  rule('php-sql-concat', ['php'], /(?:mysql_query|mysqli_query|->query)\s*\([^)]*\.\s*\$/, 'SQL 字符串拼接', 'high', { cwe: 'CWE-89', owasp: 'A03:2021', remediation: '使用 PDO 预处理。', tags: ['sqli'] }),

  // ── Java ────────────────────────────────────────────────────────────
  rule('java-runtime-exec', ['java'], /Runtime\.getRuntime\(\)\.exec\s*\(/, 'Runtime.exec 执行命令', 'high', { cwe: 'CWE-78', owasp: 'A03:2021', remediation: '使用白名单 + ProcessBuilder 参数列表。', tags: ['rce'] }),
  rule('java-object-input', ['java'], /new\s+ObjectInputStream\s*\(/, 'ObjectInputStream 反序列化', 'high', { cwe: 'CWE-502', owasp: 'A08:2021', remediation: '使用白名单 ObjectInputFilter，或改用 JSON。', tags: ['deserialization'] }),
  rule('java-statement-concat', ['java'], /(?:createStatement|prepareStatement)\s*\([^)]*\)[\s\S]{0,80}?execute(?:Query|Update)?\s*\([^)]*\+/, 'SQL 语句拼接', 'high', { cwe: 'CWE-89', owasp: 'A03:2021', remediation: '使用 PreparedStatement 绑定参数。', tags: ['sqli'] }),
  rule('java-xmldecoder', ['java'], /new\s+XMLDecoder\s*\(/, 'XMLDecoder 反序列化', 'high', { cwe: 'CWE-502', owasp: 'A08:2021', remediation: '移除 XMLDecoder。', tags: ['deserialization'] }),
  rule('java-weak-hash', ['java'], /MessageDigest\.getInstance\s*\(\s*["'](?:MD5|SHA-?1)["']/i, '消息摘要使用 MD5/SHA1', 'medium', { cwe: 'CWE-327', owasp: 'A02:2021', remediation: '改用 SHA-256+；口令用 bcrypt/argon2。', tags: ['crypto'] }),
  rule('java-cors-wildcard', ['java'], /@CrossOrigin\s*\([^)]*(?:origins\s*=\s*["']\*["']|\(\s*\))/, '@CrossOrigin 允许任意来源', 'medium', { cwe: 'CWE-942', owasp: 'A05:2021', remediation: '配置显式来源白名单。', tags: ['cors'] }),
  rule('java-random', ['java'], /new\s+Random\s*\(/, 'java.util.Random 生成安全值', 'medium', { cwe: 'CWE-338', owasp: 'A02:2021', remediation: '改用 SecureRandom。', tags: ['crypto'] }),

  // ── Go ──────────────────────────────────────────────────────────────
  rule('go-exec-command', ['go'], /exec\.Command\s*\(/, 'exec.Command 执行外部命令', 'medium', { cwe: 'CWE-78', owasp: 'A03:2021', remediation: '参数化调用并校验输入。', tags: ['rce'] }),
  rule('go-tls-insecure', ['go'], /InsecureSkipVerify\s*:\s*true/, 'TLS 校验被关闭', 'high', { cwe: 'CWE-295', owasp: 'A02:2021', remediation: '配置正确 RootCAs。', confidence: 'confirmed', tags: ['tls'] }),
  rule('go-sql-concat', ['go'], /(?:db\.(?:Query|Exec|QueryRow)|tx\.(?:Query|Exec))\s*\([^)]*\+\s*\w+/, 'SQL 语句拼接', 'high', { cwe: 'CWE-89', owasp: 'A03:2021', remediation: '使用占位符与参数绑定。', tags: ['sqli'] }),
  rule('go-ssrf', ['go'], /http\.(?:Get|Post|NewRequest)\s*\([^)]*(?:r\.URL|r\.FormValue|r\.Header\.Get)/, '请求 URL 来自请求对象（SSRF）', 'high', { cwe: 'CWE-918', owasp: 'A10:2021', remediation: '做目标白名单与内网地址过滤。', tags: ['ssrf'] }),
  rule('go-weak-hash', ['go'], /(?:md5|sha1)\.New\s*\(/, '使用 MD5/SHA1', 'medium', { cwe: 'CWE-327', owasp: 'A02:2021', remediation: '改用 sha256。', tags: ['crypto'] }),

  // ── v4.1：迭代/框架层补充规则 ───────────────────────────────────────
  rule('js-express-no-csrf', ['javascript', 'typescript'], /app\.(?:post|put|patch|delete)\s*\(\s*['"][^'"]+['"](?![^)]*csrf)/, '写操作路由未见 CSRF 校验', 'low', { cwe: 'CWE-352', owasp: 'A01:2021', remediation: '对 Cookie 会话的写接口启用 CSRF token 或 SameSite=Strict。', tags: ['csrf'] }),
  rule('js-prototype-assign', ['javascript', 'typescript'], /Object\.assign\s*\(\s*(?:target|obj|out)?\s*,?\s*(?:req\.body|request\.body|ctx\.request\.body|JSON\.parse\s*\(\s*req)/, '把请求体直接合入对象（原型污染风险）', 'high', { cwe: 'CWE-1321', owasp: 'A03:2021', remediation: '白名单字段并过滤 __proto__/constructor。', tags: ['prototype-pollution'] }),
  rule('js-axios-url-from-req', ['javascript', 'typescript'], /axios\.(?:get|post|request)\s*\(\s*(?:req\.|request\.|ctx\.request)/, '外发请求 URL 直接取自请求对象', 'high', { cwe: 'CWE-918', owasp: 'A10:2021', remediation: '协议/主机白名单 + 内网地址拒绝。', tags: ['ssrf'] }),
  rule('js-eval-template', ['javascript', 'typescript'], /(?:eval|Function)\s*\(\s*`[^`]*\$\{/, '模板字符串进入 eval/Function', 'critical', { cwe: 'CWE-95', owasp: 'A03:2021', remediation: '禁止把模板拼接结果当代码执行。', tags: ['rce'] }),
  rule('js-path-join-user', ['javascript', 'typescript'], /(?:path\.(?:join|resolve)|fs\.(?:readFile|readFileSync|createReadStream))\s*\([^)]*(?:req\.|request\.|ctx\.request)/, '文件路径由请求参数拼接（路径穿越）', 'high', { cwe: 'CWE-22', owasp: 'A01:2021', remediation: '规范化后校验前缀目录，拒绝 .. 与绝对路径。', tags: ['path'] }),

  rule('py-subprocess-shell-str', ['python'], /subprocess\.(?:run|call|Popen|check_output)\s*\(\s*(?:f["']|["'][^"']*["']\s*%|["'][^"']*["']\s*\.format)/, 'subprocess 用格式化字符串拼命令', 'critical', { cwe: 'CWE-78', owasp: 'A03:2021', remediation: '改用参数列表并去掉 shell。', tags: ['rce'] }),
  rule('py-django-raw', ['python'], /\.raw\s*\(\s*(?:f["']|["'][^"']*["']\s*%|["'][^"']*["']\s*\.format)/, 'Django raw() 拼接 SQL', 'high', { cwe: 'CWE-89', owasp: 'A03:2021', remediation: 'raw() 只用参数绑定，不要字符串格式化。', tags: ['sqli'] }),
  rule('py-requests-verify-false', ['python'], /verify\s*=\s*False/, 'requests 关闭证书校验', 'high', { cwe: 'CWE-295', owasp: 'A02:2021', remediation: '配置可信 CA，移除 verify=False。', confidence: 'confirmed', tags: ['tls'] }),
  rule('py-jinja-template-str', ['python'], /Template\s*\(\s*(?:f["']|request\.|user_)/, 'Jinja Template 由字符串拼接（SSTI）', 'high', { cwe: 'CWE-1336', owasp: 'A03:2021', remediation: '固定模板 + 沙箱环境，禁止拼接用户输入。', tags: ['ssti'] }),

  rule('php-extract-request', ['php'], /\bextract\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)/, 'extract($_REQUEST) 覆盖变量', 'critical', { cwe: 'CWE-621', owasp: 'A04:2021', remediation: '显式取值；禁用 extract。', confidence: 'confirmed', tags: ['variable-overwrite'] }),
  rule('php-header-injection', ['php'], /\bheader\s*\(\s*["'][^"']*\$_(?:GET|POST|REQUEST)/, 'header() 拼接外部输入（CRLF）', 'high', { cwe: 'CWE-113', owasp: 'A03:2021', remediation: '过滤 \\r\\n 并固定头部值。', tags: ['crlf'] }),
  rule('php-curl-url', ['php'], /curl_init\s*\(\s*\$_(?:GET|POST|REQUEST)/, 'curl 目标来自外部输入（SSRF）', 'high', { cwe: 'CWE-918', owasp: 'A10:2021', remediation: '目标白名单 + 内网地址拒绝。', tags: ['ssrf'] }),

  rule('java-ognl', ['java'], /Ognl\.(?:getValue|setValue)\s*\(|TextParseUtil\.translateVariables/, 'OGNL 表达式求值（S2/WebWork 类）', 'critical', { cwe: 'CWE-917', owasp: 'A03:2021', remediation: '禁用动态 OGNL；升级 Struts/WebWork 并加白名单。', tags: ['rce', 'ognl'] }),
  rule('java-ssrf-url', ['java'], /new\s+URL\s*\(\s*(?:request\.getParameter|req\.getParameter)/, 'URL 由请求参数构造（SSRF）', 'high', { cwe: 'CWE-918', owasp: 'A10:2021', remediation: '目标白名单 + 内网地址拒绝。', tags: ['ssrf'] }),
  rule('java-fastjson-autotype', ['java'], /Feature\.SupportAutoType|autoTypeSupport\s*=\s*true|ParserConfig\.getGlobalInstance\(\)\.setAutoTypeSupport\(true\)/, 'Fastjson 开启 autoType', 'critical', { cwe: 'CWE-502', owasp: 'A08:2021', remediation: '升级 fastjson ≥ 1.2.83 并开启 safeMode。', confidence: 'confirmed', tags: ['deserialization'] }),
  rule('java-shiro-default-key', ['java'], /kPH\+bIxk5D2deZiIxcaaaA==|setCipherKey\s*\(\s*Base64\.decode\(/, 'Shiro 使用公开默认密钥或硬编码 cipherKey', 'critical', { cwe: 'CWE-798', owasp: 'A02:2021', remediation: '生成随机密钥并放到密钥管理，不要写死/用公开样例。', confidence: 'confirmed', tags: ['deserialization'] }),
  rule('java-xstream', ['java'], /new\s+XStream\s*\(\)|xstream\.fromXML\s*\(/, 'XStream 反序列化', 'high', { cwe: 'CWE-502', owasp: 'A08:2021', remediation: 'XStream ≥ 1.4.18 + allowTypes 白名单，或改用 JSON。', tags: ['deserialization'] }),
  rule('java-snakeyaml', ['java'], /new\s+Yaml\s*\(\s*\)\s*\.\s*load\s*\(/, 'SnakeYAML 默认构造器反序列化', 'high', { cwe: 'CWE-502', owasp: 'A08:2021', remediation: '使用 SafeConstructor/LoaderOptions 限制类型。', tags: ['deserialization'] }),
]

export function rulesFor(language) {
  return SAST_RULES.filter((r) => r.languages.includes(language))
}

function lineNumbers(text) {
  const starts = [0]
  for (let i = 0; i < text.length; i += 1) if (text[i] === '\n') starts.push(i + 1)
  return starts
}

function lineAt(starts, index) {
  let lo = 0
  let hi = starts.length - 1
  while (lo <= hi) {
    const mid = (lo + hi) >> 1
    if (starts[mid] <= index) lo = mid + 1
    else hi = mid - 1
  }
  return hi + 1
}

/** 扫描单文件文本；返回命中（含行号与上下文）。 */
export function scanText(text, { file = '', language = '' } = {}) {
  const body = String(text || '')
  const lang = language || detectLanguage(file)
  if (!lang) return []
  const starts = lineNumbers(body)
  const lines = body.split(/\r?\n/)
  const out = []
  const seen = new Set()
  for (const r of rulesFor(lang)) {
    const re = new RegExp(r.pattern.source, r.pattern.flags.includes('g') ? r.pattern.flags : `${r.pattern.flags}g`)
    let m
    let guard = 0
    while ((m = re.exec(body)) && guard < 200) {
      guard += 1
      if (r.exclude && r.exclude.test(m[0])) continue
      const line = lineAt(starts, m.index)
      const key = `${r.id}:${line}`
      if (seen.has(key)) continue
      seen.add(key)
      const excerpt = lines[line - 1] || ''
      // 扫描本工具自己的规则文件时，规则定义行会自我命中；这类行不是业务代码
      if (/\brule\(\s*['"]|SAST_RULES\s*=|pattern:\s*\//.test(excerpt)) continue
      out.push({
        rule: r.id,
        title: r.title,
        severity: r.severity,
        confidence: r.confidence,
        cwe: r.cwe,
        owasp: r.owasp,
        remediation: r.remediation,
        tags: r.tags,
        file,
        line,
        excerpt: truncate(excerpt.trim(), 240),
      })
      if (m.index === re.lastIndex) re.lastIndex += 1
    }
  }
  return out.sort((a, b) => a.line - b.line)
}

// ── v4.1：同文件污点追踪（taint-lite） ─────────────────────────────────
/**
 * 只做"同文件、单跳传播"的污点追踪：
 *   变量 = 请求来源           → 标记为 tainted
 *   变量 = 已污点变量（可达 3 跳）→ 继续传播
 *   污点变量进入危险 sink     → 产出一条 taint-flow
 *
 * 不做跨文件/跨函数/字段敏感分析 —— 这是刻意的边界：宁可漏报，也不要制造
 * "所有 HTTP 参数都高危"的噪音。结果置信度统一给 likely，并要求人工确认。
 */
const TAINT_SOURCES = {
  javascript: [/\breq(?:uest)?\.(?:query|body|params|headers|cookies)\b/, /\bctx\.request\.(?:body|query|params)\b/, /\blocation\.(?:search|hash)\b/, /\bsearchParams\b/],
  typescript: [/\breq(?:uest)?\.(?:query|body|params|headers|cookies)\b/, /\bctx\.request\.(?:body|query|params)\b/, /\bsearchParams\b/],
  python: [/\brequest\.(?:args|form|json|values|GET|POST|data)\b/],
  php: [/\$_(?:GET|POST|REQUEST|COOKIE|SERVER|FILES)\b/],
  java: [/request\.getParameter\s*\(/, /request\.getHeader\s*\(/, /request\.getQueryString\s*\(/],
  go: [/\br\.(?:URL|FormValue|Header\.Get|Form)\b/],
}

const TAINT_SINKS = {
  javascript: [
    { re: /\beval\s*\(/, cwe: 'CWE-95', title: '污点进入 eval', severity: 'critical', tags: ['rce'] },
    { re: /\b(?:exec|execSync|spawnSync)\s*\(/, cwe: 'CWE-78', title: '污点进入命令执行', severity: 'critical', tags: ['rce'] },
    { re: /\.(?:query|execute)\s*\(/, cwe: 'CWE-89', title: '污点进入 SQL', severity: 'high', tags: ['sqli'] },
    { re: /\.(?:innerHTML|outerHTML)\s*=/, cwe: 'CWE-79', title: '污点进入 innerHTML', severity: 'high', tags: ['xss'] },
    { re: /\b(?:fetch|axios\.(?:get|post|request)|got)\s*\(/, cwe: 'CWE-918', title: '污点进入外发请求', severity: 'high', tags: ['ssrf'] },
    { re: /\bfs\.(?:readFile|readFileSync|createReadStream|writeFile\w*)\s*\(/, cwe: 'CWE-22', title: '污点进入文件路径', severity: 'high', tags: ['path'] },
  ],
  typescript: [
    { re: /\beval\s*\(/, cwe: 'CWE-95', title: '污点进入 eval', severity: 'critical', tags: ['rce'] },
    { re: /\.(?:query|execute)\s*\(/, cwe: 'CWE-89', title: '污点进入 SQL', severity: 'high', tags: ['sqli'] },
    { re: /\.(?:innerHTML|outerHTML)\s*=/, cwe: 'CWE-79', title: '污点进入 innerHTML', severity: 'high', tags: ['xss'] },
    { re: /\bfetch\s*\(/, cwe: 'CWE-918', title: '污点进入外发请求', severity: 'high', tags: ['ssrf'] },
  ],
  python: [
    { re: /\beval\s*\(|\bexec\s*\(/, cwe: 'CWE-95', title: '污点进入 eval/exec', severity: 'critical', tags: ['rce'] },
    { re: /subprocess\.(?:run|call|Popen|check_output)\s*\(/, cwe: 'CWE-78', title: '污点进入 subprocess', severity: 'critical', tags: ['rce'] },
    { re: /\.(?:execute|executemany)\s*\(/, cwe: 'CWE-89', title: '污点进入 SQL', severity: 'high', tags: ['sqli'] },
    { re: /requests\.(?:get|post|put|request)\s*\(/, cwe: 'CWE-918', title: '污点进入外发请求', severity: 'high', tags: ['ssrf'] },
    { re: /open\s*\(/, cwe: 'CWE-22', title: '污点进入文件打开', severity: 'high', tags: ['path'] },
  ],
  php: [
    { re: /\b(?:system|exec|shell_exec|passthru|popen|proc_open)\s*\(/, cwe: 'CWE-78', title: '污点进入命令执行', severity: 'critical', tags: ['rce'] },
    { re: /\b(?:include|require)(?:_once)?\s*\(?/, cwe: 'CWE-98', title: '污点进入文件包含', severity: 'critical', tags: ['lfi'] },
    { re: /\b(?:mysql_query|mysqli_query|->query)\s*\(/, cwe: 'CWE-89', title: '污点进入 SQL', severity: 'high', tags: ['sqli'] },
    { re: /\becho\s+/, cwe: 'CWE-79', title: '污点直接输出（XSS）', severity: 'medium', tags: ['xss'] },
  ],
  java: [
    { re: /Runtime\.getRuntime\(\)\.exec|ProcessBuilder/, cwe: 'CWE-78', title: '污点进入命令执行', severity: 'critical', tags: ['rce'] },
    { re: /\.execute(?:Query|Update)?\s*\(/, cwe: 'CWE-89', title: '污点进入 SQL', severity: 'high', tags: ['sqli'] },
    { re: /new\s+URL\s*\(|HttpClient/, cwe: 'CWE-918', title: '污点进入外发请求', severity: 'high', tags: ['ssrf'] },
    { re: /new\s+File\s*\(|Paths\.get\s*\(/, cwe: 'CWE-22', title: '污点进入文件路径', severity: 'high', tags: ['path'] },
  ],
  go: [
    { re: /exec\.Command\s*\(/, cwe: 'CWE-78', title: '污点进入命令执行', severity: 'critical', tags: ['rce'] },
    { re: /\.(?:Query|Exec|QueryRow)\s*\(/, cwe: 'CWE-89', title: '污点进入 SQL', severity: 'high', tags: ['sqli'] },
    { re: /http\.(?:Get|Post|NewRequest)\s*\(/, cwe: 'CWE-918', title: '污点进入外发请求', severity: 'high', tags: ['ssrf'] },
    { re: /os\.(?:Open|ReadFile|WriteFile)\s*\(/, cwe: 'CWE-22', title: '污点进入文件操作', severity: 'high', tags: ['path'] },
  ],
}

const ASSIGN_RE = /\b([A-Za-z_$][\w$]*)\s*(?::[^=\n]{1,40})?=\s*([^;\n]{1,300})/

export function taintScan(text, { file = '', language = '', maxHops = 3, maxHits = 50 } = {}) {
  const body = String(text || '')
  const lang = language || detectLanguage(file)
  const sources = TAINT_SOURCES[lang]
  const sinks = TAINT_SINKS[lang]
  if (!sources || !sinks) return []
  const lines = body.split(/\r?\n/)
  const tainted = new Map() // varName -> {line, hop}
  const out = []
  const seen = new Set()

  for (let pass = 0; pass < maxHops; pass += 1) {
    let changed = false
    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i]
      const m = line.match(ASSIGN_RE)
      if (!m) continue
      const [, name, rhs] = m
      if (tainted.has(name)) continue
      const direct = sources.some((re) => re.test(rhs))
      const from = [...tainted.entries()].filter(([v]) => new RegExp(`\\b${v}\\b`).test(rhs)).map(([v]) => v)
      if (direct || from.length) {
        const origin = direct ? [name] : [...new Set(from.flatMap((v) => tainted.get(v)?.origin || []))]
        tainted.set(name, { line: i + 1, hop: pass + 1, direct, origin })
        changed = true
      }
    }
    if (!changed) break
  }

  if (!tainted.size) return []
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i]
    for (const sink of sinks) {
      if (!sink.re.test(line)) continue
      const hits = [...tainted.entries()]
        .filter(([name]) => new RegExp(`\\b${name}\\b`).test(line))
        .sort((a, b) => (b[1].direct ? 1 : 0) - (a[1].direct ? 1 : 0) || a[1].hop - b[1].hop)
      if (!hits.length) continue
      const key = `${sink.cwe}:${i + 1}`
      if (seen.has(key)) continue
      seen.add(key)
      const [name, meta] = hits[0]
      out.push({
        rule: 'taint-flow',
        title: `${sink.title}（${name} 来自请求输入）`,
        severity: sink.severity,
        confidence: meta.direct ? 'likely' : 'tentative',
        cwe: sink.cwe,
        owasp: 'A03:2021',
        remediation: '在 sink 处使用参数化/编码/白名单，并把校验放在服务端而非前端。',
        tags: ['taint', ...sink.tags],
        file,
        line: i + 1,
        excerpt: truncate(line.trim(), 240),
        flow: { source: { var: name, ...meta }, sink: { line: i + 1, cwe: sink.cwe } },
      })
      if (out.length >= maxHits) return out
    }
  }
  return out.sort((a, b) => a.line - b.line)
}

/** 规则匹配 + 污点分析一起跑（scanTree 的默认入口）。 */
export function scanTextDeep(text, { file = '', language = '' } = {}) {
  const lang = language || detectLanguage(file)
  return [...scanText(text, { file, language: lang }), ...taintScan(text, { file, language: lang })]
}

export function toFindings(hits = [], { root = '' } = {}) {
  return hits.map((h) =>
    finding({
      check: 'sast',
      title: `${h.title}（${h.file}:${h.line}）`,
      severity: h.severity,
      confidence: h.confidence || 'likely',
      target: root ? path.join(root, h.file) : h.file,
      parameter: h.rule,
      payload: h.excerpt,
      evidence: { rule: h.rule, file: h.file, line: h.line, excerpt: h.excerpt, cwe: h.cwe, owasp: h.owasp, ...(h.flow ? { flow: h.flow } : {}) },
      remediation: h.remediation,
      refs: h.cwe ? [`https://cwe.mitre.org/data/definitions/${String(h.cwe).replace(/[^\d]/g, '')}.html`] : [],
      tags: ['sast', ...(h.tags || [])],
    }),
  )
}

const SKIP_DIRS = new Set(['node_modules', '.git', 'dist', 'build', 'vendor', 'target', '.peel', 'coverage', '.next', 'tests', 'test', '__tests__'])

export async function scanTree(dir, { maxFiles = 500, maxBytes = 1024 * 1024, languages = null } = {}) {
  const root = path.resolve(dir)
  const hits = []
  const files = []
  const skipped = []
  const walk = async (current, depth) => {
    if (files.length >= maxFiles || depth > 6) return
    let entries = []
    try {
      entries = await fs.readdir(current, { withFileTypes: true })
    } catch (error) {
      skipped.push({ dir: current, error: error.message })
      return
    }
    for (const entry of entries) {
      if (files.length >= maxFiles) return
      if (entry.isDirectory()) {
        if (SKIP_DIRS.has(entry.name)) continue
        await walk(path.join(current, entry.name), depth + 1)
        continue
      }
      const lang = detectLanguage(entry.name)
      if (!lang) continue
      if (languages && !languages.includes(lang)) continue
      const full = path.join(current, entry.name)
      let stat
      try {
        stat = await fs.stat(full)
      } catch {
        continue
      }
      if (stat.size > maxBytes) {
        skipped.push({ file: full, reason: 'too-large' })
        continue
      }
      files.push(path.relative(root, full))
      try {
        const text = await fs.readFile(full, 'utf8')
        hits.push(...scanTextDeep(text, { file: path.relative(root, full), language: lang }))
      } catch (error) {
        skipped.push({ file: full, error: error.message })
      }
    }
  }
  await walk(root, 0)
  return { root, scanned: files.length, files, hits, findings: toFindings(hits, { root }), skipped }
}

export function summarizeSast(result = {}) {
  const hits = result.hits || []
  const bySeverity = {}
  for (const h of hits) bySeverity[h.severity] = (bySeverity[h.severity] || 0) + 1
  return [
    `SAST ${result.root || ''}  files=${result.scanned ?? 0} hits=${hits.length} bySeverity=${JSON.stringify(bySeverity)}`,
    ...hits.slice(0, 50).map((h) => `[${h.severity}] ${h.rule}  ${h.file}:${h.line}  ${truncate(h.excerpt, 90)}`),
  ].join('\n')
}