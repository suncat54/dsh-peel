/**
 * 软件供应链审计（SCA / SBOM）
 *
 * 参考：osv-scanner、trivy、OWASP Dependency-Check、CycloneDX。
 *
 * 输入：本地仓库目录（package-lock / requirements / pom / go.mod / composer.lock / Gemfile.lock / Cargo.lock…）
 * 输出：
 *   - 组件清单（ecosystem/name/version/manifest）
 *   - 命中内置漏洞库的 Finding（可离线运行）
 *   - CycloneDX 1.5 SBOM（可交给甲方/CI）
 *   - 可选 OSV 在线查询（只查本地清单里的包，不碰目标）
 *
 * 内置库是"截至发布时的精选快照"，不是全量 CVE 库；线上校验请开 sca.online 或接 OSV/Trivy。
 */
import fs from 'node:fs/promises'
import path from 'node:path'
import { randomUUID } from 'node:crypto'
import { finding } from './probe.js'
import { nowIso, safeJsonParse, truncate } from './util.js'
import { VERSION } from './config.js'

// ── 版本比较与范围匹配 ───────────────────────────────────────────────────
function toParts(version) {
  return String(version || '')
    .trim()
    .replace(/^v/i, '')
    .split(/[.+-]/)
    .map((p) => {
      const num = Number(p.replace(/[^\d].*$/, ''))
      return Number.isFinite(num) && /^\d/.test(p) ? num : p
    })
}

export function compareVersions(a, b) {
  const pa = toParts(a)
  const pb = toParts(b)
  const len = Math.max(pa.length, pb.length)
  for (let i = 0; i < len; i += 1) {
    const x = pa[i] ?? 0
    const y = pb[i] ?? 0
    if (typeof x === 'number' && typeof y === 'number') {
      if (x !== y) return x < y ? -1 : 1
      continue
    }
    const sx = String(x)
    const sy = String(y)
    if (sx === sy) continue
    return sx < sy ? -1 : 1
  }
  return 0
}

function expandRangeToken(token) {
  const t = String(token).trim()
  if (!t || t === '*' || t === 'x') return []
  if (t.startsWith('^')) {
    const base = t.slice(1)
    const [major, minor = 0, patch = 0] = base.split('.').map((n) => Number(n) || 0)
    const upper = major > 0 ? `${major + 1}.0.0` : minor > 0 ? `0.${minor + 1}.0` : `0.0.${patch + 1}`
    return [`>=${base}`, `<${upper}`]
  }
  if (t.startsWith('~')) {
    const base = t.slice(1)
    const [major, minor = 0] = base.split('.').map((n) => Number(n) || 0)
    return [`>=${base}`, `<${major}.${minor + 1}.0`]
  }
  if (/^\d+\.(x|\*)$/i.test(t)) return [`>=${t.split('.')[0]}.0.0`, `<${Number(t.split('.')[0]) + 1}.0.0`]
  if (/^[<>]=?/.test(t)) return [t]
  if (t.startsWith('=')) return [t]
  return [`=${t}`]
}

/** 支持 npm/pypi/maven 常见写法：`^1.2.3 || ^2`、`>=1,<2`、`1.x`、`*`。 */
export function versionSatisfies(version, range) {
  const v = String(version || '').trim()
  if (!v) return false
  const alternatives = String(range || '*').split('||').map((s) => s.trim()).filter(Boolean)
  if (!alternatives.length) return true
  return alternatives.some((alt) => {
    const tokens = alt.replace(/,/g, ' ').split(/\s+/).filter(Boolean)
    let ok = true
    for (const token of tokens) {
      const conds = expandRangeToken(token)
      for (const cond of conds) {
        const m = cond.match(/^(>=|<=|>|<|=)(.+)$/)
        if (!m) continue
        const cmp = compareVersions(v, m[2])
        const pass = m[1] === '>=' ? cmp >= 0 : m[1] === '<=' ? cmp <= 0 : m[1] === '>' ? cmp > 0 : m[1] === '<' ? cmp < 0 : cmp === 0
        if (!pass) {
          ok = false
          break
        }
      }
      if (!ok) break
    }
    return ok
  })
}

// ── 内置漏洞库（精选快照） ───────────────────────────────────────────────
const A = (id, ecosystem, pkg, range, severity, title, fixed, cwe = '') => ({ id, ecosystem, pkg, range, severity, title, fixed, cwe })

export const ADVISORIES = [
  A('CVE-2021-23337', 'npm', 'lodash', '<4.17.21', 'high', 'lodash template 命令注入', '4.17.21', 'CWE-94'),
  A('CVE-2020-8203', 'npm', 'lodash', '<4.17.19', 'high', 'lodash prototype pollution（zipObjectDeep）', '4.17.19', 'CWE-1321'),
  A('CVE-2021-44906', 'npm', 'minimist', '<1.2.6', 'critical', 'minimist prototype pollution', '1.2.6', 'CWE-1321'),
  A('CVE-2022-0235', 'npm', 'node-fetch', '<2.6.7', 'high', 'node-fetch 敏感头转发到第三方', '2.6.7', 'CWE-200'),
  A('CVE-2023-45857', 'npm', 'axios', '<1.6.0', 'medium', 'axios XSRF token 泄漏', '1.6.0', 'CWE-200'),
  A('CVE-2021-3749', 'npm', 'axios', '<0.21.2', 'high', 'axios ReDoS', '0.21.2', 'CWE-1333'),
  A('CVE-2024-28849', 'npm', 'follow-redirects', '<1.15.6', 'medium', 'follow-redirects 跨域凭据泄露', '1.15.6', 'CWE-200'),
  A('CVE-2022-24999', 'npm', 'qs', '<6.10.3', 'high', 'qs 原型污染（express 依赖）', '6.10.3', 'CWE-1321'),
  A('CVE-2024-29041', 'npm', 'express', '<4.19.2', 'medium', 'Express open redirect', '4.19.2', 'CWE-601'),
  A('CVE-2022-23529', 'npm', 'jsonwebtoken', '<9.0.0', 'high', 'jsonwebtoken 密钥校验绕过', '9.0.0', 'CWE-347'),
  A('CVE-2022-25883', 'npm', 'semver', '<7.5.2', 'medium', 'semver ReDoS', '7.5.2', 'CWE-1333'),
  A('CVE-2020-11022', 'npm', 'jquery', '<3.5.0', 'medium', 'jQuery htmlPrefilter XSS', '3.5.0', 'CWE-79'),
  A('CVE-2019-11358', 'npm', 'jquery', '<3.4.0', 'medium', 'jQuery extend 原型污染', '3.4.0', 'CWE-1321'),
  A('CVE-2020-7598', 'npm', 'minimist', '<1.2.2', 'high', 'minimist prototype pollution', '1.2.2', 'CWE-1321'),
  A('CVE-2022-46175', 'npm', 'json5', '<2.2.2', 'high', 'json5 prototype pollution', '2.2.2', 'CWE-1321'),
  A('CVE-2022-31129', 'npm', 'moment', '<2.29.4', 'high', 'moment ReDoS', '2.29.4', 'CWE-1333'),
  A('CVE-2024-4067', 'npm', 'micromatch', '<4.0.8', 'medium', 'micromatch ReDoS', '4.0.8', 'CWE-1333'),
  A('CVE-2024-45296', 'npm', 'path-to-regexp', '<0.1.10', 'high', 'path-to-regexp ReDoS（express 依赖）', '0.1.10', 'CWE-1333'),
  A('CVE-2024-37890', 'npm', 'ws', '<8.17.1', 'high', 'ws DoS（大量头）', '8.17.1', 'CWE-770'),
  A('CVE-2024-45388', 'npm', 'undici', '<5.28.4', 'medium', 'undici header 注入/DoS', '5.28.4', 'CWE-20'),
  A('CVE-2023-26159', 'npm', 'follow-redirects', '<1.15.4', 'medium', 'follow-redirects URL 解析错误', '1.15.4', 'CWE-601'),
  A('CVE-2024-34351', 'npm', 'next', '<14.2.4', 'high', 'Next.js SSRF（Server Actions）', '14.2.4', 'CWE-918'),
  A('CVE-2024-21501', 'npm', 'serve-static', '<1.16.2', 'medium', 'serve-static 路径处理绕过', '1.16.2', 'CWE-22'),
  A('CVE-2024-43796', 'npm', 'express', '<4.20.0', 'medium', 'Express XSS via res.redirect', '4.20.0', 'CWE-79'),
  A('CVE-2024-47764', 'npm', 'cookie', '<0.7.0', 'medium', 'cookie 库属性注入', '0.7.0', 'CWE-20'),
  A('CVE-2024-45590', 'npm', 'body-parser', '<1.20.3', 'high', 'body-parser DoS', '1.20.3', 'CWE-770'),
  A('CVE-2022-42889', 'maven', 'org.apache.commons:commons-text', '<1.10.0', 'critical', 'Text4Shell（StringSubstitutor）', '1.10.0', 'CWE-94'),
  A('CVE-2021-44228', 'maven', 'org.apache.logging.log4j:log4j-core', '<2.17.1', 'critical', 'Log4Shell JNDI 注入', '2.17.1', 'CWE-502'),
  A('CVE-2021-45046', 'maven', 'org.apache.logging.log4j:log4j-core', '<2.16.0', 'critical', 'Log4j 2.15 绕过', '2.16.0', 'CWE-502'),
  A('CVE-2022-22965', 'maven', 'org.springframework:spring-beans', '<5.3.18', 'critical', 'Spring4Shell', '5.3.18', 'CWE-94'),
  A('CVE-2022-22963', 'maven', 'org.springframework.cloud:spring-cloud-function-context', '<3.2.3', 'critical', 'Spring Cloud Function SpEL 注入', '3.2.3', 'CWE-94'),
  A('CVE-2020-36518', 'maven', 'com.fasterxml.jackson.core:jackson-databind', '<2.13.2.1', 'high', 'jackson-databind 深度嵌套 DoS', '2.13.2.1', 'CWE-787'),
  A('CVE-2022-42003', 'maven', 'com.fasterxml.jackson.core:jackson-databind', '<2.13.4.2', 'high', 'jackson-databind 反序列化 DoS', '2.13.4.2', 'CWE-502'),
  A('CVE-2015-6420', 'maven', 'commons-collections:commons-collections', '<3.2.2', 'critical', 'CommonsCollections 反序列化 gadget', '3.2.2', 'CWE-502'),
  A('CVE-2022-25845', 'maven', 'com.alibaba:fastjson', '<1.2.83', 'critical', 'fastjson autoType 反序列化', '1.2.83', 'CWE-502'),
  A('CVE-2023-34478', 'maven', 'org.apache.shiro:shiro-core', '<1.13.0', 'critical', 'Shiro 路径绕过认证', '1.13.0', 'CWE-288'),
  A('CVE-2021-31805', 'maven', 'org.apache.struts:struts2-core', '<2.5.30', 'critical', 'Struts2 S2-062 OGNL 注入', '2.5.30', 'CWE-94'),
  A('CVE-2022-42252', 'maven', 'org.apache.tomcat.embed:tomcat-embed-core', '<9.0.68', 'medium', 'Tomcat 请求走私', '9.0.68', 'CWE-444'),
  A('CVE-2022-1471', 'maven', 'org.yaml:snakeyaml', '<2.0', 'critical', 'SnakeYAML 反序列化', '2.0', 'CWE-502'),
  A('CVE-2021-39144', 'maven', 'com.thoughtworks.xstream:xstream', '<1.4.19', 'critical', 'XStream 反序列化 RCE', '1.4.19', 'CWE-502'),
  A('CVE-2023-2976', 'maven', 'com.google.guava:guava', '<32.0.0', 'medium', 'Guava 临时目录符号链接', '32.0.0', 'CWE-377'),
  A('CVE-2023-46695', 'pypi', 'django', '>=4.2 <4.2.7', 'high', 'Django ReDoS（Usernames）', '4.2.7', 'CWE-1333'),
  A('CVE-2023-31047', 'pypi', 'django', '>=4.2 <4.2.3', 'high', 'Django 文件上传校验绕过', '4.2.3', 'CWE-434'),
  A('CVE-2023-30861', 'pypi', 'flask', '<2.3.2', 'high', 'Flask 会话缓存泄漏', '2.3.2', 'CWE-200'),
  A('CVE-2024-34064', 'pypi', 'jinja2', '<3.1.4', 'medium', 'Jinja2 xmlattr XSS', '3.1.4', 'CWE-79'),
  A('CVE-2020-14343', 'pypi', 'pyyaml', '<5.4', 'critical', 'PyYAML 任意代码执行（FullLoader）', '5.4', 'CWE-502'),
  A('CVE-2023-32681', 'pypi', 'requests', '<2.31.0', 'medium', 'requests 代理授权头泄漏', '2.31.0', 'CWE-200'),
  A('CVE-2023-45803', 'pypi', 'urllib3', '<2.0.7', 'medium', 'urllib3 重定向时未剥离请求体', '2.0.7', 'CWE-200'),
  A('CVE-2024-3651', 'pypi', 'idna', '<3.7', 'medium', 'idna DoS', '3.7', 'CWE-400'),
  A('CVE-2022-40897', 'pypi', 'setuptools', '<65.5.1', 'high', 'setuptools ReDoS', '65.5.1', 'CWE-1333'),
  A('CVE-2023-28370', 'pypi', 'tornado', '<6.3.3', 'medium', 'Tornado open redirect', '6.3.3', 'CWE-601'),
  A('CVE-2023-5752', 'pypi', 'pip', '<23.3', 'medium', 'pip Mercurial 参数注入', '23.3', 'CWE-77'),
  A('CVE-2024-24680', 'pypi', 'django', '>=3.2 <3.2.25', 'medium', 'Django intcomma DoS', '3.2.25', 'CWE-1333'),
  A('CVE-2023-44487', 'go', 'golang.org/x/net', '<0.17.0', 'high', 'HTTP/2 Rapid Reset（依赖 x/net）', '0.17.0', 'CWE-400'),
  A('CVE-2023-39325', 'go', 'golang.org/x/net', '<0.17.0', 'high', 'HTTP/2 多请求 DoS', '0.17.0', 'CWE-400'),
  A('CVE-2022-41723', 'go', 'golang.org/x/net', '<0.7.0', 'high', 'HPACK 解码 DoS', '0.7.0', 'CWE-400'),
  A('CVE-2023-29403', 'go', 'golang.org/x/crypto', '<0.10.0', 'medium', 'crypto/ssh 时序侧信道', '0.10.0', 'CWE-203'),
  A('CVE-2023-26116', 'npm', 'angular', '<1.8.3', 'medium', 'AngularJS ReDoS', '1.8.3', 'CWE-1333'),
  A('CVE-2024-27351', 'pypi', 'django', '>=4.0 <4.2.11', 'medium', 'Django Truncator ReDoS', '4.2.11', 'CWE-1333'),
  A('CVE-2024-26130', 'pypi', 'cryptography', '<42.0.4', 'high', 'cryptography NULL 解引用 DoS', '42.0.4', 'CWE-476'),
  A('CVE-2023-50447', 'pypi', 'pillow', '<10.2.0', 'high', 'Pillow 任意代码执行（ImageMath）', '10.2.0', 'CWE-94'),
  A('CVE-2024-21907', 'nuget', 'Newtonsoft.Json', '<13.0.1', 'high', 'Newtonsoft.Json DoS', '13.0.1', 'CWE-400'),
  A('CVE-2024-43483', 'nuget', 'System.Text.Json', '<8.0.5', 'high', 'System.Text.Json DoS', '8.0.5', 'CWE-400'),
  A('CVE-2023-22795', 'rubygems', 'actionpack', '<7.0.4.1', 'high', 'Rails ReDoS', '7.0.4.1', 'CWE-1333'),
  A('CVE-2024-26143', 'rubygems', 'actionpack', '<7.1.3.2', 'medium', 'Rails XSS', '7.1.3.2', 'CWE-79'),
  A('CVE-2024-25126', 'rubygems', 'rack', '<2.2.8.1', 'medium', 'Rack ReDoS', '2.2.8.1', 'CWE-1333'),
  A('CVE-2024-3447', 'composer', 'guzzlehttp/guzzle', '<7.8.1', 'medium', 'Guzzle 头注入', '7.8.1', 'CWE-93'),
  A('CVE-2023-46734', 'composer', 'symfony/http-foundation', '<5.4.31', 'medium', 'Symfony XSS', '5.4.31', 'CWE-79'),
  A('CVE-2024-40094', 'composer', 'laravel/framework', '<10.48.4', 'medium', 'Laravel 认证跳过', '10.48.4', 'CWE-287'),
]

const ECOSYSTEM_ALIASES = {
  node: 'npm',
  npm: 'npm',
  pypi: 'pypi',
  python: 'pypi',
  maven: 'maven',
  go: 'go',
  golang: 'go',
  composer: 'composer',
  packagist: 'composer',
  rubygems: 'rubygems',
  gem: 'rubygems',
  nuget: 'nuget',
  cargo: 'cargo',
}

const normEco = (eco) => ECOSYSTEM_ALIASES[String(eco).toLowerCase()] || String(eco).toLowerCase()

// ── 清单解析 ─────────────────────────────────────────────────────────────
const add = (out, ecosystem, name, version, manifest, extra = {}) => {
  if (!name || !version) return
  out.push({ ecosystem: normEco(ecosystem), name: String(name), version: String(version).replace(/^[=^~<>]+/, ''), manifest, ...extra })
}

export async function parsePackageJson(file, text) {
  const json = safeJsonParse(text, null)
  if (!json) return []
  const out = []
  for (const [scope, deps] of [['dependencies', json.dependencies], ['devDependencies', json.devDependencies], ['optionalDependencies', json.optionalDependencies]]) {
    if (!deps || typeof deps !== 'object') continue
    for (const [name, version] of Object.entries(deps)) add(out, 'npm', name, String(version).replace(/^[\^~>=<]+/, ''), file, { declared: scope, range: String(version) })
  }
  return out
}

export async function parsePackageLock(file, text) {
  const json = safeJsonParse(text, null)
  if (!json) return []
  const out = []
  if (json.packages && typeof json.packages === 'object') {
    for (const [key, meta] of Object.entries(json.packages)) {
      if (!key || !meta?.version) continue
      const name = meta.name || key.split('node_modules/').pop()
      add(out, 'npm', name, meta.version, file)
    }
    return out
  }
  const walk = (deps) => {
    if (!deps || typeof deps !== 'object') return
    for (const [name, meta] of Object.entries(deps)) {
      if (meta?.version) add(out, 'npm', name, meta.version, file)
      if (meta?.dependencies) walk(meta.dependencies)
    }
  }
  walk(json.dependencies)
  return out
}

export async function parseRequirements(file, text) {
  const out = []
  const seen = new Set()
  for (const raw of String(text).split(/\r?\n/)) {
    const line = raw.replace(/#.*$/, '').trim()
    if (!line || line.startsWith('-')) continue
    const m = line.match(/^([A-Za-z0-9_.\-\[\]]+)\s*(==|>=|<=|~=|===|>|<)?\s*([A-Za-z0-9_.\-+!]+)?/)
    if (!m) continue
    const name = m[1].replace(/\[.*\]/, '').toLowerCase()
    if (seen.has(name)) continue
    seen.add(name)
    if (m[3] && (m[2] === '==' || m[2] === '===' || m[2] === '~=' || m[2] === '>=' || !m[2])) add(out, 'pypi', name, m[3], file, { range: `${m[2] || ''}${m[3]}` })
  }
  return out
}

export async function parsePom(file, text) {
  const out = []
  const deps = String(text).match(/<dependency>[\s\S]*?<\/dependency>/g) || []
  for (const dep of deps) {
    const group = (dep.match(/<groupId>([^<]+)<\/groupId>/) || [])[1]
    const artifact = (dep.match(/<artifactId>([^<]+)<\/artifactId>/) || [])[1]
    const version = (dep.match(/<version>([^<]+)<\/version>/) || [])[1]
    if (group && artifact && version && !version.includes('$')) add(out, 'maven', `${group}:${artifact}`, version, file)
  }
  return out
}

export async function parseGradle(file, text) {
  const out = []
  const re = /(?:implementation|api|compile|runtimeOnly|implementation platform)\s*\(?['"]([\w.\-]+):([\w.\-]+):([^'")\s]+)['"]/g
  let m
  while ((m = re.exec(text))) add(out, 'maven', `${m[1]}:${m[2]}`, m[3], file)
  return out
}

export async function parseGoMod(file, text) {
  const out = []
  for (const line of String(text).split(/\r?\n/)) {
    const m = line.trim().match(/^(?:require\s+)?([\w.\-/]+\.[\w.\-/]+)\s+v([0-9][^\s]*)/)
    if (m) add(out, 'go', m[1], m[2], file)
  }
  return out
}

export async function parseComposerLock(file, text) {
  const json = safeJsonParse(text, null)
  if (!json) return []
  const out = []
  for (const [group, list] of [['packages', json.packages], ['packages-dev', json['packages-dev']]]) {
    if (!Array.isArray(list)) continue
    for (const pkg of list) add(out, 'composer', pkg.name, String(pkg.version || '').replace(/^v/, ''), file, { declared: group })
  }
  return out
}

export async function parseGemfileLock(file, text) {
  const out = []
  let section = false
  for (const line of String(text).split(/\r?\n/)) {
    if (/^GEM/.test(line)) section = true
    else if (/^\S/.test(line) && !/^PLATFORMS|^DEPENDENCIES|^BUNDLED/.test(line)) section = /^GEM/.test(line)
    if (!section) continue
    const m = line.match(/^\s{4}([\w.\-]+)\s+\(([^)]+)\)/)
    if (m) add(out, 'rubygems', m[1], m[2], file)
  }
  return out
}

export async function parseCargoLock(file, text) {
  const out = []
  for (const block of String(text).split(/\[\[package\]\]/).slice(1)) {
    const name = (block.match(/^name\s*=\s*"([^"]+)"/m) || [])[1]
    const version = (block.match(/^version\s*=\s*"([^"]+)"/m) || [])[1]
    if (name && version) add(out, 'cargo', name, version, file)
  }
  return out
}

export async function parsePnpmLock(file, text) {
  const out = []
  const re = /^\s{2}\/?(@?[^\s:]+)\/([\d][^:\s]*):/gm
  let m
  while ((m = re.exec(text))) add(out, 'npm', m[1], m[2], file)
  const re2 = /^\s{2}(@?[^\s@]+)@([\d][^:\s]*):/gm
  while ((m = re2.exec(text))) add(out, 'npm', m[1], m[2], file)
  return out
}

export async function parseYarnLock(file, text) {
  const out = []
  const lines = String(text).split(/\r?\n/)
  let currentName = ''
  for (const line of lines) {
    const header = line.match(/^"?(@?[^@\s"]+)@[^"]+"?:$/)
    if (header) {
      currentName = header[1]
      continue
    }
    const version = line.match(/^\s+version\s+"?([^"\s]+)"?/)
    if (version && currentName) {
      add(out, 'npm', currentName, version[1], file)
      currentName = ''
    }
  }
  return out
}

export function manifestParser(filename) {
  const base = path.basename(filename)
  if (base === 'package-lock.json' || base === 'npm-shrinkwrap.json') return parsePackageLock
  if (base === 'package.json') return parsePackageJson
  if (base === 'yarn.lock') return parseYarnLock
  if (base === 'pnpm-lock.yaml') return parsePnpmLock
  if (base === 'requirements.txt' || base.endsWith('.requirements.txt')) return parseRequirements
  if (base === 'Pipfile.lock') return (file, text) => {
    const json = safeJsonParse(text, null)
    if (!json) return []
    const out = []
    for (const group of ['default', 'develop']) {
      for (const [name, meta] of Object.entries(json[group] || {})) {
        add(out, 'pypi', name, String(meta.version || '').replace(/^==/, ''), file)
      }
    }
    return out
  }
  if (base === 'pom.xml') return parsePom
  if (/^build\.gradle(\.kts)?$/.test(base)) return parseGradle
  if (base === 'go.mod') return parseGoMod
  if (base === 'composer.lock') return parseComposerLock
  if (base === 'Gemfile.lock') return parseGemfileLock
  if (base === 'Cargo.lock') return parseCargoLock
  return null
}

const SKIP_DIRS = new Set(['node_modules', '.git', 'dist', 'build', 'vendor', 'target', '.peel', 'coverage', '.next', '.nuxt'])

export async function collectComponents(dir, { maxFiles = 2000, maxDepth = 4 } = {}) {
  const root = path.resolve(dir)
  const components = []
  const manifests = []
  const errors = []
  let visited = 0
  const walk = async (current, depth) => {
    if (visited >= maxFiles || depth > maxDepth) return
    let entries = []
    try {
      entries = await fs.readdir(current, { withFileTypes: true })
    } catch (error) {
      errors.push({ dir: current, error: error.message })
      return
    }
    for (const entry of entries) {
      if (visited >= maxFiles) return
      if (entry.isDirectory()) {
        if (SKIP_DIRS.has(entry.name)) continue
        await walk(path.join(current, entry.name), depth + 1)
        continue
      }
      const parser = manifestParser(entry.name)
      if (!parser) continue
      const full = path.join(current, entry.name)
      visited += 1
      try {
        const text = await fs.readFile(full, 'utf8')
        const parsed = await parser(path.relative(root, full), text)
        if (parsed.length) {
          components.push(...parsed)
          manifests.push({ file: path.relative(root, full), components: parsed.length })
        }
      } catch (error) {
        errors.push({ file: path.relative(root, full), error: error.message })
      }
    }
  }
  await walk(root, 0)
  return { root, components, manifests, errors }
}

export function matchAdvisories(components = [], advisories = ADVISORIES) {
  const hits = []
  const seen = new Set()
  for (const comp of components) {
    for (const adv of advisories) {
      if (adv.ecosystem !== comp.ecosystem) continue
      if (String(adv.pkg).toLowerCase() !== String(comp.name).toLowerCase()) continue
      if (!versionSatisfies(comp.version, adv.range)) continue
      const key = `${adv.id}|${comp.ecosystem}|${comp.name}|${comp.version}`
      if (seen.has(key)) continue
      seen.add(key)
      hits.push({ ...adv, component: comp })
    }
  }
  return hits
}

export function toFindings(hits = [], { root = '' } = {}) {
  return hits.map((hit) =>
    finding({
      check: 'sca',
      title: `${hit.component.name}@${hit.component.version} 命中 ${hit.id}`,
      severity: hit.severity,
      confidence: 'confirmed',
      target: root || hit.component.manifest,
      parameter: hit.component.name,
      payload: hit.component.version,
      evidence: {
        advisory: hit.id,
        package: hit.component.name,
        version: hit.component.version,
        ecosystem: hit.component.ecosystem,
        range: hit.range,
        fixed: hit.fixed,
        manifest: hit.component.manifest,
        title: hit.title,
      },
      remediation: `升级到 ${hit.fixed} 或更高；确认该依赖是否实际可达（reachability），再排修复优先级。`,
      refs: [`https://nvd.nist.gov/vuln/detail/${hit.id}`, 'https://osv.dev/'],
      tags: ['sca', 'supply-chain', hit.ecosystem],
    }),
  )
}

// ── OSV 在线查询（可选） ─────────────────────────────────────────────────
export async function queryOsv(components, { timeoutMs = 15000, batch = 100 } = {}) {
  if (typeof fetch !== 'function') return { ok: false, error: 'no-fetch' }
  const unique = []
  const seen = new Set()
  for (const c of components) {
    const key = `${c.ecosystem}:${c.name}@${c.version}`
    if (seen.has(key)) continue
    seen.add(key)
    unique.push(c)
  }
  const vulns = []
  for (let i = 0; i < unique.length; i += batch) {
    const slice = unique.slice(i, i + batch)
    const body = {
      queries: slice.map((c) => ({ package: { name: c.name, ecosystem: osvEcosystem(c.ecosystem) }, version: c.version })),
    }
    const controller = new AbortController()
    const timer = setTimeout(() => controller.abort(), timeoutMs)
    try {
      const res = await fetch('https://api.osv.dev/v1/querybatch', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
        signal: controller.signal,
      })
      clearTimeout(timer)
      const json = await res.json()
      for (let j = 0; j < (json.results || []).length; j += 1) {
        const item = json.results[j]
        for (const v of item.vulns || []) {
          vulns.push({ component: slice[j], id: v.id, summary: v.summary || '', aliases: v.aliases || [], severity: v.database_specific?.severity || '', modified: v.modified || '' })
        }
      }
    } catch (error) {
      clearTimeout(timer)
      return { ok: false, error: error.code || error.message, partial: vulns }
    }
  }
  return { ok: true, vulns }
}

function osvEcosystem(eco) {
  return { npm: 'npm', pypi: 'PyPI', maven: 'Maven', go: 'Go', composer: 'Packagist', rubygems: 'RubyGems', nuget: 'NuGet', cargo: 'crates.io' }[eco] || eco
}

// ── SBOM ────────────────────────────────────────────────────────────────
export function purlOf(comp) {
  const name = comp.name
  switch (comp.ecosystem) {
    case 'npm':
      return `pkg:npm/${name.includes('/') ? name.replace('/', '%2F') : name}@${comp.version}`
    case 'pypi':
      return `pkg:pypi/${name.toLowerCase()}@${comp.version}`
    case 'maven': {
      const [group, artifact] = name.includes(':') ? name.split(':') : ['unknown', name]
      return `pkg:maven/${group}/${artifact}@${comp.version}`
    }
    case 'go':
      return `pkg:golang/${name}@${comp.version}`
    case 'composer':
      return `pkg:composer/${name}@${comp.version}`
    case 'rubygems':
      return `pkg:gem/${name}@${comp.version}`
    case 'nuget':
      return `pkg:nuget/${name}@${comp.version}`
    case 'cargo':
      return `pkg:cargo/${name}@${comp.version}`
    default:
      return `pkg:generic/${name}@${comp.version}`
  }
}

export function buildCycloneDX(components = [], { name = 'peel-scan', version = 'scan', root = '', hits = [] } = {}) {
  const unique = new Map()
  for (const c of components) {
    const purl = purlOf(c)
    if (!unique.has(purl)) unique.set(purl, c)
  }
  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    serialNumber: `urn:uuid:${randomUUID()}`,
    version: 1,
    metadata: {
      timestamp: nowIso(),
      tools: [{ vendor: 'peel', name: 'dsh-peel', version: VERSION }],
      component: { type: 'application', name, version, ...(root ? { properties: [{ name: 'peel:root', value: root }] } : {}) },
    },
    components: [...unique.values()].map((c) => ({
      type: c.ecosystem === 'npm' && c.declared === 'devDependencies' ? 'library' : 'library',
      name: c.name,
      version: c.version,
      purl: purlOf(c),
      scope: c.declared === 'devDependencies' ? 'excluded' : 'required',
      properties: [{ name: 'peel:manifest', value: c.manifest }],
    })),
    vulnerabilities: hits.map((h) => ({
      id: h.id,
      description: h.title,
      ratings: [{ severity: h.severity }],
      affects: [{ ref: purlOf(h.component) }],
      recommendation: `升级到 ${h.fixed} 或更高`,
    })),
  }
}

export async function scanProject(dir, { online = false, maxFiles = 2000, advisories = ADVISORIES, log = () => {} } = {}) {
  const collected = await collectComponents(dir, { maxFiles })
  const hits = matchAdvisories(collected.components, advisories)
  const findings = toFindings(hits, { root: collected.root })
  const typosquat = detectTyposquat(collected.components)
  findings.push(...typosquatFindings(typosquat, { root: collected.root }))
  let osv = null
  if (online) {
    osv = await queryOsv(collected.components)
    if (osv.ok) {
      for (const v of osv.vulns) {
        findings.push(
          finding({
            check: 'sca',
            title: `${v.component.name}@${v.component.version} 命中 ${v.id}（OSV）`,
            severity: 'medium',
            confidence: 'confirmed',
            target: collected.root,
            parameter: v.component.name,
            payload: v.component.version,
            evidence: { advisory: v.id, summary: truncate(v.summary, 300), aliases: v.aliases, modified: v.modified, manifest: v.component.manifest },
            remediation: '按 OSV 建议升级版本。',
            refs: [`https://osv.dev/vulnerability/${v.id}`],
            tags: ['sca', 'osv'],
          }),
        )
      }
    }
  }
  const sbom = buildCycloneDX(collected.components, { name: path.basename(collected.root), version: 'scan', root: collected.root, hits })
  log(`sca ${collected.root}: components=${collected.components.length} hits=${hits.length}`)
  return {
    root: collected.root,
    components: collected.components,
    manifests: collected.manifests,
    errors: collected.errors,
    hits,
    findings,
    typosquat,
    sbom,
    osv,
    stats: { components: collected.components.length, advisories: hits.length, manifests: collected.manifests.length, typosquat: typosquat.length },
  }
}

// ── 供应链：拼写欺骗 / 同形字 / 依赖混淆初筛（v4.1） ────────────────────
export const TYPOSQUAT_TARGETS = {
  npm: [
    'lodash', 'react', 'react-dom', 'express', 'axios', 'chalk', 'debug', 'request', 'moment', 'uuid',
    'tslib', 'commander', 'dotenv', 'cross-env', 'event-stream', 'eslint', 'webpack', 'typescript',
    'next', 'vite', 'zod', 'glob', 'semver', 'minimist', 'node-fetch', 'ws', 'jsonwebtoken', 'bcrypt',
    'mongoose', 'sequelize', 'pg', 'mysql', 'mysql2', 'redis', 'aws-sdk', 'googleapis', 'socket.io',
    'puppeteer', 'playwright', 'electron', 'esbuild', 'rollup', 'prettier', 'jest', 'mocha', 'vitest',
  ],
  pypi: [
    'requests', 'urllib3', 'setuptools', 'pip', 'numpy', 'pandas', 'flask', 'django', 'fastapi',
    'boto3', 'pyyaml', 'six', 'certifi', 'cryptography', 'pillow', 'scipy', 'pytest', 'tornado',
    'jinja2', 'sqlalchemy', 'celery', 'click', 'aiohttp', 'beautifulsoup4', 'lxml', 'pydantic',
  ],
}

const HOMOGLYPH = [
  ['0', 'o'],
  ['1', 'l'],
  ['1', 'i'],
  ['rn', 'm'],
  ['vv', 'w'],
  ['5', 's'],
  ['@', 'a'],
]

/**
 * Damerau-Levenshtein（OSA 变体）：相邻字符换位按 1 次编辑计。
 * 抢注包最常见的手法就是换位（reqeusts / exprees），普通 Levenshtein 会漏。
 */
export function levenshtein(a = '', b = '') {
  const s = String(a)
  const t = String(b)
  if (s === t) return 0
  if (!s.length) return t.length
  if (!t.length) return s.length
  const d = Array.from({ length: s.length + 1 }, () => new Array(t.length + 1).fill(0))
  for (let i = 0; i <= s.length; i += 1) d[i][0] = i
  for (let j = 0; j <= t.length; j += 1) d[0][j] = j
  for (let i = 1; i <= s.length; i += 1) {
    for (let j = 1; j <= t.length; j += 1) {
      const cost = s[i - 1] === t[j - 1] ? 0 : 1
      d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost)
      if (i > 1 && j > 1 && s[i - 1] === t[j - 2] && s[i - 2] === t[j - 1]) {
        d[i][j] = Math.min(d[i][j], d[i - 2][j - 2] + 1)
      }
    }
  }
  return d[s.length][t.length]
}

function normalizeHomoglyph(name = '') {
  let out = String(name).toLowerCase()
  for (const [from, to] of HOMOGLYPH) out = out.split(from).join(to)
  return out
}

/**
 * 拼写欺骗初筛：名字与热门包"距离 ≤ 1"或同形字替换后相同 → 标记待人工确认。
 * 这是启发式，不是判定；输出的 confidence 一律 tentative，避免误伤正常包。
 */
export function detectTyposquat(components = [], { targets = TYPOSQUAT_TARGETS, maxDistance = 1 } = {}) {
  const out = []
  for (const comp of components) {
    const eco = String(comp.ecosystem || '').toLowerCase()
    const list = targets[eco]
    if (!list) continue
    const name = String(comp.name || '').toLowerCase()
    if (!name || list.includes(name)) continue
    for (const target of list) {
      if (Math.abs(name.length - target.length) > 2) continue
      const distance = levenshtein(name, target)
      if (distance > 0 && distance <= maxDistance && target.length > 4) {
        out.push({ name: comp.name, ecosystem: eco, suspectOf: target, distance, kind: 'typo', manifest: comp.manifest, version: comp.version })
        break
      }
      if (normalizeHomoglyph(name) === target && name !== target) {
        out.push({ name: comp.name, ecosystem: eco, suspectOf: target, distance, kind: 'homoglyph', manifest: comp.manifest, version: comp.version })
        break
      }
    }
  }
  return out
}

export function typosquatFindings(list = [], { root = '' } = {}) {
  return list.map((t) =>
    finding({
      check: 'sca-supply-chain',
      title: `疑似拼写欺骗依赖：${t.name} ≈ ${t.suspectOf}`,
      severity: 'medium',
      confidence: 'tentative',
      target: root ? path.join(root, t.manifest || '') : t.manifest || root,
      parameter: t.name,
      payload: t.version || '',
      evidence: { ...t, note: '名称与热门包高度相似，可能是抢注/投毒；请人工核对来源与维护者' },
      remediation: '核对包来源（作者、下载量、仓库地址、发布时间），必要时锁定到内部镜像或改为可信依赖。',
      refs: ['https://snyk.io/blog/typosquatting-attacks/'],
      tags: ['sca', 'supply-chain', 'typosquat'],
    }),
  )
}

export function summarizeSca(result = {}) {
  const hits = result.hits || []
  const bySeverity = {}
  for (const h of hits) bySeverity[h.severity] = (bySeverity[h.severity] || 0) + 1
  return [
    `SCA ${result.root || ''}  components=${result.stats?.components ?? 0} manifests=${result.stats?.manifests ?? 0} hits=${hits.length}${result.osv?.ok ? ` osv=${result.osv.vulns.length}` : ''}`,
    `bySeverity=${JSON.stringify(bySeverity)}`,
    ...hits.slice(0, 40).map((h) => `[${h.severity}] ${h.component.name}@${h.component.version}  ${h.id}  ${h.title}  fix=${h.fixed}`),
    ...(result.errors || []).slice(0, 5).map((e) => `error ${e.file || e.dir}: ${e.error}`),
  ].join('\n')
}