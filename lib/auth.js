/**
 * 登录会话（v3.1）
 *
 * 表单登录一次，把 Cookie 存到本地文件，后续扫描复用；文件默认在 .peel/auth/ 下，已被 .gitignore 排除。
 * 不保存明文口令：只存 Cookie、登录 URL、时间与身份标签。
 */
import path from 'node:path'
import fs from 'node:fs'
import { ensureDir, nowIso, readJson, writeJsonAtomic } from './util.js'

/**
 * @param {object} opts {http, url, user, pass, userField='username', passField='password', successRe}
 */
export async function formLogin({
  http,
  url,
  user,
  pass,
  userField = 'username',
  passField = 'password',
  successRe = '',
  timeoutMs = 15000,
} = {}) {
  if (!url || !user || !pass) throw new Error('login 需要 url/user/pass')
  const body = new URLSearchParams({ [userField]: user, [passField]: pass }).toString()
  const res = await http.post(url, body, {
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    redirect: false,
    timeoutMs,
  })
  const ok = successRe ? new RegExp(successRe, 'i').test(res.text || '') : res.status >= 200 && res.status < 400
  const cookies = http.jar.toJSON()
  const count = Object.values(cookies).reduce((n, jar) => n + Object.keys(jar).length, 0)
  return {
    ok,
    status: res.status,
    location: res.headers.location || '',
    cookies,
    cookieCount: count,
    hint: ok ? '' : '未判定登录成功：用 --success-re 指定页面关键字，或检查字段名',
  }
}

export async function saveAuth(dir, { url, cookies, label = 'default' }) {
  await ensureDir(dir)
  const file = path.join(dir, `${label.replace(/[^\w.-]/g, '_')}.json`)
  await writeJsonAtomic(file, { label, url, cookies, savedAt: nowIso() })
  return file
}

export async function loadAuthFile(file) {
  const data = await readJson(file, null)
  if (!data) throw new Error(`认证文件不存在或非法：${file}`)
  return data
}

/** 把认证文件里的 Cookie 灌进 HttpClient 的 jar。 */
export function applyAuth(http, data) {
  let count = 0
  for (const [host, jar] of Object.entries(data.cookies || {})) {
    for (const [name, value] of Object.entries(jar)) {
      http.jar.set(`http://${host}/`, name, value)
      count += 1
    }
  }
  return count
}

export function listAuthFiles(dir) {
  try {
    return fs.readdirSync(dir).filter((f) => f.endsWith('.json'))
  } catch {
    return []
  }
}