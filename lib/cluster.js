/**
 * 资产簇与域名监控（v2.2）
 *
 * 打换域名的站，单点没意义。这里做两件事：
 *   clusterSites  给一批 URL，按"页面指纹"聚类：同一套模板/同一批 JS/同一个 favicon 归为一簇
 *   watchDomains  对 crt.sh 做增量：这次比上次多了哪些子域（新域名往往先出现在证书日志里）
 *
 * 指纹是纯本地计算：标题归一化、script/css basename 集合、favicon 哈希、generator、server。
 */
import path from 'node:path'
import { createLimiter, ensureDir, normalizeUrl, readJson, sha256, writeJsonAtomic, truncate } from './util.js'
import { extractTitle, faviconHash } from './recon.js'

const normTitle = (t) => String(t || '').toLowerCase().replace(/\s+/g, ' ').trim()

function basenames(html, attr) {
  const out = new Set()
  const re = new RegExp(`<[^>]+${attr}=["']([^"']+)["']`, 'gi')
  for (const match of String(html || '').matchAll(re)) {
    const value = match[1].split('?')[0].split('#')[0]
    const name = value.split('/').filter(Boolean).pop() || value
    if (name) out.add(name.toLowerCase())
  }
  return out
}

function jaccard(a, b) {
  const sa = a instanceof Set ? a : new Set(a)
  const sb = b instanceof Set ? b : new Set(b)
  if (!sa.size && !sb.size) return 1
  let inter = 0
  for (const v of sa) if (sb.has(v)) inter += 1
  return inter / (sa.size + sb.size - inter)
}

/** 单站指纹。 */
export async function siteSignature({ http, url } = {}) {
  const target = normalizeUrl(url)
  if (!target) throw new Error(`非法 url：${url}`)
  const res = await http.get(target.href)
  const scripts = basenames(res.text, 'src')
  const styles = basenames(res.text, 'href')
  const generator = (String(res.text).match(/<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)/i) || [])[1] || ''
  const icon = faviconHash(res.text, res.url)
  let favicon = ''
  if (icon) {
    try {
      const iconRes = await http.get(icon, { maxBodyBytes: 64 * 1024 })
      favicon = sha256(iconRes.body).slice(0, 16)
    } catch {
      favicon = ''
    }
  }
  const title = extractTitle(res.text)
  const core = {
    title: normTitle(title),
    generator: generator.toLowerCase(),
    scripts: [...scripts].sort(),
    styles: [...styles].sort(),
    favicon,
    server: String(res.headers.server || '').toLowerCase(),
  }
  return {
    url: res.url,
    status: res.status,
    title,
    generator,
    favicon,
    scripts: core.scripts,
    styles: core.styles,
    server: core.server,
    signature: sha256(JSON.stringify(core)).slice(0, 16),
    core,
  }
}

/** 两站相似度：favicon 0.5 + script 集合 0.3 + 标题 0.2。 */
export function pairScore(a, b) {
  const favicon = a.favicon && b.favicon && a.favicon === b.favicon ? 0.5 : 0
  const scripts = jaccard(a.core.scripts, b.core.scripts) * 0.3
  const title = a.core.title && a.core.title === b.core.title ? 0.2 : 0
  const generator = a.core.generator && a.core.generator === b.core.generator ? 0.1 : 0
  return Number(Math.min(1, favicon + scripts + title + generator).toFixed(3))
}

/**
 * 指纹聚类（并查集）。
 * @param {object} opts {http, urls, threshold=0.6, threads}
 */
export async function clusterSites({ http, urls = [], threshold = 0.6, threads = 8 } = {}) {
  const limit = createLimiter(threads)
  const sites = []
  const errors = []
  await Promise.all(
    [...new Set(urls)].map((url) =>
      limit(async () => {
        try {
          sites.push(await siteSignature({ http, url }))
        } catch (error) {
          errors.push({ url, error: error.message })
        }
      }),
    ),
  )

  const parent = sites.map((_, i) => i)
  const find = (i) => (parent[i] === i ? i : (parent[i] = find(parent[i])))
  const union = (i, j) => {
    const a = find(i)
    const b = find(j)
    if (a !== b) parent[b] = a
  }
  const pairs = []
  for (let i = 0; i < sites.length; i += 1) {
    for (let j = i + 1; j < sites.length; j += 1) {
      const score = pairScore(sites[i], sites[j])
      pairs.push({ a: sites[i].url, b: sites[j].url, score })
      if (score >= threshold) union(i, j)
    }
  }

  const groups = new Map()
  sites.forEach((site, index) => {
    const root = find(index)
    if (!groups.has(root)) groups.set(root, [])
    groups.get(root).push(site)
  })

  const clusters = [...groups.values()]
    .map((members) => {
      const sharedScripts = members
        .map((m) => new Set(m.scripts))
        .reduce((acc, set) => new Set([...acc].filter((x) => set.has(x))), members[0] ? new Set(members[0].scripts) : new Set())
      const favicons = [...new Set(members.map((m) => m.favicon).filter(Boolean))]
      return {
        size: members.length,
        signature: sha256(members.map((m) => m.signature).sort().join('|')).slice(0, 16),
        favicons,
        sharedScripts: [...sharedScripts].slice(0, 10),
        members: members.map((m) => ({ url: m.url, title: m.title, signature: m.signature, favicon: m.favicon })),
      }
    })
    .sort((a, b) => b.size - a.size || a.signature.localeCompare(b.signature))

  return { sites, clusters, pairs: pairs.sort((x, y) => y.score - x.score), errors, threshold }
}

export function summarizeClusters(result, limit = 10) {
  const lines = [`clusters=${result.clusters.length} sites=${result.sites.length} errors=${result.errors.length}`]
  for (const cluster of result.clusters.slice(0, limit)) {
    lines.push(`[${cluster.size}] sig=${cluster.signature} favicon=${cluster.favicons.join(',') || '-'}`)
    for (const member of cluster.members.slice(0, 10)) lines.push(`   ${member.url}  ${truncate(member.title || '', 40)}`)
  }
  return lines.join('\n')
}

/** 从 crt.sh 拉子域（可注入 rows 便于离线测试）。 */
async function fetchCrtRows(domain, http) {
  if (!http) throw new Error('需要 HttpClient')
  const url = `https://crt.sh/?q=${encodeURIComponent(`%.${domain}`)}&output=json`
  const res = await http.get(url, { timeoutMs: 20000, guard: false, maxBodyBytes: 8 * 1024 * 1024 })
  if (res.status !== 200) throw new Error(`crt.sh ${res.status}`)
  return JSON.parse(res.text)
}

export function hostsFromCrtRows(rows, domain) {
  const out = new Set()
  for (const row of rows || []) {
    for (const host of String(row.name_value || '').split('\n')) {
      const clean = host.trim().toLowerCase().replace(/^\*\./, '')
      if (clean && clean.endsWith(domain) && !clean.includes(' ')) out.add(clean)
    }
  }
  return [...out].sort()
}

/**
 * 增量监控：这次比上次多了哪些子域。
 * @param {object} opts {domain, http, stateFile, rows, now}
 */
export async function watchDomains({ domain, http, stateFile, rows = null, now = new Date() } = {}) {
  const name = String(domain || '').replace(/^https?:\/\//i, '').replace(/\/.*$/, '')
  if (!name) throw new Error('需要 domain')
  const file = stateFile || path.resolve('.peel', 'cache', `crt-${name}.json`)
  await ensureDir(path.dirname(file))
  const prev = (await readJson(file, null)) || { hosts: [], updatedAt: '' }
  const data = rows || (await fetchCrtRows(name, http))
  const hosts = hostsFromCrtRows(data, name)
  const before = new Set(prev.hosts || [])
  const added = hosts.filter((h) => !before.has(h))
  const removed = (prev.hosts || []).filter((h) => !hosts.includes(h))
  const state = { domain: name, hosts, updatedAt: now.toISOString() }
  await writeJsonAtomic(file, state)
  return {
    domain: name,
    stateFile: file,
    firstRun: !prev.updatedAt,
    total: hosts.length,
    added,
    removed,
    previousUpdatedAt: prev.updatedAt || '',
    updatedAt: state.updatedAt,
  }
}