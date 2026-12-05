/**
 * 被动爬虫（v3）
 *
 * 只跟着页面里已有的链接走，不发字典、不猜路径：
 *   - 起点页 → 同源 <a href> → 逐层 BFS（depth/maxPages 限制）
 *   - robots.txt / sitemap.xml 里的 URL 作为补充种子
 *   - 每页抽 forms、JS 里的接口与参数
 *
 * 用途：给扫描器提供"真实存在的入口"，比目录爆破噪音低得多，也适合先做资产盘点。
 */
import { extractEndpoints, extractForms, extractLinks, extractTitle } from './recon.js'
import { normalizeUrl, truncate } from './util.js'

function sameOrigin(a, b) {
  try {
    return new URL(a).origin === new URL(b).origin
  } catch {
    return false
  }
}

async function robotsAndSitemap(http, seed) {
  const origin = new URL(seed).origin
  const urls = []
  let robots = ''
  try {
    const res = await http.get(`${origin}/robots.txt`, { redirect: false })
    if (res.status === 200) {
      robots = res.text || ''
      for (const line of robots.split('\n')) {
        const m = line.match(/^\s*(?:Disallow|Allow)\s*:\s*(\S+)/i)
        if (m && m[1] !== '/' && m[1] !== '') urls.push(`${origin}${m[1].startsWith('/') ? '' : '/'}${m[1]}`)
      }
    }
  } catch {
    /* robots 不可用不影响 */
  }
  try {
    const res = await http.get(`${origin}/sitemap.xml`, { redirect: false })
    if (res.status === 200) {
      for (const m of String(res.text).matchAll(/<loc>\s*([^<\s]+)\s*<\/loc>/gi)) urls.push(m[1])
    }
  } catch {
    /* sitemap 同上 */
  }
  return { urls: [...new Set(urls)], robots: truncate(robots, 2000) }
}

/**
 * @param {object} opts {http, seed, maxPages=100, depth=2, sameOriginOnly=true, useSitemap=true}
 */
export async function crawlSite({ http, seed, maxPages = 100, depth = 2, sameOriginOnly = true, useSitemap = true } = {}) {
  const start = normalizeUrl(seed)
  if (!start) throw new Error(`非法 seed：${seed}`)
  const seedUrl = start.href
  const extras = useSitemap ? await robotsAndSitemap(http, seedUrl) : { urls: [], robots: '' }

  const queue = [{ url: seedUrl, depth: 0 }]
  for (const url of extras.urls) queue.push({ url, depth: 1 })
  const seen = new Set()
  const pages = []
  const errors = []
  const forms = []
  const endpoints = new Set()
  const params = new Set()

  while (queue.length && pages.length < maxPages) {
    const { url, depth: level } = queue.shift()
    if (seen.has(url) || seen.size >= maxPages * 4) continue
    seen.add(url)
    let res
    try {
      res = await http.get(url, { redirect: false })
    } catch (error) {
      errors.push({ url, error: error.message })
      continue
    }
    const text = res.text || ''
    const pageForms = extractForms(text, res.url)
    for (const form of pageForms) forms.push(form)
    const assets = extractEndpoints(text, { base: res.url })
    for (const endpoint of assets.endpoints) endpoints.add(endpoint)
    for (const param of assets.params) params.add(param)
    const links = extractLinks(text, res.url).filter((l) => !sameOriginOnly || sameOrigin(l, seedUrl))
    pages.push({
      url: res.url,
      status: res.status,
      title: extractTitle(text),
      length: res.length,
      links: links.length,
      forms: pageForms.length,
    })
    if (level < depth) {
      for (const link of links) if (!seen.has(link)) queue.push({ url: link, depth: level + 1 })
    }
  }

  return {
    seed: seedUrl,
    total: pages.length,
    pages,
    urls: pages.map((p) => p.url),
    forms,
    endpoints: [...endpoints].slice(0, 500),
    params: [...params].slice(0, 200),
    robots: extras.robots,
    errors,
  }
}

export function summarizeCrawl(result, limit = 20) {
  const lines = [
    `crawl ${result.seed}  pages=${result.total}  forms=${result.forms.length}  endpoints=${result.endpoints.length}`,
  ]
  for (const page of result.pages.slice(0, limit)) lines.push(`  ${page.status}  ${page.url}  ${truncate(page.title || '', 40)}`)
  if (result.params.length) lines.push(`params: ${result.params.slice(0, 20).join(', ')}`)
  if (result.errors.length) lines.push(`errors: ${result.errors.length}`)
  return lines.join('\n')
}