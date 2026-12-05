# peel_scrapling

dsh-peel 的 Python 抓取 worker。**只用标准库也能跑**；装了 [Scrapling](https://github.com/D4Vinci/Scrapling) 后获得 TLS 指纹伪装、隐身浏览器与更完整的 CSS 选择器。

## 安装

```bash
# 最小：什么都不用装（urllib 兜底）
echo '{"op":"status"}' | PYTHONPATH=python python -m peel_scrapling

# 推荐（Python >= 3.10）
python -m venv .venv && . .venv/bin/activate    # Windows: .venv\Scripts\activate
pip install -r requirements.txt
scrapling install        # 需要浏览器渲染/截图时
```

Node 侧会自动设置 `PYTHONPATH` 并挑选解释器（Windows 上跳过 Microsoft Store 的 `python.exe` 占位，优先 `py`）。若想指定：

```bash
PEEL_PYTHON="C:\venvs\peel\Scripts\python.exe" peel fetch --action status
```

## 协议

stdin 一行 JSON → stdout 一行 JSON。日志只能走 stderr。

```bash
echo '{"op":"status"}' | PYTHONPATH=python python -m peel_scrapling
echo '{"op":"fetch","url":"https://example.com","markdown":true}' | PYTHONPATH=python python -m peel_scrapling
```

### 请求

| 字段 | 适用 op | 说明 |
|---|---|---|
| `op` | 全部 | `status` / `fetch` / `crawl` / `extract` / `session` / `screenshot` |
| `url` | fetch, crawl, screenshot | 必须 `http(s)://` |
| `urls` | session | 要顺序取回的 URL 列表 |
| `engine` | fetch, crawl, session | `auto`（默认）/ `http` / `stealth` / `playwright` |
| `selector` / `selectors` | fetch, extract | `selectors` 形如 `{"links":"a::attr(href)","rows":{"selector":".row","all":true}}` |
| `markdown` | fetch | 同时返回 `markdown` 字段 |
| `cookies` / `headers` | fetch, session | Cookie 字典 / 附加头 |
| `timeoutMs` | fetch, crawl, session, screenshot | 默认 30000 |
| `userAgent` / `proxy` | 同上 | 透传 |
| `depth` / `limit` / `sameOrigin` | crawl | 默认 1 / 20 / true |
| `html` | extract | 离线抽取，不发请求 |
| `outputPath` | screenshot | PNG 落盘路径 |

### 响应

```json
{
  "ok": true,
  "url": "https://example.com",
  "status": 200,
  "engine": "scrapling:http",
  "title": "Example Domain",
  "text": "…正文…",
  "links": ["https://example.com/x"],
  "markdown": "# Example Domain\n…",
  "extracted": {"links": ["/x"]},
  "bytes": 1256,
  "elapsedMs": 240,
  "notes": [],
  "scrapling": true
}
```

失败：

```json
{"ok": false, "code": "BAD_URL", "error": "非法 URL: not-a-url"}
```

| code | 含义 |
|---|---|
| `BAD_URL` | URL 不合法 |
| `FETCH_FAILED` | 所有引擎都失败（`notes` 里有每次的错因） |
| `SCRAPLING_MISSING` | 需要 Scrapling/浏览器的能力不可用 |
| `SCREENSHOT_UNSUPPORTED` | 当前 Scrapling 版本没有截图接口 |
| `WORKER_TIMEOUT` | Node 侧超时后 kill（由 Node 生成） |
| `WORKER_FAILED` | 非零退出（stderr 附在 Node 错误里） |

## status 的 engines

```json
{"ok": true, "scrapling": true, "scraplingVersion": "0.5.2",
 "engines": {"http": true, "stealth": true, "playwright": false},
 "ops": ["status", "fetch", "crawl", "extract", "session", "screenshot"]}
```

`engines` 是反射探测结果：Scrapling 0.5.x 暴露 `Fetcher` / `StealthyFetcher` / `AsyncFetcher`，没有 `PlaywrightFetcher`；缺 `curl_cffi` 时 `http` 会显示 `false`，此时 `fetch` 自动走 urllib。

## 引擎选择

```
engine=auto   → scrapling http（失败则 urllib；stealth 仅作回退）
engine=http   → scrapling Fetcher，失败则 urllib
engine=stealth→ StealthyFetcher（需要 playwright + 浏览器）
engine=playwright → PlaywrightFetcher / DynamicFetcher（新版可能没有）
```

类名与参数用 `getattr` 探测，版本升级不会直接崩，只会降级并给出 `notes`。

## 抽取与 Markdown

- `extract`：优先 `Selector.css('a::attr(href)').getall()`；不可用时用内置 CSS 子集（`tag`、`.class`、`#id`、`tag.class`、`tag#id`）匹配 outerHTML 再取文本/属性。
- `markdown`：优先 `page.markdown()`；否则内置轻量 HTML→Markdown（标题、链接、图片、段落、换行）。

## 为什么不做漏洞判定

判定需要"对照组 + 证据 + 可复现的账本序号"，这些都在 Node 侧（`lib/probe.js`）。Python 只负责取页与抽取，保持职责单一，也保证同一份 HTML 在两种引擎下得到同样的结论。

## 测试

```bash
python -m compileall -q python/peel_scrapling
echo '{"op":"status"}' | PYTHONPATH=python python -m peel_scrapling
```

Node 侧集成测试在 `test/scrapling.test.mjs`：status / fetch / markdown / extract / screenshot 降级；没有 Python 时 skip。