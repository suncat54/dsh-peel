"""peel_scrapling —— dsh-peel 的 Python 抓取 worker。

进程协议（stdin 一行 JSON → stdout 一行 JSON）：

    {"op": "fetch", "url": "https://example.com", "engine": "auto", ...}
    {"ok": true, "url": "...", "status": 200, "title": "...", "text": "...", ...}

支持的操作（ops）：
    status     环境与引擎探测
    fetch      单页取回（可选 selector / markdown / cookies / 等待选择器）
    crawl      同源 BFS（depth/limit）
    extract    在给定 HTML 上做选择器抽取（离线，不发请求）
    session    多 URL 复用 Cookie 会话顺序取回
    screenshot 截图（需要 scrapling + 浏览器；否则返回结构化错误）

设计约束：
  * 只做"取页面 + 抽取"，不做漏洞判定（判定在 Node 侧，保证报告可复现）；
  * scrapling 是可选依赖：没装就退回 urllib，协议不变；
  * 任何异常都转成 {"ok": false, "code": ..., "error": ...}，绝不因栈回溯污染 stdout。
"""

from __future__ import annotations

import base64
import json
import os
import re
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from html import unescape
from typing import Any

__version__ = "3.1.0"

DEFAULT_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)

TITLE_RE = re.compile(r"<title[^>]*>([\s\S]{0,400}?)</title>", re.I)
LINK_RE = re.compile(r"<a\s[^>]*href=[\"']([^\"']+)[\"']", re.I)
SCRIPT_RE = re.compile(r"<(script|style)[\s\S]*?</\1>", re.I)
TAG_RE = re.compile(r"<[^>]+>")
WS_RE = re.compile(r"[ \t\r\f\v]+")
HEADING_RE = re.compile(r"<h([1-6])[^>]*>([\s\S]*?)</h\1>", re.I)
PARA_RE = re.compile(r"<(p|div|li|tr)[^>]*>([\s\S]*?)</\1>", re.I)
BR_RE = re.compile(r"<br\s*/?>", re.I)
IMG_RE = re.compile(r"<img\s[^>]*alt=[\"']([^\"']*)[\"'][^>]*>", re.I)

OPS = ("status", "fetch", "crawl", "extract", "session", "screenshot")


def _emit(payload: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(payload, ensure_ascii=False, separators=(",", ":")) + "\n")
    sys.stdout.flush()


def _clean_text(html: str) -> str:
    body = SCRIPT_RE.sub(" ", html)
    body = TAG_RE.sub(" ", body)
    body = unescape(body)
    body = WS_RE.sub(" ", body)
    body = re.sub(r"\n\s*\n+", "\n", body)
    return body.strip()


def _title(html: str) -> str:
    m = TITLE_RE.search(html)
    return re.sub(r"\s+", " ", unescape(m.group(1))).strip() if m else ""


def _links(html: str, base: str, same_origin: bool) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    base_parts = urllib.parse.urlsplit(base)
    for raw in LINK_RE.findall(html):
        try:
            absolute = urllib.parse.urljoin(base, raw)
        except ValueError:
            continue
        parts = urllib.parse.urlsplit(absolute)
        if parts.scheme not in ("http", "https"):
            continue
        if same_origin and (parts.netloc != base_parts.netloc):
            continue
        absolute = urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path, parts.query, ""))
        if absolute not in seen:
            seen.add(absolute)
            out.append(absolute)
    return out


def _to_markdown(html: str) -> str:
    """scrapling 不可用时的轻量 HTML→Markdown；够喂给模型，不做完整实现。"""
    body = SCRIPT_RE.sub(" ", html)

    def heading(m: re.Match[str]) -> str:
        level = int(m.group(1))
        text = _clean_text(m.group(2))
        return f"\n{'#' * level} {text}\n"

    body = HEADING_RE.sub(heading, body)
    body = BR_RE.sub("\n", body)
    body = IMG_RE.sub(lambda m: f"![{m.group(1)}]()", body)
    body = re.sub(
        r"<a\s[^>]*href=[\"']([^\"']+)[\"'][^>]*>([\s\S]*?)</a>",
        lambda m: f"[{_clean_text(m.group(2))}]({m.group(1)})",
        body,
        flags=re.I,
    )
    body = PARA_RE.sub(lambda m: f"\n{_clean_text(m.group(2))}\n", body)
    body = TAG_RE.sub(" ", body)
    body = unescape(body)
    body = re.sub(r"[ \t]+", " ", body)
    body = re.sub(r"\n{3,}", "\n\n", body)
    return body.strip()


# ── scrapling 探测 ─────────────────────────────────────────────────────
class ScraplingUnavailable(RuntimeError):
    pass


def _scrapling_module():
    try:
        import scrapling  # noqa: F401
    except Exception as exc:  # pragma: no cover - 环境相关
        raise ScraplingUnavailable(str(exc)) from exc
    return scrapling


def _has(name: str) -> bool:
    try:
        from scrapling import fetchers  # type: ignore

        return hasattr(fetchers, name)
    except Exception:  # noqa: BLE001
        return False


def _scr_kwargs(opts: dict[str, Any], timeout_s: float) -> dict[str, Any]:
    kwargs: dict[str, Any] = {}
    ua = str(opts.get("userAgent") or "")
    cookies = opts.get("cookies") or None
    headers = dict(opts.get("headers") or {})
    if ua:
        headers.setdefault("User-Agent", ua)
    if headers:
        kwargs["headers"] = headers
    if cookies:
        kwargs["cookies"] = cookies
    if opts.get("proxy"):
        kwargs["proxy"] = str(opts["proxy"])
    kwargs["timeout"] = timeout_s
    return kwargs


def _fetch_with_scrapling(url: str, engine: str, opts: dict[str, Any]) -> dict[str, Any]:
    """用 scrapling 抓取。不同版本 API 有差异，用防御式取值。"""
    _scrapling_module()
    from scrapling import fetchers  # type: ignore

    timeout_s = max(1.0, float(opts.get("timeoutMs") or 30000) / 1000.0)
    kwargs = _scr_kwargs(opts, timeout_s)

    if engine == "stealth":
        client = getattr(fetchers, "StealthyFetcher", None)
        if client is None:
            raise ScraplingUnavailable("当前 scrapling 版本没有 StealthyFetcher")
        fetch = getattr(client, "fetch", None) or getattr(client, "get")
        response = fetch(url, **kwargs)
    elif engine == "playwright":
        client = getattr(fetchers, "PlaywrightFetcher", None) or getattr(fetchers, "DynamicFetcher", None)
        if client is None:
            raise ScraplingUnavailable("当前 scrapling 版本没有 PlaywrightFetcher")
        fetch = getattr(client, "fetch", None) or getattr(client, "get")
        response = fetch(url, **kwargs)
    else:
        client = getattr(fetchers, "Fetcher", None)
        if client is None:
            raise ScraplingUnavailable("当前 scrapling 版本没有 Fetcher")
        fetch = getattr(client, "get", None) or getattr(client, "fetch")
        response = fetch(url, **kwargs)

    status = int(getattr(response, "status", 0) or getattr(response, "status_code", 0) or 0)
    html = getattr(response, "html_content", None) or getattr(response, "text", "") or ""
    if isinstance(html, bytes):
        html = html.decode("utf-8", "replace")
    return {"status": status, "html": str(html), "engine": f"scrapling:{engine}", "response": response}


def _fetch_with_urllib(url: str, opts: dict[str, Any]) -> dict[str, Any]:
    timeout_ms = int(opts.get("timeoutMs") or 30000)
    ua = str(opts.get("userAgent") or DEFAULT_UA)
    cookies = opts.get("cookies") or {}
    cookie_header = "; ".join(f"{k}={v}" for k, v in cookies.items()) if isinstance(cookies, dict) else ""
    headers = {
        "User-Agent": ua,
        "Accept": "text/html,application/xhtml+xml,*/*;q=0.8",
        **{str(k): str(v) for k, v in (opts.get("headers") or {}).items()},
    }
    if cookie_header:
        headers["Cookie"] = cookie_header
    handlers = []
    proxy = str(opts.get("proxy") or "")
    if proxy:
        handlers.append(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
    if opts.get("insecureTls"):
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        handlers.append(urllib.request.HTTPSHandler(context=ctx))
    opener = urllib.request.build_opener(*handlers) if handlers else urllib.request.build_opener()
    request = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with opener.open(request, timeout=max(1.0, timeout_ms / 1000.0)) as resp:
            raw = resp.read(4 * 1024 * 1024)
            charset = resp.headers.get_content_charset() or "utf-8"
            return {
                "status": int(resp.status),
                "html": raw.decode(charset, "replace"),
                "engine": "urllib",
                "headers": dict(resp.headers),
            }
    except urllib.error.HTTPError as exc:
        body = exc.read(256 * 1024) if hasattr(exc, "read") else b""
        return {"status": int(exc.code), "html": body.decode("utf-8", "replace"), "engine": "urllib", "headers": {}}


def _fetch(url: str, engine: str, opts: dict[str, Any]) -> dict[str, Any]:
    """按引擎优先级取页；返回 {status, html, engine, notes}。"""
    notes: list[str] = []
    order = [engine] if engine in ("http", "stealth", "playwright") else ["http", "stealth"]
    result = None
    for name in order:
        try:
            if name in ("stealth", "playwright"):
                result = _fetch_with_scrapling(url, name, opts)
            else:
                try:
                    result = _fetch_with_scrapling(url, "http", opts)
                except ScraplingUnavailable as exc:
                    notes.append(f"scrapling 不可用: {exc}")
                    result = _fetch_with_urllib(url, opts)
            break
        except Exception as exc:  # noqa: BLE001
            notes.append(f"{name}: {exc}")
            result = None
            continue
    if result is None:
        # 最后一搏：urllib
        try:
            result = _fetch_with_urllib(url, opts)
            notes.append("fallback: urllib")
        except Exception as exc:  # noqa: BLE001
            raise RuntimeError("; ".join(notes) or str(exc)) from exc
    result["notes"] = notes
    return result


# ── 选择器抽取 ─────────────────────────────────────────────────────────
SELECTOR_ATTR_RE = re.compile(r"::attr\(([\w-]+)\)")


def _normalize_specs(selectors: Any) -> dict[str, dict[str, Any]]:
    """把 {"a": "a.link", "b": {"selector": ".x", "attr": "href"}} 统一成 dict 形式。"""
    out: dict[str, dict[str, Any]] = {}
    if not isinstance(selectors, dict):
        return out
    for name, spec in selectors.items():
        if isinstance(spec, str):
            attr = None
            m = SELECTOR_ATTR_RE.search(spec)
            if m:
                attr = m.group(1)
                spec = SELECTOR_ATTR_RE.sub("", spec)
            out[str(name)] = {"selector": spec, "attr": attr, "all": True}
        elif isinstance(spec, dict) and spec.get("selector"):
            out[str(name)] = {
                "selector": str(spec["selector"]),
                "attr": (str(spec["attr"]) if spec.get("attr") else None),
                "all": bool(spec.get("all", True)),
            }
    return out


def _extract_with_scrapling(html: str, specs: dict[str, dict[str, Any]]) -> dict[str, Any]:
    from scrapling import Selector  # type: ignore

    page = Selector(html)
    out: dict[str, Any] = {}
    for name, spec in specs.items():
        sel = spec["selector"]
        if spec.get("attr"):
            values = page.css(f"{sel}::attr({spec['attr']})").getall()
        else:
            values = page.css(f"{sel}::text").getall()
        values = [v.strip() for v in values if str(v).strip()]
        out[name] = values if spec.get("all") else (values[0] if values else None)
    return out


def _regex_select(html: str, selector: str) -> list[str]:
    """极简 CSS 子集：tag、.class、#id、tag.class、tag#id。返回 outerHTML 片段。"""
    selector = selector.strip()
    if not selector:
        return []
    m = re.fullmatch(r"([a-zA-Z][\w-]*)?(?:([.#])([\w-]+))?", selector)
    if not m:
        return []
    tag, kind, value = m.group(1), m.group(2), m.group(3)
    tag_part = tag or r"[a-zA-Z][\w-]*"
    if kind == "." and value:
        attrs = r"[^>]*class=[\"'][^\"']*\b" + re.escape(value) + r"\b[^\"']*[\"'][^>]*"
    elif kind == "#" and value:
        attrs = r"[^>]*id=[\"']" + re.escape(value) + r"[\"'][^>]*"
    else:
        attrs = r"[^>]*"
    pattern = re.compile(rf"<({tag_part}){attrs}>([\s\S]*?)</\1>", re.I)
    return [m0.group(0) for m0 in pattern.finditer(html)]


def _extract_fallback(html: str, specs: dict[str, dict[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for name, spec in specs.items():
        fragments = _regex_select(html, spec["selector"])
        values: list[str] = []
        for frag in fragments:
            if spec.get("attr"):
                m = re.search(rf"{re.escape(spec['attr'])}=[\"']([^\"']*)[\"']", frag, re.I)
                if m:
                    values.append(m.group(1))
            else:
                values.append(_clean_text(frag))
        values = [v for v in values if v]
        out[name] = values if spec.get("all", True) else (values[0] if values else None)
    return out


def _extract(html: str, selectors: Any) -> dict[str, Any]:
    specs = _normalize_specs(selectors)
    if not specs:
        return {}
    try:
        return _extract_with_scrapling(html, specs)
    except Exception:  # noqa: BLE001
        return _extract_fallback(html, specs)


# ── ops ────────────────────────────────────────────────────────────────
def op_fetch(task: dict[str, Any]) -> dict[str, Any]:
    url = str(task.get("url") or "")
    if not url.startswith(("http://", "https://")):
        return {"ok": False, "code": "BAD_URL", "error": f"非法 URL: {url}"}
    started = time.time()
    try:
        result = _fetch(url, str(task.get("engine") or "auto"), task)
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "code": "FETCH_FAILED", "error": str(exc)}

    html = result["html"]
    payload: dict[str, Any] = {
        "ok": True,
        "url": url,
        "status": result["status"],
        "engine": result["engine"],
        "title": _title(html),
        "text": _clean_text(html)[:200000],
        "links": _links(html, url, True)[:500],
        "bytes": len(html.encode("utf-8", "replace")),
        "elapsedMs": int((time.time() - started) * 1000),
        "notes": result.get("notes", []),
        "scrapling": not result["engine"].startswith("urllib"),
    }
    if task.get("markdown"):
        page = result.get("response")
        markdown = ""
        if page is not None and hasattr(page, "markdown"):
            try:
                markdown = str(page.markdown())
            except Exception:  # noqa: BLE001
                markdown = ""
        payload["markdown"] = (markdown or _to_markdown(html))[:200000]
    if task.get("selector"):
        payload["selected"] = _extract(html, {"_": str(task["selector"])}).get("_", [])
    if task.get("selectors"):
        payload["extracted"] = _extract(html, task.get("selectors"))
    if task.get("headers"):
        payload["responseHeaders"] = result.get("headers", {})
    return payload


def op_crawl(task: dict[str, Any]) -> dict[str, Any]:
    seed = str(task.get("url") or "")
    depth = max(0, int(task.get("depth") or 1))
    limit = max(1, min(200, int(task.get("limit") or 20)))
    same_origin = bool(task.get("sameOrigin", True))
    pages: list[dict[str, Any]] = []
    seen: set[str] = {seed}
    frontier = [seed]
    for _level in range(depth + 1):
        if not frontier or len(pages) >= limit:
            break
        next_frontier: list[str] = []
        for url in frontier:
            if len(pages) >= limit:
                break
            page = op_fetch({**task, "url": url})
            if not page.get("ok"):
                pages.append({"url": url, "status": 0, "error": page.get("error")})
                continue
            links = page.get("links", [])
            if not same_origin:
                links = _links(str(page.get("text", "")), url, False) or links
            pages.append(
                {
                    "url": url,
                    "status": page["status"],
                    "title": page["title"],
                    "links": links,
                    "bytes": page.get("bytes", 0),
                }
            )
            for link in links:
                if link in seen:
                    continue
                seen.add(link)
                next_frontier.append(link)
        frontier = next_frontier
    return {"ok": True, "seed": seed, "engine": "mixed", "pages": pages, "total": len(pages)}


def op_extract(task: dict[str, Any]) -> dict[str, Any]:
    html = str(task.get("html") or "")
    selectors = task.get("selectors") or {}
    specs = _normalize_specs(selectors)
    return {
        "ok": True,
        "title": _title(html),
        "text": _clean_text(html)[:100000],
        "selectors": specs,
        "extracted": _extract(html, selectors),
        "mode": "scrapling" if _has("Fetcher") else "fallback",
    }


def op_session(task: dict[str, Any]) -> dict[str, Any]:
    urls = [str(u) for u in (task.get("urls") or []) if str(u).startswith(("http://", "https://"))]
    if not urls:
        return {"ok": False, "code": "BAD_URL", "error": "session 需要 urls 数组"}
    limit = max(1, min(100, int(task.get("limit") or len(urls))))
    cookies = dict(task.get("cookies") or {})
    pages: list[dict[str, Any]] = []
    for url in urls[:limit]:
        page = op_fetch({**task, "url": url, "cookies": cookies})
        if page.get("ok"):
            pages.append({"url": url, "status": page["status"], "title": page["title"], "bytes": page.get("bytes", 0)})
        else:
            pages.append({"url": url, "status": 0, "error": page.get("error")})
    return {"ok": True, "engine": "session", "pages": pages, "total": len(pages), "cookiesUsed": list(cookies)}


def op_screenshot(task: dict[str, Any]) -> dict[str, Any]:
    url = str(task.get("url") or "")
    if not url.startswith(("http://", "https://")):
        return {"ok": False, "code": "BAD_URL", "error": f"非法 URL: {url}"}
    try:
        _scrapling_module()
    except ScraplingUnavailable as exc:
        return {
            "ok": False,
            "code": "SCRAPLING_MISSING",
            "error": str(exc),
            "hint": "pip install 'scrapling[fetchers]' && scrapling install",
        }
    try:
        from scrapling import fetchers  # type: ignore

        client = getattr(fetchers, "StealthyFetcher", None) or getattr(fetchers, "PlaywrightFetcher", None)
        if client is None:
            return {"ok": False, "code": "SCREENSHOT_UNSUPPORTED", "error": "当前 scrapling 版本无浏览器取页器"}
        fetch = getattr(client, "fetch", None) or getattr(client, "get")
        response = fetch(url, screenshot=True, **_scr_kwargs(task, 60.0))
        data = getattr(response, "screenshot", None)
        if data is None:
            return {"ok": False, "code": "SCREENSHOT_UNSUPPORTED", "error": "响应对象没有 screenshot 字段"}
        if isinstance(data, str):
            raw = base64.b64decode(data)
        else:
            raw = bytes(data)
        out_path = str(task.get("outputPath") or "")
        if out_path:
            os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
            with open(out_path, "wb") as fh:
                fh.write(raw)
        return {"ok": True, "url": url, "engine": "screenshot", "bytes": len(raw), "path": out_path}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "code": "SCREENSHOT_FAILED", "error": f"{type(exc).__name__}: {exc}"}


def op_status(task: dict[str, Any]) -> dict[str, Any]:
    info: dict[str, Any] = {
        "ok": True,
        "python": sys.version.split()[0],
        "worker": __version__,
        "ops": list(OPS),
        "scrapling": False,
        "engine": "urllib",
        "engines": {"http": False, "stealth": False, "playwright": False},
    }
    try:
        mod = _scrapling_module()
        info["scrapling"] = True
        info["scraplingVersion"] = getattr(mod, "__version__", "unknown")
        info["engine"] = "scrapling"
        info["engines"] = {
            "http": _has("Fetcher"),
            "stealth": _has("StealthyFetcher"),
            "playwright": _has("PlaywrightFetcher") or _has("DynamicFetcher"),
        }
    except ScraplingUnavailable as exc:
        info["hint"] = f"pip install 'scrapling[fetchers]'（当前：{exc}）"
    try:
        import curl_cffi  # type: ignore

        info["curl_cffi"] = getattr(curl_cffi, "__version__", "unknown")
    except Exception:  # noqa: BLE001
        info["curl_cffi"] = None
    return info


HANDLERS = {
    "status": op_status,
    "fetch": op_fetch,
    "crawl": op_crawl,
    "extract": op_extract,
    "session": op_session,
    "screenshot": op_screenshot,
}


def main() -> int:
    raw = sys.stdin.read()
    if not raw.strip():
        _emit({"ok": False, "code": "EMPTY_TASK", "error": "stdin 为空"})
        return 2
    try:
        task = json.loads(raw)
    except json.JSONDecodeError as exc:
        _emit({"ok": False, "code": "BAD_JSON", "error": str(exc)})
        return 2
    op = str(task.get("op") or "status")
    handler = HANDLERS.get(op)
    if handler is None:
        _emit({"ok": False, "code": "UNKNOWN_OP", "error": f"未知 op: {op}", "ops": list(HANDLERS)})
        return 2
    try:
        _emit(handler(task))
        return 0
    except Exception as exc:  # noqa: BLE001
        _emit({"ok": False, "code": "WORKER_EXCEPTION", "error": f"{type(exc).__name__}: {exc}"})
        return 1


if __name__ == "__main__":
    raise SystemExit(main())