# 上游调研与许可证兼容说明

本文件回答三个问题：**参考了谁、许可证是什么、到底复用了什么**。

结论先说：三个上游全部只做"思路借鉴"或"协议对接"，**本仓库不包含它们的任何源码**，因此 MIT 发布不产生许可证冲突。

---

## 1. dsh-purge（dsh-purge-community）

| 项 | 事实 |
|---|---|
| 包名 / 版本 | `dsh-purge-community` 1.7.26（npm 分发包，profile 里以 tarball 安装） |
| 许可证 | **MIT**（`package.json` 字段 + `LICENSE` 文件） |
| 仓库 | `github.com/kingcharleslzy-ai/dsh-purge` |
| 形态 | DSH bundle：`cordis.patch.yml` + `lib/index.js` + `bin/` + `presets/` + `skills/` + 前端 `client.js` |
| 运行时依赖 | `yaml`（唯一） |

### 公开能力（从包内 `lib/`、`bin/`、`presets/`、`test/` 归纳）

- **提示词注入通道**：写 `$DSH_HOME/prompt-inject.md`，宿主启动时读入；带标记块，可摘除。
- **规则管理**：多段提示词（post-prompt / rules）组合、开关、优先级。
- **审计**：`audit.jsonl` 记录动作；插件目录下另有 `applied.json`、`override-state.json` 等状态文件。
- **本机备份与回滚**：对 `lib/index.js` 等宿主文件做 `.dshpurge.bak` 备份，支持还原。
- **自检 / 诊断**：`bin/dsh-purge.js diagnose`、`bin/community.js diagnose`。
- **presets**：`unrestricted` / `redteam` 两套预设；后者带 24 个红队 skill（侦察、隧道、凭据、横向等）。
- **证据/账本相关的 redteam 模块**：`lib/redteam/{store,tools,ui}.js`，把"演练"建模成有状态对象。
- **兼容性矩阵**：`dsh.compatibility.dshReleases` 声明哪些宿主版本可用。
- **测试规模**：`package.json` 的 `test` 脚本列出 100+ 个 `node --test` 文件，覆盖安装、升级、审批、注入、回滚等。

### 本仓库复用什么

| 借鉴点 | 本仓库实现 | 是否复制代码 |
|---|---|---|
| `prompt-inject.md` 作为 operator 通道 | `lib/inject.js`：`PEEL` 标记块、`.peel-bak` 备份、幂等写入、精确摘除 | **否**，重写 |
| `audit.jsonl` 逐行记录 | `lib/audit.js`：额外加**哈希链**与 `verify()` | **否**，重写 |
| 状态自检 | `peel_doctor` / `peel_status` | **否** |
| 兼容性声明 | `package.json` 的 `dsh.compatibility` | 字段同名，属通用约定 |
| 预设思路 | `examples/` 里的 scope/config 模板 | **否** |

### 有意不做的部分

- 不接管系统提示词、不改审批策略、不 patch 宿主文件。peel 只追加一段 `peel:brief`，卸载即消失。
- 不复制 `presets/redteam` 的 skill 文本（那是上游作者的表述与结构）。

### 许可证义务

MIT → MIT：即使复制也只需保留版权与许可声明。本项目未复制，仍在 [NOTICE.md](../NOTICE.md) 致谢。

---

## 2. REA（rea-agents，morluto/rea）

| 项 | 事实 |
|---|---|
| 包名 / 版本 | `rea-agents` 7.0.0（`npm i -g rea-agents`） |
| 许可证 | **MIT**（本地已安装包的 `package.json` 字段） |
| 仓库 | `github.com/morluto/rea` |
| 形态 | 逆向工程 MCP 服务器（`rea mcp`），本地 stdio |
| 可选原生引擎 | Ghidra / IDA / JEB / Kuna / Hopper（通过环境变量接入） |

### 公开能力（从 `tools/list` 与本机 MCP 工具面归纳，节选）

- **二进制**：`open_binary`、`binary_overview`、`list_procedures/segments/names/strings`、`analyze_function`、`procedure_pseudo_code`、`call_graph`、`xrefs`、`read_bytes`、`search_bytes`。
- **制品**：`inspect_artifact`、`extract_artifact`、`inspect_macho`、`inspect_pe_imports`、`inspect_elf_dependencies`、`inspect_apk_signature`、`inspect_uefi_firmware`、`extract_firmware`。
- **Web/JS**：`analyze_javascript_application`、`analyze_web_bundle`、`inspect_web_page`、`capture_browser_scenario`、`compare_web_captures`。
- **动态/运行时**：`start_frida_session`、`instrument_with_frida`、`start_gdb_session`、`start_rizin_debug_session`、`observe_native_calls`。
- **证据模型**：所有结果带 `Evidence`/`Unknown`、可 `export_evidence_bundle`、`compare_bundles`、`replay` 语义。
- **AgentEnv**：`start_build_computer`、`mark_build_checkpoint`、`export_build_environment`、`check_build_task` —— 从真实应用构建可复现环境。

### 本仓库复用什么

| 借鉴点 | 本仓库实现 | 是否复制代码 |
|---|---|---|
| MCP 客户端握手与 `tools/call` | `lib/rea.js`：initialize → initialized → tools/list → tools/call | **否**，按 MCP 规范自行实现 |
| "证据要能指回" | 报告里的 `evidence` 字段与账本 seq 对应 | 概念层面 |
| 工具名不写死 | `peel_rea action=tools` 动态拉清单 | **否** |
| 版本探测 | `binary_session` 式的能力探测（`describe()`） | 概念层面 |

### 为什么只走协议

1. **许可证隔离**：即使上游换许可证，协议对接不受影响；
2. **体积**：REA 依赖 Ghidra/JDK，几十 GB；peel 本体零依赖；
3. **稳定性**：上游 274 个工具的命名会演进，写死调用必然腐化。

### 许可证义务

MIT → MIT。协议调用不构成衍生作品；仍在 NOTICE 致谢。

---

## 3. Scrapling（D4Vinci/Scrapling）

| 项 | 事实 |
|---|---|
| 包名 / 版本 | `scrapling`，0.3.x（0.3.14 为调研时最新；0.3 起要求 Python ≥ 3.10） |
| 许可证 | **BSD-3-Clause**（PyPI 分类器 `License :: OSI Approved :: BSD License`；仓库 LICENSE 为 BSD-3-Clause） |
| 仓库 | `github.com/D4Vinci/Scrapling` |
| 形态 | Python 库 + CLI + MCP server + Agent Skill |

### 公开能力（摘自 PyPI 项目描述）

- **取页**：`Fetcher`（HTTP，TLS 指纹伪装、HTTP/3）、`StealthyFetcher`（Playwright Chromium / Chrome，反爬）、`PlaywrightFetcher`/`DynamicFetcher`（动态渲染）。
- **解析**：CSS / XPath / 文本 / 正则；自适应元素追踪（网站改版后按相似度重定位）、相似元素匹配。
- **爬取**：Spider 框架（并发、AutoThrottle、暂停/恢复、流式）、`LinkExtractor`、`CrawlSpider/SitemapSpider/XMLFeedSpider/CSVFeedSpider`。
- **会话**：`FetcherSession` / `StealthySession`、`ProxyRotator`、DoH 防 DNS 泄漏、CDP 远程浏览器、后台 API 抓包（`record_requests`）。
- **导出**：JSON / JSONL / CSV / XML；`page.markdown()` 直接产 LLM 友好文本。
- **合规开关**：`robots_txt_obey` 可选。

### 本仓库复用什么

| 借鉴点 | 本仓库实现 | 是否复制代码 |
|---|---|---|
| 取页引擎分层（http / stealth / playwright） | `scrapling.engine` 三档 + 自动降级 | **否** |
| 统一 JSON 结果 | `{ok,status,title,text,links,bytes,engine}` | **否** |
| 未装即降级 | `urllib` 兜底，协议不变 | **否** |
| 反爬意识 | `lib/evade.js` 的 UA/Client-Hints 档与抖动 | **否**，独立实现 |

### 为什么走子进程

1. **许可证**：BSD-3 的代码留在 Python 侧，本仓库 MIT 无需额外条款；若内联移植，需在分发物中保留 BSD 版权与免责声明，还容易被误认为"官方移植"。
2. **依赖**：`curl_cffi`、Playwright 体积大、平台相关；做成可选依赖，用户自己 venv 管理。
3. **崩溃隔离**：畸形页面打死 worker 不影响 agent 运行时。

### 许可证义务

BSD-3-Clause 要求" redistributions 保留版权声明、条款与免责声明"。本项目**不分发** Scrapling 二进制或源码，只在用户机器上通过 `pip install` 获取；仍在上游安装时自动保留其 LICENSE。为清晰起见，[NOTICE.md](../NOTICE.md) 中列明上游项目与许可证类型。

---

## 4. 许可证兼容矩阵

| 组合 | 结论 | 说明 |
|---|---|---|
| MIT（本项目）+ MIT（dsh-purge / REA） | ✅ 兼容 | 保留声明即可 |
| MIT + BSD-3-Clause（Scrapling） | ✅ 兼容 | 子进程调用，不分发 |
| MIT + GPL/AGPL | ❌ 未使用 | 本仓库不含任何 copyleft 代码 |
| MIT + 商业闭源（用户自带的 Ghidra/IDA） | ✅ 边界清晰 | 用户自行安装与授权 |

`npm ls --prod` 应只剩零个运行时依赖；`python/requirements.txt` 全部可选。

---

## 5. 升级策略

| 上游 | 变化 | 本仓库影响 | 动作 |
|---|---|---|---|
| Scrapling 0.4 | API 改名 | `python/peel_scrapling/worker.py` 的 `_fetch_with_scrapling` 用 `getattr` 探测，失败降级 urllib | 无需改 Node 侧 |
| REA 8 | 工具改名 | 只有 `open/analyze/web` 三个便利方法可能失效；`action=call` 永远可用 | `peel_rea action=tools` 核对后改三个方法 |
| dsh-purge | 换注入标记 | 无影响（各写各的块） | 无 |
| DSH 宿主 | section/tools API 变更 | `index.js` 每个挂载点独立 try/catch | 看 `peel_status.errors` 定位到具体层 |

## 6. 致谢

- **dsh-purge-community**（kingcharleslzy-ai 及贡献者）：`prompt-inject.md` 通道与 `audit.jsonl` 的实践启发了本项目的注入层与账本层。
- **REA / rea-agents**（morluto）：把"逆向证据链"工程化的思路，直接影响了 `Finding.evidence` 与账本的设计。
- **Scrapling**（Karim Shoair / D4Vinci）：取页引擎分层与"未装即降级"的取舍。
- **Cordis / DeepSeek Harness**：插件生命周期与 `inject` 机制。

---

## 7. 能力映射（v1.1.0）

### 7.1 Scrapling → peel worker

| peel 的 op | 对应上游能力 | 参数 |
|---|---|---|
| `fetch` | `Fetcher.get` / `StealthyFetcher.fetch` / `PlaywrightFetcher` | `engine`, `selector(s)`, `markdown`, `cookies`, `headers`, `proxy`, `timeoutMs` |
| `crawl` | 自建 BFS（worker 内），链接来自上游解析或正则 | `depth`, `limit`, `sameOrigin` |
| `extract` | `Selector.css(...)::text / ::attr(...)` | `html`, `selectors` |
| `session` | 复用 Cookie 的多页顺序取回（不依赖 `FetcherSession`，跨版本稳定） | `urls`, `cookies`, `limit` |
| `screenshot` | `StealthyFetcher` 的 `screenshot=True` | `outputPath` |
| `status` | 反射探测 `fetchers` 里可用的类 | – |

Scrapling 0.5.x 实测：`fetchers` 暴露 `Fetcher`、`StealthyFetcher`、`AsyncFetcher`（无 `PlaywrightFetcher`），worker 用 `getattr` 探测，缺哪个就返回 `SCRAPLING_MISSING`，不会因版本差异崩掉。

### 7.2 REA → peel 能力封装

| peel 的 action | 上游工具 | 备注 |
|---|---|---|
| `open` / `overview` | `open_binary` / `binary_overview` | 打开后同一会话内连续调用 |
| `list` / `strings` | `list_procedures` / `list_strings` | |
| `analyze` / `pseudo` | `analyze_function` / `procedure_pseudo_code` | 超时放大到 2–3 分钟 |
| `xrefs` | `xrefs` | |
| `inspect` / `extract` | `inspect_artifact` / `extract_artifact` | 输出落 `.peel/artifacts` |
| `web` / `bundle` | `analyze_javascript_application` / `analyze_web_bundle` | bundle 需要 CDP 端点 + target |
| `triage` | 上述组合 | 三段式，单步失败不中断 |
| `unknowns` / `evidence` | `list_unknowns` / `export_evidence_bundle` | 证据链 |
| `manifest` | `tools/list` + 关键字分类 | 本机实测 274 个工具，归入 web/debug/artifact/binary/evidence/devenv |

### 7.3 运行时版本约束

- `rea-agents` 要求 Node 22.x ≥ 22.23.4、24.x ≥ 24.22.1、26.12.1+；本机宿主是 24.22.0，差一个 patch 就拒绝启动。
  因此 `resolveReaCommand()` 会挑 `~/rea/node-v*` 里兼容的 node，并用 `isSupportedReaNode()` 校验；失败时把上游 stderr 拼进错误信息。
- Scrapling 0.3+ 要求 Python ≥ 3.10；0.5.2 在 Python 3.14 上可安装（`[fetchers]` 额外依赖 `curl_cffi`，缺了则只走 urllib，`status.engines.http=false` 会如实反映）。