# Changelog

遵循 [Semantic Versioning](https://semver.org/lang/zh-CN/)。

## Unreleased

护栏与脱敏加固，补充 GraphQL 只读探测；新增一键只读评估编排与新手上手指南。

### Added

- **GraphQL 探测**（`checkGraphql`）：内省查询只读枚举类型与 queryType，命中出 low/confirmed；注册表第 13 项检查。
- **dry-run 模式**：`dryRun` / `PEEL_DRY_RUN` / `--dry-run` 开启时不联网，只记录计划中的请求并返回合成响应，用于授权前核对范围。
- **一键只读评估**（`lib/assessment.js`、`peel audit`）：串联指纹 → 同源收录 → 暴露面模板 → 无参数只读探测；命令级强制 `safeOnly`/`proofOnly`，不跑破坏性检查与利用链。
- **新手上手指南**（`docs/GETTING_STARTED.md`）：从环境自检、初始化作用域、dry-run 预演到出报告的分步流程与常见问题。
- 配置校验末尾汇总 `__warnings`：open/intense/放开只读证明/跳过 TLS 校验/限速为 0 等显式放宽项都会产生中文告警。
- baseline 增加 `preset` 检查：`intense` 不通过基线。

### Changed

- **作用域守卫**：非 http/https scheme、空 host 直接拒绝（防御性分支）。
- **脱敏扩充**：`Proxy-Authorization`、`X-Api-Key`、`X-Auth-Token`、`Set-Cookie`、`apikey`/`access_token` 参数整行/值打码；证据落档前先过脱敏再截断。
- 测试 +12（graphql、scheme/host、dry-run、代理/API Key/令牌/Set-Cookie 脱敏、配置告警、preset 基线、评估编排），总计 163。

## 3.1.0 — 2026-12-05

补齐全交付链：分级、CVSS、CVE 关联、会话、证据归档、交付包与复测。

### Added

- **三态+分级**（`lib/triage.js`）：open/confirmed/false-positive/fixed/accepted，报告按状态分区，误报与已修复进附录。
- **CVSS**（`lib/cvss.js`）：按检查项给默认向量与分数，报告正文带 CVSS；severity 与分数对齐。
- **CVE 关联**（`lib/vulndb.js`、`peel cve`）：10 类产品版本指纹 → 已知 CVE 线索（只读，不利用）。
- **登录会话**（`lib/auth.js`、`peel login`）：表单登录，Cookie 存本地，不保存口令。
- **证据归档**：`probe.saveEvidence` 把请求/响应写 `.peel/evidence/`；`probe.screenshot` 走 Scrapling 截图。
- **交付包**（`lib/bundle.js`、`peel export`）：report.md/json/sarif + findings + audit + triage + evidence + manifest（逐文件 sha256、账本校验）。
- **复测对比**（`peel diff`）：按 finding id 输出新增/已修复/仍存在。
- 测试：+7（cvss/triage/vulndb/auth/bundle/evidence），总计 151。

### Changed

- `report` 按 CVSS 排序，误报/已修复/接受风险分区展示；JSON/SARIF 同步带 cvss。
- `runtime.addFindings` 统一做 CVSS、证据归档与截图。
- 版本 3.0.0 → 3.1.0；README(EN)/SECURITY 同步。

## 3.0.0 — 2026-12-05

白帽化整改：fail-closed 默认、证据链、移除早期内部模块、补生态与工程配套。

### Changed（breaking）

- 默认 **fail-closed**：`scopeMode=guard`、`preset=balanced`（10 req/s、并发 8）、`safeOnly=true`、`proofOnly=true`；没有授权清单不发请求，`open`/`intense`/`safeOnly=false` 需显式开启。
- **移除早期内部限制模块**：与授权评估无关的旧模块及其工具开关、配置、文档已整体删除，当前仓库不含相关代码。
- 报告在 guard 模式下强制要求 `authorization.reference` 与 `expiresAt`；open 模式报告带 UNSCOPED 横幅。

### Added

- **证据链**（`lib/evidence.js`）：请求/响应摘要、响应 sha256、可粘贴 curl、敏感头脱敏；模板、xss、sqli、traversal 与全部 exploit 已接入。
- **proofOnly**：利用默认只回显固定 token/单行证明，SQLi 不取 version/user/database；`--full` 才取数据。
- **被动爬虫**（`lib/crawler.js`、`peel crawl`、`peel_crawl`）：同源 BFS + robots/sitemap + 表单/接口抽取。
- **HAR 导入**（`lib/har.js`、`peel import --har`、`peel_import`）：把 Burp/DevTools 流量读成入口清单。
- **外部模板**：`loadTemplates(dir)` + `--templates-dir`，团队可自带指纹库。
- **配置基线**（`lib/baseline.js`、`peel audit-config`、`peel_audit`）：检查 scope/授权/限速/safeOnly/TLS/明文代理口令/Cookie 落盘。

### Fixed

- README(EN) 测试数、SECURITY 支持版本、CLI/CONFIG 的旧默认值。

## 2.2.0 — 2026-12-05

把"实战三件套"补进工具：源站发现、WAF 指纹与绕过、资产簇与域名监控。

### Added

- **源站发现**（`lib/origin.js`、`peel recon origin`）：CDN IP 段（Cloudflare/Fastly/CloudFront/Akamai）+ CNAME 后缀识别；候选（主域/源站前缀/crt.sh）；常见端口打 IP + `Host` 头；标题/正文相似度/favicon 打分验证。
- **WAF 指纹与绕过**（`lib/waf.js`、`peel waf`、`probe waf|waf-bypass`）：14 家厂牌识别；6 个必拦载荷探拦截率；编码变体实测（大小写/注释/双重 URL/Unicode/全角/HTML 实体/路径变形），列出未拦截变体。
- **资产簇**（`lib/cluster.js`、`peel cluster`、`peel_cluster`）：标题 + script basename + favicon + generator 指纹，并查集聚类；crt.sh 增量监控，新子域落状态文件。
- `peel_scan` 开跑前先认 WAF，把厂牌与建议绕过编码写进报告首行。
- 测试：新增 `test/triad.test.mjs`（12 项），总计 142。

### Changed

- `probe` 注册表新增 `waf` / `waf-bypass` 两项检查。
- 版本 2.1.0 → 2.2.0。

## 2.1.0 — 2026-12-05

> ⚠️ 历史版本记录。本段的 open 默认、不限速、`safeOnly=false` 姿态已在 3.0.0 改为 fail-closed，以最新条目为准。

默认去掉清单与限制，改成"无限制"模式；白名单变成可选。

### Changed

- `scopeMode` 默认 `open`：不需要 `peel.scope.json`、不做目标校验、不检查授权到期。
- `open` 模式下请求预算/速率/并发预算全部归零（不限），`guard` 模式仍保留白名单与预算。
- `probe.safeOnly` 默认 `false`：`upload`/`creds` 不再默认拦截；要收口显式设 `true`。
- `peel init` 生成的配置改为 `scopeMode: open`；`peel scope check` 默认放行任意目标，`--scope-mode guard` 才按清单拒绝。
- CLI 不再要求 scope 文件存在（`scopeRequired=false`）。

### Notes

- 仍可用 `--scope-mode guard` + `peel.scope.json` 做白名单；报告会标注当前模式。
- 版本 2.0.0 → 2.1.0。

## 2.0.0 — 2026-12-05

> ⚠️ 历史版本记录。本版本曾含一个未随白帽工具发布的内部限制模块，已在 3.0.0 整体删除，当前仓库不含相关代码；以 3.1.0 条目与当前文档为准。

在评估工作台基础上补入高强度扫描、回显利用与内置逆向。

### Added

- **高强度扫描**（`lib/templates.js`、`lib/fuzz.js`、`peel scan`）：36 个模板（源码/配置泄露、Java 生态、中间件面板、调试端点）、180+ 目录字典、130+ 子域字典、80+ 参数、20+ 备份后缀；递归目录、备份排列、参数发现、方法探测。
- **回显利用**（`lib/exploit.js`、`peel exploit`）：LFI、命令注入回显、UNION 探列、SSTI 求值、上传回读、XXE 带外（3.1.0 起默认 proof-only）。
- **内置逆向**（`lib/rev.js`、`peel rev`）：PE/ELF/Mach-O/ZIP/APK/ASAR/DEX 解析、节区熵、导入导出、DT_NEEDED、dylib、打包器、字符串与敏感指标、解包，可选 objdump/readelf/strings/jadx。
- **测试**：129 项（新增 scan/exploit/rev 三组，含自造 PE/ELF/Mach-O/ZIP/ASAR 样本）。

### Changed

- `HttpClient` 的 `ratePerSecond=0` 表示不限速（此前会被 Math.max(1) 误当成 1 req/s）。
- 配置新增 `preset` / `scan` / `rev` / `features`；`http` 默认值在本版本为 intense（3.0.0 起收回为 balanced）。
- `identify()` 按扩展名区分 APK/IPA 与普通 ZIP；`readZipEntry` 支持 localOffset=0 的首个条目。

### Fixed

- ZIP 首条目读不出内容（falsy 判断把 0 当成缺失）。
- APK 不解 dex 字符串（kind 判断漏了 zip+classes.dex）。

## 1.1.0 — 2026-12-05

把 Scrapling 与 REA 从"薄桥"升级为**能力集**，并补齐运行时版本适配。

### Added

- **Scrapling 能力集**（`peel fetch --action` / `peel_fetch action=`）：`fetch`（selector / selectors / markdown / cookies / headers / proxy）、`crawl`、`extract`（离线选择器）、`session`（复用 Cookie 多 URL）、`screenshot`（浏览器截图落 `.peel/shots/`）、`status`（逐引擎探测）。
- **worker 重写**：`_extract` 优先走 Scrapling `Selector.css`，缺失时用内置 CSS 子集（tag / .class / #id）兜底；`_to_markdown` 轻量转换；`op_session`、`op_screenshot`、引擎 `getattr` 探测。
- **REA 能力集**（`peel rea` / `peel_rea action=`）：`tools`、`manifest`（按 web/debug/artifact/binary/evidence/devenv 归档）、`open`、`overview`、`list`、`strings`、`analyze`、`pseudo`、`xrefs`、`inspect`、`extract`、`web`、`bundle`、`triage`、`unknowns`、`evidence`、`call`。
- **REA 运行时适配**：`rea.node` / `REA_NODE`；入口模式自动在 `~/rea/node-v*` 里挑满足上游版本区间的解释器；`isSupportedReaNode()` 校验；进程退出时把上游 stderr 拼进错误。
- **REA manifest 分类**：本机 274 个工具 → binary 57 / artifact 96 / debug 60 / web 26 / devenv 19 / evidence 14 / other 0（`compare_*` 归入 evidence）。
- **测试**：新增假 MCP 服务（`test/fake-mcp-server.mjs`）与 `test/rea.test.mjs`（握手、调用、能力封装、triage、manifest、解析与关闭），scrapling 测试补 ops/extract/markdown/screenshot；总计 94 项。
- **文档**：CLI/CONFIG/PLUGIN-API/REUSE 增补能力映射与版本约束；`docs/REUSE.md` 新增第 7 节。

### Changed

- `ScraplingBridge.probe()` 用 `pythonBin` 区分"解释器可执行名"与 worker 报的 `python` 版本，避免两者混淆。
- `McpStdioClient` 支持 Windows `.cmd` 的 `shell` 启动，并在 `describe()` 里暴露 `via`。
- 版本号 1.0.0 → 1.1.0（package.json / `VERSION` / `TOOL_VERSION` / worker `__version__`）。

### Fixed

- 选择器兜底对无 class/id 的标签（如 `a`）匹配为空：`attrs` 缺省改为 `[^>]*`。
- `.x` / `div.x` 在兜底模式下取不到文本。

## 1.0.0 — 2026-12-05

首个公开版本。

### Added

- **作用域守卫**（`lib/scope.js`）：host / 通配子域 / CIDR / scheme / port / path 匹配，`exclude` 优先，授权到期拒绝，请求数、速率、并发、时间预算四道上限；`nearMiss` 提示被拒原因。
- **哈希链审计账本**（`lib/audit.js`）：`hash = sha256(prev + 稳定序列化正文)`，`verify()` 检测改行/删行/重排；超过 `maxBytes` 自动滚动。
- **零依赖 HTTP 客户端**（`lib/http.js`）：Cookie 罐、gzip/deflate/br、HTTP 与 HTTPS 代理（CONNECT 隧道）、重定向二次作用域校验、响应体截断、UA 轮换、抖动、可重试错误分类。
- **资产梳理**（`lib/recon.js`）：DNS/子域字典 + 泛解析检测、crt.sh、指纹与技术栈、404 基线目录探测、JS 接口/参数/疑似密钥提取、表单与链接、端口（须显式给端口）。
- **11 个对照实验式检查**（`lib/probe.js`）：headers、xss、sqli（布尔 + 时间）、ssrf（OAST）、idor、authbypass（10 种头 + 12 种路径变形）、jwt（alg=none / 弱密钥）、traversal、upload、openredirect、creds。统一 Finding 结构，带 `severity` / `confidence` / `evidence`。
- **本地 OAST**（`lib/oast.js`）：回环回调收集器，token 级命中统计。
- **Scrapling 桥**（`lib/scrapling.js` + `python/peel_scrapling`）：子进程 JSON 协议，`fetch` / `crawl` / `extract` / `status`；未装 Scrapling 时 urllib 兜底；Windows 上自动跳过 Store 占位 `python`。
- **REA MCP 桥**（`lib/rea.js`）：stdio JSON-RPC 握手、`tools/list`、`tools/call`，动态发现工具，不复制上游代码。
- **报告**（`lib/report.js`）：Markdown / JSON / SARIF 2.1.0 / HTML；含授权快照、审计校验结论、请求统计。
- **配置块落盘**（`lib/inject.js`）：`prompt-inject.md` 标记块，幂等写入、备份、精确摘除。
- **DSH 插件面**（`index.js`）：10 个工具 + `peel:brief` 段 + 懒加载 runtime + 卸载清理。
- **CLI**（`bin/peel.js`）：init / doctor / status / scope / recon / probe / fetch / rea / report / ledger / clean，`--json`、退出码 0/1/2/3。
- **测试**：80 项，离线，自带靶场（`test/fixture-server.mjs`），覆盖 11 个检查、作用域、账本篡改、注入幂等、worker 协议、CLI 退出码、插件工具面。
- **文档**：架构、CLI、配置、作用域、上游复用与许可证、插件 API、安全策略。
- **CI**：Node 18/20/22/24 × Ubuntu/Windows，Python 编译检查，release 自动打包。

### Notes

- 运行时零 npm 依赖；Python 全部可选。
- 未复制 dsh-purge / REA / Scrapling 的任何源码，仅借鉴思路与协议对接（见 `docs/REUSE.md`）。
- `upload` / `creds` 默认被 `probe.safeOnly` 拦住。