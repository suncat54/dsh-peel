# Changelog

遵循 [Semantic Versioning](https://semver.org/lang/zh-CN/)。

## 4.2.0 — 2026-12-06

主题：**攻击面补强 + 蓝队闭环** —— 补齐业务逻辑/云资产/客户端侧缺口，每条发现都给出攻击链映射、分层加固清单与可导出 IOC。

### Added

- **攻击面检查**（`lib/attack.js`，新），对标 Autorize / Turbo Intruder / Arjun / HPP 研究 / DOM XSS 审计：
  - `race`：N 路并发对照，检测限额/状态类竞态；
  - `ratelimit`：短窗口连发，判断是否缺 429/503 限流与 Retry-After；
  - `param-pollution`：同名参数多值，判定首值/末值优先的解析差（HPP）；
  - `domxss`：静态解析页面与外链 JS 的 sink（innerHTML/document.write/eval/location…）与 source（hash/search/referrer/postMessage）邻近关系，线索级 `tentative`；
  - `second-order`：唯一标记写入后在结果页/列表/JS 回显，二次注入线索；
  - `http-verb`：`X-HTTP-Method-Override` / `_method` / 奇怪动词覆盖矩阵；
  - `bypass-matrix`：401/403 路径变体（编码/大小写/尾缀/分号/点）+ 内网 IP 头注入扩面。
- **云与基础设施姿态**（`lib/cloud.js`，新），对标 cloud_enum / S3Scanner / 边缘指纹：
  - `bucket`：按授权域派生候选对象存储名，默认不向第三方云发请求，`--allow-external` 才枚举；
  - `metadata`：云元数据端点（AWS/阿里云/GCE/Azure）可达性线索，**不读取临时凭据**；
  - `cdn`：Cloudflare/Akamai/Imperva/CloudFront/阿里云/腾讯云/Fastly 指纹归类。
- **响应头深度评分**（`lib/headers2.js`，新）：CSP 指令覆盖与 unsafe-inline/eval、Cookie 按会话名分类、框架嵌入、公共缓存、Referrer/nosniff 分解打分。
- **攻击链映射**（`lib/attackmap.js`，新）：每条发现映射侦察→武器化→投递→利用→立足→后渗透→防御弱点阶段，附 ATT&CK 战术、检测日志点与反制措施。
- **分层加固清单**（`lib/hardening.js`，新）：按代码 / 网关边缘 / 基础设施 / 流程流水线四层生成可执行整改项，关联发现与 ASVS/CWE/OWASP。
- **IOC 导出**（`lib/ioc.js`，新）：域名/URL/路径/头特征/组件指纹/载荷哈希，输出 json / text / csv 三种格式。
- **请求重放与差分**（`lib/replay.js`，新）：从账本或 HAR 还原请求重放，比对状态码/长度/正文相似度/标记是否仍在（复测场景）。
- **新 CLI / 工具**：`peel hardening`、`peel attackmap`、`peel ioc`、`peel replay`、`peel cloud bucket|metadata|cdn`；DSH 工具面同步新增 `peel_hardening` / `peel_attackmap` / `peel_ioc` / `peel_replay`。
- **报告增强**：Markdown/JSON 报告内置攻击链总览、分层加固清单；JSON 额外输出 `attackChain` / `hardening` / `ioc`。
- **assess 流水线**：standard 档加入 `headers2`/`cdn`/`ratelimit`/`http-verb`/`bypass-matrix`；deep 档加入 `domxss`/`race`/`metadata`。

### Changed

- `lib/compliance.js`：新增 race/ratelimit/hpp/domxss/second-order/http-verb/bypass-matrix/headers2/bucket/metadata/cdn 的 OWASP 映射。
- `lib/scrapling.js`：补 `dispose()` 收口 worker 子进程；`Runtime.dispose()` 调用，避免句柄拖住退出。
- 测试：新增 `test/attack.test.mjs`（12 项）、`test/attackmap-hardening-ioc.test.mjs`（6 项）、`test/replay.test.mjs`（5 项），全部离线、自带靶场。

### Windows 图形操作台

同一套 `lib/` 之上包了一层图形界面，命令行能力 1:1 映射到界面按钮。

- **桥接层**（`desktop/bridge.mjs`，新）：纯 Node，零 Electron 依赖。`createBridge({cwd, onLog, onStage})` 暴露 13 个 action（hello/status/scopeGet/scopeCreate/scopeSave/scopeCheck/assess/probe/findings/triageSet/hardening/attackmap/ioc/replay/report/ledgerVerify），内部 `guardBusy` 串行锁保证同一时刻只有一个重操作在跑，日志通过 EventEmitter 广播。
- **桌面壳**（`desktop/main.mjs` + `desktop/preload.cjs`，新）：Electron 33，`contextIsolation: true` / `nodeIntegration: false`，preload 只暴露 invoke/info/openPath/pickFile/onLog/onStage。外链一律交给系统浏览器，`will-navigate` 拦截站外跳转，`peel:openPath` 限制在数据目录内。数据默认写 `userData/workspace`，可用 `PEEL_HOME` 改。
- **Web 降级模式**（`desktop/server.mjs`，新）：只绑 `127.0.0.1`，启动生成 36 位一次性 token（`x-peel-token` 头或 `?token=`），校验 Origin 防 DNS rebinding 与跨站打本机，静态资源 resolve 后校验前缀防目录穿越，响应带 CSP，日志走 SSE。
- **前端**（`desktop/renderer/`，新）：深色控制台，10 个导航视图（概览/作用域/评估/探针/发现/加固/攻击链/IOC/报告/关于），底部实时日志，发现详情抽屉含 kill chain 流程与 triage 标记。所有来自目标站的文本一律 `esc()` 转义。
- **协议补全**：目标框只填域名时自动补 `https://`；本地回环地址带非 443 端口（`localhost:8080`、`127.0.0.1:3000`）按 `http://` 处理。桥接层与前端各有一份归一化，CLI 侧不受影响。
- **批量评估**（`assessBatch`，新）：评估页底部支持多行输入或导入 TXT（`#` 注释、序号前缀、重复目标都会处理），串行逐个执行，每个目标先过 guard——超范围的标「跳过」且一个请求都不发，结果汇总成表，单次上限 200 个。
- **打包**：新增 `npm run desktop` / `desktop:web` / `desktop:check` / `dist`。electron-builder 输出 `PeelConsole-Setup-*.exe`（NSIS，可选目录）与 `PeelConsole-*.exe`（便携版）。用 `extraMetadata.main` 只覆盖打包产物内的入口，不破坏 DSH 插件加载。
- **自检**：`PEEL_SMOKE=1` 启动后自动跑一遍 preload 注入 + IPC + DOM 渲染检查并打印 JSON，用于验证安装完整性。

### Fixed

- `lib/config.js` 的 `VERSION` 从 `4.0.0` 同步到 `4.2.0`（此前与 `package.json` 不一致，`peel version` 输出错误版本号）。

## 4.1.0 — 2026-12-06

主题：**把"看起来像"变成"说得清"** —— 验证深度、Java 链路、清单广度三层同时加固。

### Added

- **差异与置信度引擎**（`lib/diff.js`，新）：
  - `normalizeForCompare`：归一化时间戳/UUID/CSRF token/长随机串，杜绝"页面自己抖动"被当成注入信号；
  - `sampleBaseline` + `noiseFloor`：多次采样得出基线噪声地板（相似度下限、长度抖动、状态稳定性）；
  - `compareToBaseline`：与噪声地板比较，而不是与 1.0 比较；
  - `reflectionContext`：判定回显落在 HTML 文本 / 双引号属性 / 单引号属性 / 无引号属性 / 脚本块 / 脚本字符串 / 注释 / 样式 / JSON，并给出"是否可执行"与编码类型；
  - `timingProbe`：两点独立延时采样，两次都成立才算确认，单次只给 tentative；
  - `gradeConfidence`：把回显可利用性、带外回调、求值标记、真假对照、错误指纹、噪声地板折算成 `confirmed/likely/tentative` + 0-100 分 + 理由列表，直接进 evidence。
- **Java 生态模块**（`lib/java.js`，新）：
  - 18 条指纹：Spring Boot Actuator（env/heapdump/gateway）、Jolokia、Druid、Nacos、Apollo、Sentinel、H2、Tomcat Manager、WebLogic、Swagger2/3、Eureka、XXL-JOB、ActiveMQ、Whitelabel 错误页；
  - 只读验证：Shiro `rememberMe` 握手、Fastjson autoType 响应指纹、Struts2 `.action` 探测；每条命中带 CVE 与修复建议；
  - 载荷矩阵（Shiro/Fastjson/Log4j2/Gateway SpEL/Struts2/Jolokia）：只作为文本提示，工具不代跑反序列化。
- **新检查**（`lib/probe.js`）：`cmdi`（算术展开求值证明 + sleep 双点）、`xxe`（文件读取 + OAST 回传）、`lfi`（相对/绝对/wrapper/scheme 十种写法）、`java`（Java 生态），检查总数 23 → 28。
- **升级检查**：
  - `xss`：从"回显即高危"改为上下文判定，只有可执行上下文才 confirmed，编码回显给 tentative；
  - `sqli`：真假各采样两次 + 报错指纹 DBMS 识别 + 两点延时复测，`observed` 输出噪声地板与置信度分解。
- **词表扩容**（`lib/wordlists.js`）：目录 467（含 java 139 / middleware 66 / cloud 31 子表）、参数 217、子域 226、弱口令 57、产品默认凭据 14；新增 `loadWordlistDir` / `mergeWordlists` 并入团队字典，CLI `peel words` 查看/打印。
- **模板扩容**（`lib/templates.js`）：36 → 53，新增 Jolokia、Spring Cloud Gateway、Spring Boot Admin、Eureka、Apollo、Sentinel、XXL-JOB、MinIO、RabbitMQ、Kong、Harbor、GitLab、SonarQube、Docker Registry、Prometheus、Kibana。
- **凭据扫描精度**（`lib/secrets.js`）：新增 15 条规则（Vault/Terraform/Doppler/Cloudflare/Linear/OpenRouter/Perplexity/Sentry/Grafana/Slack App/Discord Bot/Azure SAS/JDBC/K8s Token）；`structuralCheck` 做格式自证（AWS 40 位、PEM 头尾、JWT 三段可解码）；示例值/测试路径降级为 tentative 并打标，环境变量引用（`${DB_PASS}`、`process.env.X`）不再误报。
- **SAST 污点追踪**（`lib/sast.js`）：`taintScan` 同文件 source → sink 单跳传播（最多 3 跳，带 origin 链）；新增 21 条框架层规则（Express 无 CSRF、原型污染合并、axios SSRF、路径拼接、Django raw、requests verify=False、PHP extract/header/curl、Java OGNL/SSRF/Fastjson autoType/Shiro 默认 key/XStream/SnakeYAML）。
- **供应链**（`lib/sca.js`）：`detectTyposquat` 拼写欺骗/同形字初筛（Damerau-Levenshtein，换位计 1 次），`scanProject` 自动并入 findings 与 stats。

### Changed

- `peel_assess` / `runAssessment` 的只读检查列表加入 `java`（仍全部为 GET/只读）。
- `peel_scan` 新增 `wordlistsDir` / `wordlist` 参数；CLI `peel scan` 同步。
- 测试：188 → 203 项，新增 `test/v41.test.mjs`（差异引擎、cmdi/xxe/lfi/java、词表、模板、secrets 精度、taint、typosquat）。

## 4.0.0 — 2026-12-06

白帽能力集大成：对标 nuclei / testssl.sh / gitleaks / osv-scanner / Semgrep / can-i-take-over-xyz 的常用能力，补成一条可复现的评估流水线。

### Added

- **nuclei 兼容模板引擎**（`lib/nuclei.js` + `lib/nuclei-pack.js`）：
  - YAML 子集解析（映射/序列/块标量/行内数组/注释）；
  - `http[]`、`payloads` + `attack`（batteringram/pitchfork/clusterbomb）、`matchers`（word/regex/status/dsize/size/binary、and/or、negative）、`extractors`（regex/kval/json）、`{{interactsh-url}}` 接本地 OAST；
  - 兼容 Go 风格内联正则标志 `(?i)(?m)(?s)`；
  - 内置 41 条模板：Git/SVN/.env/私钥/AWS 凭据/备份/SQL dump、Jenkins/Tomcat/phpMyAdmin/Grafana/Kibana、目录列表/CORS/Cookie/版本泄露/TRACE/ES/Nginx、以及 15 条已知 CVE 无害指纹（Log4Shell、S2-045、WebLogic、Apache 路径穿越、Confluence、F5、Drupal、Cisco ASA 等）。
- **凭据扫描**（`lib/secrets.js`）：50+ 产品前缀规则（AWS/GCP/Azure/GitHub/GitLab/Slack/Stripe/OpenAI/Anthropic/HuggingFace/Twilio/SendGrid/npm/PyPI/私钥/JWT/DB URI…）+ 高熵关键词规则；页面/JS/source map/本地目录；输出前 4 后 4 打码。
- **基础设施姿态**：
  - `lib/dnsx.js`：A/AAAA/CNAME/MX/NS/TXT/SOA/CAA/SRV、SPF 策略与查询预算、DMARC、DKIM 选择子、CAA、AXFR 第一帧探测、泛解析、DoH DNSSEC 状态；
  - `lib/tlsx.js`：TLS 1.0–1.3 协议矩阵、证书链/有效期/SAN/签名算法/密钥长度、A+…F 评级；
  - `lib/wellknown.js`：security.txt（RFC 9116）、OIDC、JWKS、assetlinks、Apple 关联、change-password、MTA-STS、robots/sitemap、crossdomain。
- **子域接管**（`lib/takeover.js`）：40 家托管服务指纹 + CNAME 链 + 未认领页面比对；批量只检查 scope 内主机。
- **API 审计**（`lib/openapi.js`）：OpenAPI/Swagger 发现与操作统计、未声明认证操作、对"声明需认证"的 GET 做匿名对照（BOLA 线索）、GraphQL 内省与字段建议泄漏。
- **供应链**（`lib/sca.js`）：8 类清单解析、69 条精选漏洞库、可选 OSV 在线查询、CycloneDX 1.5 SBOM。
- **SAST**（`lib/sast.js`）：JS/TS/Python/PHP/Java/Go 共 51 条规则，带 CWE/OWASP 与修复建议。
- **合规映射**（`lib/compliance.js`）：OWASP Top 10 (2021) / CWE / ASVS 映射与覆盖率。
- **一站式评估**（`lib/workflow.js` + `peel_assess` / `peel assess`）：quick/standard/deep 三档，阶段化、可解释、自动落 findings。
- **新检查**（`lib/probe.js`）：`cors`、`clickjacking`、`csrf`、`hostheader`、`cachepoison`、`methods`、`sourcemap`、`ssti`、`nosqli`、`crlf`，检查总数 23。
- **词表**（`lib/wordlists.js`）：目录/参数/子域/API/Actuator/备份/敏感文件精选字典。
- **新工具/命令**：`peel_assess`、`peel_nuclei`、`peel_secrets`、`peel_posture`、`peel_takeover`、`peel_api`、`peel_supply`；CLI 同名子命令。
- **配置**：`nuclei` / `secrets` / `dns` / `tls` / `api` / `sca` / `sast` / `assess` 八组新键与 12 个环境变量。
- **文档**：新增 `docs/REFERENCES.md`（GitHub 参考项目 → 模块对照与 Roadmap）。

### Changed

- 版本统一到 4.0.0（CLI `peel version` 读 `VERSION`）。
- `peel_status` 增加 nuclei/assess/posture 摘要；插件 brief 更新为新工具面。
- 测试 +25（nuclei 引擎/内置包/匹配器/提取器/载荷、密钥规则、DNS 解析、TLS 评级、SCA/SBOM、SAST、OpenAPI、接管指纹、security.txt、新检查、assess 流水线），总计 188。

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