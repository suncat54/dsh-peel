<div align="center">

<img src="docs/assets/banner.svg" width="720" alt="dsh-peel" />

# dsh-peel

**剥皮** —— DeepSeek Harness 上的安全评估工作台：可选白名单、哈希链审计、资产梳理、对照实验式验证、Scrapling 抓取桥、REA（MCP）逆向桥。

[![ci](https://github.com/suncat54/dsh-peel/actions/workflows/ci.yml/badge.svg)](https://github.com/suncat54/dsh-peel/actions/workflows/ci.yml)
[![license](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![node](https://img.shields.io/badge/node-%3E%3D18-3c873a.svg)](package.json)
[![tests](https://img.shields.io/badge/tests-163%20passing-brightgreen.svg)](#测试)

</div>

---

> ⚠️ **使用授权（请先阅读）**：本工具仅用于你拥有所有权，或已获得**书面授权**的系统的安全评估与教学研究。对未授权目标进行扫描、探测、利用或绕过属于违法行为，相关责任由使用者自行承担。工具默认运行在 `guard` 作用域、限速、`proof-only` 模式下；放开这些限制需要显式配置。

## 它是什么

一个把"授权范围内的安全评估"拆成可复现步骤的工具箱：

| 层 | 做什么 | 代码 |
|---|---|---|
| **作用域闸门（默认启用）** | 默认 `guard`：没有 `peel.scope.json` 就不发请求；host/CIDR/端口/路径白名单 + 授权到期 + 请求预算；`open` 需显式开启 | `lib/scope.js` |
| **审计账本** | 每个动作一行 JSONL，`hash = sha256(prev + 正文)`，改行/删行都能被 `verify` 抓出来 | `lib/audit.js` |
| **请求层** | 零依赖 HTTP 客户端：Cookie 罐、gzip/br、代理（含 CONNECT 隧道）、重定向二次校验、响应体截断、UA 轮换、抖动 | `lib/http.js` |
| **资产梳理** | DNS/子域（字典 + crt.sh）、指纹、目录探测（404 基线）、JS 接口/参数/疑似密钥提取、端口（须显式给端口） | `lib/recon.js` |
| **验证器** | xss / sqli / ssrf / idor / authbypass / jwt / traversal / upload / openredirect / graphql / creds / headers，全部"对照组 → 结论" | `lib/probe.js` |
| **抓取桥** | Scrapling 能力集：fetch（selector/markdown/cookies）、crawl、extract、session、screenshot、status；未安装则降级内置客户端 | `lib/scrapling.js` + `python/` |
| **逆向桥** | REA 能力集：open/overview/list/strings/analyze/pseudo/xrefs/inspect/extract/web/bundle/triage/evidence；MCP 协议，不 import 上游代码 | `lib/rea.js` |
| **内置逆向** | PE/ELF/Mach-O/ZIP/APK/ASAR/DEX 解析：节区、导入导出、依赖、熵、打包器、字符串与敏感指标；可解包、可调 objdump/readelf/jadx | `lib/rev.js` |
| **模板与字典扫描** | 36 个模板（暴露/面板/调试端点）+ 目录字典 + 备份排列 + 参数发现 + 方法探测；默认走 balanced 限速（10 req/s、并发 8），`intense` 不限速需显式开启 | `lib/templates.js` + `lib/fuzz.js` |
| **回显利用** | LFI / 命令注入 / SQLi UNION / SSTI / 上传回读 / XXE；默认 `proofOnly` 只证明存在（固定标记或单行特征），不取业务数据；取数需显式关闭 | `lib/exploit.js` |
| **证据链** | 每条发现带请求/响应摘要、sha256、可粘贴的 curl 重放；`proofOnly` 默认只证明存在 | `lib/evidence.js` |
| **被动爬虫 / HAR 导入** | 跟同源链接、robots、sitemap 抽真实入口；Burp/DevTools 导出的 HAR 读成 URL/参数/接口清单 | `lib/crawler.js` `lib/har.js` |
| **配置基线** | 上线前评审 scopeMode/授权字段/限速/safeOnly/TLS/明文凭据 | `lib/baseline.js` |
| **分级与 CVSS** | 每条发现带 CVSS 向量/分数；confirmed/误报/已修复/接受风险四态，报告分区 | `lib/cvss.js` `lib/triage.js` |
| **CVE 关联** | 产品版本指纹（jQuery/Bootstrap/Jenkins/Confluence/WordPress/PHP/Shiro/Struts2/WebLogic/GitLab）→ 已知 CVE 线索 | `lib/vulndb.js` |
| **登录会话** | 表单登录一次，Cookie 存本地并复用；不保存口令 | `lib/auth.js` |
| **交付包** | 报告 + findings + 账本 + triage + evidence + manifest（逐文件 sha256） | `lib/bundle.js` |
| **源站发现** | 解析候选 → 排除 CDN IP 段/CNAME → 常见端口打 IP + Host 头 → 标题/正文/favicon 比对 | `lib/origin.js` |
| **WAF 指纹与绕过** | 14 家厂牌识别（CF/Akamai/Imperva/F5/AWS/ModSecurity/安全狗/雷池/阿里云/腾讯云…）+ 编码变体实测 | `lib/waf.js` |
| **资产簇** | 页面指纹聚类（同模板/同 JS/同 favicon）+ crt.sh 增量监控新子域 | `lib/cluster.js` |
| **报告** | Markdown / JSON / SARIF 2.1.0 / HTML，附授权快照与审计结论 | `lib/report.js` |
| **配置块追加** | 写入 `$DSH_HOME/prompt-inject.md` 的 `PEEL` 标记块，可精确摘除，默认关闭、显式开启 | `lib/inject.js` |

一句话：**别的工具告诉你"可能有洞"，peel 给你对照组、证据和能指回账本的序号。**

## 它不是什么

- 定位是**自研辅助脚本集**：模板库 36 条、字典与指纹规模远小于 Nuclei/Burp/Xray，替代不了主扫描器；适合授权范围内的快速验证、取证与二次开发。

- 默认 fail-closed：`scopeMode=guard`，没有授权清单**一个请求都不发**；默认 10 req/s、并发 8；`upload`/`creds` 默认拦，`proofOnly` 默认只证明存在。`open` / `intense` / `safeOnly=false` 都要显式打开，且会被 `peel audit-config` 标红。
- 不做 DoS、不做社工、不做凭据喷洒的规模化编排 —— 这些不在默认能力集里。
- 不替你判断授权。`peel.scope.json` 里的 `authorization` 是你自己填的承诺，工具只负责让它**可执行、可到期、可审计**。

---

## 快速开始

```bash
git clone https://github.com/suncat54/dsh-peel.git
cd dsh-peel
npm test          # 163 项，离线，自带靶场，不碰外网
node bin/peel.js init --host your-target.example
node bin/peel.js doctor
```

`init` 是先决条件：默认 `guard` 模式没有清单不会发请求。它生成两份文件：

- `peel.scope.json` —— 白名单 + `authorization.reference/expiresAt`（报告会引用；缺了出不了报告）
- `peel.config.json` —— 运行参数（可全部省略）

然后：

```bash
peel recon fingerprint https://your-target.example
peel recon assets      https://your-target.example
peel audit             https://your-target.example --report
peel probe headers,xss --url 'https://your-target.example/search?q=1' --param q
peel probe authbypass  --url https://your-target.example/admin
peel report --formats md,json,sarif
peel ledger verify
```

新手按步骤走：见 [docs/GETTING_STARTED.md](./docs/GETTING_STARTED.md)。

## 作为 DSH 插件安装

**方式 A：Plugins 面板** —— Plugins → Add plugin → 选本目录 → 重启 dsh。

**方式 B：`plugin_manager`**：

```jsonc
plugin_manager  action=install_bundle  target="C:\\path\\to\\dsh-peel"
```

**方式 C：手工挂到 profile** —— 把仓库放进 profile 的 `node_modules/dsh-peel/`，在 `$DSH_HOME/profiles/<profile>/cordis.patch.yml` 追加：

```yaml
- insert:
    - id: peel
      name: 'dsh-peel'
      inject: [systemPrompt, tools]
      config:
        enabled: true
        overrides:
          scopeMode: guard
```

装好后会话里多出十个工具：

| 工具 | 作用 |
|---|---|
| `peel_status` | 配置 / 作用域 / 请求计数 / 账本 / scrapling / REA 一屏状态 |
| `peel_scope` | `show` / `check <url>` / `init` / `validate` |
| `peel_recon` | `fingerprint` / `subdomains` / `crtsh` / `dirs` / `assets` / `ports` |
| `peel_probe` | 跑一个或多个检查，返回 findings + 证据，并落库 |
| `peel_fetch` | Scrapling 能力集：`fetch`/`crawl`/`extract`/`session`/`screenshot`/`status`（未装则降级内置 HTTP） |
| `peel_rea` | REA 能力集：`tools`/`manifest`/`open`/`overview`/`list`/`strings`/`analyze`/`pseudo`/`xrefs`/`inspect`/`extract`/`web`/`bundle`/`triage`/`evidence`/`call` |
| `peel_scan` | 模板库 + 目录爆破 + 参数/方法发现（高强度） |
| `peel_exploit` | `lfi`/`cmdi`/`sqli`/`ssti`/`upload`/`xxe` 回显利用 |
| `peel_rev` | 内置逆向：PE/ELF/Mach-O/ZIP/APK/ASAR/DEX |
| `peel_toggle` | 运行时开关：templates/fuzz/exploit/rea/scrapling/preset |
| `peel_crawl` | 被动爬虫：同源 BFS + robots/sitemap + 表单/接口抽取 |
| `peel_import` | HAR 导入：URL/host/参数/接口清单 |
| `peel_audit` | 配置基线评审（fail-closed、限速、凭据） |
| `peel_cve` | 产品版本 → CVE 线索 |
| `peel_triage` | 发现四态分级 |
| `peel_export` | 生成交付包（含 manifest） |
| `peel_cluster` | 资产簇聚类 / crt.sh 增量监控 |
| `peel_recon` | 含 `origin` 动作：自动找源站 |
| `peel_report` | 生成 md/json/sarif/html |
| `peel_ledger` | `verify` / `tail` / `stats` |
| `peel_clean` | 覆写删除本地产物、摘除 PEEL 标记块 |
| `peel_doctor` | 环境自检（Node/Python/Scrapling/REA/OAST/DNS/账本） |

## 三个"接线"细节

**1. 作用域是硬闸，不是提示词**

```js
const verdict = guard.check(url)        // → { allowed, reason, rule }
if (!verdict.allowed) throw ScopeAccessError
guard.consume(1)                        // 请求预算 + 速率
```

重定向会二次校验：从 `a.example.com` 跳到 `evil.test` 时停止跟随，并在账本记 `http.redirect-denied`。

**2. 结论来自对照组**

```text
sqli   基线 vs ' AND '1'='1   → 相似度 1.000
       基线 vs ' AND '1'='2   → 相似度 0.037   → 布尔注入
       基线 12ms vs SLEEP(1)  → 1021ms        → 时间盲注
```

`confirmed` = 可复现的响应差异；`tentative` = 需要人工复核的线索。报告里两者分开写。

**3. 审计可验证，不可悄悄改**

```bash
$ peel ledger verify
OK  records=42 lastHash=9f3c…
$ # 手工改掉第 17 行 detail 后再跑
TAMPERED  records=42
errors:
- line 17: hash mismatch
```

---

## 实战三件套

```bash
peel recon origin 目标.com --candidates origin.目标.com --ports 80,443,8080
peel waf https://目标.com                      # 14 家厂牌指纹
peel waf https://目标.com --bypass --param q --payload "<script>alert(1)</script>"
peel cluster https://a.com https://b.com --file urls.txt
peel cluster --watch 目标.com                  # 这次比上次多了哪些子域
```

- **源站**：CDN 只代理域名，不代理 IP。先收候选（主域/源站前缀/crt.sh），排掉 CDN 段与 CNAME，再对直连 IP 的常见端口发 Host 头请求，按标题+正文相似度+favicon 打分。
- **WAF**：先用 6 个"必拦"载荷探一遍，按响应头/拦截页特征认厂牌；再对同一参数发编码变体（大小写/注释/双重 URL/Unicode/全角/HTML 实体），看哪个没被拦。
- **资产簇**：同模板批量站靠标题+script basename+favicon 聚成一簇；换域名靠 crt.sh 增量，新证书里出现的就是要跟的。

## 高强度扫描

```bash
peel scan https://target.example                      # 模板 + 目录 + 参数 + 方法（默认 full）
peel scan https://target.example --mode templates --tags exposure,spring
peel scan https://target.example --mode fuzz --depth 2 --threads 128
```

模板库覆盖：源码/配置泄露（.git、.env、备份包）、Java 生态（Actuator、Swagger、H2、Druid）、中间件面板（Tomcat、WebLogic、Jenkins、Nacos、Solr、ES、K8s）、调试端点（pprof、Telescope、phpinfo、server-status）。
目录字典 180+、子域字典 130+、参数 80+、备份后缀 20+，全部内置。

## 回显利用

```bash
peel exploit lfi   --url 'https://t.example/dl?file=x' --param file --file /etc/passwd
peel exploit cmdi  --url 'https://t.example/ping?host=x' --param host --cmd id
peel exploit sqli  --url 'https://t.example/item?id=1' --param id
peel exploit ssti  --url 'https://t.example/hello?name=x' --param name
peel exploit upload --url https://t.example/upload
peel exploit xxe   --url https://t.example/api/xml
```

每一步都留 `attempts`（用了哪个 payload、状态码、是否命中），失败也能看出是被过滤还是没这个洞。

## 内置逆向（不装 REA 也能用）

```bash
peel rev ./sample.exe            # 格式/节区/导入导出/熵/打包器/敏感字符串
peel rev ./app.apk --extract     # 解包 + dex 字符串 + 清单
peel rev ./app.asar --json       # Electron 应用清单
```

PE / ELF / Mach-O / ZIP / APK / ASAR / DEX 自己解析；本机有 `objdump`/`readelf`/`strings`/`jadx` 时自动补一段反汇编/符号。需要伪代码、交叉引用、Frida 时再走 REA。

## 抓取与逆向能力集

### Scrapling：取页、抽取、会话、截图

```bash
peel fetch https://target.example --markdown --selectors "links=a::attr(href)"
peel fetch https://target.example --action session --urls /a,/b --cookies "sid=abc"
peel fetch https://target.example --action screenshot          # 落 .peel/shots/
peel fetch --action extract --html-file page.html --selectors '{"h1":"h1"}'
peel fetch --action status                                     # engines: http/stealth/playwright
```

worker 的六个 op 与 `selector/markdown/cookies/headers/proxy` 全部透传；Scrapling 不在时自动走 urllib，协议不变。

### REA：二进制 / 制品 / Web / 证据

```bash
peel rea manifest                                   # 274 个上游工具按类别归档
peel rea triage   --path ./sample.apk               # 打开 → 概览 → 函数/字符串样本
peel rea analyze  --procedure JNI_OnLoad            # 函数级分析
peel rea inspect  --path ./app.asar                 # 制品清单
peel rea web      --path ./app.asar                 # JS 应用图（路由/IPC）
peel rea bundle   --cdp http://127.0.0.1:9222 --target ABC
peel rea evidence --out ./.peel/evidence.json
```

REA 对 Node 小版本有硬要求（24.x ≥ 24.22.1）；peel 会自动挑 `~/rea/node-vX` 里兼容的解释器，
并把上游 stderr 原样带进错误信息。`peel rea tools` 永远列当前真实工具，不写死。
需要原生反编译时再设 `GHIDRA_INSTALL_DIR` / `JAVA_HOME`（REA 的可选引擎，peel 不代装）。

## 目录结构

```
dsh-peel/
├── index.js                 # DSH 插件入口：工具集 + peel:brief 段 + 生命周期
├── bin/
│   ├── peel.js              # CLI（与插件同源，同一套 lib）
│   └── templates.js         # init 用的配置模板
├── lib/
│   ├── config.js            # 四层配置合并 + 校验 + 脱敏
│   ├── scope.js             # 作用域守卫（host/CIDR/端口/路径/授权到期/预算）
│   ├── audit.js             # JSONL + 哈希链账本
│   ├── http.js              # 零依赖 HTTP 客户端（Cookie/代理/重定向/截断）
│   ├── evade.js             # 指纹档、载荷编码器、痕迹清理
│   ├── recon.js             # 资产梳理
│   ├── probe.js             # 13 个对照实验式检查
│   ├── oast.js              # 本地带外回调收集器
│   ├── scrapling.js         # Python worker 桥（子进程 JSON 协议）
│   ├── rea.js               # MCP stdio 客户端
│   ├── report.js            # md/json/sarif/html
│   ├── inject.js            # prompt-inject.md 标记块
│   ├── runtime.js           # 组装门面（插件与 CLI 共用）
│   └── util.js              # 纯函数：哈希/匹配/限流/原子写/脱敏
├── python/peel_scrapling/   # 可选 worker（标准库即可跑，Scrapling 增强）
├── test/                    # 163 项离线测试 + 自带靶场
├── docs/                    # 架构、CLI、配置、范围、复用、插件 API
├── examples/                # scope / config / cordis patch 示例
└── .github/                 # CI、发布、issue 模板
```

## 测试

```bash
npm test        # node --test "test/*.test.mjs"
npm run check   # 全部源文件语法检查
npm run lint:py # Python worker 编译检查
```

测试自带一台"故意有洞"的靶场（`test/fixture-server.mjs`），覆盖：反射 XSS、布尔/时间盲注、SSRF 回连、水平越权、403 绕过矩阵、JWT 弱密钥、路径穿越、上传回读、开放重定向、弱口令、安全响应头、账本篡改检测、作用域拒绝、重定向越界、body 截断、Cookie 罐、配置校验、报告四格式、配置块幂等、Python worker 协议、CLI 退出码、插件工具面。

**不需要外网，也不需要任何真实资产。**

## 许可证与合规

本仓库 **MIT**。三方依赖只在进程/协议边界使用，不复制代码：

| 上游 | 版本/许可证 | 集成方式 | 本仓库义务 |
|---|---|---|---|
| [dsh-purge-community](https://github.com/kingcharleslzy-ai/dsh-purge) | 1.7.26 / MIT | 借鉴标记块配置文件与 `audit.jsonl` 思路，**独立重写** | 无（在 NOTICE 致谢） |
| [rea-agents](https://github.com/morluto/rea) | 7.0.0 / MIT | MCP stdio 协议调用，不 import、不分发 | 无（在 NOTICE 致谢） |
| [Scrapling](https://github.com/D4Vinci/Scrapling) | 0.3.x / BSD-3-Clause | Python 子进程 + JSON 协议，可选依赖 | 保留上游版权声明（见 NOTICE） |

详见 [docs/REUSE.md](docs/REUSE.md)。本仓库不含 GPL/AGPL 代码。

## 授权声明与风险提示

- 只对**你拥有或已获得书面授权**的资产使用。`peel.scope.json` 的 `authorization` 字段会被写进报告，用来固定"谁、哪张工单、什么时候到期"。
- 默认 `guard` + `balanced`：清单外不发、10 req/s、并发 8。切 `open`/`intense` 是显式动作，报告与 `peel audit-config` 都会标注。
- `upload` / `creds` 属破坏性检查，默认被 `probe.safeOnly=true` 拦住，需要显式关闭；它们可能产生真实副作用（脏数据、账号锁定）。先确认窗口期与回滚方案。
- 默认 `balanced`（10 req/s / 并发 8）；`stealth` 更慢；`intense`（不限速、并发 64）只用于隔离靶场，`peel audit-config` 会把它标红。
- 回显利用（`peel exploit`）会真的读文件、执行命令、写上传文件；只在授权窗口内使用，并确认回滚方案。
- `ignoreRobots` 默认 `true`（授权评估场景），但这不代表可以无视目标站点的服务条款与当地法律；合规场景请设 `false` 并自行实现 robots 解析。
- 本工具会在本地写 `.peel/`（账本、发现、报告）。涉及敏感客户时，用 `peel clean --all` 覆写删除，或把 `dataDir` 指到加密卷。
- 完整的法律授权、双用途滥用、各模块副作用、开关风险、数据留存与免责声明，见 [RISKS.md](RISKS.md)。

## Roadmap

- [x] `probe graphql` —— 内省暴露检测（字段级授权比对待补）
- [ ] `probe race` —— 并发竞态（限额、优惠券）
- [ ] `recon cloud` —— S3/OSS/Azure Blob 命名枚举（只读 HEAD）
- [ ] SARIF 上传到 GitHub Code Scanning 的 Action 封装
- [ ] `peel replay` —— 从账本重放某条请求（差分调试）

## License

[MIT](LICENSE) © 2026 Suncat54

<div align="center"><sub>Built for authorized testing. 授权之外，请勿使用。</sub></div>