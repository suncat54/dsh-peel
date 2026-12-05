# CLI 参考

`peel` 与 DSH 插件共用 `lib/`，所以 CLI 能复现会话里的每一步。所有命令都受 `peel.scope.json` 约束。

## 全局参数

| 参数 | 作用 |
|---|---|
| `--cwd <dir>` | 工作目录（默认当前目录）。scope、`.peel/`、报告都相对它 |
| `--config <file>` | 指定配置文件（默认 `<cwd>/peel.config.json`） |
| `--json` | 结构化输出（脚本用） |
| `--quiet` | 不写账本（`audit.enabled=false` 的等价） |
| `--verbose` | 把内部日志打到 stderr |
| `--scope-mode guard\|open` | 覆盖配置里的模式 |
| `--proxy <url>` | `http://user:pass@host:port` |
| `--dry-run` | 只记录将要发出的请求，不真正联网（授权前核对范围用） |
| `--force` | 跳过"scope 文件必须存在"的前置检查（仍然按 guard 规则判定） |

## 退出码

| 码 | 含义 |
|---|---|
| `0` | 成功（含"无发现"） |
| `1` | 执行失败：doctor 有 FAIL、账本被篡改、REA/Scrapling 调用失败 |
| `2` | 用法错误：未知命令、缺参数 |
| `3` | 作用域拒绝（`scope check` 专用，便于脚本判断） |

---

## `peel init`

```bash
peel init --host acme.test
```

生成 `peel.scope.json`（含 30 天后的到期日、示例 exclude）与 `peel.config.json`（已存在则保留）。

## `peel doctor`

```bash
$ peel doctor
ok   node         v24.22.0
ok   scope        1 targets / mode=guard
ok   scrapling    engine=urllib scrapling=False
FAIL rea          spawn rea ENOENT
ok   oast         127.0.0.1:52311
ok   dns          93.184.216.34
ok   ledger       records=12
```

`rea` FAIL 不影响其他能力：`peel_rea` 会给出安装提示，别的一切照常。

## `peel status`

完整 JSON：`{version, cwd, configFile, dataDir, scopeFile, cfg, guard, ledger, http, oast, scrapling, rea, findings}`。口令类字段已打码。

## `peel scope`

```bash
peel scope show
peel scope check https://acme.test/api/users
peel scope validate
```

- `show`：清单 + 授权状态 + 计数器；
- `check`：`ALLOW/DENY` + `reason` + 命中的 `rule` 或 `nearMiss`；退出码 0/3；
- `validate`：结构性问题（targets 空、授权过期、缺工单号）。

## `peel audit`

一键只读评估：指纹 → 同源收录 → 暴露面模板 → 无参数只读探测。命令级强制 `safeOnly` / `proofOnly`，不跑上传回读、弱口令等破坏性检查，也不调用利用链。

```bash
peel audit https://acme.test
peel audit https://acme.test --max 100 --depth 2 --report
peel audit https://acme.test --dry-run          # 只记录计划请求，不联网
```

| 参数 | 作用 |
|---|---|
| `--max` | 收录最大页数（默认 100） |
| `--depth` | 收录深度（默认 2） |
| `--report` | 跑完直接生成报告 |
| `--formats` | 报告格式，默认取配置 |
| `--threads` | 并发线程，默认走配置 |
| `--dry-run` | 不联网，只记录计划请求 |

带参数的注入 / 越权 / 穿越 / 重定向检查不在自动流程内，用 `peel probe` 单项跑。

## `peel recon`

```bash
peel recon fingerprint https://acme.test
peel recon subdomains acme.test --words www,api,dev
peel recon crtsh acme.test
peel recon dirs https://acme.test --words admin,backup --ext .bak,.zip
peel recon assets https://acme.test
peel recon ports 10.0.0.5 --ports 80,443,8080
```

| 动作 | 说明 | 备注 |
|---|---|---|
| `fingerprint` | 标题、Server、X-Powered-By、技术栈、安全头、链接/表单/接口/密钥计数 | 会跟一次 favicon 请求（≤64KB） |
| `subdomains` | 字典 DNS 枚举 + 泛解析检测 + crt.sh | 只发 DNS，不发 HTTP（crt.sh 除外） |
| `crtsh` | 仅证书透明日志 | 走 `crt.sh`，`guard=false` |
| `dirs` | 随机路径建 404 基线，按状态/长度偏离筛选 | 默认 13 个词 + 扩展名 |
| `assets` | 页面 + 前 10 个 JS 里的接口、参数、疑似密钥 | 密钥只报类型与位置 |
| `ports` | TCP 连接测试 | **必须** `--ports`，默认不扫 |
| `origin` | 源站发现：排 CDN、打 IP + Host 头、指纹比对 | 可选 `--candidates`、`--no-crt` |

## `peel probe`

```bash
peel probe headers      --url https://acme.test/
peel probe xss          --url 'https://acme.test/search?q=1' --param q
peel probe sqli         --url 'https://acme.test/item?id=1' --param id --delay 3
peel probe ssrf         --url 'https://acme.test/fetch?url=x' --param url
peel probe authbypass   --url https://acme.test/admin
peel probe jwt          --url https://acme.test/me --token eyJ...
peel probe traversal    --url 'https://acme.test/dl?file=x' --param file
peel probe openredirect --url 'https://acme.test/go?next=/' --param next
peel probe graphql      --url https://acme.test/graphql
peel probe upload --safe-only=false --url https://acme.test/upload --field file
peel probe creds  --safe-only=false --url https://acme.test/login
peel probe headers,xss,sqli --url '...' --param q      # 逗号分隔批跑
```

| 检查 | 需要 param | 破坏性 | 判据 |
|---|---|---|---|
| `headers` | – | – | 缺 HSTS/CSP/XCTO/Referrer；Cookie 缺 HttpOnly/Secure；CORS `*` 或 `*`+credentials |
| `xss` | ✅ | – | 载荷原文回显且处于可执行上下文（含编码变体） |
| `sqli` | ✅ | – | 真假条件响应相似度差 > 0.25；或 `SLEEP(n)` 使耗时增加 ≥ 0.8n 秒 |
| `ssrf` | ✅ | – | OAST 回连命中，或响应里出现内网内容 |
| `idor` | ✅ | – | 两身份均 2xx 且正文相似度 > 0.95 |
| `authbypass` | – | – | 401/403 后，10 种头部 + 12 种路径变形使状态降到 <400 |
| `jwt` | – | – | `alg=none` 被接受；或弱密钥爆破成功 |
| `traversal` | ✅ | – | 响应含 `root:x:0:0` 或 `[fonts]` |
| `upload` | – | ✅ | 上传后匿名回读 marker |
| `openredirect` | ✅ | – | `Location` 指向外部域 |
| `graphql` | – | – | 内省查询返回 `__schema`（类型/查询入口可读） |
| `waf` | – | – | 6 个必拦载荷 + 响应头/拦截页特征 |
| `waf-bypass` | ✅ | – | 原始载荷被拦、编码变体没被拦 |
| `creds` | – | ✅ | 登录跳转/关键字命中 |

`--delay` 覆盖 `probe.delaySeconds`；`--oast-domain` 覆盖自带回调域名。

## `peel fetch`

```bash
peel fetch https://acme.test                              # 单页
peel fetch https://acme.test --markdown                   # 同时转 Markdown
peel fetch https://acme.test --selector 'a.title'         # 只取选择器结果
peel fetch https://acme.test --selectors "links=a::attr(href),rows=.row"
peel fetch https://acme.test --cookies "sid=abc"           # 带 Cookie
peel fetch https://acme.test --crawl --depth 2 --limit 30 # 同源 BFS
peel fetch https://acme.test --action session --urls a,b   # 复用 Cookie 多 URL
peel fetch https://acme.test --action screenshot           # 浏览器截图
peel fetch --action extract --html-file page.html --selectors "h1=h1"
peel fetch --action status                                 # 引擎探测
```

| action | 说明 | 依赖 |
|---|---|---|
| `fetch` | 单页取回；`--selector/--selectors/--markdown/--cookies` 可选 | 无（Scrapling 可选） |
| `crawl` | 同源 BFS；`--depth`、`--limit`、`--cross-origin` | 无 |
| `extract` | 离线选择器抽取，不发请求（`--html` 或 `--html-file`） | 无 |
| `session` | 多 URL 复用同一组 Cookie；`--urls a,b` | 无 |
| `screenshot` | 浏览器截图，落在 `.peel/shots/` | Scrapling + 浏览器 |
| `status` | 引擎与 ops 探测（`engines.http/stealth/playwright`） | 无 |

新增命令：`peel crawl <seed>`（同源 BFS）、`peel import --har traffic.har`（流量清单）、`peel audit-config`（上线前基线）。`peel exploit` 默认 `proofOnly`，`--full` 才取数据。

> Windows 的 PowerShell 会吃掉内层双引号，所以 `--selectors` / `--cookies` 既接受 JSON，也接受 `name=value` 简写：`--selectors "links=a::attr(href),rows=.row"`。工具参数（`peel_fetch`）仍然收对象。

- Scrapling 可用：`engine` 为 `auto|http|stealth|playwright`；
- 不可用：自动降级内置 HTTP，退出码 `1` 并说明原因（内容仍会返回）。
- Markdown：Scrapling 有 `page.markdown()` 时用它，否则 worker 内置轻量 HTML→Markdown。

## `peel rea`

```bash
peel rea tools                                    # 274 个上游工具（动态发现）
peel rea manifest                                 # 按 web/debug/artifact/binary/evidence/devenv 归档
peel rea open     --path ./sample.apk
peel rea overview                                 # 当前二进制的概览
peel rea list     --list strings                  # 列函数/字符串
peel rea strings
peel rea analyze  --procedure main
peel rea pseudo   --procedure main
peel rea xrefs    --address 0x401000
peel rea inspect  --path ./bundle.zip
peel rea extract  --path ./bundle.zip --out ./.peel/artifacts
peel rea web      --path ./app.asar
peel rea bundle   --cdp http://127.0.0.1:9222 --target ABC
peel rea triage   --path ./sample.bin             # 打开→概览→样本（失败不中断）
peel rea unknowns
peel rea evidence --out ./.peel/evidence.json
peel rea call     --tool inspect_artifact --args '{"path":"./x.zip"}'
```

启动方式的自动发现顺序：

1. `rea.command` / `PEEL_REA_COMMAND` / `REA_MCP_COMMAND` / `REA_COMMAND`
2. `REA_AGENTS_ENTRY`，或全局 npm 里的 `rea-agents/scripts/rea.mjs`
3. PATH 上的 `rea`

入口模式下会单独挑解释器（`rea.node` → `REA_NODE` → `~/rea/node-vX` → 当前 node）：REA 对 Node 小版本有硬要求，宿主自带的 24.22.0 不够，本机会自动用 `~/rea/node-v24.23.0`。

## `peel scan`

```bash
peel scan https://acme.test
peel scan https://acme.test --mode templates --tags exposure,spring
peel scan https://acme.test --mode fuzz --depth 2 --threads 128
peel scan https://acme.test --ids git-config,env-file --json
```

| 模式 | 内容 |
|---|---|
| `templates` | 36 个模板：源码/配置泄露、Java 生态、中间件面板、调试端点 |
| `fuzz` | 目录爆破（180+ 词、扩展排列、递归）、备份排列、参数发现、方法探测 |
| `full` | 两者都跑（默认） |

默认 `preset=balanced`（10 req/s、并发 8、threads 16）；`intense` 不限速、threads=64，仅隔离靶场显式开启。`--no-params` 可跳过参数发现。

## `peel exploit`

```bash
peel exploit lfi    --url 'https://acme.test/dl?file=x' --param file --file /etc/passwd
peel exploit cmdi   --url 'https://acme.test/ping?host=x' --param host --cmd id
peel exploit sqli   --url 'https://acme.test/item?id=1' --param id
peel exploit ssti   --url 'https://acme.test/hello?name=x' --param name
peel exploit upload --url https://acme.test/upload --verify-base https://acme.test
peel exploit xxe    --url https://acme.test/api/xml
```

| 类型 | 做什么 | 关键参数 |
|---|---|---|
| `lfi` | 读文件（含 php://filter base64） | `--file` |
| `cmdi` | 执行无害命令取回显 | `--cmd` |
| `sqli` | ORDER BY 探列 → UNION → 取 version/user/database | `--param` |
| `ssti` | 6 种模板引擎算术求值 | `--param` |
| `upload` | 扩展名/Content-Type 绕过 + 回读 marker | `--field`/`--verify-base` |
| `xxe` | 外部实体回连（需 OAST） | `--param` 可省 |

输出里有 `attempts`：每个 payload 的状态码与命中与否，失败可判断是过滤还是无洞。

## `peel rev`

```bash
peel rev ./sample.exe
peel rev ./app.apk --extract
peel rev ./app.asar --json
peel rev ./lib.so --strings 500 --no-external
```

内置解析：PE（节区/导入/导出/.NET/overlay）、ELF（节区/DT_NEEDED）、Mach-O（段/dylib）、ZIP/APK/ASAR（条目/解包）、DEX（字符串）。
本机有 `objdump`/`readelf`/`strings`/`jadx` 时补反汇编与符号。

## `peel waf`

```bash
peel waf https://acme.test
peel waf https://acme.test --bypass --param q --payload "<script>alert(1)</script>"
```

输出厂牌（Cloudflare/Akamai/Imperva/F5/AWS/ModSecurity/安全狗/云锁/雷池/创宇/阿里云/腾讯云/Sucuri/Wallarm）、命中证据、被拦比例与推荐绕过编码。
`--bypass` 会实测大小写/注释/双重 URL/Unicode/全角/HTML 实体变体，列出没被拦的那些。

## `peel cluster`

```bash
peel cluster https://a.test https://b.test
peel cluster --file urls.txt --threshold 0.6
peel cluster --watch acme.test
```

- `compare`：按标题 + script basename + favicon + generator 打分，≥阈值归为一簇；
- `watch`：crt.sh 增量，输出"这次新增的子域"，状态落在 `.peel/cache/crt-<domain>.json`。

## `peel preset`

```bash
peel preset balanced   # 默认：10 req/s / 并发 8
peel preset intense    # 0 限速 / 并发 64（仅隔离靶场，audit-config 会标红）
peel preset stealth    # 2 req/s / 并发 4 / 抖动 500ms
```

## `peel crawl`

```bash
peel crawl https://acme.test --max 100 --depth 2
```

同源 BFS：从种子页跟 `<a href>`，补 robots.txt / sitemap.xml，抽表单、JS 接口与参数。不发字典。

## `peel import`

```bash
peel import --har traffic.har
```

把 Burp / Chrome DevTools / mitmproxy 的 HAR 读成 host / URL / 参数 / 接口清单，落到 `.peel/cache/`；只读文件，不发请求。

## `peel cve`

```bash
peel cve https://acme.test
```

只读：拉首页 + 少量登录页，匹配 jQuery/Bootstrap/Jenkins/Confluence/WordPress/PHP/Shiro/Struts2/WebLogic/GitLab 的版本，命中已知 CVE 时给"待复核"线索。

## `peel triage`

```bash
peel triage list
peel triage set <finding-id> confirmed --note "手工复现"
peel triage set <finding-id> false-positive --note "浏览器限制"
```

四态：`open` / `confirmed` / `false-positive` / `fixed` / `accepted`。报告只把 confirmed/open 放进正文，误报与已修复进附录。

## `peel login`

```bash
peel login --url https://acme.test/login --user alice --pass '***' --label alice
```

表单登录一次，Cookie 存 `.peel/auth/<label>.json`（不保存口令）；后续请求可复用该会话。

## `peel export`

```bash
peel export --out bundle --formats md,json,sarif
```

生成 `report.md/json/sarif` + `findings.jsonl` + `audit.jsonl` + `triage.json` + `evidence/` + `manifest.json`（逐文件 sha256 + 账本校验）。

## `peel diff`

```bash
peel diff bundle-old bundle-new
```

按 finding id 对比两次交付包：新增 / 已修复 / 仍存在。

## `peel audit-config`

```bash
peel audit-config
```

上线前基线评审：scopeMode、授权字段、限速、并发、safeOnly、proofOnly、TLS 校验、明文代理口令、Cookie 是否落盘、账本开关。任一 high 不通过退出码 1。

## `peel report`

```bash
peel report --formats md,json,sarif
peel report --preview
peel report --title "ACME Q4" --formats html
```

写到 `.peel/reports/report-<ts>.<fmt>`。`--preview` 只打印 Markdown，不落盘。

## `peel ledger`

```bash
peel ledger verify   # OK / TAMPERED + 行号
peel ledger tail --n 20
peel ledger stats
```

## `peel clean`

```bash
peel clean --all        # 覆写并删除整个 .peel/
peel clean --inject     # 摘除 prompt-inject.md 里的 PEEL 块（有备份则还原）
```

覆写是 best-effort：SSD 的磨损均衡、快照、日志型文件系统都可能留下副本。敏感场景用全盘加密。

## 组合示例

```bash
# 只读侦察 → 人工看接口 → 单点验证 → 出报告
peel recon fingerprint https://acme.test --json > fp.json
peel recon assets https://acme.test
peel probe xss --url 'https://acme.test/s?q=1' --param q
peel report --formats md,json,sarif
peel ledger verify
```

```bash
# 自建靶场：无 scope 校验
PEEL_SCOPE_MODE=open PEEL_PROBE_SAFE_ONLY=false peel probe creds --url http://127.0.0.1:8080/login
```