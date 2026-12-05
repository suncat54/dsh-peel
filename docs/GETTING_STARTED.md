# 上手指南（新手分步）

这份指南假设你是第一次用本工具。跟着从上往下走，每一步都说明"在做什么、护栏在哪、出问题看哪里"。

> ⚠️ **授权前提**：只能测试你拥有所有权，或已获得**书面授权**的系统。未授权扫描、探测、绕过属于违法行为。本工具默认 `guard`（白名单）、限速、`proofOnly`（只证明存在，不取业务数据）；放开这些限制需要你显式开启，且会被 `audit-config` 标红。

## 0. 准备环境

- **Node.js ≥ 18**（命令行 `node -v` 能看到版本即可）。
- 工具本身**零运行时依赖**，不需要装额外服务；Scrapling / REA 是可选桥接，没装会自动降级到内置客户端。
- 建议先拿**自己本地搭的靶场**练手（见第 8 节），不要直接对生产站点跑。

## 1. 下载并自检

```bash
git clone https://github.com/suncat54/dsh-peel.git
cd dsh-peel
npm test          # 离线、自带靶场，不碰外网；应全部通过
node bin/peel.js doctor
```

`doctor` 会检查运行环境、配置目录、可选桥接是否就绪。有 `FAIL` 先按提示处理，再继续。

## 2. 先理解"闸门"，再发请求

默认是 `guard` 模式：**没有授权清单，一个请求都不会发**。清单写在 `peel.scope.json` 里，包含：

| 字段 | 作用 |
|---|---|
| `targets` | 允许的 host / CIDR / 端口 / 路径白名单 |
| `exclude` | 优先排除的资产（生产敏感资产保持在清单外） |
| `limits` | 请求数、每秒速率、并发、时间预算上限 |
| `authorization` | 授权依据：`grantedBy`（授权人）、`reference`（工单号/合同号）、`expiresAt`（到期日）、`statement`（授权说明） |

授权到期后，guard 会自动拒绝；报告也会引用这份授权快照。`open`（不校验清单）、`intense`（不限速高并发）等都必须显式开启。

## 3. 初始化作用域

```bash
node bin/peel.js init --host your-target.example
```

生成两份文件（已存在则保留原文件）：

- `peel.scope.json` —— 白名单与授权信息；
- `peel.config.json` —— 运行参数（可全部省略，用默认值）。

**编辑 `peel.scope.json`**：把 `targets` 改成你被授权的范围，补齐 `authorization.reference` / `expiresAt` / `statement`，把不该碰的资产放进 `exclude`。

校验一个 URL 是否在范围内：

```bash
node bin/peel.js scope check https://your-target.example/some/path
```

返回 `allowed: true` 才会放行；`allowed: false` 会给出原因（越界 / 被排除 / 授权缺失或到期）。

## 4. dry-run：先预演，不联网

真正发请求前，可以先跑一遍**只记录计划、不发出请求**的预演：

```bash
node bin/peel.js audit https://your-target.example --dry-run
# 或环境变量：PEEL_DRY_RUN=1 node bin/peel.js audit https://your-target.example
```

dry-run 下每个请求只写进账本，返回合成响应（状态 0、空响应体），方便你核对"打算打哪些地址"，确认范围无误后再去掉 `--dry-run`。

## 5. 一键只读审计

确认范围无误后，用一条命令跑最常见的只读流程：

```bash
node bin/peel.js audit https://your-target.example --report
```

它按顺序做四件事，**全程只读、`proofOnly`**：

1. **指纹**：状态码、标题、Server、技术栈；
2. **同源收录**：跟同源链接、表单、接口、参数；
3. **暴露面模板**：36 条常见暴露/调试端点（`.git`、`.env`、actuator、备份文件等）；
4. **无参数只读探测**：安全头 / 访问控制矩阵 / JWT / GraphQL 内省 / WAF 指纹。

可选参数：

| 参数 | 作用 |
|---|---|
| `--max 100` | 收录最大页数 |
| `--depth 2` | 收录深度 |
| `--report` | 跑完直接生成报告 |
| `--formats md,json,sarif` | 报告格式（默认取配置） |
| `--threads 8` | 并发线程（默认走配置） |

**不会自动跑**的：上传回读、弱口令（破坏性检查），以及带业务参数的注入/越权/穿越/重定向检查——这些需要你指定具体 URL 和参数，用下一节的单项探测跑。

## 6. 单项深入探测

需要带参数的检查，用 `probe` 单独跑。先从收录结果里挑一个带参数的入口：

```bash
# 反射型 XSS，参数名 q
node bin/peel.js probe xss --url 'https://your-target.example/search?q=1' --param q

# SQL 布尔/时间盲注，参数名 id
node bin/peel.js probe sqli --url 'https://your-target.example/item?id=1' --param id --delay 1

# 水平越权：准备两个账号的 Cookie/Token 后比对
node bin/peel.js probe idor --url 'https://your-target.example/api/user?id=1' --param id

# JWT：带上令牌
node bin/peel.js probe jwt --url https://your-target.example/api/me --token <你的JWT>
```

可用检查（`peel probe` 不带参数会列出全部）：

`headers` `xss` `sqli` `ssrf` `idor` `authbypass` `jwt` `traversal` `upload` `openredirect` `graphql` `waf` `waf-bypass` `creds`。

其中 `upload`、`creds` 是**破坏性**检查，默认被 `safeOnly` 拦住；要在已授权的隔离靶场里跑，需显式 `--safe-only=false`，且 `audit-config` 会标红提示。

## 7. 看结果、分级、出报告

```bash
# 查看当前发现
node bin/peel.js status

# 分级：open / confirmed / false-positive / fixed / accepted
node bin/peel.js triage set <finding-id> confirmed --note "已复现"
node bin/peel.js triage set <finding-id> false-positive --note "误报：静态页"

# 生成报告（Markdown / JSON / SARIF / HTML）
node bin/peel.js report --formats md,json,sarif

# 校验账本哈希链：改行/删行能被抓出来
node bin/peel.js ledger verify

# 打包交付包（报告 + 发现 + 账本 + 分级 + 证据 + 逐文件 sha256）
node bin/peel.js export --out bundle

# 复测对比：新增 / 已修复 / 仍存在
node bin/peel.js diff bundleA bundleB
```

每条发现都带：严重度、置信度、目标、参数、证据（请求/响应摘要、sha256、可粘贴 curl）、**修复建议**。主报告只收 `open/confirmed`，误报进附录，已修复进复测清单。

## 8. 本地练手靶场

没授权目标时，优先在本机搭靶场熟悉流程：

- **DVWA** —— 经典 Web 漏洞练习；
- **Juice Shop** —— OWASP 现代 SPA 靶场；
- **WebGoat** —— 教学型分层靶场；
- **JavaSecLab** —— Spring Boot 场景（注意：本工具只覆盖通用 Web 黑盒层，Java 专属反序列化链打不了）。

把靶场地址写进 `peel.scope.json` 的 `targets`，`authorization.reference` 填 `local-lab` 之类即可。

## 9. 常见问题

- **提示"未配置授权清单 / guard 拒绝"**：先 `init` 并填好 `peel.scope.json`；或确认目标没落在 `exclude`、授权没到期。
- **某项 `FAILED`：不是合法 JWT / 缺参数**：`jwt` 需要 `--token`；带参数的检查需要 `--param`；目标没有对应入口时 miss 是正常结果。
- **想放开限速 / 跑破坏性检查**：可以在配置或命令行显式打开，但 `audit-config` 会标红；仅限已授权的隔离靶场，不要用于生产。
- **结果看不懂**：先看报告里每条发现的"修复建议"，再到 `docs/CLI.md` 查对应命令的参数说明。

更多命令与参数见 [CLI.md](./CLI.md)；作用域规则见 [SCOPE.md](./SCOPE.md)；配置项见 [CONFIG.md](./CONFIG.md)。
