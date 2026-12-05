# 作用域、授权与操作流程

> **默认启用（fail-closed）。** 本工具默认 `scopeMode=guard`：没有 `peel.scope.json` 就不发请求；白名单、授权到期与请求预算全部生效。
> 只有显式 `--scope-mode open`（或配置 `scopeMode: open`）才会降级为"不校验"，报告会标注 UNSCOPED。

## 1. 为什么要有这一层

扫描器最容易出的不是技术问题，是**范围问题**：多打了一个子域、跟着重定向跳到了 CDN、字典里有个 `admin.` 恰好指向客户的生产后台。peel 把"能不能发这个请求"做成一个**可测试、可日志、会过期**的判定，而不是靠操作者记性。

## 2. 文件结构

默认路径：`<cwd>/peel.scope.json`（可用 `scopeFile` 或 `--config` 改）。

```json
{
  "version": 1,
  "name": "acme-q4",
  "mode": "guard",
  "targets": [
    {
      "host": "example.com",
      "include": ["*.example.com"],
      "schemes": ["https"],
      "ports": [443],
      "paths": ["*"],
      "note": "根域与全部子域，仅 443"
    }
  ],
  "exclude": ["admin.example.com", "pay.example.com"],
  "limits": {
    "maxRequests": 5000,
    "ratePerSecond": 10,
    "maxConcurrency": 8,
    "timeBudgetMs": 3600000
  },
  "authorization": {
    "grantedBy": "security@example.com",
    "reference": "AUTH-2026-Q4-001",
    "expiresAt": "2026-12-31",
    "statement": "客户书面授权，仅限清单内资产的非破坏性验证。"
  }
}
```

简写形式也支持：

```json
{ "targets": ["example.com", "https://api.example.com/v1/*", "203.0.113.0/28"] }
```

## 3. 匹配算法

```
check(url):
  u = parse(url)                       # 非法 → invalid-url
  if mode == open: allow               # 记录 open-mode
  if authorization.expiresAt < now: deny(authorization-expired)
  if targets is empty: deny(empty-scope)
  for ex in exclude:
      if matchHost(ex, host): deny(excluded:<ex>)          # 排除优先
  for t in targets:
      for pat in [t.host, ...t.include]:
          if !matchHost(pat, host): continue
          if t.schemes && scheme ∉ t.schemes: nearMiss
          if t.ports  && port   ∉ t.ports:   nearMiss
          if !t.paths.some(p => matchPath(p, path)): nearMiss
          return allow(rule=pat)
  return deny(out-of-scope) with nearMiss[0..3]
```

`matchHost` 语义：

| 模式 | 匹配 | 不匹配 |
|---|---|---|
| `example.com` | `example.com` | `a.example.com` |
| `*.example.com` | `a.example.com`、`a.b.example.com` | `example.com`（apex 需单列） |
| `10.0.0.0/8` | `10.1.2.3` | `11.0.0.1` |
| `api-?.example.com` | `api-1.example.com` | `api-12.example.com` |

`matchPath` 语义：

| 模式 | 匹配 | 不匹配 |
|---|---|---|
| `*` | 任意 | — |
| `/api/*` | `/api/users` | `/api/users/1` |
| `/api/**` | `/api/users/1` | `/other` |
| `/v1` | `/v1`、`/v1/users` | `/v10` |

## 4. 预算

四道上限同时生效，任一触发即抛 `SCOPE_BUDGET`：

| 上限 | 默认 | 触发点 |
|---|---|---|
| `maxRequests` | 5000 | 每次 `http.request` |
| `ratePerSecond` | 10 | 每个 host 的滑动窗口 |
| `maxConcurrency` | 8 | 客户端信号量 |
| `timeBudgetMs` | 1h | 每次请求前 |

`0` 表示不限制（不推荐，报告里会标 `∞`）。

## 5. 授权到期

`authorization.expiresAt` 接受 ISO 日期或完整时间戳。到期后：

- `guard` 模式：**所有**请求被拒，`reason=authorization-expired`；
- 报告与 `peel_scope show` 会显示 `state=expired`；
- 不会自动续期——续期是人的动作，改文件即可。

> 设计取舍：宁可误拒，不可越权。过期后还想跑，就改文件（留下 diff）。

## 6. `open` 模式

```bash
peel scope check https://lab.local/ --scope-mode open
PEEL_SCOPE_MODE=open peel probe xss --url http://127.0.0.1:8080/s --param q
```

用途：自建靶场、CTF、隔离网内的红队演练。行为：

- 不做 host/port/path 匹配，不检查授权到期；
- **仍然**记录请求数、速率、账本；报告头部标 `mode=open`；
- `probe.safeOnly=false` + `open` 会额外打 `__redteam` 标记，报告里单列一段。

## 7. 操作流程（建议照抄）

1. **拿到书面授权**：范围、时间窗、禁止动作（DoS/社工/数据外带）、联系人、应急电话。
2. `peel init --host <root>`，把 `targets / exclude / limits / authorization` 改成授权书里的原文。
3. `peel scope validate` —— 检查 `targets` 非空、授权未过期、工单号存在。
4. `peel doctor` —— Node / Python / Scrapling / REA / OAST / DNS / 账本。
5. 先只读：`recon fingerprint / assets / dirs`，确认没有打到 CDN 或第三方。
6. 再验证：`probe headers` → `xss/sqli/ssrf/...`，一次一个参数，看 `observed` 里的对照组再决定是否继续。
7. 破坏性检查（`upload`/`creds`）单独开窗口，提前约定回滚。
8. `peel report --formats md,json,sarif`；`peel ledger verify` 后随报告一起交付。
9. 收尾：`peel clean --all`（含覆写），或把 `.peel/` 迁到加密卷。

## 8. 风险清单

| 风险 | 触发条件 | 缓解 |
|---|---|---|
| 打到范围外资产 | 重定向、CDN 回源、字典命中相似域名 | `verifyRedirectScope=true`；`exclude` 列 CDN/第三方；先 `dirs` 小字典 |
| 打挂业务 | 高并发、昂贵的搜索/导出接口 | 默认 10 req/s；对 `/search`、`/export` 单独降速；避开业务高峰 |
| 账号锁定 | `creds` 多次失败 | 默认关闭；只试 1–2 组；先确认锁定策略 |
| 脏数据 | `upload` 落文件、表单写入 | 只在测试租户；用唯一 marker 便于清理；事后删除 |
| 数据外带 | 遍历下载、导出接口 | 只取最小证明（前 200 字节 + 哈希），不落原始数据 |
| 泄露凭证 | 报告/日志里带 token | `redact()` 默认打码；报告 `evidence` 里不放原文 |
| 本地产物泄露 | `.peel/`、`reports/` 被同步 | `.gitignore`；`peel clean --all`；加密卷 |

## 9. 与 robots.txt / ToS 的关系

- `http.ignoreRobots` 默认 `true`：授权评估以授权书为准，robots 不构成授权边界。
- 但 robots 仍是**技术信号**：`Disallow` 常指向管理后台与未公开接口，`recon` 会把它当线索解析（`dirs` 字典里有 `robots.txt`）。
- 合规场景（例如公开数据采集）请设 `ignoreRobots: false`，并在自己的流程里实现 robots 解析与 Crawl-delay；peel 不做隐式合规判断。

## 10. 常见问题

**Q：为什么 `peel scope check` 说 DENY，但浏览器能打开？**
A：`check` 只看清单，不看网络。看 `reason` 与 `nearMiss`：多半是 scheme/port/path 不匹配，或命中了 `exclude`。

**Q：子域枚举出来的主机不在 `*.example.com` 里怎么办？**
A：说明它不是子域（例如 `example.com.evil.test`）。这类结果会被 guard 拒绝，属于预期行为——不要为了"跑完"去加 `*`。

**Q：能不能只对某个路径放开？**
A：`paths: ["/api/**"]`。注意 `/api/*` 只覆盖一级。

**Q：报告里的 `AUTH-...` 从哪来？**
A：`authorization.reference`。没填就是 `-`，`peel scope validate` 会提示补。