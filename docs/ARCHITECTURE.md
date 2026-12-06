# 架构

## 1. 分层

```
┌─────────────────────────────────────────────────────────────┐
│ 调用面                                                       │
│   index.js（DSH 工具：28 个）      bin/peel.js（CLI）        │
└───────────────┬─────────────────────────────┬───────────────┘
                │ 同一套门面                   │
┌───────────────▼─────────────────────────────▼───────────────┐
│ runtime.js                                                   │
│   config → scope guard → ledger → http → oast → bridges      │
└───────┬──────────────┬──────────────┬──────────────┬─────────┘
        │              │              │              │
   ┌────▼────┐   ┌─────▼─────┐  ┌─────▼─────┐  ┌─────▼──────┐
   │recon.js │   │ probe.js  │  │scrapling  │  │ rea.js     │
   │资产梳理 │   │对照实验    │  │(子进程)    │  │(MCP stdio) │
   └────┬────┘   └─────┬─────┘  └─────┬─────┘  └─────┬──────┘
        │              │              │              │
        └──────────────┴──────┬───────┴──────────────┘
                              │
                    ┌─────────▼─────────┐
                    │ http.js + oast.js │
                    └─────────┬─────────┘
                              │
                    ┌─────────▼─────────┐
                    │ scope.js + audit  │  ← 所有出口都过这里
                    └───────────────────┘
```

**单向依赖**：上层可以调下层，下层不认识上层。`probe.js` 不知道 DSH 存在，`index.js` 也不实现检查逻辑——所以 CLI 与插件的行为天然一致，测试也只需要测 lib。

## 2. 模块契约

### 2.0 白帽能力分层（v4）

```
资产面   recon / fuzz / cluster / crawler / origin / har
验证面   probe（28 项检查） / diff（置信度引擎） / java（Java 生态） / exploit（proofOnly）
模板面   nuclei（YAML 引擎 + 41 条内置模板） / templates（JSON 模板，53 条） / wordlists（内置词表 + 外部字典）
姿态面   dnsx / tlsx / wellknown / takeover
接口面   openapi（OpenAPI + GraphQL）
代码面   secrets / sca（SBOM） / sast / rev / rea
交付面   evidence / cvss / compliance / triage / bundle / report
编排面   workflow（assess quick|standard|deep）
```

所有网络动作仍然只经过 `http.js` → `scope.js`；DNS/TLS 只读探测不触碰 HTTP 作用域闸门，但 host 必须在 `targets` 内（`peel_posture`/`peel_takeover` 会先 `guard.assert`/`guard.check`）。

### 2.1 `scope.js`

```ts
ScopeGuard.check(url): { allowed: boolean, reason: string, host: string, rule?: string }
ScopeGuard.assert(url): verdict            // 不允许则抛 ScopeError(code='SCOPE_DENIED')
ScopeGuard.consume(n=1): number            // 返回需要 sleep 的 ms；超预算抛 SCOPE_BUDGET
ScopeGuard.snapshot(): object              // 报告用
```

匹配顺序：`exclude` → `targets[].host` → `include[]` → scheme → port → path。任一环节不匹配即拒绝，并给出 `nearMiss`（最接近的三条规则），便于排查"为什么被拒"。

### 2.2 `audit.js`

```ts
new Ledger({file, enabled, hashChain, maxBytes})
await ledger.init()          // 恢复 seq / 链尾
await ledger.append(entry)   // 串行队列，避免并发交错
await ledger.verify()        // 全量校验：seq 单调 + prev 连贯 + hash 复算
```

正文进哈希时**不含** `hash` 与 `prev` 字段：

```
body   = {seq, ts, ...entry}
hash   = sha256(prev + "\n" + stableStringify(body))
record = {...body, prev, hash}
```

`stableStringify` 递归排序键，保证跨进程一致。

### 2.3 `http.js`

```ts
client.request(url, {method, headers, body, redirect, timeoutMs, maxBodyBytes})
  → {status, headers, body, text, length, truncated, elapsedMs, redirects,
     redirectBlocked?, viaProxy?}
```

关键行为：

| 行为 | 实现 |
|---|---|
| 作用域 | 首次请求 + 每次重定向都 `guard.check` |
| 预算 | 每个请求 `guard.consume(1)`，速率不足则 sleep |
| 重定向 | 手动跟随，最多 `maxRedirects`；跨出 scope 时停止并标记 `redirectBlocked` |
| 压缩 | `gzip` / `deflate` / `br` 自动解压，失败保留原始字节 |
| 截断 | 超过 `maxBodyBytes` 时截断并 `truncated=true` |
| 代理 | http 走绝对 URI；https 用 `CONNECT` 建隧道后套 TLS |
| Cookie | 按 host 存 Map，自动回填 `Cookie` 头 |
| 失败 | 只对 `TIMEOUT/REQUEST_ERROR/ECONNREFUSED/RESPONSE_STREAM` 重试 |

### 2.4 `probe.js`

统一签名：

```ts
type Finding = {
  id: string; check: string; title: string
  severity: 'critical'|'high'|'medium'|'low'|'info'
  confidence: 'confirmed'|'likely'|'tentative'
  target: string; parameter?: string; payload?: string
  evidence: object; remediation?: string; refs?: string[]
}

runCheck(name, ctx, args) → {ok, check, findings, observed?, elapsedMs, error?, code?}
```

`ctx` 只要求 `{cfg, http, guard, ledger, oast}` —— 便于测试里塞假对象。

每个检查都遵循同一结构：

1. **取基线**（原始请求）；
2. **做对照**（真/假条件、两个身份、注入前后）；
3. **量化差异**（相似度、状态码、耗时、回连命中）；
4. **产出 Finding**，把对照数据放进 `evidence`。

### 2.4.1 `diff.js`（置信度引擎）

纯函数 + 采样器，**不构造 Finding**，只回答"这个差异有多可信"：

```ts
sampleBaseline(ctx, url, {samples, gapMs})
  → {status, text, length, elapsedMs, noise: {minSimilarity, lengthJitter, statusStable}}
compareToBaseline(baseline, res, {margin})
  → {sim, floor, drop, lengthDelta, statusShift, above}
reflectionContext(html, needle)
  → {context, executable, raw, score, encoded, note}
timingProbe(ctx, makeUrl, {delaySeconds, attempts})
  → {confirmed, single, baselineMs, injectedMs, thresholdMs, spreadMs}
gradeConfidence(signals) → {level: 'confirmed'|'likely'|'tentative', score, reasons}
```

| 概念 | 做法 |
|---|---|
| 噪声地板 | 同一 URL 采样 2-3 次，取两两相似度最小值；页面自己会抖的部分不算信号 |
| 归一化 | UUID / 时间戳 / CSRF token / 长随机串替换成占位符后再比对 |
| 上下文 | 按 `<script>`、`<style>`、注释、标签内引号状态判定回显位置与可执行性 |
| 延时 | 两次独立采样都超过 `baselineMax + delay*0.7` 且抖动可控 → confirmed，否则 single |
| 打分 | 带外回调 70、求值标记 55、可执行回显 55、真假对照 30、错误指纹 30、SQLi 布尔 30、控制差异 15、重复一致 5，再按 (1 - 噪声地板) × 40 扣分 |

### 2.4.2 `java.js`（Java 生态）

```ts
JAVA_FINGERPRINTS: Array<{id, product, severity, path, matchers[], cve[], remediation, tags}>
detectJavaStack(ctx, {url, maxPaths}) → {base, hits[], shiro, struts, fastjson, tested, errors, limitations}
fingerprintHit(fp, res) → boolean
```

matcher 类型：`status | word | regex | header | absent-header | length-gt`。全部走只读 GET，
Fastjson 只用一次 `@type` 探测读错误串；Shiro 只发一个不可解密的 `rememberMe` 观察回 `deleteMe`。
反序列化/OGNL/JNDI 的利用不在此模块内 —— 只输出 `JAVA_PAYLOAD_MATRIX` 文本矩阵。

### 2.5 `scrapling.js` / `python/peel_scrapling`

进程协议：

```
node  --stdin-->  {"op":"fetch","url":"...","engine":"auto"}
node  <stdout--  {"ok":true,"status":200,"title":"...","text":"...","links":[...]}
```

- `op`: `fetch | crawl | extract | status`
- 任何异常都转成 `{"ok":false,"code":"...","error":"..."}`，worker 不向 stdout 打日志；
- 未安装 Scrapling → `engine: "urllib"`，协议不变，调用方无感；
- 超时/崩溃 → `WORKER_TIMEOUT` / `WORKER_FAILED`，上层降级到 `http.js`。

### 2.6 `rea.js`

MCP over stdio，按行分隔 JSON-RPC：

```
initialize → notifications/initialized → tools/list → tools/call
```

对外只暴露 `callTool(name, args)` 与三个便利方法（`openBinary` / `analyzeFunction` / `inspectWebBundle`）。上游工具改名不影响本仓库——`peel_rea action=tools` 永远列当前真实清单。

## 3. 一次探针的完整时序

```
peel_probe(check=xss, url=..., param=q)
  │
  ├─ getRuntime()                     懒加载：config → scope → ledger → http
  ├─ guard.check(url)                 不在范围？→ 文本错误 + 账本 http.denied
  ├─ runCheck('xss', ctx, args)
  │    ├─ http.get(基线)
  │    ├─ for 每个载荷变体: http.get(injected)
  │    ├─ 比较回显与上下文
  │    └─ Finding{severity, confidence, evidence}
  ├─ ledger.append('probe', {check, target, findings})
  ├─ runtime.addFindings()            → .peel/findings.jsonl
  └─ 返回文本摘要（含 digest）
```

## 4. 失败模式

| 失败 | 表现 | 处理 |
|---|---|---|
| 宿主无 `systemPrompt` | `apply()` 里 try/catch | 工具仍注册，只是没有简报段 |
| scope 文件缺失 | guard 模式拒绝所有请求 | `peel_scope init` / `--scope-mode open` |
| Python 缺失 | `probe()` 返回 `PYTHON_MISSING` | `peel_fetch` 降级内置 HTTP |
| Scrapling 未装 | `engine: urllib` | 同上 |
| REA 未装 | `REA_MISSING` | `peel_rea` 返回安装提示，其他工具不受影响 |
| 目标超时 | `TIMEOUT`，重试 1 次 | Finding 不产出，`observed.error` 记录 |
| 账本被改 | `verify` 返回 `TAMPERED` + 行号 | 报告里 `audit.verify=fail(...)` |
| 请求超预算 | `ScopeError(SCOPE_BUDGET)` | 工具返回错误文本，进程不崩 |

**原则：失败开放（fail-open）到"工具可用"，失败关闭（fail-closed）到"目标访问"。** 内部异常不能让会话挂掉；越界请求必须被拒。

## 5. 扩展点

### 加一个检查

1. 在 `lib/probe.js` 写 `export async function checkFoo(ctx, {url, param})`；
2. 返回 `{check, url, findings, observed}`，用 `finding({...})` 构造；
3. 注册到 `CHECKS`，标注 `needsParam` / `destructive`；
4. 在 `test/fixture-server.mjs` 加一条会触发它的路由，补测试。

不需要改 `index.js` —— `peel_probe` 的 `check` 枚举从 `CHECKS` 生成。

### 加一个 nuclei 模板

把 YAML 放进任意目录，用 `peel_nuclei --dir <dir>` 或配置 `nuclei.templatesDir` 加载；也可以追加到 `lib/nuclei-pack.js` 的内置数组。模板只走 `http[]` 子集，`{{interactsh-url}}` 自动接本地 OAST。

### 加一个 recon 动作

在 `lib/recon.js` 导出纯函数，再在 `index.js` 的 `peel_recon` switch 与 `bin/peel.js` 的 `cmdRecon` 各加一个分支（两处都很薄）。

### 换存储

`report.js` 已经用 `appendFindings/readFindings` 包住 `.jsonl`。换成 SQLite 只需替换这两个函数，`probe` 与 `report` 不动。

## 6. 性能与限额

| 项 | 默认 | 位置 |
|---|---|---|
| 并发 | 64（intense） | `http.concurrency` / `preset` |
| 速率 | 0 = 不限 | `http.ratePerSecond` / `scope.limits.ratePerSecond` |
| 单响应 | 1 MB | `http.maxBodyBytes` |
| 请求总数 | 0 = 不限 | `scope.limits.maxRequests` |
| 时间预算 | 可选 | `scope.limits.timeBudgetMs` |
| 重定向 | 10 跳 | `http.maxRedirects` |
| 扫描线程 | 64 | `scan.threads` |
| 模板超时 | 8 s | `scan.templateTimeoutMs` |
| 载荷变体 | 编码器组合，通常 ≤ 6/参数 | `evade.encodings` |

目录爆破的并发由 `recon.probeConcurrency` 控制；每个 worker 仍然过全局速率闸。

## 7. 工具自身的安全

- 账本与报告默认写在 `.peel/`，`.gitignore` 已排除；
- 输出统一过 `redact()`：`sk-*`、`AKIA*`、JWT、`Authorization`/`Cookie` 头、`password=` 一类的值；
- 代理口令在 `redactConfig()` 里打码；
- `peel clean --all` 覆写后删除（SSD 上不保证物理抹除，敏感场景请用全盘加密）；
- 不加载任何远程代码；`scrapling`/`rea` 都是本地可执行文件。详见 [SECURITY.md](../SECURITY.md)。