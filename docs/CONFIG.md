# 配置参考

## 优先级

```
DEFAULT_CONFIG（lib/config.js）
  └── peel.config.json / --config 指定文件
        └── 环境变量 PEEL_*
              └── overrides（DSH 插件 config.overrides / CLI 参数）
```

后一层覆盖前一层，对象深合并、数组整体替换。非法值在加载时抛出 `ConfigError`，并带字段路径（例如 `http.concurrency: 期望 1..256，得到 0`）。

## 顶层键

| 键 | 默认 | 说明 |
|---|---|---|
| `scopeMode` | `guard` | 默认 fail-closed：无清单不发请求；`open` 需显式开启 |
| `scopeFile` | `peel.scope.json` | 相对 `cwd` |
| `dataDir` | `.peel` | 账本、发现、报告、缓存 |
| `quiet` | `false` | `true` 时不写账本（仍计数） |

## `audit`

| 键 | 默认 | 说明 |
|---|---|---|
| `enabled` | `true` | 关闭后 `verify` 返回 `skipped` |
| `file` | `audit.jsonl` | 相对 `dataDir` |
| `hashChain` | `true` | 关掉就只能查 seq，不能查篡改 |
| `maxBytes` | `8388608` | 超过滚动为 `audit.jsonl.<ts>.1` |

## `http`

| 键 | 默认 | 范围/说明 |
|---|---|---|
| `timeoutMs` | `15000` | 100–600000 |
| `retries` | `1` | 仅对超时/连接错误重试 |
| `concurrency` | `8` | 1–256 |
| `maxRedirects` | `5` | 0–30 |
| `maxBodyBytes` | `524288` | ≥1024；超出即截断 |
| `proxy` | `''` | `http://user:pass@host:port`（支持 https CONNECT） |
| `insecureTLS` | `false` | `true` 时不校验证书（仅自签靶场） |
| `ignoreRobots` | `true` | 见 [SCOPE.md](SCOPE.md#9-与-robotstxt--tos-的关系) |
| `verifyRedirectScope` | `true` | 重定向跨出范围即停止 |
| `ratePerSecond` | `10` | 每 host 滑动窗口 |
| `jitterMs` | `0` | 每次请求前 0–N ms 随机等待 |
| `userAgent` | `''` | 留空用指纹档 |
| `headers` | `{}` | 追加到所有请求 |

## `recon`

| 键 | 默认 | 说明 |
|---|---|---|
| `wordlist` | 10 个常见子域 | 也支持 `--words a,b` |
| `dirWordlist` | 13 个路径 | 含 `.git/config`、`.env` |
| `extensions` | `.json .bak .zip .sql .log` | 与 wordlist 组合 |
| `crtsh` | `true` | 子域命令是否顺带查 crt.sh |
| `dnsServers` | `[]` | 例如 `["1.1.1.1"]` |
| `maxSubdomains` | `2000` | 字典上限 |
| `probeConcurrency` | `8` | 目录/端口/DNS 并发 |
| `ports` | `[]` | 默认空；`recon ports` 必须显式给端口 |

## `probe`

| 键 | 默认 | 说明 |
|---|---|---|
| `oastDomain` | `''` | 自建公网回调域名；留空用本地 OAST |
| `delaySeconds` | `5` | 时间盲注的 SLEEP 秒数（1–60） |
| `timeBudgetMs` | `60000` | 单次检查预算（预留） |
| `markerName` | `peel-check` | 上传 marker 前缀 |
| `safeOnly` | `true` | `true` 时拦截 `upload`/`creds` |
| `proofOnly` | `true` | 利用只证明存在，不取业务数据；`--full` 关闭 |
| `saveEvidence` | `false` | 为带请求/响应的 finding 归档到 `.peel/evidence/` |
| `screenshot` | `false` | 尝试用 Scrapling 截图（失败只记 note） |
| `identities.a/b` | 空 | `{headers, cookies}`，idor 用 |
| `jwtSecrets` | 内置 9 个 | 弱密钥字典 |

## `evade`

| 键 | 默认 | 说明 |
|---|---|---|
| `enabled` | `true` | `false` 时用 `scanner` 档 UA，不做变体 |
| `headerProfiles` | `[chrome, firefox]` | 可选 `safari`、`mobile` |
| `jitterMs` | `0` | 同上 |
| `encodings` | `[case, comment, double-url, unicode]` | 变体编码器 |
| `chunked` | `false` | 分块传输（预留） |

## `scrapling`

| 键 | 默认 | 说明 |
|---|---|---|
| `python` | `''` | 留空自动探测：Windows 依次试 `py`、`python3`、`python`；其他平台 `python3`、`python` |
| `module` | `peel_scrapling` | worker 模块名 |
| `engine` | `auto` | `auto`/`http`/`stealth`/`playwright` |
| `headless` | `true` | 浏览器取页时是否无头 |
| `timeoutMs` | `45000` | ≥1000；crawl/session 会按页数放大 |
| `userAgent` / `proxy` | `''` | 透传给 worker |
| `obeyRobots` | `false` | 传给 Scrapling 的 robots 开关（授权评估默认关） |

worker 的 ops（`peel fetch --action`）：`fetch` / `crawl` / `extract` / `session` / `screenshot` / `status`。
`status` 会回报 `engines: {http, stealth, playwright}`，缺哪个一目了然。

## `rea`

| 键 | 默认 | 说明 |
|---|---|---|
| `command` | `''` | 直接指定可执行文件；也可 `PEEL_REA_COMMAND` |
| `args` | `["mcp"]` | 传给 `command` 的参数 |
| `node` | `''` | 入口模式下跑 `rea.mjs` 的 node（REA 对 Node 小版本有硬要求）；也可 `PEEL_REA_NODE` / `REA_NODE` |
| `timeoutMs` | `45000` | MCP 请求超时（分析类会内部放大到 2–5 分钟） |
| `serverName` | `rea` | 仅用于展示 |

自动发现：`rea.command` → 环境变量 → `REA_AGENTS_ENTRY` / 全局 npm 的 `rea-agents/scripts/rea.mjs` → PATH 的 `rea`。
入口模式会按 `rea.node` → `REA_NODE` → `~/rea/node-vX` → 当前 node 挑解释器，并用 `isSupportedReaNode()` 校验版本区间（22.x ≥ 22.23.4 / 24.x ≥ 24.22.1 / 26.12.1+）。

## `report`

| 键 | 默认 | 说明 |
|---|---|---|
| `dir` | `reports` | 相对 `dataDir` |
| `formats` | `["md","json"]` | 另可选 `sarif`、`html` |
| `title` | `Security Assessment Report` | |
| `client` / `auditor` | `''` | 写进报告头 |

## 预设与强度

`preset` 只调强度旋钮，不动 scope：

| preset | rate | 并发 | jitter | threads |
|---|---|---|---|---|
| `intense`（显式） | 0（不限） | 64 | 0 | 64 |
| `balanced`（默认） | 10 req/s | 8 | 0 | 16 |
| `stealth` | 2 req/s | 4 | 500ms | 4 |

显式写在配置里的值优先于预设；只有等于默认值时才被预设覆盖。

## `scan`

| 键 | 默认 | 说明 |
|---|---|---|
| `templates` | `true` | 跑模板库 |
| `fuzz` | `true` | 目录/备份/参数/方法 |
| `exploit` | `true` | 允许回显利用 |
| `paramLimit` | `60` | 单次参数发现上限 |
| `pathDepth` | `2` | 目录递归深度 |
| `threads` | `16` | 扫描并发（balanced） |
| `templateTimeoutMs` | `8000` | 单模板超时 |

## `rev`

| 键 | 默认 | 说明 |
|---|---|---|
| `enabled` | `true` | 内置逆向总开关 |
| `strings` | `200` | 抽取字符串条数 |
| `minStringLength` | `4` | 最短串长 |
| `maxBytes` | `268435456` | 单文件上限（256MB） |
| `externalTools` | `true` | 是否调 objdump/readelf/strings/jadx |
| `outDir` | `rev` | 解包目录（相对 dataDir） |

## `features`

| 键 | 默认 | 说明 |
|---|---|---|
| `rea` | `true` | 是否允许 REA 桥 |
| `scrapling` | `true` | 是否允许 Scrapling 桥 |
| `recon` | `true` | 是否允许侦察动作 |

## 环境变量

| 变量 | 映射 |
|---|---|
| `PEEL_PRESET` | `preset`（intense/balanced/stealth） |
| `PEEL_TEMPLATES` | `scan.templates` |
| `PEEL_FUZZ` | `scan.fuzz` |
| `PEEL_EXPLOIT` | `scan.exploit` |
| `PEEL_FEATURE_REA` | `features.rea` |
| `PEEL_FEATURE_SCRAPLING` | `features.scrapling` |
| `PEEL_SCOPE_MODE` | `scopeMode` |
| `PEEL_SCOPE_FILE` | `scopeFile` |
| `PEEL_DATA_DIR` | `dataDir` |
| `PEEL_QUIET` | `quiet` |
| `PEEL_OAST_DOMAIN` | `probe.oastDomain` |
| `PEEL_PROBE_SAFE_ONLY` | `probe.safeOnly` |
| `PEEL_DELAY_SECONDS` | `probe.delaySeconds` |
| `PEEL_PROXY` | `http.proxy` |
| `PEEL_TIMEOUT_MS` | `http.timeoutMs` |
| `PEEL_CONCURRENCY` | `http.concurrency` |
| `PEEL_RATE` | `http.ratePerSecond` |
| `PEEL_INSECURE_TLS` | `http.insecureTLS` |
| `PEEL_IGNORE_ROBOTS` | `http.ignoreRobots` |
| `PEEL_USER_AGENT` | `http.userAgent` |
| `PEEL_PYTHON` | `scrapling.python` |
| `PEEL_SCRAPLING_ENGINE` | `scrapling.engine` |
| `PEEL_REA_COMMAND` | `rea.command` |
| `PEEL_AUDIT` | `audit.enabled` |
| `PEEL_EVADE` | `evade.enabled` |

布尔值接受 `1/0/true/false/yes/no/on/off`。

## 在 DSH 里覆盖

`cordis.patch.yml` 的 `config.overrides` 优先级最高：

```yaml
- insert:
    - id: peel
      name: 'dsh-peel'
      inject: [systemPrompt, tools]
      config:
        verbose: true
        overrides:
          scopeMode: guard
          http:
            proxy: 'http://127.0.0.1:8080'
            ratePerSecond: 5
          probe:
            safeOnly: false
            identities:
              a: { cookies: 'sid=aaa' }
              b: { cookies: 'sid=bbb' }
```

## 打码规则

`peel_status` 与日志里，以下内容会被替换成 `***`：

- `http.proxy` / `scrapling.proxy` 的 userinfo；
- `probe.identities.*.cookies` 与 `headers.Authorization`；
- 输出文本中的 `sk-*`、`AKIA*`、`gh[pousr]_*`、JWT、`Authorization:`、`Cookie:`、`password=`/`token=`/`api_key=` 的值。

打码是**输出层**行为，账本里存的是动作元数据（target、check、findings 数），不存完整请求体与响应体。