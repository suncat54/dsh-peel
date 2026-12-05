# 安全策略

## 报告漏洞

本仓库是安全工具，自身也可能有洞。请通过 GitHub Security Advisory（仓库 → Security → Report a vulnerability）私下报告，或在 issue 里只写"我发现了某类问题，愿意私下提供细节"。

请包含：

- 受影响版本 / commit；
- 复现步骤（最好是一个失败的测试）；
- 影响面（能否绕过 scope、能否读到范围外数据、能否导致命令执行）。

**不要**在公开 issue 里贴可利用细节。

## 威胁模型

peel 运行在**操作者自己的机器**上，信任边界如下：

```
信任：操作者、本地配置文件、本地 Python/REA 可执行文件
不信任：目标站点的响应（HTML/JS/JSON/文件名/重定向头）
部分信任：目标站点的证书（默认校验，可显式关闭）
```

### 目标响应被当作数据

- 响应体只做文本处理与正则匹配，**不执行**其中的 JS；
- 抓取到的 HTML 不进 `eval`/`Function`/模板引擎；
- 从 JS 提取的"密钥"只报类型与偏移，不回显原文；
- 重定向目标经过 scope 二次校验，避免被当作跳板。

### 本地产物

| 文件 | 内容 | 敏感度 |
|---|---|---|
| `.peel/audit.jsonl` | 动作、目标 URL、check 名、findings 数 | 中（暴露测试范围） |
| `.peel/findings.jsonl` | Finding 全文，含证据片段 | 高 |
| `.peel/reports/*` | 同上，成文 | 高 |
| `prompt-inject.md` | 一段工具说明 | 低 |

默认都在 `.gitignore` 里。交付前 `peel clean --all`，或把 `dataDir` 指到加密卷。

### 供应链

- **Node 侧零运行时依赖**：`dependencies` 为空，不引入 npm 包，不存在传递依赖投毒面。
- **Python 侧全可选**：`scrapling` 由用户自己 `pip install`；worker 只用标准库也能跑。
- **REA 由用户自己安装**：peel 只按配置里的 `command` 启动，不下载、不升级。
- CI 只跑 `node --test` 与 `python -m compileall`，不执行目标代码。

### 命令执行面

| 位置 | 输入 | 防护 |
|---|---|---|
| `scrapling.js` | `python` 命令名、module 名 | 来自本地配置；`spawn` 不经过 shell |
| `rea.js` | `command`、`args` | 同上 |
| 报告 | 目标返回的标题/URL | Markdown 转义 `|` 与换行；HTML 报告整体 `esc()` |
| 注入块 | 配置里的 `extra` | 原样写入本地文件，仅操作者可见 |

没有 `child_process.exec`，没有字符串拼接 shell 命令。

## 加固建议

1. **专用账号/专用机器**做评估，别在日常环境跑。
2. `dataDir` 指到加密卷；结束 `peel clean --all`。
3. 代理走本地回环（`127.0.0.1:8080`），别把带口令的代理写进仓库。
4. `insecureTLS` 只在自签靶场开；开了就在报告里注明。
5. 不要把 `probe.identities` 的真实 Cookie 提交进 git；用环境变量或本地未跟踪文件。
6. CI 里跑测试即可，不要把真实 scope/凭证放进 secrets 之外的任何地方。

## v3 安全边界（白帽默认）

- **回显利用**（`peel exploit`）：会真实读文件、执行 `id` 之类无害命令、上传 marker。默认开启，只在授权窗口内使用；`attempts` 里保留每个 payload 的结果，便于判断副作用。
- **内置逆向**（`peel rev`）：只读文件；`--extract` 会解包到 `.peel/rev/`，注意压缩炸弹上限（单文件 256MB、解包文件数 5000）与路径穿越过滤（`../` → `_`）。
- **默认 fail-closed**：`guard` + `balanced` + `safeOnly` + `proofOnly`。`open`/`intense`/`--full` 都是显式动作，`peel audit-config` 会把它们标红。
- **证据最小化**：报告只放响应摘要与哈希；`saveEvidence` 显式开启才归档交换原文；利用默认只回显固定 token。
- **会话不落口令**：`peel login` 只保存 Cookie 到 `.peel/auth/`（已被 `.gitignore` 排除）。

## 已知取舍

| 取舍 | 原因 | 风险 |
|---|---|---|
| `ignoreRobots` 默认 true | 授权评估以授权书为准 | 用于公开采集时可能违反站点条款，需自行改 false |
| `upload`/`creds` 可被 `safeOnly=false` 打开 | 红队场景需要 | 有真实副作用，文档与报告均标注 |
| 覆写删除（shred） | 降低残留 | SSD/快照/日志型 FS 不保证物理抹除 |
| `open` 模式 | 靶场/CTF 需要 | 无范围保护，报告标注 |
| 账本存目标 URL | 可追溯 | 暴露测试范围，交付前清理 |

## 支持的版本

安全修复只进最新 minor。当前：`3.1.x`。