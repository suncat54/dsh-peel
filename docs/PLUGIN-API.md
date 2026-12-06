# DSH 插件接口

本文件说明 peel 如何挂进 DeepSeek Harness，以及编写同类插件时可直接套用的契约。

## 1. 模块契约

```js
export const name = 'dsh-peel'
export const inject = ['systemPrompt', 'tools']
export function apply(ctx, config) { /* 挂载 */ }
```

| 导出 | 作用 |
|---|---|
| `name` | 插件标识，需与 `cordis.patch.yml` 里的 `name` 一致 |
| `inject` | 声明依赖的宿主服务；缺一个，宿主不会调用 `apply` |
| `apply(ctx, config)` | 同步挂载。异步工作放到工具首次调用时（懒加载） |

## 2. 用到的宿主能力

| API | 用途 | 备注 |
|---|---|---|
| `ctx.effect(fn)` | 注册生命周期。`fn` 返回 disposer 时，卸载会调用它 | 每个挂载点单独 try/catch |
| `ctx.tools.register(def)` | 注册工具 | 返回 disposer；必须包在 `ctx.effect` 里 |
| `ctx.systemPrompt.section(def)` | 追加提示词段 | `{name, order, text()}`；本插件**不**用 `complete:true` |
| `ctx.on(event, handler, opts)` | 事件订阅 | 本插件暂不订阅事件 |
| `ctx.get(name)` | 取宿主服务 | 仅在需要时使用 |

> peel 不改动宿主自身的权限策略，也不修改宿主文件；它只是一个"多了一组工具"的插件。

## 3. 工具定义

```js
{
  name: 'peel_probe',
  description: '……给模型看的一句话……',
  parameters: {            // JSON Schema
    type: 'object',
    additionalProperties: false,
    properties: { check: { type: 'string' }, url: { type: 'string' } },
    required: ['check', 'url'],
  },
  output: {
    schema: { type: 'object', additionalProperties: false, properties: { text: { type: 'string' } } },
    render: (_args, value) => [{ type: 'text', text: String(value?.text ?? '') }],
  },
  async execute(args) { return { text: '...' } },
}
```

约定：

1. **`execute` 永不抛异常**。所有错误转成 `{text: "ERROR ..."}`，并附下一步提示；
2. **`execute` 返回纯文本**。结构化数据放在文本里的 JSON 片段，或写到 `.peel/`；
3. **参数校验靠 schema**，执行里只做业务校验（例如"这个检查需要 param"）。

`guardTool()` 包装器实现了 1 与运行时懒加载：

```js
const guardTool = (toolName, fn) => async (args = {}) => {
  try {
    const rt = await getRuntime()
    const out = await fn(rt, args)
    return { text: typeof out === 'string' ? out : out.text }
  } catch (error) {
    return { text: `ERROR ${toolName}: ${redact(error.message)}` }
  }
}
```

## 4. 工具清单与参数

| 工具 | 参数 | 返回 |
|---|---|---|
| `peel_status` | `detail?: boolean` | 配置/scope/账本/http/scrapling/REA/OAST 摘要 |
| `peel_scope` | `action?: show\|check\|init\|validate`, `url?`, `host?` | 判定结果或清单 |
| `peel_recon` | `action?: fingerprint\|subdomains\|crtsh\|dirs\|assets\|ports`, `target`(必填), `words?`, `ports?`, `limit?` | 文本表 |
| `peel_probe` | `check`(必填，逗号分隔), `url`(必填), `param?`, `token?`, `delaySeconds?`, `identities?`, `upload?` | 每个检查的 observed + findings |
| `peel_assess` | `url`(必填), `mode?: quick\|standard\|deep`, `port?`, `oast?`, `fuzz?`, `wordLimit?`, `excludeTags?` | 阶段统计 + findings 摘要 |
| `peel_nuclei` | `url`(必填), `templatesDir?`, `tags?`, `ids?`, `severities?`, `excludeTags?`, `threads?`, `maxRequests?`, `oast?` | tested/hit/skipped + 命中列表 |
| `peel_secrets` | `url?`, `path?`, `text?`, `maxAssets?`, `minEntropy?` | 打码命中 + 规则统计 |
| `peel_posture` | `target`(必填), `action?: dns\|tls\|wellknown\|all`, `port?`, `axfr?`, `doh?` | 分数/评级/文件清单 + findings |
| `peel_takeover` | `hosts?`, `target?`, `threads?` | 每主机 verdict + CNAME 链 |
| `peel_api` | `url`(必填), `maxOps?`, `specPaths?`, `graphqlPaths?` | 规范/操作/匿名对照结果 |
| `peel_supply` | `path?`, `online?`, `sast?`, `sbom?` | 组件/命中/SBOM 路径 + SAST |
| `peel_fetch` | `action?: fetch\|crawl\|extract\|session\|screenshot\|status`, `url?`, `urls?`, `html?`, `selector?`, `selectors?`, `markdown?`, `cookies?`, `headers?`, `engine?`, `depth?`, `limit?`, `sameOrigin?` | 正文/Markdown/抽取结果；截图返回路径 |
| `peel_cluster` | `action?: compare\|watch`, `urls?`, `file?`, `domain?`, `threshold?`, `stateFile?` | 簇列表 / 新增子域 |
| `peel_rea` | `action?: tools\|manifest\|open\|overview\|list\|strings\|analyze\|pseudo\|xrefs\|inspect\|extract\|web\|bundle\|triage\|unknowns\|evidence\|call`, `tool?`, `args?`, `path?`, `procedure?`, `address?`, `cdp?`, `target?`, `out?`, `list?` | 上游文本 / triage 结构化摘要 |
| `peel_scan` | `url`(必填), `mode?`, `tags?`, `ids?`, `words?`, `depth?`, `threads?`, `params?` | 模板命中 + 目录/参数/方法统计 |
| `peel_exploit` | `type`(必填), `url`(必填), `param?`, `file?`, `cmd?`, `field?`, `verifyBase?` | 命中 Finding + attempts |
| `peel_rev` | `path`(必填), `strings?`, `extract?`, `external?`, `json?` | 结构摘要或完整 JSON |
| `peel_toggle` | `target`(必填), `enabled?`, `preset?`, `threads?`, `rate?` | 当前开关状态 |
| `peel_crawl` | `url`(必填), `max?`, `depth?`, `crossOrigin?` | 页面/表单/接口清单 |
| `peel_import` | `har`(必填) | URL/host/参数/接口清单 |
| `peel_audit` | – | 配置基线评审 |
| `peel_cve` | `url`(必填) | CVE 线索 |
| `peel_triage` | `action?: list\|set\|stats`, `id?`, `state?`, `note?` | 四态分级 |
| `peel_export` | `out?`, `formats?` | 交付包路径 + manifest |
| `peel_report` | `formats?`, `title?`, `preview?` | 文件路径 + Markdown 摘要 |
| `peel_ledger` | `action?: verify\|tail\|stats`, `n?` | 校验结果或记录 |
| `peel_clean` | `shred?`, `inject?`, `keepReports?` | 动作清单 |
| `peel_doctor` | – | 逐项 ok/FAIL |

## 5. 生命周期

```
加载
 ├─ apply(ctx, config)
 │    ├─ 注册 peel:brief 段（可关）
 │    ├─ 可选：写 prompt-inject.md
 │    └─ 注册 28 个工具（各自 ctx.effect）
 │
首次调用任一工具
 └─ createRuntime()
      ├─ loadConfig（文件 + env + overrides）
      ├─ loadScope → ScopeGuard
      ├─ Ledger.init（恢复 seq/链尾）
      └─ HttpClient
 │
卸载
 └─ disposer：runtime.dispose() → 关 OAST 监听、关 REA 子进程
```

**为什么要懒加载**：`apply` 必须是同步的，而配置/账本都是异步 IO；把失败推迟到第一次工具调用，可以让"配置坏了"表现成一条可读错误，而不是插件整个不加载。

## 6. 与其它插件共存

| 插件 | 交集 | 处理 |
|---|---|---|
| dsh-purge-community | 都追加标记块配置文件 | 各写各的标记块（`<!-- PEEL:BEGIN -->` vs 它的块）；`removeBlockText` 只摘自己的 |
| dsh-plugin-rea | 都启动 REA | peel **不**自动启动 REA；只在 `peel_rea` 被调用时连接，用完即关 |

## 7. 配置项（插件层）

```yaml
- insert:
    - id: peel
      name: 'dsh-peel'
      inject: [systemPrompt, tools]
      config:
        enabled: true
        cwd: ''              # 留空 = 会话 cwd
        configFile: ''
        injectBrief: true    # 追加 peel:brief
        sectionOrder: 5000
        persistInject: false # 是否写 prompt-inject.md
        verbose: false
        overrides: {}        # 透传给 lib/config.js
```

## 8. 编写同类插件的检查表

- [ ] `apply` 里每个挂载点独立 try/catch，单点失败不影响其余
- [ ] 异步资源（端口、子进程）在 disposer 里关掉
- [ ] 工具 `execute` 不抛异常
- [ ] 输出前过 `redact()`
- [ ] 长任务给超时（HTTP、worker、MCP 各自有上限）
- [ ] 不把"配置错误"变成"插件不加载"
- [ ] 不 override 宿主已有工具名；前缀化（`peel_`）
- [ ] 有 `peel_status` 这类一屏诊断工具