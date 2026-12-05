# 贡献指南

## 开发环境

```bash
git clone https://github.com/Suncat54/dsh-peel.git
cd dsh-peel
node -v            # >= 18（推荐 20/22/24）
npm test           # 不需要 npm install：零依赖
npm run check
python -m compileall -q python/peel_scrapling   # 可选
```

## 目录约定

| 目录 | 放什么 | 不放什么 |
|---|---|---|
| `lib/` | 纯逻辑，可在 Node 里单测 | 宿主 API、`process.exit` |
| `index.js` | 只做 DSH 适配（注册、参数、渲染） | 业务逻辑 |
| `bin/` | CLI 参数解析与输出格式 | 业务逻辑 |
| `test/` | `*.test.mjs` + 靶场 | 依赖外网的用例 |
| `docs/` | 设计、用法、许可证说明 | 变更日志（放根目录） |

**一条硬规则**：`lib/` 里不许出现 `ctx.`、`process.exit`、`console.log`（用注入的 `log`）。

## 加一个检查（最常见）

1. `lib/probe.js` 写 `export async function checkFoo(ctx, {url, param})`；
2. 用 `finding({check, title, severity, confidence, target, evidence, remediation})` 构造结果；
3. 注册进 `CHECKS`：`{fn: checkFoo, needsParam: true, destructive: false, desc: '...'}`；
4. `test/fixture-server.mjs` 加一条会触发的路由；
5. `test/probe.test.mjs` 加用例：断言 `findings[0].severity` 与 `confidence`，并断言"不触发时 findings 为空"；
6. 更新 `README.md` 的能力表与 `docs/CLI.md` 的检查表。

检查的写法要求：

- **必须有对照组**，不能只靠特征字符串；
- **必须可解释**：`evidence` 里放能让人复核的数字（状态码、相似度、耗时、回连次数）；
- **默认非破坏性**；有副作用就标 `destructive` 并在 `runCheck` 前检查 `safeOnly`；
- **尊重假设**：不确定就给 `tentative`，别把线索写成结论。

## 测试要求

- 每个 PR 至少覆盖：新功能的成功路径 + 一个失败路径；
- 不许引入需要外网的测试；需要目标时用 `startFixture()`；
- 测试必须关掉自己开的资源（server、runtime、子进程），否则 `node --test` 会挂住。

```js
const fx = await startFixture()
const { rt } = await makeRuntime()
try {
  // ...
} finally {
  await rt.dispose()
  await fx.close()
}
```

## 提交信息

Conventional Commits：

```
feat(probe): add graphql introspection check
fix(scope): treat apex `*.` pattern as non-matching
docs(reuse): record Scrapling 0.3.14 license facts
test(http): cover CONNECT proxy tunnel
chore(ci): add node 24 to matrix
```

## 代码风格

- ESM，无分号结尾（与现有代码一致），2 空格缩进；
- 注释写"为什么"，不写"是什么"；
- 中文注释可以，标识符一律英文；
- 不引入运行时依赖；确实需要时先在 issue 里讨论。

## 许可证

提交即表示同意以 MIT 分发。不要粘贴与 MIT 不兼容的代码（GPL/AGPL/商业源码）。引用上游时在 [docs/REUSE.md](docs/REUSE.md) 记录来源与许可证。

## 行为准则

见 [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)。简版：对事不对人；不讨论未授权目标；不贴真实客户数据。