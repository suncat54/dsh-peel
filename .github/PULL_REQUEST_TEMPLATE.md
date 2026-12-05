## 这个 PR 做了什么

<!-- 一句话。如果是新检查，写清判据与对照组设计。 -->

## 类型

- [ ] feat（新能力）
- [ ] fix（修缺陷）
- [ ] docs
- [ ] test
- [ ] chore / ci

## 检查清单

- [ ] `npm test` 全绿（新增用例覆盖成功路径 + 失败路径）
- [ ] `npm run check` 通过
- [ ] `lib/` 里没有 `ctx.`、`process.exit`、`console.log`
- [ ] 新检查有对照组，`evidence` 可复核
- [ ] 破坏性动作有 `destructive` 标记且受 `safeOnly` 约束
- [ ] 输出经过 `redact()`，没把凭证写进日志/报告
- [ ] 文档已更新（README 能力表 / docs/CLI.md / CHANGELOG.md）
- [ ] 没有引入运行时 npm 依赖
- [ ] 没有粘贴与 MIT 不兼容的代码

## 关联 issue

Closes #

## 备注

<!-- 取舍、已知限制、后续计划 -->