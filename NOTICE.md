# NOTICE

dsh-peel
Copyright (c) 2026 Suncat54
Licensed under the MIT License (see LICENSE).

本产物**不包含**下列项目的源代码或二进制。它们或仅提供设计思路，或通过进程/协议边界在用户机器上调用。

---

## 设计思路参考

### dsh-purge-community 1.7.26

- 仓库：https://github.com/kingcharleslzy-ai/dsh-purge
- 许可证：MIT
- 作者：kingcharleslzy-ai 及贡献者（原始 dsh-purge 作者：小杨 / YuJunZhiXue）
- 参考内容：
  - 以带标记块的本地配置文件追加工具说明的做法；
  - 以 `audit.jsonl` 逐行记录插件动作的做法；
  - `dsh.compatibility` 兼容性声明与 preset 的组织方式。
- 说明：`lib/inject.js` 与 `lib/audit.js` 为独立实现（后者增加了哈希链与全量校验），未复制上游代码或文本。

### REA / rea-agents 7.0.0

- 仓库：https://github.com/morluto/rea
- 许可证：MIT
- 参考内容：MCP 工具面（`open_binary`、`analyze_function`、`analyze_javascript_application` 等）的"证据链"设计，以及 `tools/list` 动态发现工具的做法。
- 说明：仅通过 MCP stdio 协议调用，`lib/rea.js` 按 MCP 规范自行实现客户端，未复制上游代码。

### v4 白帽能力的设计参考

以下项目仅提供**格式、规则思路或方法论**参考，本仓库未复制其代码、模板文本或规则文件：

| 项目 | 参考点 | 本仓库实现 |
|---|---|---|
| [projectdiscovery/nuclei](https://github.com/projectdiscovery/nuclei) + [nuclei-templates](https://github.com/projectdiscovery/nuclei-templates) | YAML 模板结构、matchers/extractors、`interactsh-url` 约定 | `lib/nuclei.js` 自行实现 YAML 子集解析与执行器；`lib/nuclei-pack.js` 为自写模板 |
| [gitleaks](https://github.com/gitleaks/gitleaks) / [trufflehog](https://github.com/trufflesecurity/trufflehog) | 产品前缀规则 + 熵 + allowlist 的检测模型 | `lib/secrets.js` 自写规则集 |
| [testssl.sh](https://github.com/drwetter/testssl.sh) / [sslyze](https://github.com/nabla-c0d3/sslyze) | 协议矩阵、证书检查、评级维度 | `lib/tlsx.js` 基于 `node:tls` 自行实现 |
| [can-i-take-over-xyz](https://github.com/EdOverflow/can-i-take-over-xyz) / [subjack](https://github.com/haccer/subjack) | 托管服务 CNAME 与"未认领"页面指纹 | `lib/takeover.js` 自写指纹库 |
| [osv-scanner](https://github.com/google/osv-scanner) / [trivy](https://github.com/aquasecurity/trivy) | 清单解析、OSV 查询、CycloneDX 输出 | `lib/sca.js` 自写清单解析与内置快照；在线查询走 OSV 公共 API |
| [Semgrep](https://github.com/semgrep/semgrep) | 规则化模式匹配 + CWE/OWASP 标注 | `lib/sast.js` 自写轻量规则 |
| [dnsrecon](https://github.com/darkoperator/dnsrecon) / [dnsx](https://github.com/projectdiscovery/dnsx) | SPF/DMARC/CAA/AXFR/泛解析检查清单 | `lib/dnsx.js` 基于 `node:dns` 自行实现 |
| [OWASP WSTG](https://owasp.org/www-project-web-security-testing-guide/) / [ASVS](https://owasp.org/www-project-application-security-verification-standard/) / [Top 10](https://owasp.org/www-project-top-ten/) | 检查项归类与映射 | `lib/compliance.js` |
| [CycloneDX](https://cyclonedx.org/) | SBOM 1.5 JSON 结构 | `lib/sca.js` 的 `buildCycloneDX` |

## 可选运行时依赖

### Scrapling

- 仓库：https://github.com/D4Vinci/Scrapling
- 许可证：BSD-3-Clause（PyPI 分类器标注 BSD License）
- 作者：Karim Shoair (D4Vinci) 及贡献者
- 使用方式：用户通过 `pip install 'scrapling[fetchers]'` 自行安装；本仓库的 `python/peel_scrapling` 通过公开 API 调用，不分发其代码。
- BSD-3-Clause 要求：再分发 Scrapling 时保留其版权声明、条款与免责声明。本仓库不在分发物中包含 Scrapling，故该义务由安装方随包保留的上游 LICENSE 承担。

## 平台与工具

- DeepSeek Harness / Cordis：插件宿主（未分发）。
- Node.js：运行时（未分发）。
- Python：可选 worker 运行时（未分发）。
- Ghidra / IDA / JEB / Hopper：REA 的可选分析引擎，由用户自行安装与授权（未分发）。

---

若你是上述项目的作者并认为本致谢有不准确之处，请开 issue，我们会修正。