# 参考项目与能力对照

本仓库是独立实现，不复制下列项目的代码；这里记录"读了什么、学的是什么、落到哪个模块"。
目的有二：一是给使用者一个能力坐标系（peel 站在哪些项目的肩膀上），二是明确还差什么（Roadmap）。

> 所有链接指向 GitHub / 官方文档。版本与实现会演进，以项目自身为准。

## 1. 模板与 Web 扫描

| 项目 | 借鉴点 | 本仓库落点 | 差异 |
|---|---|---|---|
| [nuclei](https://github.com/projectdiscovery/nuclei) | YAML 模板结构、matchers/extractors、`interactsh-url` | `lib/nuclei.js`、`lib/nuclei-pack.js` | 只实现 http[] 子集；不执行 DSL、不跑 tcp/dns/websocket；正则做 Go 内联标志兼容 |
| [nuclei-templates](https://github.com/projectdiscovery/nuclei-templates) | 暴露面/面板/CVE 模板分类与命名 | 内置 41 条自写模板 | 规模远小于官方库；支持 `--dir` 直接加载官方目录 |
| [httpx](https://github.com/projectdiscovery/httpx) | 存活探测/指纹/标题/技术栈 | `lib/recon.js` | 单目标为主，批量靠 `peel_cluster` |
| [subfinder](https://github.com/projectdiscovery/subfinder) / [amass](https://github.com/owasp-amass/amass) | 子域枚举（被动 + 字典） | `lib/recon.js`、`lib/fuzz.js`、crt.sh | 不做被动 API 聚合（避免密钥依赖）；crt.sh 可选 |
| [dnsx](https://github.com/projectdiscovery/dnsx) | DNS 记录/通配符/解析链 | `lib/dnsx.js` | 追加 SPF/DMARC/DKIM/CAA/AXFR 姿态 |
| [naabu](https://github.com/projectdiscovery/naabu) | 端口探测 | `lib/recon.js`（TCP connect） | 必须显式给端口；不做 SYN 扫描 |
| [ffuf](https://github.com/ffuf/ffuf) / [feroxbuster](https://github.com/epi052/feroxbuster) / [dirsearch](https://github.com/maurosoria/dirsearch) | 目录/参数发现、404 基线 | `lib/fuzz.js`、`lib/wordlists.js` | 内置精选字典；支持自定义词表 |
| [katana](https://github.com/projectdiscovery/katana) / [gau](https://github.com/lc/gau) | 爬虫与历史 URL | `lib/crawler.js`、`lib/har.js` | 同源 BFS + robots/sitemap；HAR 导入 |
| [arjun](https://github.com/s0md3v/Arjun) | 参数发现 | `lib/fuzz.js` | 基于响应长度/状态差异，不做完整字典 |
| [dalfox](https://github.com/hahwul/dalfox) / [XSStrike](https://github.com/s0md3v/XSStrike) | XSS 上下文判定与编码变体 | `lib/probe.js`（xss） | 对照实验 + 上下文，不追求 payload 大全 |
| [sqlmap](https://github.com/sqlmapproject/sqlmap) | 布尔/时间盲注对照 | `lib/probe.js`（sqli） | 只做存在性证明，不 dump |
| [commix](https://github.com/commixproject/commix) | 命令注入回显 | `lib/exploit.js` | proofOnly：只回显固定 token |
| [SSRFmap](https://github.com/swisskyrepo/SSRFmap) | SSRF/带外交互 | `lib/probe.js` + `lib/oast.js` | 本地 OAST，不依赖公网 interactsh |
| [interactsh](https://github.com/projectdiscovery/interactsh) | 带外回调协议 | `lib/oast.js` | 本地 HTTP 回调 + 可选公网域名 |
| [nikto](https://github.com/sullo/nikto) | 服务端错误配置清单 | `lib/nuclei-pack.js` | 以模板形式存在，可单独开关 |
| [testssl.sh](https://github.com/drwetter/testssl.sh) / [sslyze](https://github.com/nabla-c0d3/sslyze) | TLS 协议矩阵/证书/评级 | `lib/tlsx.js` | 纯 `node:tls`，不依赖 openssl 二进制 |
| [WPScan](https://github.com/wpscanteam/wpscan) | WordPress 专项 | `lib/vulndb.js` + 模板 | 只做版本指纹与路径，不做口令爆破 |

## 2. 凭据、代码与供应链

| 项目 | 借鉴点 | 本仓库落点 | 差异 |
|---|---|---|---|
| [gitleaks](https://github.com/gitleaks/gitleaks) | 产品前缀规则 + 熵 + allowlist | `lib/secrets.js` | 53 条规则；不扫 Git 历史（扫当前工作树） |
| [trufflehog](https://github.com/trufflesecurity/trufflehog) | 高熵检测与验证分层 | `lib/secrets.js` | **不验证**密钥（避免误用与外部请求） |
| [SecretFinder](https://github.com/m4ll0k/SecretFinder) | JS/source map 里的密钥 | `lib/secrets.js` | 同源脚本 + source map |
| [osv-scanner](https://github.com/google/osv-scanner) | 清单解析 + OSV 查询 | `lib/sca.js` | 内置快照默认离线；`--online` 查 OSV API |
| [trivy](https://github.com/aquasecurity/trivy) / [grype](https://github.com/anchore/grype) / [syft](https://github.com/anchore/syft) | SBOM 与漏洞匹配 | `lib/sca.js` | 只做依赖清单，不扫容器镜像/文件系统 |
| [OWASP Dependency-Check](https://github.com/jeremylong/DependencyCheck) | 多生态依赖扫描 | `lib/sca.js` | 支持 npm/pypi/maven/go/composer/gem/cargo/nuget |
| [cve-bin-tool](https://github.com/intel/cve-bin-tool) | 组件→CVE 关联 | `lib/vulndb.js` | 产品指纹（jQuery/Jenkins/Shiro…），非二进制 SBOM |
| [Semgrep](https://github.com/semgrep/semgrep) | 规则化模式匹配 + CWE/OWASP | `lib/sast.js` | 轻量同行规则，不做跨函数数据流 |
| [CodeQL](https://codeql.github.com/) | 查询式代码审计 | 设计参考 | 不引入查询引擎 |
| [bandit](https://github.com/PyCQA/bandit) / [njsscan](https://github.com/ajinabraham/njsscan) | Python/Node 危险 API 清单 | `lib/sast.js` 规则集 | 自写规则，覆盖 5 种语言 |

## 3. API、认证与云

| 项目 | 借鉴点 | 本仓库落点 | 差异 |
|---|---|---|---|
| [kiterunner](https://github.com/assetnote/kiterunner) | API 路径发现 | `lib/wordlists.js` + `lib/openapi.js` | 以文档驱动为主，不做 wordlist 爆破 |
| [graphql-cop](https://github.com/dolevf/graphql-cop) | GraphQL 配置缺陷 | `lib/openapi.js`、`lib/probe.js` | 内省 + 字段建议，不做 DoS 类检查 |
| [jwt_tool](https://github.com/ticarpi/jwt_tool) | JWT alg=none/弱密钥/kid | `lib/probe.js` | 只做无危害验证 |
| [Autorize](https://github.com/Quitten/Autorize) | 越权对照（两身份） | `lib/probe.js`（idor/authbypass） | 需要手工提供两套 Cookie |
| [can-i-take-over-xyz](https://github.com/EdOverflow/can-i-take-over-xyz) / [subjack](https://github.com/haccer/subjack) | 子域接管指纹 | `lib/takeover.js` | 40 家服务，CNAME + 页面双条件 |
| [cloud_enum](https://github.com/initstring/cloud_enum) / [S3Scanner](https://github.com/sa7mon/S3Scanner) | 云存储命名枚举 | `lib/cloud.js`（bucket） | 默认守作用域只派生候选名；`--allow-external` 才发 HEAD/GET，不写不删 |
| [Turbo Intruder](https://portswigger.net/bappstore/9abaa233088e4067beac495921c5b91) / 竞态研究 | 并发竞态对照 | `lib/attack.js`（race） | N 路并发统计成功份数，不构造业务破坏 |
| [HPP 研究](https://owasp.org/www-community/attacks/HTTP_Parameter_Pollution) / [Arjun](https://github.com/s0md3v/Arjun) | 参数解析差与参数发现 | `lib/attack.js`（param-pollution） | 同名多值首/末值对照 |
| [DOM XSS 备忘](https://cheatsheetseries.owasp.org/cheatsheets/DOM_XSS_Prevention_Cheat_Sheet.html) | sink/source 邻近审计 | `lib/attack.js`（domxss） | 静态线索级，不跑浏览器执行 |
| [helmet](https://github.com/helmetjs/helmet) / [secureheaders](https://github.com/twitter/secureheaders) / [Mozilla Observatory](https://observatory.mozilla.org/) | 响应头/CSP/Cookie 基线 | `lib/headers2.js` | 只评审不注入头；细粒度分解打分，非满分评级 |
| [wappalyzer](https://github.com/enthec/webappanalyzer) / [whatweb](https://github.com/urbanadventurer/WhatWeb) | 技术栈与 CDN 指纹 | `lib/recon.js`、`lib/vulndb.js`、`lib/cloud.js`（cdn） | 精简签名表 |
| [MITRE ATT&CK](https://attack.mitre.org/) / [kill chain](https://www.lockheedmartin.com/en-us/capabilities/cyber/cyber-kill-chain.html) | 战术阶段映射 | `lib/attackmap.js` | 建议性映射，非真实入侵归因 |
| [MISP/STIX](https://www.misp-project.org/) | 威胁指标结构 | `lib/ioc.js` | 本地 json/text/csv，不上传平台 |
| [Burp Repeater](https://portswigger.net/burp/documentation/desktop/tools/repeater) | 请求重放与差分 | `lib/replay.js` | 账本/HAR 还原，状态/长度/相似度/标记对照 |

## 4. 资产编排与报告

| 项目 | 借鉴点 | 本仓库落点 | 差异 |
|---|---|---|---|
| [reconftw](https://github.com/six2dez/reconftw) / [reNgine](https://github.com/yogeshojha/rengine) / [Osmedeus](https://github.com/j3ssie/osmedeus) | 流水线编排、阶段化输出 | `lib/workflow.js`、`peel_assess` | 单机、零重依赖；不做常驻任务队列 |
| [theHarvester](https://github.com/laramies/theHarvester) / [SpiderFoot](https://github.com/smicallef/spiderfoot) | OSINT 资产面 | 部分（crt.sh、HAR、爬虫） | 不做邮箱/人员画像 |
| [DefectDojo](https://github.com/DefectDojo/django-DefectDojo) | 发现管理与去重 | `lib/triage.js`、`lib/bundle.js` | 文件级交付，可导入 DefectDojo |
| [OWASP WSTG](https://owasp.org/www-project-web-security-testing-guide/) | 测试项方法论 | `lib/probe.js`、`docs/CLI.md` | 以可执行检查覆盖其中一部分 |
| [OWASP ASVS](https://owasp.org/www-project-application-security-verification-standard/) / [Top 10](https://owasp.org/www-project-top-ten/) | 合规映射 | `lib/compliance.js` | 映射是建议，不是认证 |
| [CVSS](https://www.first.org/cvss/) / [SARIF](https://sarifweb.azurewebsites.net/) / [CycloneDX](https://cyclonedx.org/) | 评分与交换格式 | `lib/cvss.js`、`lib/report.js`、`lib/sca.js` | SARIF 2.1.0、CycloneDX 1.5 |

## 5. 逆向与移动端

| 项目 | 借鉴点 | 本仓库落点 |
|---|---|---|
| [REA](https://github.com/morluto/rea) | MCP 证据链、动态工具发现 | `lib/rea.js`（MCP stdio 调用） |
| [Ghidra](https://github.com/NationalSecurityAgency/ghidra) | 反编译/反汇编引擎 | 通过 REA 可选调用 |
| [jadx](https://github.com/skylot/jadx) / [apktool](https://github.com/iBotPeaches/Apktool) | APK 反编译/解包 | `lib/rev.js` 可选外部工具 |
| [Frida](https://github.com/frida/frida) | 运行时插桩 | Roadmap（当前只做静态与字符串/指标） |

## 6. 明确的边界（不抄的能力）

- 不做 DoS/压测、不做勒索/蠕虫/持久化、不做凭据喷洒的规模化编排。
- 不做"自动打点拿 shell"：利用只到 proofOnly。
- 不内置第三方密钥/API 依赖：crt.sh、OSV、DoH 都是可选外部查询，且不携带凭据。
- 不复制上游模板/规则文本：模板与规则均为自写；格式兼容不等于内容复制。

## 7. Roadmap（按性价比排序）

1. nuclei DSL 子集（`dsl` matcher、`variables` 表达式）与 `flow` 的最小支持。
2. OpenAPI 请求体 fuzz（只读 schema 驱动，默认关闭）。
4. 容器/IaC 扫描桥（trivy / checkov 的 JSON 输出解析）。
5. 报告模板化（Jinja 风格）与 DefectDojo 直传。
6. Frida 动态桥（仅限授权 App 包）。