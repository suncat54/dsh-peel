<div align="center">

<img src="docs/assets/banner.svg" width="720" alt="dsh-peel" />

# dsh-peel

**Peel** — an authorized-assessment workbench for DeepSeek Harness: an opt-in scope guard, a hash-chained audit ledger, asset recon, controlled-experiment verification, a Scrapling fetch bridge, and an REA (MCP) reverse-engineering bridge.

[![ci](https://github.com/suncat54/dsh-peel/actions/workflows/ci.yml/badge.svg)](https://github.com/suncat54/dsh-peel/actions/workflows/ci.yml)
[![license](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![node](https://img.shields.io/badge/node-%3E%3D18-3c873a.svg)](package.json)
[![tests](https://img.shields.io/badge/tests-188%20passing-brightgreen.svg)](#tests)

</div>

---

> ⚠️ **Authorization first** : use this tool only against systems you own, or have **written authorization** to assess. Scanning, probing, exploiting, or bypassing controls on an unauthorized target is illegal; the responsibility lies with the operator. The tool ships with `guard` scope, rate limiting, and `proof-only` on by default; relaxing any of these requires explicit configuration.

## What it is

A toolkit that breaks "security assessment within authorization" into reproducible steps:

| Layer | What it does | Code |
|---|---|---|
| **Scope guard (on by default)** | `guard` by default: no request is sent without `peel.scope.json`; host/CIDR/port/path allowlist + authorization expiry + request budget; `open` must be enabled explicitly | `lib/scope.js` |
| **Audit ledger** | One JSONL line per action, `hash = sha256(prev + body)`; `verify` detects edited, removed, or reordered lines | `lib/audit.js` |
| **HTTP layer** | Zero-dependency client: cookie jar, gzip/br, proxy ( incl. CONNECT tunnel), redirect re-validation, body cap, UA rotation, jitter | `lib/http.js` |
| **Recon** | DNS/subdomains (wordlist + crt.sh), fingerprinting, directory probing (404 baseline), JS endpoint/parameter/secret extraction; ports must be listed explicitly | `lib/recon.js` |
| **Probes** | xss / sqli / ssrf / idor / authbypass / jwt / traversal / upload / openredirect / graphql / creds / headers / cors / csrf / clickjacking / hostheader / cachepoison / methods / sourcemap / ssti / nosqli / crlf — all "control group → conclusion" | `lib/probe.js` |
| **nuclei engine** | Compatible with the common nuclei v2/v3 subset (http[], payloads/attack, matchers/extractors, interactsh-url); 41 built-in white-hat templates and can load an upstream `nuclei-templates` directory | `lib/nuclei.js` `lib/nuclei-pack.js` |
| **Secret scanning** | 50+ product-prefix rules + high-entropy keyword rule; pages/JS/source maps/local repos; masked output, never verified or used | `lib/secrets.js` |
| **Infrastructure posture** | DNS (SPF/DMARC/DKIM/CAA/AXFR/wildcard/DoH DNSSEC), TLS (protocol matrix/certificates/grading), .well-known (security.txt/OIDC/JWKS/MTA-STS) | `lib/dnsx.js` `lib/tlsx.js` `lib/wellknown.js` |
| **Subdomain takeover** | CNAME chain resolution + 40 hosted-service fingerprints + unclaimed-page matching | `lib/takeover.js` |
| **API audit** | OpenAPI/Swagger discovery and operation stats, anonymous checks against operations that declare auth, GraphQL introspection/suggestions | `lib/openapi.js` |
| **Supply chain** | 8 manifest formats + curated advisory DB (optional OSV) + CycloneDX SBOM + lightweight SAST (JS/TS/Py/PHP/Java/Go) | `lib/sca.js` `lib/sast.js` |
| **Compliance mapping** | Every finding mapped to OWASP Top 10 (2021), CWE and ASVS sections, with coverage | `lib/compliance.js` |
| **One-command assessment** | `peel_assess` quick/standard/deep: recon→templates→posture→API→secrets→(deep) takeover/discovery→summary | `lib/workflow.js` |
| **Fetch bridge** | Scrapling capability set: fetch (selector/markdown/cookies), crawl, extract, session, screenshot, status; falls back to the built-in client when Scrapling is absent | `lib/scrapling.js` + `python/` |
| **REA bridge** | REA capability set: open/overview/list/strings/analyze/pseudo/xrefs/inspect/extract/web/bundle/triage/evidence; MCP protocol, no upstream code imported | `lib/rea.js` |
| **Built-in RE** | PE/ELF/Mach-O/ZIP/APK/ASAR/DEX parsing: sections, imports/exports, dependencies, entropy, packers, strings and sensitive indicators; unpack; delegate to objdump/readelf/jadx | `lib/rev.js` |
| **Template & dictionary scan** | 36 JSON templates + 41 nuclei-compatible templates (exposure/panels/debug/CVE) + directory wordlist + backup permutations + parameter/method discovery; balanced rate limit by default (10 req/s, 8 concurrency); `intense` uncapped must be enabled explicitly | `lib/templates.js` `lib/nuclei.js` + `lib/fuzz.js` |
| **Echo exploitation** | LFI / command injection / SQLi UNION / SSTI / upload readback / XXE; `proofOnly` by default — proves existence only (fixed marker or single-line evidence), does not read business data; data extraction requires an explicit opt-out | `lib/exploit.js` |
| **Evidence chain** | Every finding carries request/response summary, sha256, and a paste-ready replay curl | `lib/evidence.js` |
| **Passive crawl / HAR import** | Follow same-origin links, robots, sitemap for real entry points; turn a Burp/DevTools HAR into a URL/parameter/endpoint list | `lib/crawler.js` `lib/har.js` |
| **Config baseline** | Pre-run review of scopeMode, authorization fields, rate limit, safeOnly, TLS, plaintext credentials | `lib/baseline.js` |
| **Triage & CVSS** | CVSS vector/score per finding; confirmed / false-positive / fixed / accepted-risk states, separated in the report | `lib/cvss.js` `lib/triage.js` |
| **CVE mapping** | Product version fingerprint (jQuery/Bootstrap/Jenkins/Confluence/WordPress/PHP/Shiro/Struts2/WebLogic/GitLab) → known CVE leads | `lib/vulndb.js` |
| **Login session** | Form login once, cookies stored locally and reused; no plaintext password saved | `lib/auth.js` |
| **Deliverable bundle** | Report + findings + ledger + triage + evidence + manifest (per-file sha256) | `lib/bundle.js` |
| **Origin discovery** | Collect candidates → exclude CDN ranges/CNAMEs → probe common ports on direct IPs with Host header → score by title/body similarity/favicon | `lib/origin.js` |
| **WAF fingerprint & bypass** | 14 vendors (CF/Akamai/Imperva/F5/AWS/ModSecurity/SafeDog/SafeLine/Alibaba/Tencent…) + encoded-variant testing | `lib/waf.js` |
| **Asset clustering** | Page-fingerprint clustering (same template/JS/favicon) + incremental crt.sh monitoring for new subdomains | `lib/cluster.js` |
| **Report** | Markdown / JSON / SARIF 2.1.0 / HTML, with authorization snapshot and audit verdict | `lib/report.js` |
| **Marked config block** | Writes a `PEEL` marked block to `$DSH_HOME/prompt-inject.md` that can be removed precisely; opt-in, off by default | `lib/inject.js` |

In short: **other tools tell you "possibly vulnerable"; peel gives you the control group, the evidence, and a ledger sequence number you can cite in the report.**

## What it is not

- It is a **self-built helper toolkit**: 41 nuclei-compatible templates plus 36 JSON templates, modest wordlists and fingerprints — far from a replacement for the full Nuclei/Burp/Xray corpora. It suits quick authorized validation, evidence capture, and further development (you can also point it at the upstream `nuclei-templates` directory).
- Fail-closed by default: `scopeMode=guard` sends **no request** without an authorization manifest; 10 req/s, 8 concurrency; `upload`/`creds` blocked by default; `proofOnly` on by default. `open` / `intense` / `safeOnly=false` all require explicit opt-in and are flagged by `peel audit-config`.
- No DoS, no social engineering, no large-scale credential stuffing orchestration — these are not in the default capability set.
- It does not judge authorization for you. The `authorization` block in `peel.scope.json` is your own commitment; the tool only makes it **executable, expirable, and auditable**.

---

## Quick start

```bash
git clone https://github.com/suncat54/dsh-peel.git
cd dsh-peel
npm test          # 188 offline tests, local fixture, no external network
node bin/peel.js init --host your-target.example
node bin/peel.js doctor
```

`init` is a prerequisite: in default `guard` mode no request goes out without a manifest. It generates two files:

- `peel.scope.json` — allowlist + `authorization.reference/expiresAt` (referenced by the report; a report cannot be produced without it)
- `peel.config.json` — runtime parameters (all optional)

Then:

```bash
peel recon fingerprint https://your-target.example
peel recon assets      https://your-target.example
peel audit             https://your-target.example --report
peel probe headers,xss --url 'https://your-target.example/search?q=1' --param q
peel probe authbypass  --url https://your-target.example/admin
peel report --formats md,json,sarif
peel ledger verify
```

Step-by-step walkthrough (Chinese): [docs/GETTING_STARTED.md](./docs/GETTING_STARTED.md).

## Installing as a DSH plugin

**Option A: Plugins panel** — Plugins → Add plugin → pick this directory → restart dsh.

**Option B: `plugin_manager`**:

```jsonc
plugin_manager  action=install_bundle  target="C:\\path\\to\\dsh-peel"
```

**Option C: attach to a profile manually** — place the repo under the profile's `node_modules/dsh-peel/`, and append to `$DSH_HOME/profiles/<profile>/cordis.patch.yml`:

```yaml
- insert:
    - id: peel
      name: 'dsh-peel'
      inject: [systemPrompt, tools]
    config:
      enabled: true
      overrides:
        scopeMode: guard
```

### Tools exposed to the agent

| Tool | Purpose |
|---|---|
| `peel_status` | One-screen status: config / scope / request count / ledger / scrapling / REA |
| `peel_scope` | `show` / `check <url>` / `init` / `validate` |
| `peel_recon` | `fingerprint` / `subdomains` / `crtsh` / `dirs` / `assets` / `ports` / `origin` |
| `peel_probe` | Run one or more checks; return findings + evidence and persist them |
| `peel_assess` | One-command read-only assessment: `quick` / `standard` / `deep` |
| `peel_nuclei` | nuclei-compatible templates: built-in pack + external YAML directory |
| `peel_secrets` | Page/JS/repo/text secret scanning (masked, never verified) |
| `peel_posture` | DNS / TLS / .well-known posture |
| `peel_takeover` | Subdomain takeover detection |
| `peel_api` | OpenAPI / GraphQL audit |
| `peel_supply` | SCA + SBOM + SAST |
| `peel_fetch` | Scrapling set: `fetch`/`crawl`/`extract`/`session`/`screenshot`/`status` (falls back to built-in HTTP) |
| `peel_rea` | REA set: `tools`/`manifest`/`open`/`overview`/`list`/`strings`/`analyze`/`pseudo`/`xrefs`/`inspect`/`extract`/`web`/`bundle`/`triage`/`evidence`/`call` |
| `peel_scan` | Template library + directory brute force + parameter/method discovery |
| `peel_exploit` | `lfi`/`cmdi`/`sqli`/`ssti`/`upload`/`xxe` echo exploitation (proof-only by default) |
| `peel_rev` | Built-in RE: PE/ELF/Mach-O/ZIP/APK/ASAR/DEX |
| `peel_toggle` | Runtime switches: templates/nuclei/fuzz/exploit/secrets/sca/sast/rea/scrapling/preset |
| `peel_crawl` | Passive crawl: same-origin BFS + robots/sitemap + form/endpoint extraction |
| `peel_import` | HAR import: URL/host/parameter/endpoint list |
| `peel_audit` | Config baseline review (fail-closed, rate limit, credentials) |
| `peel_cve` | Product version → CVE leads |
| `peel_triage` | Four-state finding triage |
| `peel_export` | Produce the deliverable bundle (with manifest) |
| `peel_cluster` | Asset clustering / incremental crt.sh monitoring |
| `peel_report` | Generate md/json/sarif/html |
| `peel_ledger` | `verify` / `tail` / `stats` |
| `peel_clean` | Overwrite-delete local artifacts, remove the marked PEEL block |
| `peel_doctor` | Environment self-check (Node/Python/Scrapling/REA/OAST/DNS/ledger) |

## Three wiring details

**1. The scope gate is a hard gate, not a prompt**

```js
const verdict = guard.check(url)        // → { allowed, reason, rule }
if (!verdict.allowed) throw ScopeAccessError
guard.consume(1)                        // request budget + rate
```

Redirects are re-validated: jumping from `a.example.com` to `evil.test` stops following and logs `http.redirect-denied` to the ledger.

**2. Conclusions come from control groups**

```text
sqli   baseline vs ' AND '1'='1   → similarity 1.000
       baseline vs ' AND '1'='2   → similarity 0.037   → boolean injection
       baseline 12ms vs SLEEP(1)  → 1021ms            → time-based blind
```

`confirmed` = reproducible response difference; `tentative` = a lead needing manual review. The report keeps the two separate.

**3. The audit is verifiable, not quietly editable**

```bash
$ peel ledger verify
OK  records=42 lastHash=9f3c…
$ # after manually editing line 17's detail, rerun
TAMPERED  records=42
errors:
- line 17: hash mismatch
```

---

## Recon trio: origin, WAF, clusters

```bash
peel recon origin target.example --candidates origin.target.example --ports 80,443,8080
peel waf https://target.example                      # 14-vendor fingerprint
peel waf https://target.example --bypass --param q --payload "<script>alert(1)</script>"
peel cluster https://a.com https://b.com --file urls.txt
peel cluster --watch target.example                   # which subdomains appeared since last run
```

- **Origin**: a CDN proxies the domain, not the IP. Collect candidates (root/origin prefixes/crt.sh), exclude CDN ranges and CNAMEs, then probe common ports on direct IPs with a Host header, scoring by title + body similarity + favicon.
- **WAF**: probe with six block-class payloads first, identify the vendor from response headers / block-page signatures; then send encoded variants (case/comment/double URL/Unicode/fullwidth/HTML entity) against the same parameter and see which is not blocked.
- **Clusters**: batch sites on the same template are grouped by title + script basename + favicon; domain changes are tracked via incremental crt.sh — whatever shows up in a new certificate is what to follow.

## Scan

```bash
peel scan https://target.example                      # templates + dirs + params + methods (full by default)
peel scan https://target.example --mode templates --tags exposure,spring
peel scan https://target.example --mode fuzz --depth 2 --threads 128
```

Template coverage: source/config leaks (.git, .env, backup archives), Java ecosystem (Actuator, Swagger, H2, Druid), middleware panels (Tomcat, WebLogic, Jenkins, Nacos, Solr, ES, K8s), debug endpoints (pprof, Telescope, phpinfo, server-status). Built-in: 180+ directory words, 130+ subdomain words, 80+ parameters, 20+ backup suffixes.

## Echo exploitation

```bash
peel exploit lfi    --url 'https://t.example/dl?file=x' --param file --file /etc/passwd
peel exploit cmdi   --url 'https://t.example/ping?host=x' --param host --cmd id
peel exploit sqli  --url 'https://t.example/item?id=1' --param id
peel exploit ssti   --url 'https://t.example/hello?name=x' --param name
peel exploit upload --url https://t.example/upload
peel exploit xxe    --url https://t.example/api/xml
```

Every step keeps `attempts` (which payload, status code, hit or not); a failure still shows whether it was filtered or the issue is absent. `proofOnly` is on by default; `--full` is required to read configuration or business data.

## Built-in reverse engineering (works without REA)

```bash
peel rev ./sample.exe            # format/sections/imports/entropy/packer/sensitive strings
peel rev ./app.apk --extract     # unpack + dex strings + manifest
peel rev ./app.asar --json       # Electron app manifest
```

PE / ELF / Mach-O / ZIP / APK / ASAR / DEX are parsed in-process; if `objdump`/`readelf`/`strings`/`jadx` are present, a disassembly/symbol pass is added automatically. Use REA for pseudocode, cross-references, or Frida.

## Fetch and REA capability sets

### Scrapling: fetch, extract, session, screenshot

```bash
peel fetch https://target.example --markdown --selectors "links=a::attr(href)"
peel fetch https://target.example --action session --urls /a,/b --cookies "sid=abc"
peel fetch https://target.example --action screenshot          # saved to .peel/shots/
peel fetch --action extract --html-file page.html --selectors '{"h1":"h1"}'
peel fetch --action status                                     # engines: http/stealth/playwright
```

The worker's six ops and `selector/markdown/cookies/headers/proxy` are all passed through; without Scrapling it falls back to urllib with the same protocol.

### REA: binary / artifact / web / evidence

```bash
peel rea manifest                                   # 274 upstream tools grouped by category
peel rea triage   --path ./sample.apk               # open → overview → function/string samples
peel rea analyze  --procedure JNI_OnLoad            # function-level analysis
peel rea inspect  --path ./app.asar                 # artifact manifest
peel rea web      --path ./app.asar                 # JS app graph (routes/IPC)
peel rea bundle   --cdp http://127.0.0.1:9222 --target ABC
peel rea evidence --out ./.peel/evidence.json
```

REA has a hard Node minor-version requirement (24.x ≥ 24.22.1); peel picks a compatible interpreter from `~/rea/node-vX` and surfaces upstream stderr verbatim. `peel rea tools` always lists the live tools, never a hard-coded list. Set `GHIDRA_INSTALL_DIR` / `JAVA_HOME` only when you need native decompilation (optional REA engines; peel does not install them).

## Layout

```
dsh-peel/
├── index.js                 # DSH plugin entry: tools + peel:brief section + lifecycle
├── bin/
│   ├── peel.js             # CLI (same lib as the plugin)
│   └── templates.js        # config templates used by init
├── lib/
│   ├── config.js           # four-layer config merge + validation + redaction
│   ├── scope.js             # scope guard (host/CIDR/port/path/expiry/budget)
│   ├── audit.js            # JSONL + hash-chained ledger
│   ├── http.js              # zero-dependency HTTP client (cookies/proxy/redirect/cap)
│   ├── evade.js             # header profiles, payload encoders, artifact cleanup
│   ├── recon.js            # asset recon
│   ├── probe.js            # 13 control-group probes
│   ├── oast.js             # local out-of-band callback collector
│   ├── scrapling.js        # Python worker bridge (subprocess JSON protocol)
│   ├── rea.js              # MCP stdio client
│   ├── report.js           # md/json/sarif/html
│   ├── inject.js           # prompt-inject.md marked block
│   ├── runtime.js          # assembly facade (shared by plugin and CLI)
│   └── util.js             # pure functions: hash/match/rate-limit/atomic-write/redact
├── python/peel_scrapling/   # optional worker (stdlib works; Scrapling enhances)
├── test/                    # 188 offline tests + built-in fixture
├── docs/                    # architecture, CLI, config, scope, reuse, plugin API
├── examples/                # scope / config / cordis patch samples
└── .github/                 # CI, release, issue templates
```

## Tests

```bash
npm test        # node --test "test/*.test.mjs"
npm run check   # syntax check across all sources
npm run lint:py # Python worker compile check
```

Tests ship with a deliberately vulnerable fixture (`test/fixture-server.mjs`) covering: reflected XSS, boolean/time-blind SQLi, SSRF callback, horizontal IDOR, 403 bypass matrix, weak JWT secret, path traversal, upload readback, open redirect, weak credentials, security headers, ledger tamper detection, scope rejection, redirect out-of-scope, body truncation, cookie jar, config validation, four report formats, idempotent marked block, Python worker protocol, CLI exit codes, plugin tool surface.

**No external network and no real asset required.**

## License & compliance

> Capability map, upstream references and roadmap: [docs/REFERENCES.md](./docs/REFERENCES.md).

This repo is **MIT**. Third parties are used only at the process/protocol boundary; no code is copied:

| Upstream | License | Integration | Obligation |
|---|---|---|---|
| [dsh-purge-community](https://github.com/kingcharleslzy-ai/dsh-purge) | 1.7.26 / MIT | Ideas from the marked-block config file and `audit.jsonl` approach, **independently rewritten** | None (credited in NOTICE) |
| [rea-agents](https://github.com/morluto/rea) | 7.0.0 / MIT | MCP stdio protocol call; no import, no redistribution | None (credited in NOTICE) |
| [Scrapling](https://github.com/D4Vinci/Scrapling) | 0.3.x / BSD-3-Clause | Optional Python subprocess + JSON protocol | Keep upstream notice when redistributing (see NOTICE) |

See [docs/REUSE.md](docs/REUSE.md). This repo contains no GPL/AGPL code.

## Authorization & risk notice

- Use only on assets **you own or have written authorization** for. The `authorization` field in `peel.scope.json` is written into the report to fix "who, which ticket, until when".
- Default `guard` + `balanced`: nothing outside the manifest, 10 req/s, 8 concurrency. Switching to `open`/`intense` is an explicit action and is labeled in the report and by `peel audit-config`.
- `upload` / `creds` are destructive checks, blocked by `probe.safeOnly=true` by default; enabling them can create real side effects (dirty data, locked accounts). Confirm the test window and rollback plan first.
- Default `balanced` (10 req/s / 8 concurrency); `stealth` is slower; `intense` (uncapped, 64 concurrency) is for isolated labs only and is flagged red by `peel audit-config`.
- Echo exploitation (`peel exploit`) really reads files, runs commands, and writes uploaded files; use it only inside an authorized window and confirm the rollback plan.
- `ignoreRobots` defaults to `true` (authorized-assessment scenario), but this does not override the target's terms of service or local law; set it `false` and implement robots parsing yourself for compliant crawling.
- This tool writes `.peel/` locally (ledger, findings, reports). For sensitive clients, overwrite-delete with `peel clean --all`, or point `dataDir` at an encrypted volume.
- For the full legal/authorization, dual-use, per-module side-effect, switch, and data-retention risks, plus the disclaimer, see [RISKS.en.md](RISKS.en.md).

## Roadmap

- [x] `probe graphql` — introspection exposure detection (field-level authorization comparison pending)
- [ ] `probe race` — concurrency race conditions (quotas, coupons)
- [ ] `recon cloud` — S3/OSS/Azure Blob name enumeration (read-only HEAD)
- [ ] GitHub Code Scanning Action wrapper for SARIF upload
- [ ] `peel replay` — replay a ledger entry for differential debugging

## License

[MIT](LICENSE) © 2026 Suncat54

<div align="center"><sub>Built for authorized testing. 授权之外，请勿使用。</sub></div>
