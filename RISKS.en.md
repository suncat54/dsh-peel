# Risk Notice & Disclaimer

> This document summarizes all known risks, side-effect boundaries, compliance prerequisites, and mitigations for dsh-peel as a **dual-use security assessment tool**. Read it together with `SECURITY.md` and `docs/SCOPE.md` before use.

## 0. Bottom line

This tool is intended only for security assessment, evidence gathering, and teaching/research on systems **you own or have written authorization** to test. Scanning, probing, exploiting, or bypassing controls on an unauthorized target may violate the law in your jurisdiction. All legal and operational responsibility rests with the **operator**; the authors and contributors are not liable for misuse.

## 1. Legal & authorization risk

- **The tool does not judge authorization.** The `authorization` field in `peel.scope.json` is an operator-recorded commitment, not legal advice and not a guarantee that authorization is valid.
- **Authorization should cover**: written consent from the owner, a ticket/contract reference, an explicit target list (host/CIDR/port/path), an expiry, the allowed action type (read-only verification / write verification), a test window, and a rollback plan.
- **Expiry and out-of-scope.** In `guard` mode an expired authorization, an empty manifest, or an out-of-scope target is rejected. `open` mode skips these checks; legality then depends entirely on the operator.
- **Authorize before touching real assets.** Apart from isolated labs, local CTFs, and your own experimental environment, obtain written authorization and record the manifest in `peel.scope.json` before contacting any production system.
- **Jurisdiction varies.** Rules around scanning, probing, brute-force attempts, and exploitation differ by jurisdiction; default tool behavior cannot substitute for a review of local law and the target's terms of service.

## 2. Dual-use & abuse risk

- **Nature of the capabilities.** The project includes asset recon, control-group probes, WAF/path variant detection, echo exploitation, binary reverse engineering, and fetching. These serve authorized assessment but can also be misused against unauthorized targets.
- **The license does not endorse any use.** The repo is released under MIT, which does not restrict use or grant endorsement of any particular use; distributing code is not permission to attack others' systems.
- **Guardrails do not stop deliberate override.** The default `guard` scope, rate limit, `safeOnly`, and `proofOnly` reduce accidental misuse, but an operator can explicitly disable them; the resulting risk is theirs.

## 3. Real actions and side effects by module

| Module | Real actions | Potential side effects | Default posture | Mitigation |
|---|---|---|---|---|
| Recon `recon` | Subdomain enumeration, directory/port probing, JS endpoint/parameter extraction | Access logs; possible WAF alerts or temporary IP block | Rate-limited by `balanced`; ports must be given explicitly | Use `stealth`; avoid peak hours; scan only authorized ports |
| Probes `probe` | Send control-group and verification payloads (xss/sqli/ssrf/idor/authbypass/jwt/traversal/upload/openredirect/creds/headers/waf, etc.) | Mostly read-only; SSRF callbacks; traversal/upload/redirect may touch sensitive files or write; `creds` tries weak passwords | `safeOnly=true` blocks `upload`/`creds` by default | Keep `safeOnly`; verify in a read-only window first; keep every payload's attempts |
| WAF fingerprint & variants `waf` | Send baseline-blocking payloads and encoded variants; report which forms were not blocked | Traffic may be flagged as attack activity | Follows global rate limit | Narrow the list; avoid production peaks |
| Echo exploitation `exploit` | LFI file read, command-injection echo, UNION column probing, SSTI evaluation, upload readback, XXE out-of-band | Actually reads files, runs commands, writes uploaded files; disabling `proofOnly` allows reading config/database names and other extended evidence | `proofOnly=true`: returns a fixed marker or single-line evidence only; no business data | Use only inside the authorized window; confirm rollback; avoid `--full` unless necessary |
| Passive crawl / HAR import `crawler`/`har` | Same-origin BFS; turn historical traffic into an entry list | May bring in out-of-scope URLs or historical sensitive parameters | Redirects are re-validated against scope | Clean the HAR before import; pass new URLs through scope validation |
| Built-in reverse engineering `rev` | Parse local binaries/packages (PE/ELF/Mach-O/ZIP/APK/ASAR/DEX); `--extract` unpacks to `.peel/rev/` | Samples may be malicious; archive-bomb surface | 256MB per file, 5000 unpacked files cap; path-traversal filtering | Analyze on an isolated machine/sandbox; do not run unknown samples |
| REA bridge `rea` | Calls the operator-installed REA tool over MCP stdio | Security, version, and source of that tool are its own responsibility | Does not auto-install or upgrade REA | Install from official channels; pin versions |
| Login session `auth`/`identities` | Form login stores cookies in `.peel/auth/`; session reuse | Cookies are equivalent to session credentials; leakage exposes the account; passwords are never stored | Passwords are not persisted; the auth dir is gitignored | Use a dedicated test account; clean up afterward; never commit cookies to git |

## 4. Risk of the runtime switches

| Switch | Values | Risk | Note |
|---|---|---|---|
| `scopeMode` | `guard` (default) / `open` | `open` skips target allowlist, port, path, and expiry checks | Isolated labs/CTF only; labeled in the report and by `audit-config` |
| `preset` | `balanced` (default) / `stealth` / `intense` | `intense` is uncapped, 64 concurrency; may pressure the target, approaching a denial-of-service perception | `intense` is for isolated labs only; flagged red by `audit-config` |
| `safeOnly` | `true` (default) / `false` | `false` enables destructive checks such as `upload`/`creds` | Confirm window, dirty-data cleanup, and account-lockout rollback first |
| `proofOnly` | `true` (default) / `false` | `false` allows exploitation to read business data/config/database names | Enable only when data extraction is explicitly authorized; minimize the scope |
| `insecureTLS` | `false` (default) / `true` | Disabling certificate validation makes a MITM easier | Self-signed labs only; note it in the report |
| `ignoreRobots` | `true` (default) / `false` | Ignoring `robots.txt` does not exempt you from the site's terms or law | Set `false` and parse robots yourself for compliant crawling |

> When `safeOnly=false` and `scopeMode=open` are both set, the config carries an `__redteam` flag shown in a dedicated report section; this is a high-risk combination that belongs inside a written-authorization red-team exercise.

## 5. Data, privacy, and retention risk

| Local artifact | Contents | Sensitivity |
|---|---|---|
| `.peel/audit.jsonl` | Actions, target URLs, check names, finding counts | Medium (exposes test scope) |
| `.peel/findings.jsonl` | Full findings with evidence snippets | High |
| `.peel/reports/*` | Finished reports (md/json/sarif/html) | High |
| `.peel/auth/*` | Session cookies | High (equivalent to credentials) |
| `.peel/evidence/` | Raw request/response exchanges (archived when `saveEvidence` is on) | High |

- Reports and ledger may contain target URLs, parameter names, evidence snippets, and possibly customer business data; handle delivery and retention under confidentiality rules.
- Local artifacts are not uploaded automatically, but local backups, cloud sync, and disk snapshots may carry them along.
- Mitigation: use a dedicated machine/account; point `dataDir` at an encrypted volume; run `peel clean --all` afterward; evidence is not archived by default (`saveEvidence` off); output redacts `sk-*`/AKIA/JWT/`Authorization`/`Cookie`/password values.
- Overwrite-deletion is **not guaranteed to be physically unrecoverable** on SSDs, snapshots, or log-structured filesystems.

## 6. Supply chain & self-security

- **Zero Node runtime dependencies**: `dependencies` is empty, so there is minimal transitive-dependency poisoning surface.
- **Python / REA are optional self-installs**: `scrapling` is installed by the operator via `pip install`; REA is installed by the operator; version integrity and install source are your responsibility.
- **Command execution surface**: subprocess `spawn` does not go through a shell; no shell command string is assembled. The `python` executable name and REA `command`/`args` come from local config.
- **Target responses are treated as untrusted data**: response JS is not executed; HTML does not enter `eval`/`Function`/template engines; extracted keys are reported by type and offset without echoing the raw value; redirect targets are re-checked against scope.
- **Vulnerabilities in this tool**: report privately via GitHub Security Advisory; see `SECURITY.md`. Do not post exploitable details in public issues.

## 7. What is not in the default capability set

- No denial-of-service, no social-engineering phishing, no mass credential-spray orchestration.
- No feature to bypass authorization or strip protections to reach out-of-scope content.
- No storage or echo of target password secrets; no built-in ready-made exploit arsenal or scripts aimed at specific real targets.

## 8. Disclaimer

- This software is provided **AS IS**, without express or implied warranty of fitness, accuracy, reliability, or error-freedom.
- The operator is responsible for ensuring that use complies with the laws and regulations of their jurisdiction and with the target's terms of service. The authors and contributors are not liable for any legal consequences, data loss, business impact, or third-party claims arising from unauthorized access, non-compliant scanning/probing/exploitation, or other improper use.
- The authorization notices in this file and repo are not legal advice. When scope or compliance is in doubt, consult legal counsel or the authorizing party first.

## 9. Pre-engagement checklist

- [ ] Written authorization obtained and still valid
- [ ] The `peel.scope.json` manifest (host/CIDR/port/path) matches the authorization
- [ ] Kept `guard` + `balanced`; `open`/`intense` not used against real targets
- [ ] `safeOnly` and `proofOnly` left at defaults; disabled only after a rollback plan is confirmed
- [ ] Port scanning covers authorized ports only
- [ ] Test window and rollback for dirty data / account lockout confirmed
- [ ] Run in a dedicated environment; no real cookies/proxy passwords committed to git
- [ ] `.peel/` cleaned afterward or stored on an encrypted volume
- [ ] Report redaction reviewed before external delivery
