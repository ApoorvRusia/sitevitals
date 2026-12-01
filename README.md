<h1 align="center">
  <a href="https://apoorvrusia.github.io/sitevitals/"><img src="docs/assets/logo.webp" alt="SiteVitals" width="72" valign="middle" /></a> SiteVitals
</h1>

<p align="center">
  <img src="https://img.shields.io/badge/license-MIT-08C?style=flat" alt="License: MIT" />
  <img src="https://img.shields.io/badge/runtime%20deps-0-08C?style=flat" alt="Zero runtime dependencies" />
  <img src="https://img.shields.io/badge/TypeScript-Node.js-08C?style=flat" alt="TypeScript on Node.js" />
  <img src="https://img.shields.io/badge/checks-18%20URL%20%2B%207%20repo-08C?style=flat" alt="18 URL checks + 7 repo check areas" />
</p>

<h2 align="center">A five-minute security hygiene check for any website — or repo.</h2>

<p align="center">
  One command, no setup, nothing touches the target. SiteVitals scores the security basics out of 100 with a grade and a plain-English fix for every failure — built in-house in TypeScript with zero runtime dependencies, and agent-first from the start.
</p>

<h3 align="center"><a href="https://apoorvrusia.github.io/sitevitals/"><ins>See it live</ins></a> &nbsp;·&nbsp; <a href="https://apoorvrusia.github.io/sitevitals/demo.mp4"><ins>Watch the 90-second demo →</ins></a></h3>

<p align="center">
  <a href="https://apoorvrusia.github.io/sitevitals/demo.mp4"><img src="docs/demo-poster.jpg" alt="SiteVitals demo: URL mode against a hardened site scoring 81/B and a bare site scoring 15/F, repo mode, and the agent-first JSON + exit-code contract" width="860" /></a>
</p>

## Features

<table>
<tr>
<td width="50%" valign="middle">

### URL mode — audit any website

HTTPS redirect, security headers, cookie flags, TLS, and DNS — 18 passive checks, scored /100 with a fix for every failure. No scans, no payloads, safe to run anywhere.

[Checks table ↓](#checks-all-passive--no-scans-no-payloads)

</td>
<td width="50%">
  <a href="https://apoorvrusia.github.io/sitevitals/demo.mp4"><img src="docs/demo-poster.jpg" alt="SiteVitals URL mode scoring a hardened site 81/B and a bare site 15/F" width="100%" /></a>
</td>
</tr>
<tr>
<td width="50%" valign="middle">

### Repo mode — audit your working tree

Leaked secrets (vendored Gitleaks patterns, redacted previews only), vulnerable dependencies via OSV (npm/PyPI/Go), injection patterns, Dockerfile, license audit, and CI config — its own /100 score.

[Repo scanning ↓](#repo-scanning-v2)

</td>
<td width="50%">
  <img src="docs/assets/logo.webp" alt="SiteVitals shield-and-pulse mark" width="100%" />
</td>
</tr>
<tr>
<td width="50%" valign="middle">

### Agent-first by design

Hand the repo URL to any AI agent: `AGENTS.md` cold-start instructions, a machine-readable tool manifest, JSON Schemas, `--json` output, and an exit-code contract (`0` pass / `1` below bar / `2` error) that CI can gate on.

[For agents ↓](#for-agents)

</td>
<td width="50%">
  <img src="docs/assets/logo.webp" alt="SiteVitals shield-and-pulse mark" width="100%" />
</td>
</tr>
</table>

**Also in the box:**

- **SBOM export** — `sitevitals repo <path> --sbom` prints a CycloneDX 1.5 inventory (npm/PyPI/Go) that always agrees with the findings.
- **Shareable reports** — self-contained HTML: emailable, opens offline, no dashboard needed.
- **Allowlist** — `.sitevitals-allowlist.json` suppresses known-fake findings (test fixtures), with a reason per entry.
- **Zero supply chain** — no shell-outs to gitleaks/semgrep/osv-scanner; patterns vendored as data, OSV API is the only network call. There is no supply chain to audit in the auditor.
- **Secrets never printed, never verified live** — rule id + file + line + redacted preview only.

---

## Why we need it

Most websites don't get hacked through exotic vulnerabilities — they fail on the basics: a missing HSTS header, a loose CSP, an expired certificate, no DMARC record. Those misconfigurations are cheap to fix but invisible until someone looks, and a full security audit is slow and expensive overkill for a routine check. SiteVitals covers the gap: a five-minute check you can run any time, on any site — before a launch, after a migration, or on a schedule.

SiteVitals is a hygiene check, not a full audit or penetration test — it won't find application vulnerabilities. It makes sure the front door is locked, the windows are latched, and the alarm is on.

## Run

```bash
npm run build        # compile TypeScript
node dist/cli.js <url>   # or: npm run check -- <url>
# example: npm run check -- https://example.com
```

Output: console summary + `reports/<host>-<timestamp>.html`.

## For agents

SiteVitals is agent-first: hand this repo's URL to an AI agent (Claude,
Copilot, Muse, Grok, …) and it can install and run SiteVitals on your
website or project from there.

- [`AGENTS.md`](AGENTS.md) — cold-start instructions written for agents:
  install, run, exit codes, how to report back, safety rules.
- [`sitevitals.tool.json`](sitevitals.tool.json) — machine-readable tool
  manifest (commands, flags, output schemas, exit codes).
- [`schemas/`](schemas/) — JSON Schemas for the `--json` output of both
  modes.
- **Exit codes:** `0` = score ≥ `--min-score` (default 70), `1` = below
  threshold, `2` = error. Agents and CI can gate on these directly.
- **Safety:** report-only, passive checks, secrets never printed or
  verified live, and only package names + versions leave the machine
  (OSV lookup).

## JSON output (v2)

Add `--json` and stdout is pure JSON — same score, grade, counts, and per-check results, plus the HTML report path — so other tools can consume a run without scraping the console summary:

```bash
node dist/cli.js https://example.com --json | jq '.score, .grade'
# or: npm run check -- https://example.com --json
```

## Example outputs

Sample reports generated from the test harness (`test-harness/serve.mjs`) on 2026-12-01 — open the HTML files in a browser to see the rendered report:

- `examples/localhost-hardened-8443.html` — hardened localhost site: **81/100 (Grade B)**. 17 passed, 3 failed (SPF/DMARC/CAA, honestly absent on localhost), 1 error (no plain-HTTP listener in the harness).
- `examples/localhost-bare-8080.html` — bare localhost site: **1/100 (Grade F)**. 3 passed, 16 failed, 1 to review (`http2-rapid-reset` — the bare server speaks HTTP/2), every finding with a plain-English fix.

To regenerate them: start the harness (`node test-harness/serve.mjs`), then run the checker against `https://localhost:8443` and `https://localhost:8080` with the harness certificate trusted (`NODE_EXTRA_CA_CERTS=test-harness/cert.pem`).

## How a check runs

1. **Normalize** — the URL is forced to https, the hash stripped, the port defaulted to 443.
2. **Four check groups run in parallel** — nothing runs first; they all fire at once, each with a 20s timeout: HTTPS redirect; headers (HSTS, CSP, framing, nosniff, referrer-policy, version-leak, cookie flags, Permissions-Policy, isolation headers, security.txt, GraphQL introspection, cache reflection); TLS (certificate, version floor, expiry window, HTTP/2 Rapid Reset exposure — review); DNS (SPF, DMARC, CAA).
3. **Score** — 100 minus the weights of failed checks. A check that errors (timeout, DNS down) never counts as a vulnerability.
4. **Report** — console summary + self-contained HTML report in `reports/`.

```mermaid
flowchart TD
    A["CLI: node dist/cli.js <url>"] --> B["Normalize: force https, strip hash, default port 443"]
    B --> C["HTTPS redirect check"]
    B --> D["Headers checks: HSTS, CSP, framing, nosniff, referrer-policy, version-leak"]
    B --> E["TLS checks: certificate, TLS version floor"]
    B --> F["DNS checks: SPF, DMARC"]
    C --> G["Collect results - 20s timeout per group"]
    D --> G
    E --> G
    F --> G
    G --> H["Score: 100 minus failed weights"]
    H --> I["Console summary + reports/<host>-<timestamp>.html"]
```

## Checks (all passive — no scans, no payloads)

| id | name | weight |
|---|---|---|
| `https-redirect` | HTTP → HTTPS redirect | 10 |
| `hsts` | Strict-Transport-Security header | 12 |
| `hsts-preload` | HSTS preload eligibility (max-age ≥ 31536000 + includeSubDomains + preload; judged from the header, no external API) | 3 |
| `csp` | Content-Security-Policy | 12 |
| `framing` | Clickjacking protection (X-Frame-Options / CSP frame-ancestors) | 8 |
| `nosniff` | X-Content-Type-Options: nosniff | 5 |
| `referrer-policy` | Referrer-Policy header | 3 |
| `version-leak` | Server/X-Powered-By version disclosure | 6 |
| `cookie-flags` | Secure, HttpOnly, SameSite on every Set-Cookie (pass if no cookies are set) | 6 |
| `permissions-policy` | Permissions-Policy header present | 3 |
| `isolation-headers` | Cross-Origin-Opener-Policy present (COEP/CORP reported as info, not scored) | 5 |
| `security-txt` | security.txt served at /.well-known/security.txt (2xx) | 3 |
| `graphql-introspection` | GraphQL introspection probe (one POST, boolean only) | 8 |
| `cache-reflection` | cache-reflection (probe marker reflected in a cacheable response) | 6 |
| `tls-cert` | Certificate validity + expiry | 12 |
| `tls-version` | TLS 1.2+ floor | 8 |
| `cert-expiry-window` | Leaf cert expires within 30 days (in addition to validity) | 8 |
| `http2-rapid-reset` | HTTP/2 Rapid Reset exposure (review) | 0 |
| `spf` | SPF TXT record | 7 |
| `dmarc` | DMARC TXT record (enforcing policy) | 7 |
| `caa` | CAA record (which CAs may issue for the domain) | 5 |

Score = 100 − weights of failed checks. `error` means a check couldn't run
(timeout, DNS down) and never counts as a vulnerability. Every `fail` carries
a plain-English fix snippet in both the console output and the HTML report.

## Layout

- `src/checks/` — four grouped files, NOT one file per check id:
  `dns.ts` (SPF, DMARC, CAA), `headers.ts` (HSTS, CSP, framing, nosniff,
  referrer-policy, version-leak, cookie flags, Permissions-Policy,
  isolation headers, security.txt), `https.ts` (HTTP → HTTPS redirect,
  HSTS, HSTS preload), `tls.ts` (certificate, TLS version, expiry window)
- `src/orchestrator.ts` — URL normalization, parallel runs, 20s timeouts
- `src/scorer.ts` — weights table (tune here, not in check logic)
- `src/report.ts` — self-contained HTML (inline CSS only)
- `src/cli.ts` — console summary + report file; dispatches `repo` to the
  repo scanner
- `src/repo/` — repo scanning (`repo` subcommand): `scanner.ts` (tree
  walk + caps), `orchestrator.ts` (check modules), `scorer.ts` (repo
  weights), `report.ts` (repo HTML report), `allowlist.ts`
  (`.sitevitals-allowlist.json`), `checks/` (one module per area:
  secrets, deps, injection)

## Acceptance (2026-10-17)

Test harness in `test-harness/`: two localhost servers — a hardened one and
a bare one (no headers, version-leaking Server banner). Results:

- Hardened server: **81/100 (Grade B)** — 17 passed, 3 failed (SPF/DMARC/
  CAA, honestly absent on localhost — DNS records cannot be published for
  `localhost`), 1 error (no plain-HTTP listener in harness). Both targets
  pass `cert-expiry-window`: the harness cert is valid until Oct 2027, so
  the fail path is verified separately with a throwaway 5-day cert (see
  below) rather than by the harness.
- Bare server: **1/100 (Grade F)** — 16 failed (the previous 15 plus `cache-reflection`: the probe marker is reflected in a cacheable response on the bare server), 1 to review (`http2-rapid-reset`: the bare server negotiates HTTP/2), every finding with a fix.

Fail-path check for `cert-expiry-window` (throwaway, not in the harness):
generate a 5-day cert, serve it from a scratch server, and scan it with
that cert trusted — `tls-cert` passes (the cert is valid) while
`cert-expiry-window` fails:

```bash
mkdir /tmp/sv-shortcert && cd /tmp/sv-shortcert
openssl req -x509 -newkey rsa:2048 -keyout key.pem -out cert.pem -days 5 \
  -nodes -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"
node -e "require('node:https').createServer({key:require('node:fs').readFileSync('key.pem'),cert:require('node:fs').readFileSync('cert.pem')},(_,res)=>{res.writeHead(200);res.end('ok')}).listen(18443)"
NODE_EXTRA_CA_CERTS=/tmp/sv-shortcert/cert.pem node dist/cli.js https://localhost:18443 --json | jq '.results[] | select(.id=="cert-expiry-window")'
# → status "fail", "expires in 5 days … inside the 30-day renewal window"
```

Re-run from this VM on 2026-10-26 reproduced both scores exactly.

Live-internet runs are cleanest on your own machine: from this VM, plain fetch works through the proxy but the direct TLS check errors on external targets, so external scores from here carry that artifact.

## Repo scanning (v2)

`sitevitals repo <path>` audits a local working tree — secrets, vulnerable
npm dependencies, and JS/TS injection patterns — with its own 100-point
score that reuses the URL scorer/report/`--json` machinery. The v1 URL
score is untouched.

```bash
node dist/cli.js repo ./my-project --json | jq '.score, .grade'
```

SBOM (inventory, no scoring — no checks run, no report written):

```bash
node dist/cli.js repo ./my-project --sbom | jq '.components[] | .purl'
node dist/cli.js repo ./my-project --sbom --sbom-out sbom.json
```

- **Report-only** — it never changes the scanned repo, never auto-fixes,
  never commits. Findings are read-only output.
- **Working tree only** — git-history scanning is deferred, not built.
- **Local path only** — no GitHub URL cloning in this slice.
- **Secrets are never printed** — findings carry rule id + file + line +
  redacted preview only. Found secrets are never verified live, no
  exceptions.
- **Secrets rules** — vendored Gitleaks default rules (MIT, attributed in
  `src/repo/rules/secrets.json`): a curated subset of the Gitleaks
  default config (AWS, GitHub, GitLab, Slack, Stripe, private keys,
  generic API keys/passwords, JWT, npm, SendGrid), hand-written from the
  known default rule set — no live fetch was available in this sandbox,
  and no Gitleaks code is used, patterns only. No shell-outs to
  gitleaks/semgrep; the engine is in-house. Extra rules, same source and
  same redaction, added one PR per check: Azure storage key, Google API
  key, GCP service-account key file, Twilio API key, OpenAI API key,
  database connection string (postgres/mysql/mongodb URI with embedded
  credentials).
- **Caps** — max 5,000 files, 1 MiB per file; `node_modules/.git/dist`
  skipped; OSV failure is an `error`, not a `fail`.
- **Allowlist** — a `.sitevitals-allowlist.json` in the scanned root
  suppresses findings for a file (or one rule in a file), with a reason
  per entry. The repo's own allowlist covers the test-harness TLS key
  and the planted fixture secrets.
- **Deps (npm first)** — `package-lock.json` is parsed and the packages
  are checked against the OSV.dev API (free, no key), in two steps because
  that is how OSV works: `POST /v1/querybatch` returns only minimal vuln
  records, and the full record (aliases, severity, fixed versions) comes
  from `GET /v1/vulns/<id>`. Only package names + versions leave the
  machine — never code. Python next, same flow: `requirements.txt`
  (pinned `==` versions only — unpinned lines are skipped, not findings)
  and `Pipfile.lock` (`default` + `develop`, pinned `==` only), queried
  as PyPI. Query order is deterministic: npm (sorted by name), then
  PyPI (sorted by name); one finding per vulnerable package
  (`deps-vulnerable`, 12). Go next, same flow: `go.mod` `require`
  blocks and single-line requires (module path + `vX.Y.Z`, the `v`
  prefix is what OSV expects), queried as Go. Query order is npm,
  then PyPI, then Go, each sorted by name. OSV returns Go `fixed`
  versions without the `v` prefix; the fix guidance re-adds it
  (`go get` needs `v1.9.1`, not `1.9.1`). `--osv-fixture <file>` runs the deps check against
  recorded responses instead of the network (how it is verified offline;
  the live API was verified reachable from this VM on 2026-11-24).
  The fixture is a wrapper holding both recorded steps
  (`{querybatch, details}`):
  `test-harness/fixtures/osv-lodash-vulnerable-response.json` (lodash
  4.17.11 → GHSA-35jh-r3h4-6jhm / CVE-2021-23337, Command Injection,
  fixed 4.17.21, and GHSA-p6mc-m468-83gw / CVE-2020-8203, Prototype
  Pollution, fixed 4.17.20) and `osv-lodash-clean-response.json` (a
  recorded no-vulns snapshot for lodash 4.17.21, exercising the clean
  path). The combined fixtures cover npm + PyPI together and are the
  ones the dirty/clean fixture runs use:
  `osv-dirty-combined-response.json` (lodash 4.17.11 + flask 2.0.1 +
  idna 3.7 + gin v1.7.4) and `osv-clean-combined-response.json` (lodash 4.17.21 +
  click 8.1.7 + uuid v1.6.0, snapshot no-vulns). Flask 2.0.1 records 4 OSV ids
  covering 2 CVEs (CVE-2023-30861 session-cookie Vary header, fix
  2.3.2; CVE-2026-27205, fix 3.1.3 — highest fixed version across the
  package is 3.1.3); idna 3.7 records 2 ids for 1 CVE (CVE-2026-45409,
  fix 3.15); gin v1.7.4 records 5 OSV ids covering 3 issues
  (CVE-2020-28483 request smuggling, fix 1.7.7; CVE-2023-26125 input
  validation, fix 1.9.0; CVE-2023-29401 filename handling, fix 1.9.1 —
  highest fixed version across the package is 1.9.1, shown as v1.9.1). Provenance, stated plainly: both are hand-recorded from live
  OSV responses fetched 2026-11-24 — the GHSA/CVE ids, summaries, and
  fixed versions are verbatim from OSV; the files are static stand-ins
  for the network responses. (Live OSV currently lists 6 vulns for
  lodash 4.17.11; the fixture records the two this slice is verified
  against. The brief's original pairing was wrong — GHSA-35jh is
  CVE-2021-23337, not CVE-2019-10744, which belongs to
  GHSA-jf85-cpcp-j695 — and the fixture was corrected to live OSV data
  on 2026-11-24.) The clean snapshot is also a point in time: live OSV
  has since listed newer vulns for lodash 4.17.21
  (GHSA-xxjr-mmjv-4gpg, GHSA-r5fr-rjxr-66jc), so the clean fixture
  tests the clean code path, not current live data. Fix guidance
  takes the highest fixed version across a package's vulns, and only when
  every listed vuln has a published fix (4.17.21 for lodash 4.17.11 — it
  fixes both listed vulns). Fix versions that are not version-shaped
  (some records list a commit SHA as "fixed") are ignored when picking
  the highest fix. OSV failure is an `error`, never a `fail`.
- **Injection (JS/TS)** — hand-written regex patterns (dynamic code
  execution, shell commands built from input, SQL string building,
  unsanitized HTML assignment). No semgrep/opengrep shell-outs; AST/taint
  is a later upgrade path.
- **ReDoS heuristic ('review', 743)** — a hand-written parser (no regexes
  analysing regexes) flags nested quantifiers (`(a+)+`), two or more
  `.*` / `.+` in one group (`(.*.*)`), and overlapping alternation
  branches (`(ab|a)`) in regex literals and `RegExp('…')` string
  arguments. These are heuristic flags, not proven vulnerabilities, so
  they carry the new `'review'` status: weight 0, shown separately in
  the console / HTML / `--json` (`reviewed` count), exit code unchanged.
- **Weak randomness in security contexts (736)** — `Math.random()`
  feeding a security value (token, password, session id, one-time code,
  key): assigned to a security-named variable or property, or passed as
  an argument to a security-named function. Fail, weight 10, high. A
  bare call with no security context on the line (dice roll, shuffle,
  sampling) does not flag; multi-line context is out of scope.
- **Timing-unsafe secret comparison (737)** — `==` / `===` / `!=` /
  `!==` on a secret-named variable (token, secret, password, hash)
  when the file has no constant-time comparison (`timingSafeEqual` /
  `compare_digest`). Fail, weight 8, medium. A comparison against a
  literal (undefined, null, a string, a number) does not flag; a file
  using a constant-time comparison passes clean.
- **Prototype pollution sinks (738)** — assignment to a dangerous
  key (`__proto__` / `constructor` dot or bracket, `prototype`
  bracket), a deep-merge call (`_.merge` / `extend` /
  `defaultsDeep`) or `Object.assign` with user input, and a
  two-level dynamic-key assignment (`obj[a][b] = v`). Fail, weight
  12, high. A merge/assign of trusted data does not flag; numeric
  bracket keys (a two-dimensional array) do not flag; a prototype
  read is not an assignment; multi-line calls are out of scope.
- **JWT algorithm confusion (740)** — an algorithm option set to
  `none`, a verify call with no algorithms allowlist, a public key
  used as the secret without pinning only asymmetric algorithms
  (an HS algorithm, or no algorithm pinned at all), and a decode
  call in a file that never verifies a token. Fail, weight 12, high.
  A verify with an algorithms allowlist does not flag; a decode
  beside a real verify does not flag; an HS algorithm with a proper
  shared secret does not flag; a public key with an asymmetric-only
  allowlist does not flag; multi-line calls are out of scope.
- **Template injection sinks (744)** — a template literal
  interpolating user input passed to a render/compile call (`res` /
  EJS / Handlebars / Nunjucks / Pug / lodash), or a template string
  built by concatenating user input. Fail, weight 10, high. Only the
  first argument is the template source: user input in the data
  argument does not flag, and a static template name does not flag;
  multi-line calls are out of scope.
- **XXE parser configuration (739)** — an XML parser called or
  constructed with external entities / DTD processing enabled
  (`noent`, `dtdload`, `dtdvalid`, `dtdattr`, `resolveEntities`,
  `loadExternalDtd`, `externalEntities`, `expandEntities` set to a
  truthy value). Fail, weight 10, high. A parser with entities
  explicitly disabled, a safe default with no options, or safe
  options only does not flag; internal-entity processing only
  (`processEntities`) does not flag; multi-line calls are out of
  scope.
- **Trust proxy blanket-true (741)** — blanket proxy trust
  (`app.set('trust proxy', true)`, `app.enable('trust proxy')`, or
  `trustProxy: true` in an options object). Review, weight 0, medium.
  A hop count, an explicit subnet list, a named value (`loopback` /
  `linklocal` / `uniquelocal`) or disabling the setting does not flag;
  multi-line calls are out of scope.
- **Unicode identity comparison (742)** — `==` / `===` / `!=` /
  `!==` on an email / username identifier (`email`, `username`,
  `userName`, `user_name`, dotted paths, bracket keys) when the file
  has no normalize call (`.normalize()`). Fail, weight 5, medium. A
  comparison against a literal does not flag; a file that normalizes
  before comparing passes clean; multi-line calls are out of scope.
- **Review status** — `pass | fail | error | review`. A `review` finding
  is a human-judgement flag (ReDoS now; Rapid Reset 734 and trust-proxy
  741 follow the same contract): it never subtracts from the score, never
  counts as a failure, and always carries its fix text.
- **Dockerfile** — `Dockerfile` / `Dockerfile.*` files: runs as root
  (no `USER`, or `USER root`), secrets in `ENV`/`ARG` layers (judged by
  the same vendored secrets rules, same redaction), unpinned base image
  (`:latest` or no tag — a registry `:port` is not a tag, a digest pin
  counts as pinned). One finding per issue; a secret in a layer is
  flagged by both this module and the secrets module.
- **License audit** — `package-lock.json` (npm only): flags copyleft
  licenses (GPL/AGPL/LGPL in any form) and unknown/missing licenses
| (no field, `UNLICENSED`, or `SEE LICENSE IN …`), one finding per
  package, weight 5 each. It judges the license field as published —
  not legal advice; a flagged package needs a human to read the actual
  license. PyPI/Go license data is not in their manifests, so those
  ecosystems are out of scope here.
- **CI config** — `.github/workflows/*.yml|yaml`, line-based (no YAML
  dependency): unpinned actions (`uses: owner/repo@<tag>` instead of a
  full 40-hex commit SHA; local `./` actions and `docker://` images are
  skipped), and over-broad top-level permissions (`permissions:
  write-all`, or a top-level `permissions:` block granting any `write`
  scope). Job-level permissions are scoped and are not flagged.
- **SBOM** — `sitevitals repo <path> --sbom` prints a CycloneDX-ish
  JSON inventory (bomFormat CycloneDX 1.5; components with name,
  version, purl bom-ref, and license where the manifest declares one)
  to stdout, or to a file with `--sbom-out <file>`. It inventories
  the same manifests the deps/license checks read (npm, PyPI, Go), so
  the SBOM and the findings always agree. No checks run in `--sbom`
  mode and no score is computed — it is an inventory, not an audit.
- **Fixtures** — `test-harness/fixtures/clean/` (expected 100/100, including a benign dice-roll negative control for 736, a timingSafeEqual negative control for 737, a literal-assign / numeric-bracket negative control for 738, a verify-with-allowlist negative control for 740, a static-template render negative control for 744, an entities-disabled negative control for 739, a scoped hop-count negative control for 741, a normalize-before-compare negative control for 742) and
  `test-harness/fixtures/dirty/` (planted secrets, a vulnerable lodash,
  every injection pattern, 4 ReDoS plants, 5 weak-randomness plants, 4 timing-unsafe plants, 5 prototype-pollution plants, 7 JWT algorithm-confusion plants, 7 template-injection plants, 6 XXE-config plants, 5 trust-proxy plants, 5 unicode-identity plants; all fake values, never real credentials).

### Legal 6 / agent guardrails — repo slice

The legal 6 (self-hosted fonts, no session replay, age screen, CAN-SPAM
footer, subscription renewal terms, DMCA agent) are mostly N/A for a
local CLI with no fonts, no tracking, no signup, no email and no uploads
— they bite in the web UI slice, not here. The 5 agent guardrails apply:
scored outputs (separate 100-point repo score), a corrective-action path
(every finding carries a fix), a human-in-the-loop gate for destructive
steps (there are none — report-only), emergency stop / iteration caps
(file/size caps, OSV timeout), and loud input validation (a missing or
non-directory path is a hard error) plus secret/PII output checks
(redacted previews, allowlist).

## Roadmap

### Shipped

- [x] URL checker (v1) — HTTPS, headers, cookies, TLS, DNS, scored /100
- [x] Repo scanning — secrets, deps (OSV: npm/PyPI/Go), injection patterns,
      Dockerfile, license audit, CI config
- [x] SBOM export (CycloneDX 1.5)
- [x] `--json` output for agents and CI

### In progress

- [ ] v2 check expansion (12 PRs) — URL mode: GraphQL introspection,
      HTTP/2 Rapid Reset exposure, cache reflection; repo mode:
      Math.random in security contexts, timing-unsafe comparisons,
      prototype pollution, XXE, JWT alg confusion, trust proxy,
      Unicode normalization, ReDoS heuristic, template injection.
      (ReDoS + the new `review` status landed first.)

### Next

- [ ] Git-history scanning (secrets in past commits, not just the working tree)
- [ ] GitHub-URL input (scan a remote repo without cloning it yourself)
- [ ] GitHub Actions workflow auditing (zizmor-style patterns)
- [ ] SAST pattern library expansion
- [ ] IaC misconfiguration checks (Terraform/Kubernetes)
- [ ] Dependency ecosystem expansion (Cargo/Maven/NuGet via OSV)

### Later

- [ ] Web UI
- [ ] AST/taint-based injection analysis (replacing regex patterns)

## License

MIT — see [LICENSE](LICENSE). Secrets rule patterns are vendored from the
Gitleaks default rule set (MIT, attributed in `src/repo/rules/secrets.json`).
