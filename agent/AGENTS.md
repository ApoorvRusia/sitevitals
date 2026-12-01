# SiteVitals — agent folder

I keep this folder so any agent can pick up this project cold and work
on it the way I want it worked on. No prior context is assumed.

## What it is

SiteVitals is a fast, passive website hygiene audit: HTTPS redirect,
security headers, TLS, DNS (SPF/DMARC), scored out of 100 with a
plain-English fix per failure. v1 = URL checker (CLI). v2 adds, one PR per
change: (1) `--json` output flag, (2) repo scanning (secrets, vulnerable
deps, injection patterns), (3) web UI. Extra URL checks land one per PR
after repo scanning: cookie flags, Permissions-Policy, isolation headers,
CAA, security.txt, cert expiry window, HSTS preload.

## Architecture / data contracts

- `src/checks/` — four grouped files, NOT one per check id: `dns.ts`
  (SPF/DMARC), `headers.ts` (HSTS, CSP, framing, nosniff,
  referrer-policy, version-leak, cookie flags), `https.ts` (redirect),
  `tls.ts` (certificate, TLS version).
- `src/repo/` — repo scanning (`repo` subcommand): `scanner.ts` (tree
  walk + caps), `orchestrator.ts`, `scorer.ts` (repo weights), `report.ts`,
  `allowlist.ts`, `checks/` (one module per area: secrets, deps, injection, redos, math-random, timing-unsafe, dockerfile, licenses, ci checks).
- `src/orchestrator.ts` — URL normalization, parallel runs, 20s timeouts.
  Returns `{ target, hostname, scannedAt, results[] }`.
- `src/scorer.ts` — weights table (tune here, not in check logic).
  Score = 100 − weights of failed checks; `error` never counts as a
  vulnerability.
- `src/report.ts` — self-contained HTML (inline CSS only).
- `src/cli.ts` — console summary + HTML report; `--json` prints pure JSON
  on stdout (`{ tool, version, target, hostname, scannedAt, score, grade,
  passed, failed, errors, results[], report }`) and still writes the HTML.
- Check result shape: `{ id, name, status: pass|fail|error|review,
  severity: low|medium|high, detail, fix? }`. `review` (743) is a
  human-judgement flag: weight 0, shown separately in console / HTML /
  `--json` (`reviewed` count), never scored, exit code unchanged.

## How to run / test / verify

```bash
npm run build                          # compile TypeScript
node test-harness/serve.mjs            # hardened :8443, bare :8080
NODE_EXTRA_CA_CERTS=test-harness/cert.pem node dist/cli.js https://localhost:8443
NODE_EXTRA_CA_CERTS=test-harness/cert.pem node dist/cli.js https://localhost:8443 --json | jq '.score, .grade'
```

Acceptance (must hold after every change): hardened = 81/100 (B) —
17 passed, 3 failed (SPF/DMARC/CAA, honestly absent on localhost — DNS
records cannot be published for `localhost`), 1 error (no plain-HTTP
listener in the harness); bare = 1/100 (F) — 3 passed, 16 failed (the
previous 15 plus `cache-reflection`), 1 to review (`http2-rapid-reset` — the bare server negotiates HTTP/2), every finding with a fix. Both pass
`cert-expiry-window` (shared harness cert, valid until Oct 2027); the
window fail path is verified with a throwaway 5-day cert as documented
in the README. The cert-trust step is required:
without `NODE_EXTRA_CA_CERTS`, scores match by arithmetic but with the
wrong composition. I run live-internet checks on my own machine;
sandboxed environments may block direct TLS probes on external targets.

Repo scanning:

```bash
node dist/cli.js repo test-harness/fixtures/clean --json | jq '.score, .grade'
node dist/cli.js repo test-harness/fixtures/dirty --json | jq '.score, .grade'
node dist/cli.js repo .   # dogfood: must be 0 findings (root allowlist covers the test-harness key + planted fixture secrets)
```

Acceptance (repo): clean fixture = 100/100 (A), zero findings; dirty
fixture flags every plant (secrets + vulnerable lodash + every injection
pattern + 4 ReDoS plants as `review`, weight 0 + 5 weak-randomness plants as `fail`, weight 10 each + 4 timing-unsafe plants as `fail`, weight 8 each + 5 prototype-pollution plants as `fail`, weight 12 each + 7 JWT algorithm-confusion plants as `fail`, weight 12 each + 7 template-injection plants as `fail`, weight 10 each + 6 XXE-config plants as `fail`, weight 10 each + 5 trust-proxy plants as `review`, weight 0 each + 5 unicode-identity plants as `fail`, weight 5 each); dogfood on this repo = 0 findings; reports never print a secret
value (rule id + file + line + redacted preview only); found secrets are
never verified live. Secrets rules are the vendored Gitleaks defaults
(`src/repo/rules/secrets.json`, MIT, attributed) — 19 rules: AWS access
+ secret key, GitHub PAT, GitLab PAT, Slack token + webhook, Stripe
secret, private key, JWT, npm token, SendGrid key, generic API key,
generic password, plus Azure storage key, Google API key, GCP
service-account key file, Twilio API key, OpenAI API key, database
connection string. Deps (npm first): `package-lock.json` is parsed and
checked against OSV.dev in two steps (`POST /v1/querybatch` for minimal
records, then `GET /v1/vulns/<id>` for aliases/severity/fixed versions);
only names + versions leave the machine. `--osv-fixture` runs the deps
check against recorded responses — `osv-lodash-vulnerable-response.json`
(lodash 4.17.11 → GHSA-35jh-r3h4-6jhm (CVE-2021-23337) + GHSA-p6mc-m468-83gw (CVE-2020-8203), fix 4.17.21)
and `osv-lodash-clean-response.json` (lodash 4.17.21 → clean); both are
hand-recorded from live OSV responses fetched 2026-11-24
(the fixture is a `{querybatch, details}` wrapper covering both OSV
steps; live OSV currently lists 6 vulns for lodash 4.17.11, the fixture
records the two this slice is verified against).
Injection (JS/TS): hand-written regex patterns — dynamic code execution,
shell commands built from input, SQL string building, unsanitized HTML;
no semgrep/opengrep shell-outs, AST/taint is a later upgrade path.

Weak randomness (736, JS/TS): the weak-RNG call feeding a security
value — assigned to a security-named variable/property, or passed as an
argument to a security-named function. Fail, weight 10, high. A bare
call with no security context on the line does not flag (the clean
fixture carries a dice-roll negative control); multi-line context is
out of scope.

Prototype pollution (738, JS/TS): assignment to a dangerous key
(`__proto__` / `constructor` dot or bracket, `prototype` bracket),
a deep-merge call or `Object.assign` with user input, and a
two-level dynamic-key assignment. Fail, weight 12, high. A merge /
assign of trusted data does not flag (the clean fixture carries a
literal-assign negative control); numeric bracket keys do not flag;
a prototype read is not an assignment; multi-line calls are out
of scope.

JWT algorithm confusion (740, JS/TS): an algorithm option set to
none, a verify call with no algorithms allowlist, a public key
used as the secret without pinning only asymmetric algorithms, and
a decode call in a file that never verifies a token. Fail, weight
12, high. A verify with an algorithms allowlist does not flag (the
clean fixture carries a verify-with-allowlist negative control);
a decode beside a real verify does not flag; an HS algorithm with
a proper shared secret does not flag; multi-line calls are out
of scope.

Template injection (744, JS/TS): a template literal interpolating
user input passed to a render/compile call (res / EJS / Handlebars /
Nunjucks / Pug / lodash), or a template string built by concatenating
user input. Fail, weight 10, high. Only the first argument is the
template source: user input in the data argument does not flag (the
clean fixture carries a static-template render negative control);
a static template name does not flag; a template built from user
input on an earlier line and rendered by name is out of scope;
multi-line calls are out of scope.

XXE parser configuration (739, JS/TS): an XML parser called or
constructed with external entities / DTD processing enabled
(libxmljs noent / dtdload / dtdvalid / dtdattr, or a generic
resolveEntities / loadExternalDtd / externalEntities /
expandEntities option set to a truthy value). Fail, weight 10, high.
A parser with entities explicitly disabled, a safe default with no
options, or safe options only does not flag (the clean fixture
carries an entities-disabled negative control); internal-entity
processing only (processEntities) does not flag; an options object
built on an earlier line and passed by name is out of scope;
multi-line calls are out of scope.

Trust proxy blanket-true (741, JS/TS): blanket proxy trust (the
Express setter with the blanket value, the Express enable call for
the same setting, or an options-object key carrying the blanket
value). Review, weight 0, medium — a human judges each flag, since
blanket trust is often intentional behind a load balancer. A hop
count, an explicit subnet list, a named value or disabling the
setting does not flag (the clean fixture carries a scoped hop-count
negative control); multi-line calls are out of scope.

Unicode identity comparison (742, JS/TS): an identity comparison
(`==` / `===` / `!=` / `!==`) on an email / username identifier
when the file has no normalize call. Fail, weight 5, medium. A
comparison against a literal does not flag; a file that normalizes
before comparing passes clean (the clean fixture carries a
normalize-before-compare negative control); multi-line calls are out
of scope.

Working tree only — no git-history scanning. Local
path only — no cloning. OSV deps check is fixture-verified locally
(`--osv-fixture`); the live API path is separate code and OSV failure is
an `error`, never a `fail`. `--sbom` inventories the repo instead of
scoring it (CycloneDX-ish JSON: components with name/version/purl/
license where declared; npm + PyPI + Go from the same parsers the
checks use) — no checks run, no score, no report file.

## Guardrails and approval gates

- All checks are passive reads (headers, cert, DNS). No scans, no
  payloads, nothing that touches the target site.
- Work on `dev`, one PR per change, `dev` → `main`. Never merge into
  `main` directly: I want every PR reviewed and QA'd before it merges
  into `dev`, and `dev` → `main` releases happen only with my approval.
- `error` must never be reported as a vulnerability.

## Where decisions live

- I decide: `dev` → `main` releases, v2 scope calls (repo-scanning
  ecosystem, secrets-rule sources, web UI shape), and gate questions
  such as whether v1 is done.
- The reviewing agent handles: PR review/QA, merges into `dev`, and
  branch mechanics when a push fails.
- Anything not covered here: ask me before acting if it spends money,
  deletes or overwrites something, changes shared state, or speaks to
  anyone outside this project. Otherwise, act and report what was done.
