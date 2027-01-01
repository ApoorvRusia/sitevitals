# SiteVitals Web UI (local)

Smallest web slice: a local-only server over the exact CLI pipeline
(`runAllChecks` → `scoreResults` → `renderReport`). No new checks, no
scoring changes, no accounts, nothing hosted.

## Run

```bash
npm run build
node dist/serve.js                 # http://127.0.0.1:8787
node dist/serve.js --port 9000 --allow-private   # scan localhost targets too
```

- `GET /` — scan form (paste a URL, get the scored report)
- `POST /scan` — form submit, returns the same HTML report as the CLI
- `GET /api/scan?url=example.com` — JSON, same shape as CLI `--json`
- `GET /healthz` — `{ ok: true, tool, version }`

## Safety defaults

- Binds `127.0.0.1` unless `--host` says otherwise.
- Private/loopback/link-local scan targets are blocked (SSRF guard)
  unless `--allow-private` is passed — that flag exists for scanning the
  localhost test harness, not for exposing the server.
- 16 KB request-body cap, max 10 scans/minute/IP, security headers
  (CSP `default-src 'none'`, nosniff, frame-deny, no-referrer) on every
  response, system fonts, zero external requests, zero new dependencies.
- Emergency stop: `SITEVITALS_WEBUI_BYPASS=1` makes every route answer 503.

## Tests

```bash
npm run build && node --test test-harness/webui.test.mjs
```

Stubbed scanner, loopback only: form, report round trip, JSON shape,
SSRF ranges, bypass, rate cap.

## Not in this slice

Hosted/public demo (hosting + abuse controls are a separate decision),
repo-mode UI, scan history/accounts, git-history scanning.
