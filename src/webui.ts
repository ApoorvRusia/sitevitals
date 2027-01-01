// webui — smallest web slice: a local-only server over the exact CLI
// pipeline (runAllChecks -> scoreResults -> renderReport). Zero deps,
// system fonts, no external requests, no accounts, nothing hosted.
// Binds 127.0.0.1 by default; private/loopback scan targets are blocked
// (SSRF guard) unless --allow-private is passed for local test harnesses.
import http from 'node:http';
import type { CheckResult } from './types.js';
import type { Score } from './scorer.js';

export interface WebScanOutput {
  target: string;
  hostname: string;
  scannedAt: string;
  results: CheckResult[];
}

export interface WebUiDeps {
  scan: (target: string) => Promise<WebScanOutput>;
  score: (results: CheckResult[]) => Score;
  renderReport: (scan: WebScanOutput, score: Score) => string;
  version: string;
}

export interface WebUiOptions {
  port?: number;
  host?: string;
  allowPrivate?: boolean;
  /** Emergency stop: when true every route answers 503. */
  bypass?: boolean;
  /** Max scans per IP per minute (default 10). */
  maxScansPerMinute?: number;
}

const BODY_CAP = 16 * 1024;

function esc(s: string): string {
  return s.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]!));
}

/** True when the hostname is loopback/private/link-local (SSRF guard). */
export function isPrivateHost(hostname: string): boolean {
  const h = hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (h === 'localhost' || h.endsWith('.local') || h.endsWith('.internal')) return true;
  if (h === '::1' || h.startsWith('fe80:') || h.startsWith('fc') || h.startsWith('fd')) return true;
  const m = h.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!m) return false;
  const [a, b] = [Number(m[1]), Number(m[2])];
  return (
    a === 127 || a === 10 || a === 0 ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 169 && b === 254) ||
    (a === 100 && b >= 64 && b <= 127)
  );
}

export function validateTarget(raw: string, allowPrivate: boolean): { ok: true; target: string } | { ok: false; error: string } {
  const input = raw.trim();
  if (!input) return { ok: false, error: 'Enter a website URL, e.g. https://example.com' };
  let url: URL;
  try {
    url = new URL(/^https?:\/\//i.test(input) ? input : `https://${input}`);
  } catch {
    return { ok: false, error: `"${input}" is not a valid URL.` };
  }
  if (!url.hostname.includes('.') && url.hostname !== 'localhost') {
    return { ok: false, error: `"${url.hostname}" does not look like a public hostname.` };
  }
  if (!allowPrivate && isPrivateHost(url.hostname)) {
    return {
      ok: false,
      error: `"${url.hostname}" is a private/loopback address and is blocked by default. Restart with --allow-private to scan local targets.`,
    };
  }
  return { ok: true, target: input };
}

function securityHeaders(res: http.ServerResponse): void {
  res.setHeader('Content-Security-Policy', "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'");
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Cache-Control', 'no-store');
}

function sendHtml(res: http.ServerResponse, status: number, html: string): void {
  securityHeaders(res);
  res.writeHead(status, { 'Content-Type': 'text/html; charset=utf-8' });
  res.end(html);
}

function sendJson(res: http.ServerResponse, status: number, body: unknown): void {
  securityHeaders(res);
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8' });
  res.end(JSON.stringify(body, null, 2));
}

export function renderHome(error?: string): string {
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SiteVitals — website hygiene audit</title>
<style>
  body { font-family: -apple-system, "Segoe UI", Roboto, sans-serif; max-width: 760px; margin: 2rem auto; padding: 0 1rem; color: #1f2937; }
  .card { border: 1px solid #e5e7eb; border-radius: 12px; padding: 1.25rem; }
  input { width: 100%; box-sizing: border-box; padding: .7rem; border: 1px solid #d1d5db; border-radius: 8px; font-size: 1rem; }
  button { margin-top: .75rem; padding: .7rem 1.4rem; border: 0; border-radius: 8px; background: #059669; color: #fff; font-weight: 700; font-size: 1rem; cursor: pointer; }
  .meta { color: #6b7280; font-size: .85rem; }
  .error { border-left: 4px solid #ef4444; background: #fef2f2; border-radius: 6px; padding: .6rem .8rem; }
</style>
</head>
<body>
  <div class="card">
    <h1 style="margin-top:0">SiteVitals</h1>
    <p>Passive website hygiene audit — HTTPS, security headers, TLS, DNS.
    Scored /100 with a plain-English fix per failure. No scans, no payloads.</p>
    ${error ? `<p class="error">${esc(error)}</p>` : ''}
    <form method="post" action="/scan">
      <label>Website URL
        <input name="url" placeholder="https://example.com" required autofocus>
      </label>
      <button type="submit">Scan</button>
    </form>
    <p class="meta">Runs locally · private/loopback targets blocked by default ·
    a hygiene check, not a penetration test.</p>
  </div>
</body>
</html>`;
}

export function createWebUiServer(deps: WebUiDeps, opts: WebUiOptions = {}): http.Server {
  const allowPrivate = opts.allowPrivate ?? false;
  const bypass = opts.bypass ?? process.env.SITEVITALS_WEBUI_BYPASS === '1';
  const maxScans = opts.maxScansPerMinute ?? 10;
  const scanLog = new Map<string, number[]>();

  function rateLimited(ip: string): boolean {
    const now = Date.now();
    const recent = (scanLog.get(ip) ?? []).filter((t) => now - t < 60_000);
    if (recent.length >= maxScans) {
      scanLog.set(ip, recent);
      return true;
    }
    recent.push(now);
    scanLog.set(ip, recent);
    return false;
  }

  async function handleScan(res: http.ServerResponse, raw: string, asJson: boolean): Promise<void> {
    const check = validateTarget(raw, allowPrivate);
    if (!check.ok) {
      if (asJson) sendJson(res, 400, { error: check.error });
      else sendHtml(res, 400, renderHome(check.error));
      return;
    }
    const scan = await deps.scan(check.target);
    const score = deps.score(scan.results);
    if (asJson) {
      sendJson(res, 200, {
        tool: 'sitevitals',
        version: deps.version,
        target: scan.target,
        hostname: scan.hostname,
        scannedAt: scan.scannedAt,
        score: score.score,
        grade: score.grade,
        passed: score.passed,
        failed: score.failed,
        errors: score.errors,
        reviewed: score.reviewed,
        results: scan.results,
      });
      return;
    }
    const report = deps.renderReport(scan, score);
    sendHtml(res, 200, report.replace('</body>', '<p style="max-width:760px;margin:1rem auto;padding:0 1rem"><a href="/">← Scan another site</a></p></body>'));
  }

  return http.createServer((req, res) => {
    const url = new URL(req.url ?? '/', 'http://127.0.0.1');
    if (bypass) {
      sendHtml(res, 503, renderHome('Web UI disabled (SITEVITALS_WEBUI_BYPASS=1).'));
      return;
    }
    if (req.method === 'GET' && url.pathname === '/') {
      sendHtml(res, 200, renderHome());
      return;
    }
    if (req.method === 'GET' && url.pathname === '/healthz') {
      sendJson(res, 200, { ok: true, tool: 'sitevitals', version: deps.version });
      return;
    }
    if (req.method === 'GET' && url.pathname === '/api/scan') {
      if (rateLimited(req.socket.remoteAddress ?? 'unknown')) {
        sendJson(res, 429, { error: 'Too many scans — wait a minute and retry.' });
        return;
      }
      handleScan(res, url.searchParams.get('url') ?? '', true).catch((err) =>
        sendJson(res, 502, { error: `Scan failed: ${(err as Error).message}` }),
      );
      return;
    }
    if (req.method === 'POST' && url.pathname === '/scan') {
      if (rateLimited(req.socket.remoteAddress ?? 'unknown')) {
        sendHtml(res, 429, renderHome('Too many scans — wait a minute and retry.'));
        return;
      }
      let body = '';
      let tooBig = false;
      req.on('data', (chunk: Buffer) => {
        body += chunk.toString('utf8');
        if (body.length > BODY_CAP) tooBig = true;
      });
      req.on('end', () => {
        if (tooBig) {
          sendHtml(res, 413, renderHome('Request too large.'));
          return;
        }
        const target = new URLSearchParams(body).get('url') ?? '';
        handleScan(res, target, false).catch((err) =>
          sendHtml(res, 502, renderHome(`Scan failed: ${(err as Error).message}`)),
        );
      });
      return;
    }
    sendHtml(res, 404, renderHome('Not found.'));
  });
}

export function startWebUi(deps: WebUiDeps, opts: WebUiOptions = {}): http.Server {
  const port = opts.port ?? 8787;
  const host = opts.host ?? '127.0.0.1';
  const server = createWebUiServer(deps, opts);
  server.listen(port, host, () => {
    console.log(`SiteVitals web UI: http://${host}:${port} (Ctrl+C to stop)`);
    if (opts.allowPrivate) console.log('Private/loopback targets allowed (--allow-private).');
  });
  return server;
}
