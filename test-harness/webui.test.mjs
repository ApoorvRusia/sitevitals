// Web UI tests — stubbed scanner, no network beyond loopback.
// Run: npm run build && node --test test-harness/webui.test.mjs
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createWebUiServer, isPrivateHost, validateTarget } from '../dist/webui.js';

const deps = {
  version: '1.0.0',
  scan: async (target) => ({
    target: 'https://example.com/',
    hostname: 'example.com',
    scannedAt: '2026-12-31T00:00:00.000Z',
    results: [
      { id: 'hsts', name: 'HSTS', status: 'pass', severity: 'high', detail: 'ok' },
      { id: 'csp', name: 'CSP', status: 'fail', severity: 'high', detail: 'missing', fix: "default-src 'self'" },
    ],
  }),
  score: () => ({ score: 91, grade: 'A', passed: 1, failed: 1, errors: 0, reviewed: 0 }),
  renderReport: (scan, score) => `<html><body>${scan.hostname} ${score.score}/${score.grade}</body></html>`,
};

async function withServer(opts, fn) {
  const server = createWebUiServer(deps, opts);
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${server.address().port}`;
  try { await fn(base); } finally { server.close(); }
}

test('GET / serves the scan form with security headers', async () => {
  await withServer({}, async (base) => {
    const res = await fetch(base + '/');
    assert.equal(res.status, 200);
    assert.match(await res.text(), /<form method="post" action="\/scan">/);
    assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
    assert.match(res.headers.get('content-security-policy'), /default-src 'none'/);
  });
});

test('POST /scan renders the scored report', async () => {
  await withServer({}, async (base) => {
    const res = await fetch(base + '/scan', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: 'url=https://example.com',
    });
    assert.equal(res.status, 200);
    const html = await res.text();
    assert.match(html, /example\.com 91\/A/);
    assert.match(html, /Scan another site/);
  });
});

test('GET /api/scan returns CLI-shaped JSON', async () => {
  await withServer({}, async (base) => {
    const res = await fetch(base + '/api/scan?url=example.com');
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.equal(body.tool, 'sitevitals');
    assert.equal(body.score, 91);
    assert.equal(body.results.length, 2);
  });
});

test('private targets blocked by default, allowed with allowPrivate', async () => {
  await withServer({}, async (base) => {
    const res = await fetch(base + '/api/scan?url=http://127.0.0.1:8080');
    assert.equal(res.status, 400);
    assert.match((await res.json()).error, /blocked by default/);
  });
  assert.equal(validateTarget('http://localhost:8443', true).ok, true);
});

test('isPrivateHost covers loopback/private/link-local ranges', () => {
  for (const h of ['localhost', '127.0.0.1', '10.0.0.5', '172.16.1.1', '172.31.255.1',
    '192.168.1.1', '169.254.1.1', '::1', 'foo.local', '100.64.0.1']) {
    assert.equal(isPrivateHost(h), true, h);
  }
  for (const h of ['example.com', '8.8.8.8', '172.32.0.1', '192.169.0.1']) {
    assert.equal(isPrivateHost(h), false, h);
  }
});

test('invalid and missing URLs are 400, unknown route 404', async () => {
  await withServer({}, async (base) => {
    assert.equal((await fetch(base + '/api/scan')).status, 400);
    assert.equal((await fetch(base + '/nope')).status, 404);
  });
});

test('bypass emergency stop answers 503', async () => {
  await withServer({ bypass: true }, async (base) => {
    assert.equal((await fetch(base + '/')).status, 503);
  });
});

test('rate cap answers 429 after the limit', async () => {
  await withServer({ maxScansPerMinute: 2 }, async (base) => {
    assert.equal((await fetch(base + '/api/scan?url=example.com')).status, 200);
    assert.equal((await fetch(base + '/api/scan?url=example.com')).status, 200);
    assert.equal((await fetch(base + '/api/scan?url=example.com')).status, 429);
  });
});
