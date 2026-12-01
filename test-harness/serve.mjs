// Test harness: two localhost sites — a "good" hardened server and a
// "bad" bare one. Run: node test-harness/serve.mjs, then in another shell
// run the CLI against https://localhost:8443 (good) and https://localhost:8080 (bad).
import http from 'node:http';
import https from 'node:https';
import http2 from 'node:http2';
import fs from 'node:fs';

const keyPath = new URL('./key.pem', import.meta.url);
const certPath = new URL('./cert.pem', import.meta.url);
if (!fs.existsSync(keyPath) || !fs.existsSync(certPath)) {
  console.error('Missing test-harness/key.pem and/or cert.pem (gitignored, never committed).');
  console.error('Generate them first: sh test-harness/generate-cert.sh');
  process.exit(1);
}
const key = fs.readFileSync(keyPath);
const cert = fs.readFileSync(certPath);

const GOOD_HEADERS = {
  'strict-transport-security': 'max-age=31536000; includeSubDomains; preload',
  'content-security-policy': "default-src 'self'; frame-ancestors 'none'",
  'x-frame-options': 'DENY',
  'x-content-type-options': 'nosniff',
  'referrer-policy': 'strict-origin-when-cross-origin',
  'permissions-policy': 'camera=(), microphone=(), geolocation=()',
  'cross-origin-opener-policy': 'same-origin',
  'cross-origin-embedder-policy': 'require-corp',
  'cross-origin-resource-policy': 'same-origin',
  'set-cookie': 'sv-session=hardened; Secure; HttpOnly; SameSite=Lax; Path=/',
};

const good = https.createServer({ key, cert }, (req, res) => {
  if (req.url === '/.well-known/security.txt') {
    res.writeHead(200, { ...GOOD_HEADERS, 'content-type': 'text/plain' });
    res.end('Contact: mailto:security@example.com\nExpires: 2027-12-31T23:59:59Z\n');
    return;
  }
  // GraphQL introspection OFF (733): the endpoint exists but refuses
  // introspection — a 200 with an errors array and no data.__schema.
  if ((req.url === '/graphql' || req.url === '/api/graphql') && req.method === 'POST') {
    res.writeHead(200, { ...GOOD_HEADERS, 'content-type': 'application/json' });
    res.end(JSON.stringify({ errors: [{ message: 'GraphQL introspection is not allowed' }] }));
    return;
  }
  // Cache reflection (735): the hardened server reflects the probe
  // marker but marks the response private/no-store — reflected but not
  // cacheable is a pass.
  const goodMarker = new URL(req.url, 'http://localhost').searchParams.get('sv-cache');
  if (goodMarker) {
    res.writeHead(200, { ...GOOD_HEADERS, 'cache-control': 'private, no-store, max-age=0', 'content-type': 'text/plain' });
    res.end(`good: sv-cache=${goodMarker}`);
    return;
  }
  res.writeHead(200, GOOD_HEADERS);
  res.end('good');
});

const bad = http2.createSecureServer({ key, cert, allowHTTP1: true }, (req, res) => {
  // Bare: no security headers at all, a version-leaking Server header,
  // an unflagged session cookie, and no security.txt (404 on well-known).
  // HTTP/2 (734): the bare server negotiates ALPN h2, so the Rapid
  // Reset exposure indicator flags it as `review`. The hardened server
  // above stays plain HTTPS/1.1 (no ALPN h2), so 734 passes there.
  // allowHTTP1 keeps the fetch-based checks working — undici does not
  // speak h2, so it falls back to HTTP/1.1 and sees identical responses.
  if (req.url === '/.well-known/security.txt') {
    res.writeHead(404, { 'content-type': 'text/plain' });
    res.end('not found');
    return;
  }
  // GraphQL introspection ON (733): answers the minimal introspection
  // probe with data.__schema — the only thing the check reads.
  if ((req.url === '/graphql' || req.url === '/api/graphql') && req.method === 'POST') {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ data: { __schema: { queryType: { name: 'Query' } } } }));
    return;
  }
  // Cache reflection (735): the bare server reflects the probe marker
  // AND marks the response cacheable — reflected + cacheable is a fail.
  const badMarker = new URL(req.url, 'http://localhost').searchParams.get('sv-cache');
  if (badMarker) {
    res.writeHead(200, {
      server: 'BadServer/1.2.3',
      'x-powered-by': 'Express/4.21',
      'set-cookie': 'session=abc123; Path=/',
      'cache-control': 'public, max-age=3600',
      age: '42',
      'x-cache': 'HIT',
      'content-type': 'text/plain',
    });
    res.end(`bad: sv-cache=${badMarker}`);
    return;
  }
  res.writeHead(200, { server: 'BadServer/1.2.3', 'x-powered-by': 'Express/4.21', 'set-cookie': 'session=abc123; Path=/' });
  res.end('bad');
});

good.listen(8443, () => console.log('good → https://localhost:8443'));
bad.listen(8080, () => console.log('bad  → https://localhost:8080'));
