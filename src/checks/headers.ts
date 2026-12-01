// headers — security response headers: CSP, framing, nosniff,
// Referrer-Policy, version-leak detection, cookie flags,
// Permissions-Policy, cross-origin isolation headers, security.txt,
// the GraphQL introspection probe (one POST, boolean only), and the
// cache-reflection probe (one GET with a unique marker).
import { randomBytes } from 'node:crypto';
import { CheckModule, CheckResult } from '../types.js';

const signal = () => AbortSignal.timeout(20_000);

/** A cookie's attributes, lower-cased, from one Set-Cookie string. */
function cookieAttrs(setCookie: string): Set<string> {
  return new Set(
    setCookie
      .split(';')
      .slice(1)
      .map((a) => a.trim().split('=')[0].toLowerCase())
      .filter(Boolean),
  );
}

// GraphQL introspection probe (733): one benign POST per path,
// boolean only. The query asks for a single scalar —
// `{ __schema { queryType { name } } }` — so a compliant server
// answers with a tiny object. The body is read with a 64 KiB cap
// (a server answering this minimal query with more than that is not
// a GraphQL introspection response); nothing from the response body
// is stored or logged — only whether `data.__schema` is present.
const INTROSPECTION_QUERY = '{ __schema { queryType { name } } }';
const INTROSPECTION_PATHS = ['/graphql', '/api/graphql'];
const INTROSPECTION_BODY_CAP = 65_536;

type ProbeOutcome = 'on' | 'off' | 'error';

async function readCappedText(res: Response): Promise<string | null> {
  const reader = res.body?.getReader();
  if (!reader) return null;
  let out = '';
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      out += new TextDecoder().decode(value);
      if (out.length > INTROSPECTION_BODY_CAP) {
        await reader.cancel().catch(() => undefined);
        return null;
      }
    }
    return out;
  } catch {
    return null;
  }
}

async function probeIntrospection(base: URL, path: string): Promise<ProbeOutcome> {
  const endpoint = new URL(path, base);
  try {
    const res = await fetch(endpoint.toString(), {
      method: 'POST',
      signal: AbortSignal.timeout(5000),
      headers: {
        'User-Agent': 'sec-check/1.0 (passive hygiene audit)',
        'Content-Type': 'application/json',
        Accept: 'application/json',
      },
      body: JSON.stringify({ query: INTROSPECTION_QUERY }),
    });
    if (res.status < 200 || res.status >= 300) return 'off';
    const text = await readCappedText(res);
    if (text === null) return 'error';
    let body: unknown;
    try {
      body = JSON.parse(text) as unknown;
    } catch {
      return 'off';
    }
    const data = (body as { data?: unknown } | null)?.data;
    if (data && typeof data === 'object' && '__schema' in data && (data as Record<string, unknown>).__schema != null) {
      return 'on';
    }
    return 'off';
  } catch {
    return 'error';
  }
}

// Cache reflection probe (735): one GET with a unique unkeyed marker
// (20 random hex chars, fresh per run — a reflected value can only
// come from this probe). Fail iff the marker is reflected in the
// response body AND the response is cacheable (Cache-Control: public,
// an Age header, or an X-Cache HIT). Reflected but private/no-store
// → pass; not reflected → pass. One request, within the plan's max-2
// budget. The body is stream-searched with a 1 MiB cap and the read
// stops as soon as the marker is found; a body larger than the cap
// without the marker in the first 1 MiB reports error (never fail),
// the safe direction — the check cannot judge what it could not read.
const CACHE_MARKER_PARAM = 'sv-cache';
const CACHE_BODY_CAP = 1_048_576;

type CacheProbe = { status: 'fail' | 'pass' | 'error'; detail: string };

/** The cacheability signal on the response, if any (plan §2: public / Age / X-Cache HIT). */
function cacheabilitySignal(res: Response): string | null {
  const cc = res.headers.get('cache-control');
  if (cc) {
    const tokens = cc.split(',').map((t) => t.trim().toLowerCase());
    if (tokens.includes('public')) return 'Cache-Control: public';
  }
  if (res.headers.get('age') !== null) return 'Age header present';
  for (const name of ['x-cache', 'x-cache-status', 'cf-cache-status']) {
    const v = res.headers.get(name);
    if (v && v.toLowerCase().includes('hit')) return `${name}: ${v}`;
  }
  return null;
}

/** Stream-search the body for `needle`. Stops as soon as it is found. */
async function bodyContains(res: Response, needle: string): Promise<'found' | 'not-found' | 'over-cap' | 'error'> {
  const reader = res.body?.getReader();
  if (!reader) return 'error';
  const decoder = new TextDecoder();
  let buf = '';
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.length;
      if (total > CACHE_BODY_CAP) {
        await reader.cancel().catch(() => undefined);
        return 'over-cap';
      }
      buf += decoder.decode(value, { stream: true });
      if (buf.includes(needle)) {
        await reader.cancel().catch(() => undefined);
        return 'found';
      }
      // Keep a tail so a needle split across chunks is still found.
      if (buf.length > needle.length) buf = buf.slice(-(needle.length - 1));
    }
    buf += decoder.decode();
    return buf.includes(needle) ? 'found' : 'not-found';
  } catch {
    return 'error';
  }
}

async function probeCacheReflection(base: URL): Promise<CacheProbe> {
  const marker = randomBytes(10).toString('hex');
  const url = new URL(base.toString());
  url.searchParams.set(CACHE_MARKER_PARAM, marker);
  let res: Response;
  try {
    res = await fetch(url.toString(), {
      method: 'GET',
      signal: AbortSignal.timeout(5000),
      headers: { 'User-Agent': 'sec-check/1.0 (passive hygiene audit)' },
    });
  } catch (err) {
    return { status: 'error', detail: `Could not probe cache reflection (${(err as Error).message}).` };
  }
  const signal = cacheabilitySignal(res);
  const found = await bodyContains(res, marker);
  if (found === 'error') {
    return { status: 'error', detail: 'Could not read the cache-reflection probe response.' };
  }
  if (found === 'over-cap') {
    return { status: 'error', detail: 'Cache-reflection probe response exceeded the 1 MiB read cap.' };
  }
  if (found === 'found' && signal) {
    return {
      status: 'fail',
      detail: `A unique probe marker sent in the request was reflected in the response body, and the response is cacheable (${signal}) — a shared cache can serve one user's reflected input to another.`,
    };
  }
  if (found === 'found') {
    return {
      status: 'pass',
      detail: 'The probe marker was reflected in the response, but the response is not cacheable (no public / Age / X-Cache HIT signal) — a shared cache will not store it.',
    };
  }
  return { status: 'pass', detail: 'The probe marker was not reflected in the response body.' };
}

export const headersCheck: CheckModule = {
  id: 'headers',
  async run(ctx) {
    let res: Response;
    try {
      res = await fetch(ctx.url.toString(), {
        method: 'HEAD',
        signal: signal(),
        headers: { 'User-Agent': 'sec-check/1.0 (passive hygiene audit)' },
      });
    } catch (err) {
      return [
        {
          id: 'headers-fetch',
          name: 'Security headers',
          status: 'error' as const,
          severity: 'medium' as const,
          detail: `Could not fetch headers (${(err as Error).message}).`,
        },
      ];
    }

    const get = (n: string) => res.headers.get(n);
    const results: CheckResult[] = [];

    // CSP
    const csp = get('content-security-policy');
    results.push({
      id: 'csp',
      name: 'Content-Security-Policy',
      status: csp ? 'pass' : 'fail',
      severity: 'high',
      detail: csp ? `CSP present (${csp.slice(0, 80)}${csp.length > 80 ? '…' : ''}).` : 'No Content-Security-Policy header.',
      fix: csp
        ? undefined
        : "Start with: Content-Security-Policy: default-src 'self'; and tighten per resource type.",
    });

    // Framing protection (X-Frame-Options or frame-ancestors)
    const xfo = get('x-frame-options');
    const frameAncestors = csp && /frame-ancestors/i.test(csp);
    if (xfo || frameAncestors) {
      results.push({
        id: 'framing',
        name: 'Clickjacking protection',
        status: 'pass',
        severity: 'medium',
        detail: xfo ? `X-Frame-Options: ${xfo}.` : 'CSP frame-ancestors directive present.',
      });
    } else {
      results.push({
        id: 'framing',
        name: 'Clickjacking protection',
        status: 'fail',
        severity: 'medium',
        detail: 'No X-Frame-Options header and no CSP frame-ancestors.',
        fix: "Send: X-Frame-Options: DENY (or SAMEORIGIN if frames are needed).",
      });
    }

    // nosniff
    const nosniff = get('x-content-type-options');
    results.push({
      id: 'nosniff',
      name: 'MIME sniffing protection',
      status: nosniff?.toLowerCase() === 'nosniff' ? 'pass' : 'fail',
      severity: 'medium',
      detail: nosniff ? `X-Content-Type-Options: ${nosniff}.` : 'No X-Content-Type-Options header.',
      fix: nosniff ? undefined : 'Send: X-Content-Type-Options: nosniff',
    });

    // Referrer-Policy
    const rp = get('referrer-policy');
    results.push({
      id: 'referrer-policy',
      name: 'Referrer-Policy',
      status: rp ? 'pass' : 'fail',
      severity: 'low',
      detail: rp ? `Referrer-Policy: ${rp}.` : 'No Referrer-Policy header.',
      fix: rp ? undefined : 'Send: Referrer-Policy: strict-origin-when-cross-origin',
    });

    // Version leak via Server / X-Powered-By
    const server = get('server');
    const powered = get('x-powered-by');
    const leak = [server, powered].filter((h): h is string => !!h && /\d/.test(h));
    if (leak.length > 0) {
      results.push({
        id: 'version-leak',
        name: 'Version disclosure',
        status: 'fail',
        severity: 'low',
        detail: `Headers disclose versions: ${leak.join(', ')}.`,
        fix: 'Hide version banners (e.g. Nginx: server_tokens off; strip X-Powered-By at the framework level).',
      });
    } else {
      results.push({
        id: 'version-leak',
        name: 'Version disclosure',
        status: 'pass',
        severity: 'low',
        detail: server || powered ? `Server header present but generic (${server ?? powered}).` : 'No revealing Server/X-Powered-By headers.',
      });
    }

    // Permissions-Policy
    const pp = get('permissions-policy');
    results.push({
      id: 'permissions-policy',
      name: 'Permissions-Policy',
      status: pp ? 'pass' : 'fail',
      severity: 'low',
      detail: pp ? `Permissions-Policy present (${pp.slice(0, 80)}${pp.length > 80 ? '…' : ''}).` : 'No Permissions-Policy header.',
      fix: pp ? undefined : "Send: Permissions-Policy: camera=(), microphone=(), geolocation=() (add any feature the site actually uses).",
    });

    // Isolation headers — fail only on a missing COOP; COEP/CORP are
    // reported as info in the detail, not scored. COOP is the one that
    // protects the top-level document against cross-origin leaks; COEP
    // and CORP matter per-resource and are a later, stricter bar.
    const coop = get('cross-origin-opener-policy');
    const coep = get('cross-origin-embedder-policy');
    const corp = get('cross-origin-resource-policy');
    const isolationInfo = [
      coep ? 'COEP present' : 'COEP absent',
      corp ? `CORP: ${corp}` : 'CORP absent',
    ].join('; ');
    if (coop) {
      results.push({
        id: 'isolation-headers',
        name: 'Cross-origin isolation',
        status: 'pass',
        severity: 'medium',
        detail: `COOP: ${coop}. ${isolationInfo}.`,
      });
    } else {
      results.push({
        id: 'isolation-headers',
        name: 'Cross-origin isolation',
        status: 'fail',
        severity: 'medium',
        detail: `No Cross-Origin-Opener-Policy header. ${isolationInfo}.`,
        fix: 'Send: Cross-Origin-Opener-Policy: same-origin (add Cross-Origin-Embedder-Policy: require-corp once all subresources carry CORP or CORS).',
      });
    }

    // security.txt — /.well-known/security.txt, pass on any 2xx.
    // A GET with the body cancelled immediately: the file is tiny by
    // spec, and we only need its status, not its contents.
    try {
      const secUrl = new URL('/.well-known/security.txt', ctx.url);
      const secRes = await fetch(secUrl.toString(), {
        method: 'GET',
        signal: signal(),
        headers: { 'User-Agent': 'sec-check/1.0 (passive hygiene audit)' },
      });
      await secRes.body?.cancel().catch(() => undefined);
      if (secRes.status >= 200 && secRes.status < 300) {
        results.push({
          id: 'security-txt',
          name: 'security.txt',
          status: 'pass',
          severity: 'low',
          detail: `security.txt served at /.well-known/security.txt (${secRes.status}).`,
        });
      } else {
        results.push({
          id: 'security-txt',
          name: 'security.txt',
          status: 'fail',
          severity: 'low',
          detail: `No security.txt (/.well-known/security.txt returned ${secRes.status}).`,
          fix: 'Publish /.well-known/security.txt with at least a Contact line (RFC 9116): Contact: mailto:security@example.com',
        });
      }
    } catch (err) {
      results.push({
        id: 'security-txt',
        name: 'security.txt',
        status: 'error',
        severity: 'low',
        detail: `Could not fetch security.txt (${(err as Error).message}).`,
      });
    }

    // GraphQL introspection (733) — one benign POST probe to
    // /graphql then /api/graphql (max 2 paths, 5 s each). Fail iff a
    // path answers introspection. Pass if no endpoint or
    // introspection is off; error on timeout/unreachable (never
    // fail). The result is boolean only — no schema is stored.
    let introspectionOn: string | null = null;
    let introspectionErrored = false;
    for (const path of INTROSPECTION_PATHS) {
      const outcome = await probeIntrospection(ctx.url, path);
      if (outcome === 'on') {
        introspectionOn = path;
        break;
      }
      if (outcome === 'error') introspectionErrored = true;
    }
    if (introspectionOn) {
      results.push({
        id: 'graphql-introspection',
        name: 'GraphQL introspection',
        status: 'fail',
        severity: 'high',
        detail: `GraphQL introspection is enabled at ${introspectionOn} — the schema is exposed to anyone who asks.`,
        fix: 'Disable introspection in production (e.g. Apollo Server: introspection: false; Yoga: disable introspection via the plugin) and serve the schema only to authenticated tooling.',
      });
    } else if (introspectionErrored) {
      results.push({
        id: 'graphql-introspection',
        name: 'GraphQL introspection',
        status: 'error',
        severity: 'high',
        detail: 'Could not probe the GraphQL endpoint (timeout or unreachable).',
      });
    } else {
      results.push({
        id: 'graphql-introspection',
        name: 'GraphQL introspection',
        status: 'pass',
        severity: 'high',
        detail: 'GraphQL introspection is not exposed (no endpoint answered the probe).',
      });
    }

    // Cache reflection (735) — one GET with a unique unkeyed marker.
    // Fail iff the marker is reflected in the body AND the response is
    // cacheable. Reflected but private/no-store → pass; not reflected →
    // pass; fetch error / oversized body → error (never fail).
    const cache = await probeCacheReflection(ctx.url);
    if (cache.status === 'fail') {
      results.push({
        id: 'cache-reflection',
        name: 'Cache reflection',
        status: 'fail',
        severity: 'medium',
        detail: cache.detail,
        fix: 'Do not reflect unkeyed request input in a cacheable response: send Cache-Control: private, no-store for responses that echo request input, and make the cache key cover any input the response reflects (or strip the reflected parameter).',
      });
    } else {
      results.push({
        id: 'cache-reflection',
        name: 'Cache reflection',
        status: cache.status,
        severity: 'medium',
        detail: cache.detail,
      });
    }

    // Cookie flags — Secure, HttpOnly, SameSite on every Set-Cookie.
    // A GET, not the HEAD above: some servers only set cookies on GET.
    // The body is cancelled immediately after the headers arrive — we
    // never download page content. No cookies at all is a pass: a site
    // with no cookies has no cookie risk to secure.
    try {
      const cookieRes = await fetch(ctx.url.toString(), {
        method: 'GET',
        signal: signal(),
        headers: { 'User-Agent': 'sec-check/1.0 (passive hygiene audit)' },
      });
      const cookies = cookieRes.headers.getSetCookie();
      await cookieRes.body?.cancel().catch(() => undefined);
      if (cookies.length === 0) {
        results.push({
          id: 'cookie-flags',
          name: 'Cookie flags',
          status: 'pass',
          severity: 'medium',
          detail: 'No cookies set — nothing to secure.',
        });
      } else {
        const bad = cookies.filter((c) => {
          const attrs = cookieAttrs(c);
          return !attrs.has('secure') || !attrs.has('httponly') || !attrs.has('samesite');
        });
        if (bad.length === 0) {
          results.push({
            id: 'cookie-flags',
            name: 'Cookie flags',
            status: 'pass',
            severity: 'medium',
            detail: `All ${cookies.length} cookie(s) carry Secure, HttpOnly and SameSite.`,
          });
        } else {
          const name = bad[0].split(';')[0].trim();
          results.push({
            id: 'cookie-flags',
            name: 'Cookie flags',
            status: 'fail',
            severity: 'medium',
            detail: `${bad.length} of ${cookies.length} cookie(s) missing Secure, HttpOnly or SameSite (e.g. ${name}).`,
            fix: 'Set cookies with all three flags: Set-Cookie: name=value; Secure; HttpOnly; SameSite=Lax (Strict for session cookies that never need cross-site sends).',
          });
        }
      }
    } catch (err) {
      results.push({
        id: 'cookie-flags',
        name: 'Cookie flags',
        status: 'error',
        severity: 'medium',
        detail: `Could not read cookies (${(err as Error).message}).`,
      });
    }

    return results;
  },
};
