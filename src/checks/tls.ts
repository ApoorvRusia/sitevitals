// tls — certificate validity/chain and TLS version floor, plus the
// HTTP/2 Rapid Reset exposure indicator (734, review-only).
// Passive: opens a TLS handshake only, sends no application data. The
// handshake offers ALPN h2 so the 734 indicator can read the
// negotiated protocol from this same handshake — no extra connection.
import tls from 'node:tls';
import { CheckModule, CheckResult } from '../types.js';

function getTlsInfo(hostname: string, port: number): Promise<{ protocol: string; cert: tls.PeerCertificate; alpnProtocol: string | false | null }> {
  return new Promise((resolve, reject) => {
    const timeout = setTimeout(() => {
      socket.destroy();
      reject(new Error('TLS handshake timed out'));
    }, 20_000);

    const socket = tls.connect(
      {
        host: hostname,
        port,
        servername: hostname,
        rejectUnauthorized: false, // we report validity ourselves, never masquerade
        minVersion: 'TLSv1' as const,
        ALPNProtocols: ['h2', 'http/1.1'],
      },
      () => {
        clearTimeout(timeout);
        const cert = socket.getPeerCertificate(true);
        const protocol = socket.getProtocol() ?? 'unknown';
        const alpnProtocol = socket.alpnProtocol;
        socket.end();
        resolve({ protocol, cert, alpnProtocol });
      },
    );
    socket.on('error', (err) => {
      clearTimeout(timeout);
      reject(err);
    });
  });
}

export const tlsCheck: CheckModule = {
  id: 'tls',
  async run(ctx) {
    const results: CheckResult[] = [];
    let info: { protocol: string; cert: tls.PeerCertificate; alpnProtocol: string | false | null };
    try {
      info = await getTlsInfo(ctx.hostname, ctx.port);
    } catch (err) {
      return [
        {
          id: 'tls-handshake',
          name: 'TLS',
          status: 'error',
          severity: 'high',
          detail: `TLS handshake failed (${(err as Error).message}).`,
        },
        {
          id: 'http2-rapid-reset',
          name: 'HTTP/2 Rapid Reset exposure',
          status: 'error',
          severity: 'medium',
          detail: `Could not probe HTTP/2 support — the TLS handshake failed (${(err as Error).message}).`,
        },
      ];
    }

    // Certificate validity
    const cert = info.cert;
    if (!cert || Object.keys(cert).length === 0) {
      results.push({
        id: 'tls-cert',
        name: 'Certificate validity',
        status: 'fail',
        severity: 'high',
        detail: 'Server returned no certificate.',
        fix: 'Install a valid certificate from a trusted CA (e.g. Let\'s Encrypt).',
      });
      results.push({
        id: 'cert-expiry-window',
        name: 'Certificate expiry window',
        status: 'error',
        severity: 'high',
        detail: 'No certificate returned — expiry window cannot be evaluated.',
      });
    } else {
      const validTo = new Date(cert.valid_to).getTime();
      const now = Date.now();
      const daysLeft = Math.round((validTo - now) / 86_400_000);
      const issuedTo = cert.subject?.CN ?? 'unknown';
      if (validTo <= now) {
        results.push({
          id: 'tls-cert',
          name: 'Certificate validity',
          status: 'fail',
          severity: 'high',
          detail: `Certificate for ${issuedTo} EXPIRED (${cert.valid_to}).`,
          fix: 'Renew the certificate immediately and automate renewal (certbot renew).',
        });
      } else {
        results.push({
          id: 'tls-cert',
          name: 'Certificate validity',
          status: 'pass',
          severity: 'high',
          detail: `Valid certificate for ${issuedTo}; expires in ${daysLeft} days (${cert.valid_to}).`,
        });
      }

      // Expiry window — a valid cert that dies within 30 days is an
      // imminent outage, not a clean bill of health. Separate from
      // tls-cert so a short-lived-but-valid cert still fails here.
      // An expired cert also fails here (daysLeft <= 0 < 30).
      results.push({
        id: 'cert-expiry-window',
        name: 'Certificate expiry window',
        status: daysLeft < 30 ? 'fail' : 'pass',
        severity: 'high',
        detail:
          daysLeft < 30
            ? `Certificate for ${issuedTo} expires in ${daysLeft} day${daysLeft === 1 ? '' : 's'} (${cert.valid_to}) — inside the 30-day renewal window.`
            : `Certificate for ${issuedTo} expires in ${daysLeft} days (${cert.valid_to}) — outside the 30-day renewal window.`,
        ...(daysLeft < 30
          ? { fix: 'Renew the certificate now and automate renewal so it never gets inside 30 days (certbot renew --deploy-hook, or your CA auto-renewal).' }
          : {}),
      });
    }

    // TLS version floor
    const protocol = info.protocol; // e.g. 'TLSv1.3'
    const ok = protocol === 'TLSv1.3' || protocol === 'TLSv1.2';
    results.push({
      id: 'tls-version',
      name: 'TLS version floor',
      status: ok ? 'pass' : 'fail',
      severity: 'high',
      detail: `Negotiated ${protocol}.`,
      fix: ok ? undefined : 'Disable TLS 1.0/1.1 on the server; require TLS 1.2+.',
    });

    // HTTP/2 Rapid Reset exposure (734) — review-only indicator, weight 0.
    // ALPN h2 negotiated means the server speaks HTTP/2, the exposure
    // surface for Rapid Reset (CVE-2023-44487). This is NOT proof of
    // vulnerability: true detection needs HEADERS + immediate RST_STREAM
    // bursts, which is DoS-adjacent and is never sent. A human judges
    // the flag: keep the HTTP/2 stack patched, rate-limit resets, or
    // disable h2 if it is not needed. h2 absent → pass. The plan's
    // "Server banner in a known-vulnerable version range" gate is not
    // implemented: no reliable banner→version table exists for arbitrary
    // servers (banners are often generic or absent — the version-leak
    // check shows this), and gating on a parseable version would
    // silently pass h2 servers whose banner lacks a version — the
    // opposite of an exposure indicator. The banner, when present, is
    // already reported by the version-leak check.
    const alpn = info.alpnProtocol;
    if (alpn === 'h2') {
      results.push({
        id: 'http2-rapid-reset',
        name: 'HTTP/2 Rapid Reset exposure',
        status: 'review',
        severity: 'medium',
        detail: 'Server negotiates HTTP/2 (ALPN h2) — the exposure surface for the Rapid Reset attack (CVE-2023-44487). This is an exposure indicator only, not proof of vulnerability.',
        fix: 'Keep the HTTP/2 stack patched against CVE-2023-44487 (Rapid Reset) and make sure the server rate-limits stream resets; disable HTTP/2 if the site does not need it.',
      });
    } else {
      results.push({
        id: 'http2-rapid-reset',
        name: 'HTTP/2 Rapid Reset exposure',
        status: 'pass',
        severity: 'medium',
        detail: `HTTP/2 not negotiated (ALPN: ${!alpn ? 'none' : alpn}) — no Rapid Reset exposure surface.`,
      });
    }

    return results;
  },
};
