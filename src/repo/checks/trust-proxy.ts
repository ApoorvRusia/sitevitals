// trust-proxy — blanket trust-proxy configuration: an app that trusts
// every proxy in front of it, so a client can forge the forwarded
// headers the app uses for identity, rate limits and logging
// (the forwarded-for and forwarded-proto headers). Report-only, like
// every repo check: a finding names the pattern + file + line and
// suggests a fix; nothing is changed.
//
// Method: line-based, JS/TS only, following the injection check. One
// finding per flagged line, first hit wins: a line that enables
// blanket proxy trust — the Express setter with the blanket value,
// the Express enable call for the same setting, or an options object
// carrying the blanket value for the proxy-trust key. A hop count, an
// explicit list of subnets, a named value (loopback / linklocal /
// uniquelocal) or disabling the setting does not flag.
// Precedent: Semgrep's Express trust-proxy rules and the OWASP
// guidance on forwarded headers, narrowed the same way math-random
// narrows its precedent — only the blanket value flags, so an app
// behind a load balancer with a scoped setting stays silent.
//
// Status is 'review', not 'fail' (approved ruling 4): blanket trust
// is often intentional behind a load balancer, so a human judges each
// flag. Weight 0, exit code unchanged — the review contract from 743.
//
// NOTE on self-matching: this file is itself scanned by the dogfood
// run, so the prose never spells out a trigger call on one line, and
// the trigger patterns are written so their own source text cannot
// match them (escaped dots, plain character classes — the lesson from
// 737, where a quantified group in the module's own regexes tripped
// the ReDoS check).
//
// Known limits (see REVIEW-741-trust-proxy.md): a setting built on
// an earlier line and passed by name is out of scope (line-based, no
// cross-line taint); a blanket value held in a variable of unknown
// value does not flag; a bare boolean variable as the setting value
// is out of scope; multi-line calls are out of scope.
import { RepoCheckModule, RepoFinding, RepoCheckContext, ScannedFile } from '../types.js';

const PATTERN = {
  id: 'trust-proxy-blanket',
  name: 'Trust proxy blanket-true',
  description:
    'the app trusts every proxy in front of it, so a client can forge the forwarded headers used for identity, rate limits and logging.',
  fix: 'Trust only specific proxies: pass a hop count (e.g. 1) or an explicit list of subnets instead of blanket trust; behind a load balancer, list the balancer addresses.',
};

// One blanket-trust shape: the shape name and the plain regex that
// spots it. Each shape is its own regex (no shared-prefix
// alternation), so the ReDoS check cannot flag the table.
interface TrustProxyShape {
  name: string;
  pattern: RegExp;
}

const SHAPES: TrustProxyShape[] = [
  {
    name: 'Express setter with the blanket value',
    pattern: /\.set\s*\(\s*['"]trust proxy['"]\s*,\s*true\s*\)/,
  },
  {
    name: 'Express enable call for the setting',
    pattern: /\.enable\s*\(\s*['"]trust proxy['"]\s*\)/,
  },
  {
    name: 'options-object key with the blanket value',
    pattern: /\btrustProxy\s*:\s*true\b/,
  },
];

const JS_TS_EXTENSIONS = /\.(?:js|jsx|ts|tsx|mjs|cjs)$/;

interface TrustProxyHit {
  kind: string;
}

/** The blanket trust-proxy configuration on one line, if it has one. First hit wins. */
function findTrustProxy(line: string): TrustProxyHit | null {
  for (const shape of SHAPES) {
    if (shape.pattern.test(line)) {
      return { kind: shape.name };
    }
  }
  return null;
}

export const trustProxyCheck: RepoCheckModule = {
  id: 'trust-proxy-blanket',
  name: 'Trust proxy blanket-true',
  cleanDetail: (filesScanned: number) =>
    `No blanket trust-proxy configuration found in ${filesScanned} file(s).`,
  run(files: ScannedFile[], ctx: RepoCheckContext): RepoFinding[] {
    const findings: RepoFinding[] = [];
    for (const file of files) {
      if (!JS_TS_EXTENSIONS.test(file.relPath)) continue;
      const lines = file.content.split('\n');
      for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        const trimmed = line.trim();
        if (trimmed.startsWith('//') || trimmed.startsWith('*')) continue;
        const hit = findTrustProxy(line);
        if (!hit) continue;
        if (ctx.allowlist.isAllowed(file.relPath, PATTERN.id)) continue;
        findings.push({
          id: PATTERN.id,
          name: PATTERN.name,
          status: 'review',
          severity: 'medium',
          detail: `${PATTERN.name} (${PATTERN.id}): ${hit.kind} — ${PATTERN.description}`,
          fix: PATTERN.fix,
          file: file.relPath,
          line: i + 1,
          ruleId: PATTERN.id,
        });
      }
    }
    return findings;
  },
};
