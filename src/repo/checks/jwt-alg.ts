// jwt-alg — JWT algorithm confusion: a token accepted under the
// wrong algorithm, so an attacker can forge a token the server will
// accept. Report-only, like every repo check: a finding names the
// pattern + file + line and suggests a fix; nothing is changed.
//
// Method: line-based, JS/TS only, following the injection check.
// Four confusion shapes, one finding per flagged line, first hit wins:
//   - the algorithm option set to none, on a line that calls the JWT
//     namespace (signing or verifying with no algorithm at all);
//   - a verify or sign call whose key argument names a public key
//     without pinning only asymmetric algorithms (an HS algorithm
//     checked against an RSA public key used as the secret, or no
//     algorithm pinned at all);
//   - a verify call with no algorithms allowlist visible (no options,
//     an options object without the allowlist key, or a callback in
//     the options position);
//   - a decode call in a file that never verifies a token (the
//     decoded payload is trusted without ever being checked).
// A verify call whose options pin an algorithms allowlist does not
// flag; a decode in a file that also verifies does not flag; an HS
// algorithm with a proper shared secret does not flag; a public key
// used with an asymmetric-only allowlist does not flag. Precedent:
// Semgrep's JWT rules, narrowed the same way math-random narrows its
// precedent — an allowlist or a real verify in the file exempts, so
// ordinary JWT use stays silent.
//
// NOTE on self-matching: this file is itself scanned by the dogfood
// run, so the prose never spells out a JWT call, and the trigger
// patterns are written so their own source text cannot match them
// (escaped dots, plain character classes — the lesson from 737,
// where a quantified group in the module's own regexes tripped the
// ReDoS check). The call arguments are read by a small hand scanner,
// not a regex literal, for the same reason.
//
// Known limits (see REVIEW-740-jwt-alg.md): options passed by
// variable can false-positive (only a name that says options is
// exempt); an allowlist mixing an HS algorithm with an asymmetric
// one still flags when the key is a public key; a decode of a token
// that is verified in a different file is out of scope (the exemption
// is file-level, like the 737 one); multi-line calls are out of
// scope; destructured or aliased verify/sign/decode calls are out
// of scope.
import { RepoCheckModule, RepoFinding, RepoCheckContext, ScannedFile } from '../types.js';

const PATTERN = {
  id: 'jwt-alg-confusion',
  name: 'JWT algorithm confusion',
  description:
    'a token is verified or signed under a confused algorithm, so an attacker can forge a token the server will accept.',
  fix: 'Always verify with an explicit algorithms allowlist of asymmetric algorithms and the matching public key; never accept alg none, never check an HS token against a public key used as the secret, and never trust a decoded token you have not verified.',
};

// A verify call: the JWT namespace, optional whitespace, a dot,
// optional whitespace, the call name, optional whitespace, the
// opening paren. Written with escaped dots so the literal's own
// source text cannot match the trigger. Both namespace spellings
// are covered (the short import name and the full package name).
const VERIFY_CALL_RE = /\bjwt\s*\.\s*verify\s*\(/;
const VERIFY_CALL_LONG_RE = /\bjsonwebtoken\s*\.\s*verify\s*\(/;
const SIGN_CALL_RE = /\bjwt\s*\.\s*sign\s*\(/;
const SIGN_CALL_LONG_RE = /\bjsonwebtoken\s*\.\s*sign\s*\(/;
const DECODE_CALL_RE = /\bjwt\s*\.\s*decode\s*\(/;
const DECODE_CALL_LONG_RE = /\bjsonwebtoken\s*\.\s*decode\s*\(/;

// The algorithm option set to none, singular or list form.
const ALG_NONE_RE = /\balgorithm\s*:\s*['"]none['"]/;
const ALGS_NONE_RE = /\balgorithms\s*:\s*\[\s*['"]none['"]/;

// A public key named as the key argument: the words public and key
// joined by nothing, whitespace, an underscore or a hyphen, or the
// short pub form. Only ever tested against an argument text, never
// against a whole line.
const PUBLIC_KEY_RE = /public[\s_-]*key/i;
const PUB_KEY_RE = /pub[\s_-]*key/i;

// Algorithm names in an options text: an HS name, an asymmetric
// RS/ES/PS name, the EdDSA name, and the allowlist key itself.
// The branches share no prefix, so the ReDoS check cannot flag
// the alternation; the three-digit count is an exact bound.
const HS_ALG_RE = /\bHS\d{3}\b/;
const ASYMMETRIC_ALG_RE = /\b(?:RS|ES|PS)\d{3}\b/;
const EDDSA_RE = /\bEdDSA\b/;
const ALGORITHMS_KEY_RE = /\balgorithms\s*:/;

const JS_TS_EXTENSIONS = /\.(?:js|jsx|ts|tsx|mjs|cjs)$/;

/** The argument list of the call whose `(` sits at `openIdx` on this line, split on top-level commas — or null when the call does not close on the line. */
function callArgs(line: string, openIdx: number): string[] | null {
  let depth = 0;
  let quote: string | null = null;
  let end = -1;
  for (let i = openIdx; i < line.length; i++) {
    const c = line[i];
    if (quote !== null) {
      if (c === '\\') {
        i++;
        continue;
      }
      if (c === quote) quote = null;
      continue;
    }
    if (c === "'" || c === '"' || c === '`') {
      quote = c;
      continue;
    }
    if (c === '(' || c === '[' || c === '{') depth++;
    else if (c === ')' || c === ']' || c === '}') {
      depth--;
      if (depth === 0) {
        end = i;
        break;
      }
    }
  }
  if (end === -1) return null;
  const inner = line.slice(openIdx + 1, end);
  const args: string[] = [];
  let d = 0;
  let q: string | null = null;
  let start = 0;
  for (let i = 0; i < inner.length; i++) {
    const c = inner[i];
    if (q !== null) {
      if (c === '\\') {
        i++;
        continue;
      }
      if (c === q) q = null;
      continue;
    }
    if (c === "'" || c === '"' || c === '`') {
      q = c;
      continue;
    }
    if (c === '(' || c === '[' || c === '{') d++;
    else if (c === ')' || c === ']' || c === '}') d--;
    else if (c === ',' && d === 0) {
      args.push(inner.slice(start, i));
      start = i + 1;
    }
  }
  args.push(inner.slice(start));
  return args;
}

/** The verify call on this line, if it has one (either namespace spelling). */
function findVerify(line: string): RegExpExecArray | null {
  return VERIFY_CALL_RE.exec(line) ?? VERIFY_CALL_LONG_RE.exec(line);
}

/** The sign call on this line, if it has one (either namespace spelling). */
function findSign(line: string): RegExpExecArray | null {
  return SIGN_CALL_RE.exec(line) ?? SIGN_CALL_LONG_RE.exec(line);
}

/** The decode call on this line, if it has one (either namespace spelling). */
function findDecode(line: string): RegExpExecArray | null {
  return DECODE_CALL_RE.exec(line) ?? DECODE_CALL_LONG_RE.exec(line);
}

/** The options text pins only asymmetric algorithms (an RS/ES/PS name or EdDSA, and no HS name). No algorithm mention at all is not a pin. */
function pinsOnlyAsymmetric(opts: string): boolean {
  if (HS_ALG_RE.test(opts)) return false;
  return ASYMMETRIC_ALG_RE.test(opts) || EDDSA_RE.test(opts);
}

/** An algorithms allowlist is visible in the verify call's arguments: a third argument that is an object literal carrying the allowlist key, or an options variable (a name that says options may hold one). */
function hasAllowlist(args: string[]): boolean {
  if (args.length < 3) return false;
  const opts = args[2].trim();
  if (opts.startsWith('{')) return ALGORITHMS_KEY_RE.test(opts);
  if (/opt/i.test(opts)) return true;
  return false;
}

/** The public-key confusion on a verify/sign call, if it has one: the key argument (second argument) names a public key and the call does not pin only asymmetric algorithms. */
function checkKeyCall(line: string, call: RegExpExecArray): JwtHit | null {
  const args = callArgs(line, call.index + call[0].length - 1);
  if (args === null || args.length < 2) return null;
  const keyArg = args[1].trim();
  if (!PUBLIC_KEY_RE.test(keyArg) && !PUB_KEY_RE.test(keyArg)) return null;
  const opts = args.length >= 3 ? args[2] : '';
  if (pinsOnlyAsymmetric(opts)) return null;
  return { kind: `key argument '${keyArg}' names a public key with no asymmetric-only algorithm pin` };
}

interface JwtHit {
  kind: string;
}

/** The JWT algorithm confusion on one line, if it has one. First hit wins. `hasVerify` is whether any line in the file verifies a token (the decode exemption is file-level). */
function findJwt(line: string, hasVerify: boolean): JwtHit | null {
  if ((ALG_NONE_RE.test(line) || ALGS_NONE_RE.test(line)) && (findVerify(line) || findSign(line) || findDecode(line))) {
    return { kind: `algorithm option set to 'none'` };
  }
  const verify = findVerify(line);
  if (verify) {
    const keyHit = checkKeyCall(line, verify);
    if (keyHit) return keyHit;
    const args = callArgs(line, verify.index + verify[0].length - 1);
    if (args !== null && !hasAllowlist(args)) return { kind: 'verify call with no algorithms allowlist' };
    return null;
  }
  const sign = findSign(line);
  if (sign) {
    const keyHit = checkKeyCall(line, sign);
    if (keyHit) return keyHit;
    return null;
  }
  if (!hasVerify) {
    const decode = findDecode(line);
    if (decode) return { kind: 'decode call in a file with no verify call' };
  }
  return null;
}

export const jwtAlgCheck: RepoCheckModule = {
  id: 'jwt-alg-confusion',
  name: 'JWT algorithm confusion',
  cleanDetail: (filesScanned: number) =>
    `No JWT algorithm confusion found in ${filesScanned} file(s).`,
  run(files: ScannedFile[], ctx: RepoCheckContext): RepoFinding[] {
    const findings: RepoFinding[] = [];
    for (const file of files) {
      if (!JS_TS_EXTENSIONS.test(file.relPath)) continue;
      const lines = file.content.split('\n');
      const hasVerify = lines.some((line) => findVerify(line) !== null);
      for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        const trimmed = line.trim();
        if (trimmed.startsWith('//') || trimmed.startsWith('*')) continue;
        const hit = findJwt(line, hasVerify);
        if (!hit) continue;
        if (ctx.allowlist.isAllowed(file.relPath, PATTERN.id)) continue;
        findings.push({
          id: PATTERN.id,
          name: PATTERN.name,
          status: 'fail',
          severity: 'high',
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
