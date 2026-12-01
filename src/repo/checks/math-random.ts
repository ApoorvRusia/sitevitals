// math-random — the weak-RNG call used where a security value is
// created (token / password / secret / session id / one-time code /
// key). Report-only, like every repo check: a finding names the
// pattern + file + line and suggests a fix; nothing is changed.
//
// Method: line-based, JS/TS only, following the injection check.
// A line flags when it contains the weak-RNG call AND a security
// context on the same line — one of:
//   - assignment: a security-named variable or property is assigned
//     the call's result (declaration, plain assignment, dotted
//     property, bracket property, or object-literal property);
//   - call argument: a security-named function is called with the
//     call among its arguments.
// A bare call with no security context on the line (dice roll,
// shuffle, sampling, jitter) does not flag. Precedent:
// eslint-plugin-security detect-pseudoRandomBytes, narrowed to
// security contexts so ordinary uses stay silent.
//
// NOTE on self-matching: this file is itself scanned by the dogfood
// run, so the prose never spells out the call itself, and the
// trigger pattern is written as a regex literal whose source text
// cannot match the trigger. Multi-line context (a call on one line
// feeding a security variable declared on another) is out of scope;
// so is a security value compared against the call, which is a
// comparison, not generation. A line with two statements (a security
// assignment, then an unrelated call) can false-positive — the same
// line granularity the injection check already uses.
import { RepoCheckModule, RepoFinding, RepoCheckContext, ScannedFile } from '../types.js';

const PATTERN = {
  id: 'math-random-security',
  name: 'Weak randomness in a security context',
  description:
    'the weak-RNG call feeds a security value, so the value is predictable — an attacker can guess tokens, passwords, session ids or one-time codes generated this way.',
  fix: 'Use a cryptographic RNG instead: crypto.randomBytes (Node) or crypto.getRandomValues (browser) for tokens, passwords, session ids and one-time codes; keep the weak-RNG call only for non-security uses such as shuffling, sampling or visual jitter.',
};

// Trigger: the weak-RNG call. Written with escaped dots, so this
// literal's own source text cannot match the trigger.
const TRIGGER_RE = /\bMath\s*\.\s*random\s*\(/;

// A security identifier: contains a security word, or is a key name
// (apiKey, secretKey, api_key, or a bare key). The key test is
// suffix-only on purpose — "monkey" ends in "key" but is not one.
const SECURITY_WORDS = /token|secret|passw|session|otp|auth|nonce|salt|credential|csrf|signing|encryption/i;
const KEY_SUFFIX = /(?:Key|KEY)$|(?:^|[_-])key$/;

function isSecurityIdentifier(id: string): boolean {
  return SECURITY_WORDS.test(id) || KEY_SUFFIX.test(id);
}

// Assignment target before `=` (not `==` / `===`): an identifier or a
// dotted path; the last segment is the tested name.
const ASSIGN_RE = /([\w$.]+)\s*=(?!=)/g;
// Bracket assignment: obj['name'] = ...
const BRACKET_ASSIGN_RE = /\[\s*['"]([\w$]+)['"]\s*\]\s*=(?!=)/g;
// Object-literal property at line start or after `{` / `,`.
const PROPERTY_RE = /(?:^|[{,])\s*([\w$]+)\s*:/g;
// A call callee: name followed by `(`.
const CALLEE_RE = /([\w$]+)\s*\(/g;

const JS_TS_EXTENSIONS = /\.(?:js|jsx|ts|tsx|mjs|cjs)$/;

interface ContextHit {
  kind: 'assigned to' | 'property' | 'argument to';
  name: string;
}

/** The security context on one line, if the weak-RNG call feeds a security value there. */
function findContext(line: string): ContextHit | null {
  const triggerAt = line.search(TRIGGER_RE);
  if (triggerAt === -1) return null;

  for (const m of line.matchAll(ASSIGN_RE)) {
    const segments = m[1].split('.');
    const name = segments[segments.length - 1];
    if (isSecurityIdentifier(name)) return { kind: 'assigned to', name };
  }
  for (const m of line.matchAll(BRACKET_ASSIGN_RE)) {
    if (isSecurityIdentifier(m[1])) return { kind: 'assigned to', name: m[1] };
  }
  for (const m of line.matchAll(PROPERTY_RE)) {
    if (isSecurityIdentifier(m[1])) return { kind: 'property', name: m[1] };
  }
  // Call argument: a security-named callee whose `(` opens before the
  // trigger. The last callee before the trigger is the innermost one.
  const before = line.slice(0, triggerAt);
  let callee: string | null = null;
  for (const m of before.matchAll(CALLEE_RE)) callee = m[1];
  if (callee !== null && isSecurityIdentifier(callee)) {
    return { kind: 'argument to', name: callee };
  }
  return null;
}

export const mathRandomCheck: RepoCheckModule = {
  id: 'math-random',
  name: 'Weak randomness in security contexts',
  cleanDetail: (filesScanned: number) =>
    `No weak randomness in security contexts found in ${filesScanned} file(s).`,
  run(files: ScannedFile[], ctx: RepoCheckContext): RepoFinding[] {
    const findings: RepoFinding[] = [];
    for (const file of files) {
      if (!JS_TS_EXTENSIONS.test(file.relPath)) continue;
      const lines = file.content.split('\n');
      for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        const trimmed = line.trim();
        if (trimmed.startsWith('//') || trimmed.startsWith('*')) continue;
        const hit = findContext(line);
        if (!hit) continue;
        if (ctx.allowlist.isAllowed(file.relPath, PATTERN.id)) continue;
        findings.push({
          id: PATTERN.id,
          name: PATTERN.name,
          status: 'fail',
          severity: 'high',
          detail: `${PATTERN.name} (${PATTERN.id}): the weak-RNG call is ${hit.kind} '${hit.name}' — ${PATTERN.description}`,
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
