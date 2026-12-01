// timing-unsafe — a secret value compared with an equality operator
// (token / password / secret / hash) when the file has no
// constant-time comparison call. Report-only, like every repo check:
// a finding names the pattern + file + line and suggests a fix;
// nothing is changed.
//
// Method: line-based, JS/TS only, following the math-random check.
// A file is exempt when it calls a constant-time comparison —
// timingSafeEqual(...) in Node, compare_digest(...) in Python.
// This file names both calls, so it is exempt by construction:
// the self-matching guard, same idea as the math-random module
// keeping its trigger out of its own prose. The prose below also
// avoids spelling out an equality operator next to a secret word,
// and the operand patterns are one character class ([\w$.]+), not a
// quantified group, so the ReDoS check cannot flag them either —
// the module would stay clean even without the exemption.
// Otherwise a line flags when it holds an equality comparison whose
// either side is a secret-named identifier (token, secret, password,
// hash, as a dotted path or a bracket key) and neither side is a
// literal (undefined, null, true/false, a number, or a quoted
// string). One finding per flagged line, first hit wins. Precedent:
// eslint-plugin-security detect-possible-timing-attacks, narrowed
// the same way math-random narrows its precedent — secret-named
// variables only, literals excluded, so ordinary comparisons stay
// silent.
//
// Known limits (see REVIEW-737-timing-unsafe.md): operands that are
// call expressions are not analysed; a secret value reached only
// through a multi-line expression is out of scope; a name containing a security word as a substring (e.g. tokenize,
// hashCode) can false-positive; string-literal contents are not
// stripped, so a comparison written inside a string on a line that
// also names a secret can false-positive. The exemption is
// file-level: one constant-time call anywhere in the file exempts
// every comparison in it (see the plan, section 3 item 5).
import { RepoCheckModule, RepoFinding, RepoCheckContext, ScannedFile } from '../types.js';

const PATTERN = {
  id: 'timing-unsafe-compare',
  name: 'Timing-unsafe secret comparison',
  description:
    'a secret value is compared with an equality operator, so the comparison time leaks how much of the value matched — an attacker can learn it one character at a time from response times.',
  fix: 'Replace the equality comparison with a constant-time comparison (the Node constant-time name or the Python one, after checking the lengths are equal first); never compare secret values with an equality operator.',
};

// A constant-time comparison call anywhere in the file exempts the
// whole file: a name followed by optional whitespace and an opening
// paren. The header above names both calls, so this file is exempt
// by construction — the self-matching guard, same idea as the
// math-random module keeping its trigger out of its own prose.
const SAFE_CALL_RE = /\b(?:timingSafeEqual|compare_digest)\s*\(/;

// A secret-named identifier: token, secret, password (passw covers
// password/passwd), or hash. Deliberately narrower than the
// math-random list — the plan names these four for this check.
const SECRET_WORDS = /token|secret|passw|hash/i;

// The comparison operators, longest first so the three-character
// forms win over their two-character prefixes.
const COMPARE_RE = /===|!==|==|!=/g;

// A literal operand: undefined, null, a boolean, a number, or a
// quoted string. Comparisons against literals are not timing
// attacks (there is no secret on the other side to learn), so they
// never flag — this is what keeps `token === undefined` and
// `typeof x === 'string'` silent.
const LITERAL_RE = /^(?:undefined|null|true|false|-?\d+(?:\.\d+)?|'(?:[^'\\]|\\.)*'|"(?:[^"\\]|\\.)*"|`(?:[^`\\]|\\.)*`)$/;

// An operand: a run of word characters and dots (a bare name or a
// dotted path, e.g. user.password). The last segment is the tested
// name, so password.length resolves to `length` and never flags.
// Written as one character class, not a quantified group, so these
// literals cannot trip the ReDoS check the way (?:\.[\w$]+)* would.
// A bracket key: obj['name'].
const BRACKET_KEY_RE = /\[\s*['"]([\w$]+)['"]\s*\]/g;

/** The operand text ending just before a comparison operator. */
function extractLeftOperand(before: string): string | null {
  const tail = before.match(/([\w$.]+)\s*$/);
  if (tail) return tail[1];
  let m: RegExpExecArray | null;
  let last: string | null = null;
  BRACKET_KEY_RE.lastIndex = 0;
  while ((m = BRACKET_KEY_RE.exec(before)) !== null) last = m[1];
  return last;
}

/** The operand text starting just after a comparison operator. */
function extractRightOperand(after: string): string | null {
  const head = after.match(/^\s*\(?\s*([\w$.]+)/);
  if (head) {
    // A call expression (the name followed by `(`) is out of scope.
    const rest = after.slice(head[0].length);
    if (!rest.trimStart().startsWith('(')) return head[1];
    return null;
  }
  const key = after.match(/^\s*\[\s*['"]([\w$]+)['"]\s*\]/);
  return key ? key[1] : null;
}

function isSecretOperand(operand: string): boolean {
  return SECRET_WORDS.test(operand);
}

function isLiteralOperand(operand: string): boolean {
  return LITERAL_RE.test(operand.trim());
}

const JS_TS_EXTENSIONS = /\.(?:js|jsx|ts|tsx|mjs|cjs)$/;

interface ComparisonHit {
  operator: string;
  name: string;
}

/** The timing-unsafe comparison on one line, if it has one. */
function findComparison(line: string): ComparisonHit | null {
  COMPARE_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = COMPARE_RE.exec(line)) !== null) {
    const left = extractLeftOperand(line.slice(0, m.index));
    const right = extractRightOperand(line.slice(m.index + m[0].length));
    if (left === null || right === null) continue;
    const leftSecret = isSecretOperand(left);
    const rightSecret = isSecretOperand(right);
    if (!leftSecret && !rightSecret) continue;
    if (isLiteralOperand(left) || isLiteralOperand(right)) continue;
    const secretOperand = leftSecret ? left : right;
    const name = secretOperand.split('.').pop() as string;
    return { operator: m[0], name };
  }
  return null;
}

export const timingUnsafeCheck: RepoCheckModule = {
  id: 'timing-unsafe',
  name: 'Timing-unsafe secret comparison',
  cleanDetail: (filesScanned: number) =>
    `No timing-unsafe secret comparisons found in ${filesScanned} file(s).`,
  run(files: ScannedFile[], ctx: RepoCheckContext): RepoFinding[] {
    const findings: RepoFinding[] = [];
    for (const file of files) {
      if (!JS_TS_EXTENSIONS.test(file.relPath)) continue;
      if (SAFE_CALL_RE.test(file.content)) continue;
      const lines = file.content.split('\n');
      for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        const trimmed = line.trim();
        if (trimmed.startsWith('//') || trimmed.startsWith('*')) continue;
        const hit = findComparison(line);
        if (!hit) continue;
        if (ctx.allowlist.isAllowed(file.relPath, PATTERN.id)) continue;
        findings.push({
          id: PATTERN.id,
          name: PATTERN.name,
          status: 'fail',
          severity: 'medium',
          detail: `${PATTERN.name} (${PATTERN.id}): '${hit.name}' is compared with '${hit.operator}' — ${PATTERN.description}`,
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
