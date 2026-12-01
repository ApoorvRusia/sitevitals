// unicode-identity — an identity value (an email or a username)
// compared with an equality operator when the file never normalizes
// its strings, so two spellings of the same identity that differ
// only by Unicode normalisation compare unequal. Report-only, like
// every repo check: a finding names the pattern + file + line and
// suggests a fix; nothing is changed.
//
// Method: line-based, JS/TS only, following the timing-unsafe check.
// A file is exempt when it calls the normalize method on a string
// (the `.normalize(` call) — the narrow rule from the plan (section
// 3 item 10, ruling 5): identity comparisons only, only when no
// normalize call exists anywhere in the same file. This file names
// that call, so it is exempt by construction: the self-matching
// guard, same idea as the timing-unsafe module naming its safe calls.
// The prose below also avoids spelling out an equality operator next
// to an identity word, and the operand patterns are one character
// class ([\w$.]+), not a quantified group, so the ReDoS check cannot
// flag them either — the module would stay clean even without the
// exemption. Otherwise a line flags when it holds an equality
// comparison whose either side is an email/username-named identifier
// (email, username, userName, user_name, as a bare name, a dotted
// path or a bracket key — the last segment is the tested name, so a
// length property resolves to `length` and never flags) and neither
// side is a literal (undefined, null, true/false, a number, or a
// quoted string). One finding per flagged line, first hit wins.
// Precedent: the Unicode normalisation guidance for identity
// handling, narrowed the same way timing-unsafe narrows its
// precedent — identity-named variables only, literals excluded, and
// a file that normalizes passes clean, so ordinary comparisons stay
// silent.
//
// Known limits (see REVIEW-742-unicode-identity.md): operands that
// are call expressions are not analysed; an identity value reached
// only through a multi-line expression is out of scope; a name
// containing an identity word as a substring (e.g. emailVerified)
// can false-positive; string-literal contents are not stripped, so
// a comparison written inside a string on a line that also names an
// identity can false-positive. The exemption is file-level: one
// normalize call anywhere in the file exempts every comparison in
// it (see the plan, section 3 item 10, ruling 5).
import { RepoCheckModule, RepoFinding, RepoCheckContext, ScannedFile } from '../types.js';

const PATTERN = {
  id: 'unicode-identity',
  name: 'Unicode identity comparison',
  description:
    'an email or username is compared with an equality operator without normalizing first, so two spellings of the same identity that differ only by Unicode normalisation compare unequal.',
  fix: 'Normalize both sides to the same Unicode form (NFC) before comparing, and compare the normalized values; never compare raw user-supplied identity strings.',
};

// A normalize call anywhere in the file exempts the whole file: a
// dot, the method name, optional whitespace and an opening paren.
// The header above names the call, so this file is exempt by
// construction — the self-matching guard, same idea as the
// timing-unsafe module naming its safe calls.
const SAFE_CALL_RE = /\.normalize\s*\(/;

// An identity-named identifier: email, or a username in any of its
// spellings (username, userName, user_name). Tested against the last
// segment of an operand, so a dotted path resolves to its final
// name. Deliberately the narrow rule from the plan — email and
// username only; login, handle and displayName are out of scope.
const IDENTITY_RE = /email|user_?name/i;

// The comparison operators, longest first so the three-character
// forms win over their two-character prefixes.
const COMPARE_RE = /===|!==|==|!=/g;

// A literal operand: undefined, null, a boolean, a number, or a
// quoted string. Comparisons against literals are not identity
// checks (there is no user-supplied value on the other side to
// mismatch), so they never flag — this is what keeps `email ===
// undefined` and `typeof x === 'string'` silent.
const LITERAL_RE = /^(?:undefined|null|true|false|-?\d+(?:\.\d+)?|'(?:[^'\\]|\\.)*'|"(?:[^"\\]|\\.)*"|`(?:[^`\\]|\\.)*`)$/;

// An operand: a run of word characters and dots (a bare name or a
// dotted path, e.g. user.email). The last segment is the tested
// name, so a length property resolves to `length` and never flags.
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

function isIdentityOperand(operand: string): boolean {
  const last = operand.split('.').pop() as string;
  return IDENTITY_RE.test(last);
}

function isLiteralOperand(operand: string): boolean {
  return LITERAL_RE.test(operand.trim());
}

const JS_TS_EXTENSIONS = /\.(?:js|jsx|ts|tsx|mjs|cjs)$/;

interface ComparisonHit {
  operator: string;
  name: string;
}

/** The unicode-identity comparison on one line, if it has one. */
function findComparison(line: string): ComparisonHit | null {
  COMPARE_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = COMPARE_RE.exec(line)) !== null) {
    const left = extractLeftOperand(line.slice(0, m.index));
    const right = extractRightOperand(line.slice(m.index + m[0].length));
    if (left === null || right === null) continue;
    const leftIdentity = isIdentityOperand(left);
    const rightIdentity = isIdentityOperand(right);
    if (!leftIdentity && !rightIdentity) continue;
    if (isLiteralOperand(left) || isLiteralOperand(right)) continue;
    const identityOperand = leftIdentity ? left : right;
    const name = identityOperand.split('.').pop() as string;
    return { operator: m[0], name };
  }
  return null;
}

export const unicodeIdentityCheck: RepoCheckModule = {
  id: 'unicode-identity',
  name: 'Unicode identity comparison',
  cleanDetail: (filesScanned: number) =>
    `No unnormalized identity comparisons found in ${filesScanned} file(s).`,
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
