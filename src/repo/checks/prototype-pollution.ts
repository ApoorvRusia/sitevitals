// prototype-pollution — sinks that let attacker-controlled keys add
// properties to the shared prototype, so every object inherits them.
// Report-only, like every repo check: a finding names the pattern +
// file + line and suggests a fix; nothing is changed.
//
// Method: line-based, JS/TS only, following the injection check.
// Four sink shapes, one finding per flagged line, first hit wins:
//   - assignment to a dangerous key, dot or bracket form;
//   - a deep-merge call whose arguments include user input;
//   - the assign call with user input among its arguments;
//   - a two-level dynamic-key assignment.
// The dangerous keys are the prototype-chain key, the constructor
// key and the prototype key. A merge or assign of trusted data does
// not flag — only calls with a user-input argument do — and a
// two-level assignment with numeric keys (a two-dimensional array)
// does not flag. Precedent: Semgrep's prototype-pollution rules and
// eslint-plugin-security `detect-object-injection`, narrowed the
// same way math-random narrows its precedent — user-input context
// required for the merge/assign sinks, so ordinary merges stay
// silent.
//
// NOTE on self-matching: this file is itself scanned by the dogfood
// run, so the prose never spells out a sink call, and the trigger
// patterns are written so their own source text cannot match them
// (escaped dots, character classes instead of quantified groups —
// the lesson from 737, where a quantified group in the module's own
// regexes tripped the ReDoS check). The two-level shape is found by
// a small hand scanner, not a regex literal, for the same reason.
//
// Known limits (see REVIEW-738-prototype-pollution.md): a merge or
// assign whose user input arrives through a variable with an
// unrecognised name does not flag; a two-level assignment with
// identifier keys (a two-dimensional array addressed by variables)
// can false-positive; string-literal contents are not stripped, so
// a sink shape written inside a string on a line can false-positive;
// multi-line calls are out of scope (same line granularity the
// injection and math-random checks use).
import { RepoCheckModule, RepoFinding, RepoCheckContext, ScannedFile } from '../types.js';

const PATTERN = {
  id: 'prototype-pollution',
  name: 'Prototype pollution sink',
  description:
    'a value is written through a prototype-pollution sink, so attacker-controlled keys can add properties to the shared prototype and every object inherits them.',
  fix: "Never merge or assign untrusted input into a plain object. Validate both keys against an allowlist, rejecting '__proto__', 'constructor' and 'prototype' as dynamic keys; or collect user-keyed data in a Map, or an object with no prototype. If you must merge, use a merge that rejects dangerous keys.",
};

// Dangerous-key assignment, dot form: the key directly after a dot,
// assigned to. The prototype key is deliberately NOT in the dot
// list — assigning a prototype object is a common legitimate shape,
// while the other two keys are only ever assigned by pollution code.
const DANGEROUS_DOT_RE = /\s*\.\s*(__proto__|constructor)\s*=(?!=)/;

// Dangerous-key assignment, bracket form: the key quoted inside
// brackets, assigned to. All three keys count here — a bracketed
// prototype key is never a method definition.
const DANGEROUS_BRACKET_RE = /\[\s*['"`](__proto__|constructor|prototype)['"`]\s*\]\s*=(?!=)/;

// A deep-merge call: the lodash-style callee or a bare merge /
// extend / defaultsDeep. Written with escaped dots so the literal's
// own source text cannot match the trigger.
const MERGE_CALL_RE = /\b(?:_\s*\.\s*|lodash\s*\.\s*)?(?:merge|extend|defaultsDeep)\s*\(/;

// The assign call, same escaped-dot treatment.
const ASSIGN_CALL_RE = /\bObject\s*\.\s*assign\s*\(/;

// A user-input argument: one of the common names for data that came
// from outside the program. Only the argument text is tested, never
// a value — the finding names the argument, not its contents.
const USER_INPUT_RE = /\b(?:req|request|userInput|user_input|payload|body|query|params|formData|json|parsed|input|untrusted)\b/i;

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

/** The user-input argument of a call, if any argument names user input. */
function userInputArg(line: string, openIdx: number): string | null {
  const args = callArgs(line, openIdx);
  if (args === null) return null;
  for (const a of args) {
    if (USER_INPUT_RE.test(a)) return a.trim();
  }
  return null;
}

/** Read the bracket group opening at `openIdx` (the `[` itself). Returns its inner text and the index just past its `]`, or null when it does not close on the line. */
function readBracket(line: string, openIdx: number): { content: string; after: number } | null {
  let depth = 0;
  let quote: string | null = null;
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
    if (c === '[') depth++;
    else if (c === ']') {
      depth--;
      if (depth === 0) return { content: line.slice(openIdx + 1, i), after: i + 1 };
    }
  }
  return null;
}

/** Strip one pair of surrounding quotes, when present. */
function unquote(s: string): string {
  if (s.length >= 2) {
    const first = s[0];
    const last = s[s.length - 1];
    if ((first === "'" || first === '"' || first === '`') && first === last) return s.slice(1, -1);
  }
  return s;
}

/** A two-level dynamic-key assignment on this line, if it has one: an identifier followed by two bracket groups and then `=`. Numeric keys are skipped (a two-dimensional array), and a quoted numeric key likewise. */
function findTwoLevelBracket(line: string): { key1: string; key2: string } | null {
  let i = 0;
  while (i < line.length) {
    // Find the start of an identifier run.
    while (i < line.length && !/[\w$]/.test(line[i])) i++;
    if (i >= line.length) return null;
    // Skip the identifier (and any dotted path after it).
    while (i < line.length && /[\w$.]/.test(line[i])) i++;
    let j = i;
    while (j < line.length && line[j] === ' ') j++;
    if (line[j] !== '[') {
      i = j + 1;
      continue;
    }
    const first = readBracket(line, j);
    if (!first) return null;
    let k = first.after;
    while (k < line.length && line[k] === ' ') k++;
    if (line[k] !== '[') {
      i = k + 1;
      continue;
    }
    const second = readBracket(line, k);
    if (!second) return null;
    let m = second.after;
    while (m < line.length && line[m] === ' ') m++;
    if (line[m] !== '=' || line[m + 1] === '=') {
      i = m + 1;
      continue;
    }
    const key1 = unquote(first.content.trim());
    const key2 = unquote(second.content.trim());
    if (/^\d+$/.test(key1) || /^\d+$/.test(key2)) {
      i = m + 1;
      continue;
    }
    return { key1, key2 };
  }
  return null;
}

interface PollutionHit {
  kind: string;
}

/** The prototype-pollution sink on one line, if it has one. First hit wins. */
function findPollution(line: string): PollutionHit | null {
  const dot = DANGEROUS_DOT_RE.exec(line);
  if (dot) return { kind: `assignment to the '${dot[1]}' key` };
  const bracket = DANGEROUS_BRACKET_RE.exec(line);
  if (bracket) return { kind: `assignment to the '${bracket[1]}' key` };
  const merge = MERGE_CALL_RE.exec(line);
  if (merge) {
    const openIdx = merge.index + merge[0].length - 1;
    const arg = userInputArg(line, openIdx);
    if (arg !== null) return { kind: `deep-merge call with user-input argument '${arg}'` };
  }
  const assign = ASSIGN_CALL_RE.exec(line);
  if (assign) {
    const openIdx = assign.index + assign[0].length - 1;
    const arg = userInputArg(line, openIdx);
    if (arg !== null) return { kind: `assign call with user-input argument '${arg}'` };
  }
  const twoLevel = findTwoLevelBracket(line);
  if (twoLevel) return { kind: `two-level dynamic-key assignment with keys '${twoLevel.key1}' and '${twoLevel.key2}'` };
  return null;
}

export const prototypePollutionCheck: RepoCheckModule = {
  id: 'prototype-pollution',
  name: 'Prototype pollution sinks',
  cleanDetail: (filesScanned: number) =>
    `No prototype pollution sinks found in ${filesScanned} file(s).`,
  run(files: ScannedFile[], ctx: RepoCheckContext): RepoFinding[] {
    const findings: RepoFinding[] = [];
    for (const file of files) {
      if (!JS_TS_EXTENSIONS.test(file.relPath)) continue;
      const lines = file.content.split('\n');
      for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        const trimmed = line.trim();
        if (trimmed.startsWith('//') || trimmed.startsWith('*')) continue;
        const hit = findPollution(line);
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
