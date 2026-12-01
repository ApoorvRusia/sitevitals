// redos — heuristic flags for regular expressions whose matching time can
// blow up on hostile input (ReDoS). Report-only, and deliberately
// 'review' rather than 'fail': a heuristic cannot prove a regex is
// exploitable, so a human judges each flag. Precedent:
// eslint-plugin-security `detect-unsafe-regex`.
//
// Method: extract regex sources from each JS/TS line — `/.../flags`
// literals and `RegExp('...')` string arguments — then walk each source
// with a small hand parser (no regexes used to analyse regexes, so this
// file cannot trip its own check the way a pattern table could). Three
// heuristics, one finding per regex source, first hit wins:
//   redos-nested-quantifier — a group whose content already contains a
//     quantifier is itself quantified, e.g. (a+)+ — the classic
//     catastrophic-backtracking shape.
//   redos-overlapping-dotstar — two or more .* / .+ inside one group,
//     e.g. (.*.*) — overlapping greedy matches re-try the same splits.
//   redos-overlapping-alternation — one alternation branch is a strict
//     prefix of another (e.g. (ab|a)) in a quantified group, or in a
//     branch that itself contains a quantifier — the engine re-tries the
//     shared prefix on every backtrack.
// An exact {n} after a group does not count as a nested trigger (one
// way to match); open-ended {n,} and ranged {n,m} do — the split points
// multiply across repetitions. A lone `?` after a group is likewise
// not a trigger (at most one repetition), though `?` inside a group
// still marks it as quantified: (a?)+ is a real ReDoS shape.
// Character classes and escapes are skipped, so `[(a+)+]` or `\(a+\)+`
// never flag. Division (`a / b / c`) can be misread as a regex literal,
// but a bare ` b ` source has no quantifiers, so it never flags.
import { RepoCheckModule, RepoFinding, RepoCheckContext, ScannedFile } from '../types.js';

type RedosId = 'redos-nested-quantifier' | 'redos-overlapping-dotstar' | 'redos-overlapping-alternation';

interface RedosPattern {
  id: RedosId;
  name: string;
  description: string;
  fix: string;
}

const PATTERNS: Record<RedosId, RedosPattern> = {
  'redos-nested-quantifier': {
    id: 'redos-nested-quantifier',
    name: 'ReDoS: nested quantifier',
    description: 'a quantified group contains a quantified element, so a hostile input can make matching take exponential time.',
    fix: 'Rewrite the pattern so no quantified group contains another quantified element (bound the inner repetition, or restructure), and cap input length / add a match timeout around user-supplied input.',
  },
  'redos-overlapping-dotstar': {
    id: 'redos-overlapping-dotstar',
    name: 'ReDoS: overlapping greedy matches',
    description: 'one group contains two or more .* / .+ parts, so the engine re-tries the same splits on every backtrack.',
    fix: 'Replace all but one .* / .+ with a precise character class (e.g. [^"]* for a quoted field), or anchor the parts so they cannot overlap.',
  },
  'redos-overlapping-alternation': {
    id: 'redos-overlapping-alternation',
    name: 'ReDoS: overlapping alternation',
    description: 'one alternation branch is a prefix of another, so the engine re-tries the shared prefix on every backtrack.',
    fix: 'Order the branches longest-first and factor out the shared prefix (e.g. (ab|a) → a(b)?), or replace the alternation with a character class.',
  },
};

// Regex-literal extraction: /.../flags. The inner group is a plain
// alternation of an escape and a non-slash char class — no quantifier
// inside it, so this literal cannot trip the check it powers.
const LITERAL_RE = /\/((?:\\.|[^/\\\n])+)\/[dgimsuvy]*/g;
// RegExp('...') / new RegExp("...") string argument. Template literals
// and concatenation are out of scope for this heuristic.
const REGEXP_ARG_RE = /RegExp\s*\(\s*(['"])((?:\\.|(?!\1)[^\\])*)\1/;

interface Frame {
  /** Index just after the opening paren (after any (?...) prefix). */
  start: number;
  /** True once a quantifier (+ * ? {n,m}) has been seen inside. */
  hasQuant: boolean;
  /** Count of .* / .+ parts seen inside this group. */
  dotStars: number;
}

/** Split a group's inner text on top-level `|` (depth 0, escapes and character classes respected). */
function splitBranches(inner: string): string[] {
  const branches: string[] = [];
  let depth = 0;
  let start = 0;
  for (let i = 0; i < inner.length; i++) {
    const c = inner[i];
    if (c === '\\') {
      i++;
      continue;
    }
    if (c === '[') {
      i++;
      while (i < inner.length && inner[i] !== ']') {
        if (inner[i] === '\\') i++;
        i++;
      }
      continue;
    }
    if (c === '(') depth++;
    else if (c === ')') depth--;
    else if (c === '|' && depth === 0) {
      branches.push(inner.slice(start, i));
      start = i + 1;
    }
  }
  branches.push(inner.slice(start));
  return branches;
}

function branchHasQuantifier(branch: string): boolean {
  for (let i = 0; i < branch.length; i++) {
    const c = branch[i];
    if (c === '\\') {
      i++;
      continue;
    }
    if (c === '[') {
      i++;
      while (i < branch.length && branch[i] !== ']') {
        if (branch[i] === '\\') i++;
        i++;
      }
      continue;
    }
    if (c === '+' || c === '*' || c === '?' || c === '{') return true;
  }
  return false;
}

/** Analyse one regex source; returns the first heuristic that fires, or null. */
function analyzeRegex(src: string): RedosId | null {
  const stack: Frame[] = [];
  let i = 0;
  while (i < src.length) {
    const c = src[i];
    if (c === '\\') {
      i += 2;
      continue;
    }
    if (c === '[') {
      i++;
      while (i < src.length && src[i] !== ']') {
        if (src[i] === '\\') i++;
        i++;
      }
      i++;
      continue;
    }
    if (c === '(') {
      // Skip the (?...) prefix: (?: (?= (?! (?<name> (?<= (?<!.
      let start = i + 1;
      if (src[i + 1] === '?') {
        const third = src[i + 2];
        if (third === ':' || third === '=' || third === '!') {
          start = i + 3;
        } else if (third === '<') {
          const fourth = src[i + 3];
          if (fourth === '=' || fourth === '!') {
            start = i + 4;
          } else {
            const gt = src.indexOf('>', i + 3);
            if (gt !== -1) start = gt + 1;
          }
        }
      }
      stack.push({ start, hasQuant: false, dotStars: 0 });
      i = start;
      continue;
    }
    if (c === ')') {
      const frame = stack.pop();
      if (frame) {
        const next = src[i + 1];
        // Is the group itself repeated a variable number of times?
        // + and * always; {n,} open-ended; {n,m} ranged (m > n splits
        // multiply); {n} exact does not.
        let quantified = next === '+' || next === '*';
        if (next === '{') {
          const m = /^\{(\d+),(\d*)\}/.exec(src.slice(i + 1));
          if (m) quantified = m[2] === '' || Number(m[2]) > Number(m[1]);
        }
        if (quantified && frame.hasQuant) return 'redos-nested-quantifier';
        if (frame.dotStars >= 2) return 'redos-overlapping-dotstar';
        const inner = src.slice(frame.start, i);
        const branches = splitBranches(inner);
        if (branches.length > 1) {
          const nonEmpty = branches.filter((b) => b.length > 0);
          let overlap = false;
          for (let a = 0; a < nonEmpty.length && !overlap; a++) {
            for (let b = 0; b < nonEmpty.length && !overlap; b++) {
              if (a !== b && nonEmpty[b].startsWith(nonEmpty[a])) overlap = true;
            }
          }
          if (overlap && (quantified || nonEmpty.some(branchHasQuantifier))) {
            return 'redos-overlapping-alternation';
          }
        }
      }
      i++;
      continue;
    }
    if (c === '+' || c === '*' || c === '?') {
      const top = stack[stack.length - 1];
      if (top) {
        top.hasQuant = true;
        // .* / .+ : the dot is the previous char (not escaped — escapes
        // are skipped above, so src[i-1] === '.' means a real dot).
        if ((c === '*' || c === '+') && src[i - 1] === '.') top.dotStars++;
      }
      i++;
      continue;
    }
    if (c === '{') {
      // Only a numeric {n} / {n,} / {n,m} is a quantifier; a bare
      // `{` is a literal. An exact {n} is one way to match, so it does
      // not mark the group quantified; {n,} and ranged {n,m} do.
      const m = /^\{(\d+)(,(\d*))?\}/.exec(src.slice(i));
      const top = stack[stack.length - 1];
      if (m) {
        if (top && (m[2] === undefined ? false : m[3] === '' || Number(m[3]) > Number(m[1]))) top.hasQuant = true;
        i += m[0].length;
      } else {
        i++;
      }
      continue;
    }
    i++;
  }
  return null;
}

const JS_TS_EXTENSIONS = /\.(?:js|jsx|ts|tsx|mjs|cjs)$/;

function extractSources(line: string): string[] {
  const sources: string[] = [];
  for (const m of line.matchAll(LITERAL_RE)) sources.push(m[1]);
  const arg = REGEXP_ARG_RE.exec(line);
  if (arg) sources.push(arg[2]);
  return sources;
}

export const redosCheck: RepoCheckModule = {
  id: 'redos',
  name: 'ReDoS-prone regexes',
  cleanDetail: (filesScanned: number) => `No ReDoS-prone regex patterns found in ${filesScanned} file(s).`,
  run(files: ScannedFile[], ctx: RepoCheckContext): RepoFinding[] {
    const findings: RepoFinding[] = [];
    for (const file of files) {
      if (!JS_TS_EXTENSIONS.test(file.relPath)) continue;
      const lines = file.content.split('\n');
      for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        const trimmed = line.trim();
        if (trimmed.startsWith('//') || trimmed.startsWith('*')) continue;
        for (const src of extractSources(line)) {
          const hit = analyzeRegex(src);
          if (!hit) continue;
          const p = PATTERNS[hit];
          if (ctx.allowlist.isAllowed(file.relPath, p.id)) continue;
          const shown = src.length > 80 ? src.slice(0, 77) + '…' : src;
          findings.push({
            id: p.id,
            name: p.name,
            status: 'review',
            severity: 'medium',
            detail: `${p.name} (${p.id}): /${shown}/ — ${p.description}`,
            fix: p.fix,
            file: file.relPath,
            line: i + 1,
            ruleId: p.id,
          });
        }
      }
    }
    return findings;
  },
};
