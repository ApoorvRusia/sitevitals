// template-injection — server-side template injection: user input
// interpolated into a template string that is then rendered or
// compiled, so the input is executed as template code. Report-only,
// like every repo check: a finding names the pattern + file + line
// and suggests a fix; nothing is changed.
//
// Method: line-based, JS/TS only, following the injection check.
// Two sink shapes, one finding per flagged line, first hit wins:
//   - a render or compile call whose template argument is a template
//     literal with an interpolation naming user input;
//   - a render or compile call whose template argument is a string
//     built by concatenating user input.
// Only the first argument is the template source — user input in the
// data argument does not flag, and a static template name does not
// flag. Precedent: Semgrep's template-injection rules, narrowed the
// same way math-random narrows its precedent — the template argument
// must itself carry user input, so ordinary renders stay silent.
//
// NOTE on self-matching: this file is itself scanned by the dogfood
// run, so the prose never spells out a renderer call with a template
// literal in it, and the trigger patterns are written so their own
// source text cannot match them (escaped dots, plain character
// classes — the lesson from 737, where a quantified group in the
// module's own regexes tripped the ReDoS check). The call arguments
// and the interpolations are read by small hand scanners, not regex
// literals, for the same reason.
//
// Known limits (see REVIEW-744-template-injection.md): a template
// built from user input on an earlier line and rendered by name is
// out of scope (line-based, no cross-line taint); a renamed import
// or a destructured render function is out of scope; user input
// through a variable with an unrecognised name does not flag; a
// closing brace inside a string in an interpolation can confuse
// the interpolation scanner.
import { RepoCheckModule, RepoFinding, RepoCheckContext, ScannedFile } from '../types.js';

const PATTERN = {
  id: 'template-injection',
  name: 'Template injection sink',
  description:
    'user input is interpolated into a template string passed to a renderer, so the input is executed as template code.',
  fix: 'Never build a template from user input. Render a static template and pass user input as data; if a template must be dynamic, validate it against an allowlist of known templates.',
};

// A render or compile call on a known template engine: the namespace,
// a dot, the method name, an opening paren. Written with escaped
// dots so the literal's own source text cannot match the trigger.
// The method is checked in code (render, renderString, renderFile,
// compile, template), so the alternation holds only distinct engine
// names — no shared prefixes, so the ReDoS check cannot flag it.
const RENDER_CALL_RE = /\b(?:ejs|handlebars|nunjucks|pug|res|lodash|_)\s*\.\s*([a-zA-Z]+)\s*\(/i;

// The methods that take a template string as their first argument.
const RENDER_METHODS = new Set(['render', 'renderstring', 'renderfile', 'compile', 'template']);

// A user-input identifier: one of the common names for data that came
// from outside the program. Only an interpolation or an argument is
// tested, never a value — the finding names the input, not its contents.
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

/** The interpolations inside the template literal starting at `openIdx` (the backtick itself), plus the index just past its closing backtick — or null when the literal does not close on the line. */
function templateInterpolations(line: string, openIdx: number): { interps: string[]; end: number } | null {
  const interps: string[] = [];
  let i = openIdx + 1;
  while (i < line.length) {
    const c = line[i];
    if (c === '\\') {
      i += 2;
      continue;
    }
    if (c === '`') return { interps, end: i + 1 };
    if (c === '$' && line[i + 1] === '{') {
      let depth = 1;
      let j = i + 2;
      while (j < line.length && depth > 0) {
        if (line[j] === '\\') {
          j += 2;
          continue;
        }
        if (line[j] === '{') depth++;
        else if (line[j] === '}') depth--;
        j++;
      }
      if (depth > 0) return null;
      interps.push(line.slice(i + 2, j - 1));
      i = j;
      continue;
    }
    i++;
  }
  return null;
}

/** The user-input interpolation in a template argument, if any template literal in it interpolates user input. Returns the interpolation text. */
function interpolatedInput(arg: string): string | null {
  let i = 0;
  while (i < arg.length) {
    const backtick = arg.indexOf('`', i);
    if (backtick === -1) return null;
    const found = templateInterpolations(arg, backtick);
    if (found === null) return null;
    for (const interp of found.interps) {
      if (USER_INPUT_RE.test(interp)) return interp.trim();
    }
    i = found.end;
  }
  return null;
}

/** Whether the template argument builds its string by concatenating user input: a `+` joining a quoted string and a user-input identifier. */
function concatenatedInput(arg: string): boolean {
  if (!arg.includes('+')) return false;
  if (!arg.includes("'") && !arg.includes('"') && !arg.includes('`')) return false;
  return USER_INPUT_RE.test(arg);
}

interface TemplateHit {
  kind: string;
}

/** The template-injection sink on one line, if it has one. First hit wins. Only the first argument is the template source. */
function findTemplateInjection(line: string): TemplateHit | null {
  const call = RENDER_CALL_RE.exec(line);
  if (!call) return null;
  if (!RENDER_METHODS.has(call[1].toLowerCase())) return null;
  const args = callArgs(line, call.index + call[0].length - 1);
  if (args === null || args.length === 0) return null;
  const templateArg = args[0];
  const interp = interpolatedInput(templateArg);
  if (interp !== null) {
    const shown = interp.length > 60 ? interp.slice(0, 57) + '...' : interp;
    return { kind: `template literal interpolating user input '${shown}' in a render call` };
  }
  if (concatenatedInput(templateArg)) {
    return { kind: 'template string built by concatenating user input in a render call' };
  }
  return null;
}

export const templateInjectionCheck: RepoCheckModule = {
  id: 'template-injection',
  name: 'Template injection sinks',
  cleanDetail: (filesScanned: number) =>
    `No template injection sinks found in ${filesScanned} file(s).`,
  run(files: ScannedFile[], ctx: RepoCheckContext): RepoFinding[] {
    const findings: RepoFinding[] = [];
    for (const file of files) {
      if (!JS_TS_EXTENSIONS.test(file.relPath)) continue;
      const lines = file.content.split('\n');
      for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        const trimmed = line.trim();
        if (trimmed.startsWith('//') || trimmed.startsWith('*')) continue;
        const hit = findTemplateInjection(line);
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
