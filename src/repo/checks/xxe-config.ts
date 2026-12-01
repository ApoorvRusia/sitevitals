// xxe-config — XML external entity (XXE) configuration: an XML parser
// called or constructed with external entities / DTD processing turned
// on, so a hostile document can make the parser read local files or
// probe internal services. Report-only, like every repo check: a
// finding names the pattern + file + line and suggests a fix; nothing
// is changed.
//
// Method: line-based, JS/TS only, following the injection check. One
// finding per flagged line, first hit wins: a line that names an XML
// parser (libxmljs, xml2js, xmldom, sax, fast-xml-parser, XMLParser,
// DOMParser, a parseXml / parseString call, or an xml-named value) and
// sets an entity-enabling option to a truthy value. The enabling
// options are the libxml2-family names (noent, dtdload, dtdvalid,
// dtdattr) plus the generic names other bindings use (resolveEntities,
// loadExternalDtd, externalEntities, expandEntities, each in camelCase
// or snake_case). A parser with entities explicitly disabled, a safe
// default with no options, or safe options only does not flag.
// Precedent: Semgrep's XXE rules and the OWASP XXE cheat sheet,
// narrowed the same way math-random narrows its precedent — the option
// must be explicitly enabled, so ordinary parsing stays silent.
//
// NOTE on self-matching: this file is itself scanned by the dogfood
// run, so the prose never spells out a parser call with an enabling
// option on one line, and the trigger patterns are written so their
// own source text cannot match them (each option is its own plain
// regex, no alternation with shared prefixes, no quantified groups —
// the lesson from 737, where a quantified group in the module's own
// regexes tripped the ReDoS check). The parser anchor is a list of
// plain word regexes, checked in code.
//
// Known limits (see REVIEW-739-xxe-config.md): an options object
// built on an earlier line and passed by name is out of scope
// (line-based, no cross-line taint); an option set to a variable
// whose value is unknown does not flag; a bare Parser with no
// namespace on the line is out of scope; internal-entity processing
// only (processEntities) is not an XXE enabler and does not flag;
// multi-line calls are out of scope.
import { RepoCheckModule, RepoFinding, RepoCheckContext, ScannedFile } from '../types.js';

const PATTERN = {
  id: 'xxe-config',
  name: 'XXE parser configuration',
  description:
    'an XML parser is configured with external entities or DTD processing enabled, so a hostile document can read local files or probe internal services.',
  fix: 'Parse XML with entities and external DTDs disabled; never enable entity substitution or DTD loading on untrusted input — use a parser with a safe default and reject documents with a DOCTYPE.',
};

// One entity-enabling option: the option name set to a truthy value.
// Each option is its own plain regex (no shared-prefix alternation),
// so the ReDoS check cannot flag the table.
interface XxeOption {
  name: string;
  pattern: RegExp;
}

const OPTIONS: XxeOption[] = [
  {
    name: 'noent',
    pattern: /\bnoent\s*:\s*(?:true|1)\b/,
  },
  {
    name: 'dtdload',
    pattern: /\bdtdload\s*:\s*(?:true|1)\b/,
  },
  {
    name: 'dtdvalid',
    pattern: /\bdtdvalid\s*:\s*(?:true|1)\b/,
  },
  {
    name: 'dtdattr',
    pattern: /\bdtdattr\s*:\s*(?:true|1)\b/,
  },
  {
    name: 'resolveEntities',
    pattern: /\bresolveEntities\s*:\s*(?:true|1)\b/,
  },
  {
    name: 'resolve_entities',
    pattern: /\bresolve_entities\s*:\s*(?:true|1)\b/,
  },
  {
    name: 'loadExternalDtd',
    pattern: /\bloadExternalDtd\s*:\s*(?:true|1)\b/,
  },
  {
    name: 'externalEntities',
    pattern: /\bexternalEntities\s*:\s*(?:true|1)\b/,
  },
  {
    name: 'external_entities',
    pattern: /\bexternal_entities\s*:\s*(?:true|1)\b/,
  },
  {
    name: 'expandEntities',
    pattern: /\bexpandEntities\s*:\s*(?:true|1)\b/,
  },
  {
    name: 'expand_entities',
    pattern: /\bexpand_entities\s*:\s*(?:true|1)\b/,
  },
];

// An XML parser context on the line: a known parser module or class,
// a parse call, or an xml-named value. Plain word regexes, checked in
// code — no alternation, so the ReDoS check cannot flag the list.
const PARSER_RES: RegExp[] = [
  /\blibxmljs\b/,
  /\bxml2js\b/,
  /\bxmldom\b/,
  /\bsax\b/,
  /\bfast-xml-parser\b/,
  /\bXMLParser\b/,
  /\bDOMParser\b/,
  /\bparseXmlString\b/,
  /\bparseXml\b/,
  /\bparseString\b/,
  /\bxml[A-Za-z]*\b/,
];

const JS_TS_EXTENSIONS = /\.(?:js|jsx|ts|tsx|mjs|cjs)$/;

interface XxeHit {
  kind: string;
}

/** The XXE configuration on one line, if it has one. First hit wins: a parser context plus an enabling option set to a truthy value. */
function findXxe(line: string): XxeHit | null {
  if (!PARSER_RES.some((re) => re.test(line))) return null;
  for (const opt of OPTIONS) {
    if (opt.pattern.test(line)) {
      return { kind: `option '${opt.name}' enabled on an XML parser` };
    }
  }
  return null;
}

export const xxeConfigCheck: RepoCheckModule = {
  id: 'xxe-config',
  name: 'XXE parser configuration',
  cleanDetail: (filesScanned: number) =>
    `No XXE parser configuration found in ${filesScanned} file(s).`,
  run(files: ScannedFile[], ctx: RepoCheckContext): RepoFinding[] {
    const findings: RepoFinding[] = [];
    for (const file of files) {
      if (!JS_TS_EXTENSIONS.test(file.relPath)) continue;
      const lines = file.content.split('\n');
      for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        const trimmed = line.trim();
        if (trimmed.startsWith('//') || trimmed.startsWith('*')) continue;
        const hit = findXxe(line);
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
