// Injection through a project helper: the one-hop sinks of docs/candidate-rules.md #22.
//
// Open-source Semgrep's taint analysis stays inside one function. WebGoat's SQL lessons show what that
// misses: the handler takes `@RequestParam String account` and calls `injectableQuery(account)` in the
// same class, and only the helper builds the query and runs it. The request never meets the sink in
// one function, so the taint rules are silent, and the pattern advisories that see the construction
// cannot say where its input came from.
//
// So the project's own helpers are summarised first, then called sinks:
//
//   1. Summary rules. Each blocking taint rule is copied with its sources replaced by the parameters
//      of whatever function encloses them. A result names a function and a parameter that reaches a
//      shell, SQL, an evaluator, an outbound host or a file path. The rule's sanitizers still apply, so
//      a helper that validates its argument first is not a sink.
//   2. Helper-call rules. Each summary becomes a sink: a call to that function, with the argument in
//      that position. The rule's own request sources stay, so a finding is still request data reaching
//      something that injects it -- one call further away.
//   3. Repeated, a call further each time, to a small bound: WebGoat needs one hop, helpers of helpers
//      need more, and every pass costs a Semgrep run. Passes after the first scan only the files that
//      mention a summarised helper by name.
//
// Rule 3 of authentication.mjs holds here too: a false positive is worse than a miss. Resolution is by
// name, which is where false positives would come from, so a call only BLOCKS when the name cannot
// mean something else:
//   - called bare or through self/this in the file that defines it, every definition of that name in
//     the file being a summarised sink -- or called bare anywhere when the project defines the name
//     once;
//   - called through the class or module that defines it (`User.authenticate(...)`), under the same
//     condition on that file's definitions.
// A call through any other receiver (`$obj.query(x)`) could be anyone's `query`, and is an advisory.
//
// In JavaScript and TypeScript a function is as often a value under a name, so there the definitions,
// and what a name means where it is called, are read by js-functions.mjs.

import { readFileSync, writeFileSync, rmSync } from "fs";
import path from "path";
import { fileURLToPath } from "url";
import YAML from "yaml";
import { makeTempDir, tempWriteError } from "../lib/temp-dir.mjs";
import { boundNames } from "./js-functions.mjs";

const RULES_DIR = fileURLToPath(new URL("./sast-rules/", import.meta.url));

export const MAX_HOPS = 3;

// What a function definition looks like, per Semgrep language, with $F its name and $P a parameter.
// Each was checked against real Semgrep before it was written down. In JavaScript and TypeScript
// `function $F` matches a function held under a property as well, and `$F = function` an arrow, async or
// not; `$F = (...) => $BODY` missed the async ones.
const DEFINITIONS = {
  python: ["def $F(..., $P, ...):\n  ...", "async def $F(..., $P, ...):\n  ..."],
  javascript: ["function $F(..., $P, ...) { ... }", "class $C { ... $F(..., $P, ...) { ... } ... }", "$F = function (..., $P, ...) { ... }"],
  typescript: ["function $F(..., $P, ...) { ... }", "class $C { ... $F(..., $P, ...) { ... } ... }", "$F = function (..., $P, ...) { ... }"],
  java: ["$RET $F(..., $T $P, ...) { ... }"],
  csharp: ["$RET $F(..., $T $P, ...) { ... }"],
  kotlin: ["fun $F(..., $P: $T, ...) { ... }", "fun $F(..., $P: $T, ...) = $E"],
  go: ["func $F(..., $P $T, ...) { ... }", "func ($R $RT) $F(..., $P $T, ...) { ... }"],
  ruby: ["def $F(..., $P, ...)\n  ...\nend", "def self.$F(..., $P, ...)\n  ...\nend"],
  php: ["function $F(..., $P, ...) { ... }"],
  rust: ["fn $F(..., $P: $T, ...) { ... }"],
  c: ["$RET $F(..., $T $P, ...) { ... }"],
  cpp: ["$RET $F(..., $T $P, ...) { ... }"],
};

const LANG_OF_EXT = {
  ".py": "python", ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".jsx": "javascript",
  ".ts": "typescript", ".tsx": "typescript", ".java": "java", ".cs": "csharp", ".kt": "kotlin", ".go": "go",
  ".rb": "ruby", ".php": "php", ".rs": "rust", ".c": "c", ".h": "c", ".cc": "cpp", ".cpp": "cpp", ".cxx": "cpp",
  ".hpp": "cpp", ".hh": "cpp",
};

const JS_LANGS = new Set(["javascript", "typescript"]);

// A separator Semgrep passes through a message untouched and no identifier contains.
const SEP = "~~";

export function loadTaintRules() {
  const out = [];
  for (const file of ["python", "javascript", "java", "csharp", "kotlin", "go", "ruby", "php", "rust", "c"]) {
    const doc = YAML.parse(readFileSync(path.join(RULES_DIR, `${file}.yaml`), "utf8"));
    for (const r of doc.rules) if (r.mode === "taint" && r.severity === "ERROR") out.push(r);
  }
  return out;
}

// The parameter where the definition declares it, and the taint flows from there. This was
// `pattern-inside` the definition with `$P` as the pattern, which made every use of the name inside
// the function a source: a helper that overwrote its parameter before the sink was summarised as one,
// and on a minified bundle, whose nested functions all name their parameters e, t and n, the first pass
// took minutes: 353 s of the 364 the summary rules took on flaskbb went to its static/app.js, and
// Semgrep's per-rule --timeout did not stop it. The shipped rules take 7.5 s on that file. Each definition once: JavaScript and TypeScript share theirs.
const paramSources = (languages) => [
  {
    "pattern-either": [...new Set(languages.flatMap((l) => DEFINITIONS[l] || []))].map((def) => ({
      patterns: [{ pattern: def }, { "focus-metavariable": "$P" }],
    })),
  },
];

function summaryRule(id, base, sinks) {
  return {
    id,
    mode: "taint",
    languages: base.languages,
    severity: "INFO",
    message: `summary${SEP}$F${SEP}$P`,
    metadata: { category: base.metadata?.category },
    "pattern-sources": paramSources(base.languages),
    "pattern-sinks": sinks,
    ...(base["pattern-sanitizers"] ? { "pattern-sanitizers": base["pattern-sanitizers"] } : {}),
  };
}

/** Summary rules for the first pass: each blocking taint rule with a function's parameters as sources. */
export function summaryRules(taintRules) {
  return taintRules.filter((r) => r.languages.some((l) => DEFINITIONS[l])).map((r) => summaryRule(`${r.id}--summary`, r, r["pattern-sinks"]));
}

// A directory for the rules that cannot be made or written is a TempDirError (lib/temp-dir.mjs),
// for the caller to report what it could not check; it is never a crash of the whole check.
export function writeRules(rules) {
  const text = YAML.stringify({ rules }, { lineWidth: 0 });
  const dir = makeTempDir("sast-hops-");
  const file = path.join(dir, "rules.yaml");
  const done = () => rmSync(dir, { recursive: true, force: true });
  try {
    writeFileSync(file, text);
  } catch (e) {
    done();
    throw tempWriteError(dir, e);
  }
  return { file, done };
}

// ---------------------------------------------------------------------------------------------
// Where a summarised function is defined, and which argument position reaches the sink.
// ---------------------------------------------------------------------------------------------

const esc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

function paramList(text, open) {
  let depth = 0;
  for (let k = open; k < text.length; k++) {
    const ch = text[k];
    if (ch === "(" || ch === "[" || ch === "{" || ch === "<") depth++;
    else if (ch === ")" || ch === "]" || ch === "}" || ch === ">") {
      if (ch === ">" && text[k - 1] === "-") continue; // `->` is not a bracket
      if (--depth === 0) return { inner: text.slice(open + 1, k), close: k };
    }
  }
  return null;
}

function splitParams(inner) {
  const out = [];
  let depth = 0;
  let start = 0;
  for (let k = 0; k < inner.length; k++) {
    const ch = inner[k];
    if ("([{<".includes(ch)) depth++;
    else if (")]}>".includes(ch) && !(ch === ">" && inner[k - 1] === "-")) depth--;
    else if (ch === "," && depth === 0) {
      out.push(inner.slice(start, k));
      start = k + 1;
    }
  }
  if (inner.slice(start).trim()) out.push(inner.slice(start));
  return out.map((s) => s.trim());
}

const DEF_KEYWORD = /\b(?:def|function|fun|func|fn)\s+(?:self\.)?(?:\([^)]*\)\s*)?[\w$.]*\s*$/;
const BODY_AFTER = /^\s*(?:throws\s+[\w.,\s]+)?\s*(?::\s*[\w.<>?\[\], |&*]+)?\s*(?:->\s*[\w.<>?\[\], &*]+)?\s*(?:where\b[^{]*)?(?:\{|=>|=(?!=)|:)/;
const SELF_PARAM = /^(?:self|cls|&\s*self|&\s*mut\s+self|mut\s+self)\b/;

/** Every definition of `name` in `text`: offset, line, its parameters, and the class around it. */
export function definitionsIn(text, name) {
  const out = [];
  const re = new RegExp(`(?<![\\w$])${esc(name)}\\s*(?:<[^<>()]*>)?\\s*\\(`, "g");
  let m;
  while ((m = re.exec(text))) {
    const open = m.index + m[0].length - 1;
    const list = paramList(text, open);
    if (!list) continue;
    const lineStart = text.lastIndexOf("\n", m.index) + 1;
    const before = text.slice(lineStart, m.index);
    const after = text.slice(list.close + 1, list.close + 200);
    if (!DEF_KEYWORD.test(before) && !BODY_AFTER.test(after)) continue;
    // A call followed by a block (`if (check(x)) {`) is not a definition.
    if (!DEF_KEYWORD.test(before) && /\b(?:if|while|for|switch|catch|return|new|else)\b|[=(,!&|]\s*$/.test(before)) continue;
    const params = splitParams(list.inner);
    const cls = [...text.slice(0, m.index).matchAll(/\b(?:class|object|module|struct|impl)\s+([A-Z]\w*)/g)].pop()?.[1] || null;
    out.push({ offset: m.index, line: text.slice(0, m.index).split("\n").length, params, cls, classMethod: /\bself\.\s*$/.test(before) });
  }
  return out;
}

function locate(text, name, param, sinkOffset) {
  const defs = definitionsIn(text.slice(0, sinkOffset), name);
  const word = new RegExp(`(?<![\\w$])${esc(param)}(?![\\w$])`);
  for (let i = defs.length - 1; i >= 0; i--) {
    const d = defs[i];
    const at = d.params.findIndex((p) => word.test(p));
    if (at < 0) continue;
    const shift = SELF_PARAM.test(d.params[0] || "") ? 1 : 0;
    if (at < shift) return null;
    return { ...d, index: at, shift };
  }
  return null;
}

const squeeze = (s) => s.replace(/\s+/g, "");

/** The function in `js` (js-functions.mjs) that a summary names: the innermost around its sink. */
function locateJs(js, name, param, sinkOffset) {
  let best = null;
  for (const f of js.functions) {
    if (f.name !== name || sinkOffset < f.from || sinkOffset >= f.to) continue;
    const index = f.params.findIndex((p) => (/^[{[]/.test(param) ? squeeze(p).startsWith(squeeze(param)) : boundNames(p).some((b) => b.name === param)));
    if (index >= 0 && (!best || f.to - f.from <= best.to - best.from)) best = { ...f, offset: f.from, index, shift: 0 };
  }
  return best;
}

// ---------------------------------------------------------------------------------------------
// Calls to a summarised helper, as Semgrep patterns, by how surely they reach that helper.
// ---------------------------------------------------------------------------------------------

const args = (n) => [...Array.from({ length: n }, (_, i) => `$A${i}`), "$X", "..."].join(", ");

function callForms(lang, s) {
  const F = s.name;
  const own = args(s.index - s.shift); // as called with a receiver: self is not an argument
  const all = args(s.index);
  const mod = path.basename(s.file).replace(/\.[^.]+$/, "");
  const bare = [];
  const qualified = [];
  const receiver = [];
  switch (lang) {
    case "python":
      if (!s.shift) bare.push(`${F}(${all})`);
      else bare.push(`self.${F}(${own})`, `cls.${F}(${own})`);
      if (s.shift && s.cls) qualified.push(`${s.cls}.${F}(${own})`);
      if (!s.shift && /^[A-Za-z_]\w*$/.test(mod)) qualified.push(`${mod}.${F}(${all})`);
      receiver.push(`$O.${F}(${s.shift ? own : all})`);
      break;
    case "java":
    case "csharp":
    case "kotlin":
      bare.push(`${F}(${all})`, `this.${F}(${all})`);
      if (s.cls) qualified.push(`${s.cls}.${F}(${all})`);
      receiver.push(`$O.${F}(${all})`);
      break;
    case "javascript":
    case "typescript":
      bare.push(`${F}(${all})`, `this.${F}(${all})`);
      receiver.push(`$O.${F}(${all})`);
      if (s.hidden) bare.push(`this.#${F}(${all})`);
      break;
    case "go":
      bare.push(`${F}(${all})`);
      receiver.push(`$O.${F}(${all})`);
      break;
    case "ruby":
      bare.push(`${F}(${all})`, `self.${F}(${all})`);
      if (s.cls) qualified.push(`${s.cls}.${F}(${all})`);
      receiver.push(`$O.${F}(${all})`);
      break;
    case "php":
      bare.push(`${F}(${all})`, `$this->${F}(${all})`, `self::${F}(${all})`, `static::${F}(${all})`);
      if (s.cls) qualified.push(`${s.cls}::${F}(${all})`);
      receiver.push(`$O->${F}(${all})`);
      break;
    case "rust":
      if (!s.shift) bare.push(`${F}(${all})`);
      else bare.push(`self.${F}(${own})`);
      if (s.cls) qualified.push(`${s.cls}::${F}(${all})`, `Self::${F}(${all})`);
      receiver.push(`$O.${F}(${s.shift ? own : all})`);
      break;
    case "c":
    case "cpp":
      bare.push(`${F}(${all})`);
      break;
  }
  // The same calls with the value passed by name: `run_query(db, name=x)`. Positional patterns alone
  // missed it entirely -- not even an advisory. Each spelling was matched against real Semgrep.
  const named = NAMED_ARGUMENT[lang];
  if (named) {
    const kw = named(s.param.replace(/^\$/, ""));
    for (const list of [bare, qualified, receiver]) {
      for (const p of [...list]) list.push(`${p.slice(0, p.indexOf("("))}(..., ${kw}, ...)`);
    }
  }
  return { bare, qualified, receiver };
}

const NAMED_ARGUMENT = {
  python: (n) => `${n}=$X`,
  kotlin: (n) => `${n} = $X`,
  csharp: (n) => `${n}: $X`,
  php: (n) => `${n}: $X`,
};

/** What a qualified call names before the dot: the defining class, or for a Python function its module. */
export function qualifierOf(s) {
  if (s.lang === "python" && !s.shift) return path.basename(s.file).replace(/\.[^.]+$/, "");
  return s.cls;
}

const sinkOf = (patterns) => [{ patterns: [{ "pattern-either": patterns.map((p) => ({ pattern: p })) }, { "focus-metavariable": "$X" }] }];

/**
 * The rules for one pass after the first: for every new summary, request data reaching a call to it
 * (a finding), and a function's parameter reaching a call to it (the next pass's summary).
 */
export function hopRules(summaries, taintRulesById, hop) {
  const rules = [];
  const meta = new Map();
  let n = 0;
  for (const s of summaries) {
    const base = taintRulesById.get(s.base);
    if (!base) continue;
    const forms = callForms(s.lang, s);
    for (const [form, patterns] of Object.entries(forms)) {
      if (!patterns.length) continue;
      const id = `hop${hop}-${n++}`;
      meta.set(id, { summary: s, form });
      rules.push({
        id,
        mode: "taint",
        languages: base.languages,
        severity: form === "receiver" ? "WARNING" : "ERROR",
        message: "helper call",
        metadata: { category: base.metadata?.category },
        "pattern-sources": base["pattern-sources"],
        "pattern-sinks": sinkOf(patterns),
        ...(base["pattern-sanitizers"] ? { "pattern-sanitizers": base["pattern-sanitizers"] } : {}),
      });
      // Helpers of helpers follow only calls that resolve: a summary built on `$obj.query(x)` would
      // make every caller of every `query` a sink.
      if (form !== "receiver") {
        const sid = `hop${hop}-${n++}--summary`;
        meta.set(sid, { summary: s, form });
        rules.push(summaryRule(sid, base, sinkOf(patterns)));
      }
    }
  }
  return { rules, meta };
}

// ---------------------------------------------------------------------------------------------
// Reading results
// ---------------------------------------------------------------------------------------------

// The languages that write type arguments between a function's name and its bracket: `run<T>(x)`, and
// Rust's `run::<T>(x)`.
const TYPE_ARGUMENTS = new Set(["javascript", "typescript", "csharp", "kotlin", "c", "cpp", "rust"]);

/**
 * What a file in `lang` that calls one of `names` holds, as a regular expression, or null for no names.
 * Semgrep says what is a call, so `run<` is enough: looking for the `>` that closes it read the rest of
 * the text again for each `run<` in it.
 */
export function mentionOf(names, lang) {
  if (!names.length) return null;
  const any = [...new Set(names)].map((n) => n.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("|");
  return new RegExp(`(?<![\\w$])(?:${any})\\s*(?:(?:\\?\\.|::)\\s*)?[${TYPE_ARGUMENTS.has(lang) ? "(<" : "("}]`);
}

/** Where in `text` a result's offset is: Semgrep counts bytes, and a string is indexed by UTF-16 unit. */
export function charOffset(text, bytes) {
  if (Buffer.byteLength(text) === text.length) return bytes;
  return Buffer.from(text).subarray(0, bytes).toString().length;
}

/**
 * A summary from a summary rule's result, located in its file, or null. `readJs` gives a JavaScript or
 * TypeScript file as js-functions.mjs reads it, or null; `unplaced` is told of a helper in one that
 * could not be found there, since its callers are then not followed.
 */
export function toSummary(result, base, via, readText, readJs = () => null, unplaced = () => {}) {
  const [, name0, param] = String(result.extra?.message || "").split(SEP);
  if (!name0 || !param) return null;
  // `#run` is a class's private method.
  const last = name0.split(".").pop();
  const name = last.replace(/^#/, "");
  const lang = LANG_OF_EXT[path.extname(result.path)];
  if (!lang) return null;
  // A name in capitals after a `$` would be a metavariable in the patterns written from it.
  if (!(JS_LANGS.has(lang) ? /^(?!\$[A-Z_0-9]+$)[A-Za-z_$][\w$]*$/ : /^[A-Za-z_]\w*$/).test(name)) return null;
  const text = readText(result.path);
  if (text == null) return null;
  const js = JS_LANGS.has(lang) ? readJs(result.path) : null;
  const at = charOffset(text, result.start.offset);
  const def = js ? locateJs(js, name, param, at) : locate(text, name, param, at);
  if (!def) {
    if (JS_LANGS.has(lang)) unplaced(result.path, name);
    return null;
  }
  return {
    key: `${base}|${result.path}|${def.offset}|${def.index}`,
    base,
    category: result.extra?.metadata?.category,
    lang,
    name,
    param,
    file: result.path,
    defLine: def.line,
    defOffset: def.offset,
    index: def.index,
    shift: def.shift,
    cls: def.cls,
    hidden: last !== name,
    ofClass: Boolean(def.ofClass),
    bare: def.kind === "name", // in a script, a function under a name, and not one an object holds
    sinkAt: `${result.path}:${result.start.line}`,
    via, // the summary this one reaches through, for helpers of helpers
  };
}

export { LANG_OF_EXT, JS_LANGS, SEP };
