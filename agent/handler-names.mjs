// Which function a handler name in a JavaScript or Go route means.
//
// A route names its handler (`app.get("/x", handler)`, `mux.HandleFunc("/x", s.handleX)`), and the
// handler's body is where a check inside it is read. The name was looked up as the first function of
// that name anywhere in the project's files of the language, so with two files each defining
// `handler`, a route was credited with the other file's check: `GET /open`, whose own handler checks
// nothing, read as "a credential checked in the handler" because another file's `handler` checks an
// API key. Resolved now as the language resolves it, and a name that cannot be resolved has no body.
//
// JavaScript: a definition in the route's own file; else what the file imports under that name from a
// module of the project (`import { h } from "./h"`, `const h = require("./h")`, a default export,
// re-exports followed); `mod.h` for an imported module `mod`; and `obj.h` for anything else, a method
// named `h` in the file or in the project modules it imports, else the project's only method of that
// name, for an object passed in rather than imported. A package import is not the project's.
// Go: a function in the route's own package (its directory); `pkg.H` in the package `pkg` is imported
// from; a method value `s.H` on the type `s` is made or declared as (`s := &T{}`, `s := NewT()`,
// `var s T`, a parameter `s *T`), else the one method of that name in the route's package, else in
// the project packages it imports. JavaScript likewise reads `const s = new S()`.
//
// Each returns `{ file, at }`, the file and the offset of the definition, or null.

import path from "path";

const posix = path.posix;
const JS_EXT = [".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"];
const escapeRe = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

const memo = new WeakMap();
function cached(owner, kind, key, make) {
  if (!memo.has(owner)) memo.set(owner, new Map());
  const m = memo.get(owner);
  const k = `${kind}\0${key}`;
  if (!m.has(k)) m.set(k, make());
  return m.get(k);
}
const byRel = (project) => cached(project, "rel", "", () => new Map(project.map((f) => [f.rel, f])));

// --- JavaScript ---------------------------------------------------------------------------------

/** The project file a relative module specifier names from `from`, or null. */
function jsModuleFile(spec, from, project) {
  if (!spec.startsWith(".")) return null;
  const base = posix.normalize(posix.join(posix.dirname(from.rel), spec));
  // TypeScript imports "./h.js" for h.ts, and its compiler takes h.ts first; Node takes the file named.
  const stem = base.replace(/\.(?:js|mjs|cjs|jsx)$/, "");
  const fromTs = /\.[mc]?tsx?$/.test(from.rel);
  const files = byRel(project);
  const named = fromTs ? [stem + ".ts", stem + ".tsx", base] : [base];
  for (const c of [...named, ...JS_EXT.map((e) => stem + e), ...JS_EXT.map((e) => posix.join(base, `index${e}`))]) {
    if (files.has(c)) return files.get(c);
  }
  return null;
}

// `import CLAUSE from 'SPEC'`, matched as `import\s+(?!type\b)([\w$*{}\s,]+?)\s+from\s*['"]([^'"]+)['"]`
// matched it, and read in one pass. As a pattern, a clause was looked for from every `import` to the
// end of the run of characters a clause can hold, so a file of 15,000 `import` lines held the check
// for seconds. A quote ends that run, and the clause ends just before `from` and the quote, so the
// run's end decides where every clause in it ends, and is worked out once per run.
const CLAUSE_CHAR = /[\w$*{},\s]/;
const SPACE = /\s/;
function* importsIn(text) {
  const re = /\bimport(?!\stype\b)/g;
  let runFrom = -1;
  let runEnd = -1;
  let tail = null;
  let m;
  while ((m = re.exec(text))) {
    const at = m.index + 6;
    if (!SPACE.test(text[at] ?? "")) continue;
    if (!(runFrom <= at && at < runEnd)) {
      runFrom = runEnd = at;
      while (runEnd < text.length && CLAUSE_CHAR.test(text[runEnd])) runEnd++;
      tail = importTail(text, runEnd);
    }
    if (!tail) continue;
    // A clause of words ends at the last word before `from`. One of whitespace alone is two
    // characters long, as the pattern's other branch had it, with more whitespace before `from`.
    let clause;
    if (tail.spaceFrom > at) clause = text.slice(at, tail.spaceFrom);
    else if (tail.from - at >= 3) clause = text.slice(at, at + 2);
    else continue;
    yield [clause, tail.spec];
    re.lastIndex = tail.end;
  }
}
// What follows a run of clause characters ending at `end`, if it closes an import: the run's last
// word is `from`, after whitespace, and the quoted name comes next.
function importTail(text, end) {
  if (text[end] !== "'" && text[end] !== '"') return null;
  let i = end;
  while (SPACE.test(text[i - 1] ?? "")) i--;
  const from = i - 4;
  if (from < 0 || text.slice(from, i) !== "from") return null;
  let spaceFrom = from;
  while (SPACE.test(text[spaceFrom - 1] ?? "")) spaceFrom--;
  if (spaceFrom === from) return null;
  let close = end + 1;
  while (close < text.length && text[close] !== "'" && text[close] !== '"') close++;
  if (close >= text.length || close === end + 1) return null;
  return { spaceFrom, from, spec: text.slice(end + 1, close), end: close + 1 };
}

/** What a file's `import ... from` statements name: exported for its test. */
export function jsImportFrom(text, out = new Map()) {
  for (const [clause, spec] of importsIn(text)) {
    // The first `{...}`. Written `/\{([^}]*)\}/`, a clause of 30,000 `{` took six seconds.
    const open = clause.indexOf("{");
    const close = open < 0 ? -1 : clause.indexOf("}", open);
    const braces = close < 0 ? null : clause.slice(open + 1, close);
    const rest = close < 0 ? clause : clause.slice(0, open) + clause.slice(close + 1);
    const ns = /\*\s*as\s+([\w$]+)/.exec(rest);
    if (ns) out.set(ns[1], { spec, imported: "*" });
    const def = /^\s*([\w$]+)\s*(?:,|$)/.exec(rest.replace(/\*\s*as\s+[\w$]+/, ""));
    if (def) out.set(def[1], { spec, imported: "default" });
    for (const part of braces === null ? [] : braces.split(",")) {
      const [orig, alias] = part.trim().replace(/^type\s+/, "").split(/\s+as\s+/);
      if (orig) out.set(alias || orig, { spec, imported: orig });
    }
  }
  return out;
}

/** The names a file imports: local name -> { spec, imported } with imported a name, "default", "*" or "module". */
function jsImportsOf(file) {
  return cached(file, "imports", "", () => {
    const out = jsImportFrom(file.text);
    for (const m of file.text.matchAll(/\b(?:const|let|var)\s+([\w$]+)\s*=\s*require\s*\(\s*['"]([^'"]+)['"]\s*\)(\s*\.\s*([\w$]+))?/g)) {
      out.set(m[1], { spec: m[2], imported: m[4] || "module" });
    }
    for (const m of file.text.matchAll(/\b(?:const|let|var)\s*\{([^}]*)\}\s*=\s*require\s*\(\s*['"]([^'"]+)['"]\s*\)/g)) {
      for (const part of m[1].split(",")) {
        const [orig, alias] = part.trim().split(/\s*:\s*/);
        if (orig) out.set(alias || orig, { spec: m[2], imported: orig });
      }
    }
    return out;
  });
}

// A definition of `name`. The generator star takes the whitespace after it: `function\s*\*?\s*`
// could split one run of spaces between its two \s*, and a `function` before 30000 spaces took
// seconds. Exported for its test.
export function jsOwnDefinitionPattern(name) {
  const n = escapeRe(name);
  return new RegExp(
    `(?:^|[^\\w$.])(?:export\\s+)?(?:async\\s+)?function\\s*(?:\\*\\s*)?${n}\\s*\\(|(?:^|[^\\w$.])(?:export\\s+)?(?:const|let|var)\\s+${n}\\s*=|(?:^|[^\\w$])(?:module\\s*\\.\\s*)?exports\\s*\\.\\s*${n}\\s*=`,
    "m"
  );
}

/** Where a file itself defines `name`: a function, a const/let/var, or `exports.name =`. */
function jsOwnDefinition(name, file) {
  return cached(file, "own", name, () => {
    const m = jsOwnDefinitionPattern(name).exec(file.text);
    return m ? m.index + (/^[^\w$]/.test(m[0]) ? 1 : 0) : -1;
  });
}

// Where a method found at `at` begins, as the earlier pattern `(?:^|[{;,]|\n)\s*name` placed it: the
// `{`, `;` or `,` before it with only whitespace between, or else the first line break in that
// whitespace (a `\n` itself, or the place after another line terminator, where `^` matched), not
// before `from`; -1 when something else comes before it (`x.name(`).
const LINE_TERMINATOR = /[\n\r\u2028\u2029]/;
function methodStart(text, at, from) {
  let i = at - 1;
  let line = -1;
  for (; i >= from && /\s/.test(text[i]); i--) {
    if (text[i] === "\n") line = i;
    else if (LINE_TERMINATOR.test(text[i])) line = i + 1;
  }
  if (i >= from && "{;,".includes(text[i])) return i;
  // The start of the text is the start of a line. After a match, `from` is past the `{` it ended on.
  if (i < 0) return 0;
  return line;
}

/** Every method `name(...) {` in a class body or object literal in the file. */
export function jsMethods(name, file) {
  return cached(file, "methods", name, () => {
    if (!file.text.includes(name)) return [];
    // Found by the name, then placed by what comes before it: written `(?:^|[{;,]|\n)\s*name`, every
    // newline in a run of them began a match that read to the end of the run. The parameter list
    // `\([^)]*\)` ends at the first `)` after its `(`, the same one for every name before that `)`,
    // so it is looked for once and not from each name: `foo(` written 30,000 times took seconds.
    const text = file.text;
    const re = new RegExp(`(?:async\\s+)?${escapeRe(name)}\\s*\\(`, "g");
    const out = [];
    let from = 0;
    let close = -1;
    let body = -1;
    let m;
    while ((m = re.exec(text))) {
      const open = m.index + m[0].length;
      if (close < open) {
        close = text.indexOf(")", open);
        // With no `)` after this `(`, there is none after a later one either.
        if (close < 0) break;
        let i = close + 1;
        while (SPACE.test(text[i] ?? "")) i++;
        body = text[i] === "{" ? i + 1 : -1;
      }
      const at = body < 0 ? -1 : methodStart(text, m.index, from);
      if (at < 0) {
        re.lastIndex = m.index + 1;
        continue;
      }
      out.push({ file, at });
      from = re.lastIndex = body;
    }
    return out;
  });
}

// The one definition among these, or null: two methods of one name on different objects are the
// ambiguity this file exists to refuse, whichever of them was found first.
const onlyOne = (defs) => (defs.length === 1 ? defs[0] : null);

/** The text span of `class C ... { ... }` in a file, or null. */
function jsClassSpan(name, file) {
  const m = new RegExp(`\\bclass\\s+${escapeRe(name)}\\b[^{]*\\{`).exec(file.text);
  if (!m) return null;
  let depth = 0;
  for (let i = m.index + m[0].length - 1; i < file.text.length; i++) {
    if (file.text[i] === "{") depth++;
    else if (file.text[i] === "}" && --depth === 0) return { file, from: m.index, to: i };
  }
  return null;
}

/** The class a receiver is made from in this file, `const y = new Y(...)`: where class Y is. */
function jsClassOf(receiver, file, project, depth) {
  const m = new RegExp(`\\b(?:const|let|var)\\s+${escapeRe(receiver)}\\s*=\\s*new\\s+([\\w$]+)\\s*\\(`).exec(file.text);
  if (!m) return null;
  const here = jsClassSpan(m[1], file);
  if (here) return here;
  const imp = jsImportsOf(file).get(m[1]);
  const target = imp && jsModuleFile(imp.spec, file, project);
  if (!target || depth > 4) return null;
  if (imp.imported === "default" || imp.imported === "module") {
    const d = /\b(?:export\s+default|module\s*\.\s*exports\s*=)\s*(?:class\s+)?([\w$]+)/.exec(target.text);
    return d ? jsClassSpan(d[1], target) : null;
  }
  return jsClassSpan(imp.imported, target);
}

/** What a module exports as `name` ("default" for its default export). */
function jsExported(name, file, project, depth) {
  if (depth > 4) return null;
  const t = file.text;
  if (name === "default") {
    let m = /\bexport\s+default\s+(?:async\s+)?(?:function\b|\([^)]*\)\s*=>|[\w$]+\s*=>)/.exec(t) || /\bmodule\s*\.\s*exports\s*=\s*(?:async\s+)?(?:function\b|\([^)]*\)\s*=>)/.exec(t);
    if (m) return { file, at: m.index };
    m = /\bexport\s+default\s+([\w$]+)\s*;?\s*$/m.exec(t) || /\bmodule\s*\.\s*exports\s*=\s*([\w$]+)\s*;?\s*$/m.exec(t);
    return m ? jsResolve(m[1], null, file, project, depth + 1) : null;
  }
  const own = jsOwnDefinition(name, file);
  if (own >= 0) return { file, at: own };
  // `module.exports = { list: listAll }`, and `export { listAll as list }` with no `from`.
  const n = escapeRe(name);
  let m = new RegExp(`\\bmodule\\s*\\.\\s*exports\\s*=\\s*\\{[^}]*\\b${n}\\s*:\\s*([\\w$]+)`).exec(t) || new RegExp(`\\bexport\\s*\\{[^}]*\\b([\\w$]+)\\s+as\\s+${n}\\b[^}]*\\}(?!\\s*from)`).exec(t);
  if (m) return jsResolve(m[1], null, file, project, depth + 1);
  for (const r of t.matchAll(/\bexport\s*\{([^}]*)\}\s*from\s*['"]([^'"]+)['"]/g)) {
    for (const part of r[1].split(",")) {
      const [orig, alias] = part.trim().split(/\s+as\s+/);
      if ((alias || orig) !== name) continue;
      const target = jsModuleFile(r[2], file, project);
      return target ? jsExported(orig, target, project, depth + 1) : null;
    }
  }
  for (const r of t.matchAll(/\bexport\s*\*\s*from\s*['"]([^'"]+)['"]/g)) {
    const target = jsModuleFile(r[1], file, project);
    const found = target && jsExported(name, target, project, depth + 1);
    if (found) return found;
  }
  // Re-exported from what the file imports: `import { h } from "./h"; export { h }`.
  return jsImportsOf(file).has(name) ? jsResolve(name, null, file, project, depth + 1) : null;
}

/** The definition a JavaScript handler `receiver.name` (receiver may be null) refers to from `file`. */
export function jsResolve(name, receiver, file, project, depth = 0) {
  if (depth > 4 || !file) return null;
  const imports = jsImportsOf(file);
  if (receiver) {
    const imp = imports.get(receiver);
    if (imp && imp.imported !== "*" && imp.imported !== "module" && imp.imported !== "default") return null;
    if (imp) {
      const target = jsModuleFile(imp.spec, file, project);
      return target ? jsExported(name, target, project, depth + 1) : null;
    }
    // An instance of a class this file names, `const y = new Y()`: that class's method.
    const cls = jsClassOf(receiver, file, project, depth);
    if (cls) return onlyOne(jsMethods(name, cls.file).filter((d) => d.at > cls.from && d.at < cls.to));
    // An object or instance: the method of that name here; else among the project modules this
    // file imports; else, for an object passed in rather than imported (`createApp({ svc })`, wired
    // by another file), in the project. At each step there must be exactly one, or none is taken.
    const here = jsMethods(name, file);
    if (here.length) return onlyOne(here);
    const targets = [...new Set([...imports.values()].map((i) => jsModuleFile(i.spec, file, project)).filter(Boolean))];
    const imported = targets.flatMap((t) => jsMethods(name, t));
    if (imported.length) return onlyOne(imported);
    return onlyOne(project.flatMap((f) => jsMethods(name, f)));
  }
  const own = jsOwnDefinition(name, file);
  if (own >= 0) return { file, at: own };
  const imp = imports.get(name);
  if (!imp) return null;
  const target = jsModuleFile(imp.spec, file, project);
  return target ? jsExported(imp.imported === "module" ? "default" : imp.imported, target, project, depth + 1) : null;
}

// --- Go -----------------------------------------------------------------------------------------

/** The import paths a Go file names, by the name it uses them under. */
function goImportsOf(file) {
  return cached(file, "goimports", "", () => {
    const out = new Map();
    const specs = [];
    // Each `import (` to the next `)`, found from where the last one ended: once there is no `)`,
    // no later block closes either.
    const block = /\bimport\s*\(/g;
    for (let m; (m = block.exec(file.text)); ) {
      const close = file.text.indexOf(")", block.lastIndex);
      if (close === -1) break;
      // One at a time: a block of many lines spread into one call would overflow the stack.
      for (const line of file.text.slice(block.lastIndex, close).split("\n")) specs.push(line);
      block.lastIndex = close + 1;
    }
    for (const m of file.text.matchAll(/\bimport\s+((?:[\w.]+\s+)?"[^"]+")/g)) specs.push(m[1]);
    for (const s of specs) {
      // One run of space before the path, whether or not a name comes first, so a line of spaces is
      // not split two ways at every place.
      const m = /^\s*(?:([\w.]+)\s*)?"([^"]+)"/.exec(s);
      if (!m) continue;
      const last = m[2].split("/").filter((p) => !/^v\d+$/.test(p)).pop();
      out.set(m[1] && m[1] !== "_" && m[1] !== "." ? m[1] : last, m[2]);
    }
    return out;
  });
}

/** The project directory an import path names: the longest one it ends with. */
function goPackageDir(importPath, project) {
  const dirs = cached(project, "godirs", "", () => [...new Set(project.map((f) => posix.dirname(f.rel)))]);
  let best = null;
  for (const d of dirs) {
    if ((importPath === d || importPath.endsWith(`/${d}`)) && (!best || d.length > best.length)) best = d;
  }
  return best;
}
const goPackage = (dir, project) => cached(project, "gopkg", dir, () => project.filter((f) => posix.dirname(f.rel) === dir));

// Each match in the files' text, or in what `view` gives for each file. `end` is where it ends.
function goAll(re, files, view = (f) => f.text) {
  const g = new RegExp(re.source, "g");
  return files.flatMap((f) => [...view(f).matchAll(g)].map((m) => ({ file: f, at: m.index, end: m.index + m[0].length })));
}
// A function name is unique in a package; a method name may be on several types, and then which one
// a method value means is not read.
const goFind = (re, files, view) => goAll(re, files, view)[0] || null;
const goOne = (re, files, view) => {
  const all = goAll(re, files, view);
  return all.length === 1 ? all[0] : null;
};

// Each name's first `func name(` or `func name[` in the files, in order, as goFind(\bfunc\s+name\s*[[(])
// finds it, found in one pass a package and view rather than once a name.
const GO_FUNC_NAMED = /\bfunc\s+([\p{L}\p{N}_]+)\s*[[(]/gu;
const goIndexes = new WeakMap();
const goIndex = (files, view, kind, make) => {
  if (!goIndexes.has(files)) goIndexes.set(files, new Map());
  const byView = goIndexes.get(files);
  const key = view ?? goIndex;
  if (!byView.has(key)) byView.set(key, {});
  return (byView.get(key)[kind] ??= make());
};
const goFuncs = (files, view) =>
  goIndex(files, view, "funcs", () => {
    const out = new Map();
    for (const f of files) {
      for (const m of (view ? view(f) : f.text).matchAll(GO_FUNC_NAMED)) {
        if (!out.has(m[1])) out.set(m[1], { file: f, at: m.index, end: m.index + m[0].length });
      }
    }
    return out;
  });
// The variables a package declares that may hold a function, and what says which function: a `func`
// literal given to it (`name = func(`, `name := func(`, `var name = func(`, or one of several names
// given values together, `name, n := func(...) {...}, 1`), or a `func` type it is declared with
// (`var name func(Config) http.HandlerFunc`, a parameter `name func(http.Handler) http.Handler`,
// or a named type, `name Middleware`). Each is `{ name, file, at }`, with `end` just past the `(`
// its parameters open with, or `typeName`. One declared in a function's body, by `var`, `:=` or
// as a parameter, is that block's own: `scoped` keeps it with the block's `from` and `to`, and a
// `case` or `default` clause is a block of its own. `top` keeps the package's, and what a
// function assigns to them (`authCallback = func(` in `init`). One pass a package and view.
const goIdentAt = (text, i) => {
  let j = i;
  while (j < text.length && /\w/.test(text[j])) j++;
  return j > i && !/\d/.test(text[i]) ? j : i;
};
const goSkipSpace = (text, i) => {
  while (text[i] === " " || text[i] === "\t") i++;
  return i;
};
const goSkipBlank = (text, i) => {
  while (i < text.length && /\s/.test(text[i])) i++;
  return i;
};
// The bracket each opening bracket closes at.
function goBrackets(text) {
  const closeAt = new Map();
  const open = [];
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (c === "(" || c === "[" || c === "{") open.push(i);
    else if ((c === ")" || c === "]" || c === "}") && open.length) closeAt.set(open.pop(), i);
  }
  return closeAt;
}
// The names before an assignment at `q`, `a, b`, each `{ name, at }`; null when one is not a name.
function goNamesBefore(text, q) {
  const names = [];
  let k = q;
  for (;;) {
    while (k > 0 && (text[k - 1] === " " || text[k - 1] === "\t")) k--;
    let s = k;
    while (s > 0 && /\w/.test(text[s - 1])) s--;
    if (s === k || /\d/.test(text[s]) || text[s - 1] === ".") return null;
    names.push({ name: text.slice(s, k), at: s });
    k = s;
    while (k > 0 && (text[k - 1] === " " || text[k - 1] === "\t")) k--;
    if (text[k - 1] !== ",") return names.reverse();
    k--;
  }
}
// Where each value of a list from `p` starts, to the end of its statement: a line, unless it ends in
// a comma, a `;`, an `=`, or a bracket that closes what it is in. `end` is where it stopped.
function goValuesAfter(text, p, closeAt, limit = text.length) {
  const starts = [p];
  let last = "";
  let i = p;
  for (; i < limit; i++) {
    const c = text[i];
    if (c === "\n" && last !== ",") break;
    if (c === ";" || c === "=" || c === ")" || c === "]" || c === "}") break;
    if (c === "(" || c === "[" || c === "{") {
      const e = closeAt.get(i);
      if (e === undefined) break;
      i = e;
      last = c;
      continue;
    }
    if (c === ",") starts.push(i + 1);
    if (!/\s/.test(c)) last = c;
  }
  return { starts, end: i };
}
// A `func` at `at`: where its parameters open and close, and its body's `{`, or null for a type.
function goSignature(text, at, closeAt) {
  let i = goSkipSpace(text, at + 4);
  if (text[i] === "(") {
    // `func (r T) name(`: a method's receiver first.
    const after = goSkipSpace(text, (closeAt.get(i) ?? text.length) + 1);
    // A method has a name, not a keyword, and no type parameters; a literal's result is a type,
    // `func() func(http.Handler) http.Handler {`.
    const named = goIdentAt(text, after);
    const then = goSkipSpace(text, named);
    if (named > after && text[then] === "(" && !/^(?:func|map|chan|interface|struct)$/.test(text.slice(after, named))) i = then;
  } else {
    const named = goIdentAt(text, i);
    if (named === i) return null;
    i = goSkipSpace(text, named);
    if (text[i] === "[") i = goSkipSpace(text, (closeAt.get(i) ?? text.length) + 1);
    if (text[i] !== "(") return null;
  }
  const close = closeAt.get(i);
  if (close === undefined) return null;
  const body = goResultsEnd(text, close, closeAt);
  return body === undefined ? null : { open: i, close, body };
}
// After a parameter list closing at `close`, the results, to the body's `{` on the same line: its
// place, null where the line ends first, or undefined where a bracket does not close. An
// `interface{}` or `struct{...}` is a type. A scan that reaches a later bracket goes on from where it
// closes as a scan from there would, so each such place is given the same answer, and a line of
// `func()` is read once, not once for each.
const goResultsMemo = new WeakMap();
function goResultsEnd(text, close, closeAt) {
  let memo = goResultsMemo.get(closeAt);
  if (!memo) goResultsMemo.set(closeAt, (memo = new Map()));
  if (memo.has(close)) return memo.get(close);
  const passed = [close];
  let found;
  for (let k = close + 1; k < text.length; k++) {
    const c = text[k];
    if (c === "(" || c === "[" || (c === "{" && /\b(?:interface|struct)\s*$/.test(text.slice(Math.max(0, k - 12), k)))) {
      const e = closeAt.get(k);
      if (e === undefined) break;
      if (memo.has(e)) {
        found = memo.get(e);
        break;
      }
      passed.push(e);
      k = e;
    } else if (c === "{") {
      found = k;
      break;
    } else if (c === "\n" || c === "," || c === ")" || c === ";" || c === "=" || c === "}" || c === "]") {
      found = null;
      break;
    }
  }
  for (const p of passed) memo.set(p, found);
  return found;
}
// A value at `p` that is a `func` literal, not called where it is: where its parameters open.
function goLiteralAt(text, p, closeAt) {
  const s = goSkipBlank(text, p);
  if (!text.startsWith("func", s) || /\w/.test(text[s + 4] ?? "")) return null;
  const sig = goSignature(text, s, closeAt);
  if (!sig || sig.body === null || sig.open !== goSkipSpace(text, s + 4)) return null;
  const bodyEnd = closeAt.get(sig.body);
  if (bodyEnd === undefined || text[goSkipSpace(text, bodyEnd + 1)] === "(") return null;
  return sig.open;
}
// What a type at [from, to) says: a `func` type's parameters, or a named type.
function goTypeKind(text, from, to) {
  let s = goSkipBlank(text, from);
  if (text.startsWith("...", s)) s = goSkipBlank(text, s + 3);
  const type = text.slice(s, to).trim();
  if (/^func\s*\(/.test(type)) return { end: text.indexOf("(", s) + 1 };
  const named = /^\*?\s*([A-Za-z_]\w*(?:\s*\.\s*[A-Za-z_]\w*)?)$/.exec(type);
  return named ? { typeName: named[1].replace(/\s+/g, "") } : null;
}
// A parameter list's names, each with what its type says: `(a, b func(Config) http.Handler, c T)`.
function goParams(text, open, close, closeAt) {
  const out = [];
  let waiting = [];
  let start = open + 1;
  const piece = (from, to) => {
    const s = goSkipBlank(text, from);
    const named = goIdentAt(text, s);
    if (named === s) return void (waiting = []);
    const t = goSkipBlank(text, named);
    if (t >= to) return void waiting.push({ name: text.slice(s, named), at: s });
    if (text[named] === "." || !/\s/.test(text[named])) return void (waiting = []);
    const kind = goTypeKind(text, t, to);
    for (const p of [...waiting, { name: text.slice(s, named), at: s }]) if (kind) out.push({ ...p, ...kind });
    waiting = [];
  };
  for (let i = open + 1; i < close; i++) {
    const c = text[i];
    if (c === "(" || c === "[" || c === "{") {
      const e = closeAt.get(i);
      if (e === undefined || e > close) break;
      i = e;
    } else if (c === ",") {
      piece(start, i);
      start = i + 1;
    }
  }
  piece(start, close);
  return out;
}
const goLiterals = (files, view) =>
  goIndex(files, view, "literals", () => {
    const top = new Map();
    const scoped = new Map();
    for (const f of files) {
      const text = view ? view(f) : f.text;
      const closeAt = goBrackets(text);
      const found = [];
      // Each says what it is: `end` or `typeName`, or neither, a name declared from something else.
      // `in` is where it is declared, when that is not where its name is: a parameter, in its body.
      const declare = (name, at, kind, declares, inside = at) => found.push({ name, file: f, at, in: inside, declares, ...kind });
      const value = (starts, k, end) => {
        if (k >= starts.length) return null;
        const open = goLiteralAt(text, starts[k], closeAt);
        return open === null || open >= end ? null : { end: open + 1 };
      };
      const taken = new Set();
      // `a, b := x, y`.
      for (const m of text.matchAll(/:=/g)) {
        taken.add(m.index + 1);
        const names = goNamesBefore(text, m.index);
        if (!names) continue;
        const { starts, end } = goValuesAfter(text, m.index + 2, closeAt);
        names.forEach((n, k) => declare(n.name, n.at, value(starts, k, end), true));
      }
      // `var a, b T = x, y`, alone or in a `var ( )` group.
      const spec = (from, limit, at) => {
        let i = goSkipBlank(text, from);
        const names = [];
        for (;;) {
          const e = goIdentAt(text, i);
          if (e === i) break;
          names.push({ name: text.slice(i, e), at: at ?? i });
          i = goSkipSpace(text, e);
          if (text[i] !== ",") break;
          i = goSkipBlank(text, i + 1);
        }
        const { end: typeEnd } = goValuesAfter(text, i, closeAt, limit);
        const type = text.slice(i, typeEnd).trim() ? goTypeKind(text, i, typeEnd) : null;
        let end = typeEnd;
        let values = null;
        if (text[typeEnd] === "=" && text[typeEnd + 1] !== "=") {
          taken.add(typeEnd);
          values = goValuesAfter(text, typeEnd + 1, closeAt, limit);
          end = values.end;
        }
        names.forEach((n, k) => declare(n.name, n.at, type ?? (values && value(values.starts, k, values.end)), true));
        return end;
      };
      for (const m of text.matchAll(/\bvar\b/g)) {
        if (text[m.index - 1] === ".") continue;
        const i = goSkipSpace(text, m.index + 3);
        if (text[i] !== "(") {
          spec(i, text.length, m.index);
          continue;
        }
        const close = closeAt.get(i) ?? text.length;
        for (let k = i + 1; k < close; ) {
          k = goSkipBlank(text, k);
          if (k >= close) break;
          const end = spec(k, close);
          k = Math.max(end, k) + 1;
        }
      }
      // `a, b = func(...)`: the first name is given the literal; a field (`s.a = func(`) is not read.
      for (const m of text.matchAll(/=\s*func\s*\(/g)) {
        if (taken.has(m.index) || "=!<>:+-*/%&|^".includes(text[m.index - 1])) continue;
        const names = goNamesBefore(text, m.index);
        const open = goLiteralAt(text, m.index + 1, closeAt);
        if (names && open !== null) declare(names[0].name, names[0].at, { end: open + 1 }, false);
      }
      // A function's parameters, and its results where they are named, declared at the start of its body.
      for (const m of text.matchAll(/\bfunc\b/g)) {
        if (text[m.index - 1] === ".") continue;
        const sig = goSignature(text, m.index, closeAt);
        if (!sig || sig.body === null) continue;
        const results = goSkipSpace(text, sig.close + 1);
        const lists = [[sig.open, sig.close]];
        if (text[results] === "(") lists.push([results, closeAt.get(results)]);
        for (const [open, close] of lists) {
          for (const { name, at, ...kind } of goParams(text, open, close, closeAt)) declare(name, at, kind, true, sig.body + 1);
        }
      }
      found.sort((a, b) => a.in - b.in);
      // The block each is in, in one pass over the file: braces, and a `case` or `default` clause,
      // which runs to the next clause or its switch's end. `named` holds the names each has declared.
      const open = [];
      const named = new Map();
      const waiting = new Map();
      const close = (o, i) => {
        named.delete(o);
        for (const d of waiting.get(o) ?? []) d.to = i;
        waiting.delete(o);
      };
      const clause = (i) =>
        open.length && text[i - 1] !== "." && !/\w/.test(text[i - 1] ?? "") &&
        ((text.startsWith("case", i) && !/\w/.test(text[i + 4] ?? "")) || (text.startsWith("default", i) && !/\w/.test(text[i + 7] ?? "")));
      let next = 0;
      for (let i = 0; i <= text.length && (next < found.length || waiting.size); i++) {
        for (; next < found.length && found[next].in === i; next++) {
          const d = found[next];
          const o = open.at(-1)?.at;
          if (o !== undefined && d.declares) named.get(o).add(d.name);
          if (d.end === undefined && d.typeName === undefined) continue;
          d.from = d.declares ? o : open.findLast((b) => named.get(b.at).has(d.name))?.at;
          if (d.from === undefined) {
            if (!top.has(d.name)) top.set(d.name, d);
            continue;
          }
          if (!waiting.has(d.from)) waiting.set(d.from, []);
          waiting.get(d.from).push(d);
        }
        const c = text[i];
        if (c === "{") {
          open.push({ at: i });
          named.set(i, new Set());
        } else if (c === "}" && open.length) {
          if (open.at(-1).clause) close(open.pop().at, i);
          if (open.length) close(open.pop().at, i);
        } else if ((c === "c" || c === "d") && clause(i)) {
          if (open.at(-1).clause) close(open.pop().at, i);
          open.push({ at: i, clause: true });
          named.set(i, new Set());
        }
      }
      for (const ds of waiting.values()) for (const d of ds) d.to = text.length;
      for (const d of found) {
        if (d.from === undefined) continue;
        if (!scoped.has(d.name)) scoped.set(d.name, []);
        scoped.get(d.name).push(d);
      }
    }
    return { top, scoped };
  });
// The variable that `name`, at `at` in `file`, is: the one in the innermost block around it, the
// first there; or null.
function goLocalLiteral(files, view, name, file, at) {
  let best = null;
  for (const d of goLiterals(files, view).scoped.get(name) ?? []) {
    if (d.file !== file || at <= d.from || at > d.to) continue;
    if (!best || d.from > best.from) best = d;
  }
  return best;
}
// A variable's declaration as a function's: one of a named type is that type's `func`
// (`type Middleware func(http.Handler) http.Handler`), in its package; null when that is not found.
function goFunctionOf(d, file, project, view) {
  if (!d?.typeName) return d ?? null;
  const [a, b] = d.typeName.split(".");
  let files = goPackage(posix.dirname(d.file.rel), project);
  if (b) {
    const imp = goImportsOf(d.file).get(a);
    const dir = imp && goPackageDir(imp, project);
    if (!dir) return null;
    files = goPackage(dir, project);
  }
  return goFind(new RegExp(`\\btype\\s+${escapeRe(b ?? a)}\\s*=?\\s*func\\s*\\(`), files, view);
}

/** The package directory a Go type or function name `T` / `pkg.T`, read in `file`, is in. */
function goNamed(ref, file, project) {
  const [a, b] = ref.split(".");
  if (!b) return { name: a, dir: posix.dirname(file.rel) };
  const imp = goImportsOf(file).get(a);
  const dir = imp && goPackageDir(imp, project);
  return dir ? { name: b, dir } : null;
}

/** The type of a receiver variable in this file, from how it is made or declared, or null. */
function goTypeOf(receiver, file, project) {
  const r = escapeRe(receiver);
  const t = file.text;
  let m = new RegExp(`\\b${r}\\s*:?=\\s*&?\\s*([\\w.]+)\\s*\\{`).exec(t) || new RegExp(`\\bvar\\s+${r}\\s+\\*?([\\w.]+)`).exec(t) || new RegExp(`[(,]\\s*${r}\\s+\\*?([\\w.]+)\\s*[,)]`).exec(t);
  if (m) return goNamed(m[1], file, project);
  // `h := NewHandler(...)`: the type the constructor's signature returns.
  m = new RegExp(`\\b${r}\\s*:?=\\s*([\\w.]+)\\s*\\(`).exec(t);
  const ctor = m && goNamed(m[1], file, project);
  if (!ctor) return null;
  const def = goFind(new RegExp(`\\bfunc\\s+${escapeRe(ctor.name)}\\s*\\([^)]*\\)\\s*\\(?\\s*\\*?\\s*([\\w.]+)`), goPackage(ctor.dir, project));
  if (!def) return null;
  const ret = new RegExp(`\\bfunc\\s+${escapeRe(ctor.name)}\\s*\\([^)]*\\)\\s*\\(?\\s*\\*?\\s*([\\w.]+)`).exec(def.file.text.slice(def.at))[1];
  return goNamed(ret, def.file, project);
}

/**
 * The definition a Go handler `receiver.name` (receiver may be null) refers to from `file`. With
 * `view`, each file is read as that gives it (its comments blanked, say), and with `literals`, a
 * variable given a `func` literal (`var name = func(`, `name := func(`) is a function's definition
 * too, where no `func name(` is found. One given it in a block is the definition only for a name
 * read at `at` in that block of `file`, where it comes before a `func name(`; with no `at`, never.
 * `end` is just past the `(` or `[` the parameters open with.
 */
export function goResolve(name, receiver, file, project, { view, literals = false, at } = {}) {
  const n = escapeRe(name);
  // A receiver has no brackets in it, so the search from each `func (` stops at the next one, and a
  // run of `func(` with no `)` is not searched to the end of the file from each.
  const method = new RegExp(`\\bfunc\\s*\\([^()]*\\)\\s*${n}\\s*\\(`);
  const declared = (files) => goFuncs(files, view).get(name) || (literals ? goFunctionOf(goLiterals(files, view).top.get(name), file, project, view) : null) || null;
  const own = goPackage(posix.dirname(file.rel), project);
  const imports = goImportsOf(file);
  if (!receiver) return (literals && at !== undefined && goFunctionOf(goLocalLiteral(own, view, name, file, at), file, project, view)) || declared(own);
  if (imports.has(receiver)) {
    const dir = goPackageDir(imports.get(receiver), project);
    return dir ? declared(goPackage(dir, project)) : null;
  }
  // A method of the receiver's own type, where its type is read; else the one method of that name.
  const type = goTypeOf(receiver, file, project);
  if (type) {
    const own = new RegExp(`\\bfunc\\s*\\(\\s*\\w*\\s*\\*?\\s*${escapeRe(type.name)}\\s*(?:\\[[^\\][()]*\\])?\\s*\\)\\s*${n}\\s*\\(`);
    return goOne(own, goPackage(type.dir, project), view);
  }
  const here = goAll(method, own, view);
  if (here.length) return here.length === 1 ? here[0] : null;
  const dirs = [...new Set([...imports.values()].map((p) => goPackageDir(p, project)).filter(Boolean))];
  return goOne(method, dirs.flatMap((d) => goPackage(d, project)), view);
}
