// Three patterns that resolve a JavaScript handler's name could split one run of whitespace between
// quantifiers next to each other, and are now read in one pass. Each is checked against the pattern
// it replaced, kept here as the reference, on strings built from the pieces each one reads.
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "child_process";
import { mkdtempSync, rmSync } from "fs";
import { tmpdir } from "os";
import path from "path";
import { fileURLToPath } from "url";
import { goResolve, jsImportFrom, jsMethods, jsOwnDefinitionPattern } from "./handler-names.mjs";

// How the import statements were read before, as it was written.
function oldImportFrom(text) {
  const out = new Map();
  for (const m of text.matchAll(/\bimport\s+(?!type\b)([\w$*{}\s,]+?)\s+from\s*['"]([^'"]+)['"]/g)) {
    const clause = m[1];
    const spec = m[2];
    const braces = /\{([^}]*)\}/.exec(clause);
    const rest = clause.replace(/\{[^}]*\}/, "");
    const ns = /\*\s*as\s+([\w$]+)/.exec(rest);
    if (ns) out.set(ns[1], { spec, imported: "*" });
    const def = /^\s*([\w$]+)\s*(?:,|$)/.exec(rest.replace(/\*\s*as\s+[\w$]+/, ""));
    if (def) out.set(def[1], { spec, imported: "default" });
    for (const part of braces ? braces[1].split(",") : []) {
      const [orig, alias] = part.trim().replace(/^type\s+/, "").split(/\s+as\s+/);
      if (orig) out.set(alias || orig, { spec, imported: orig });
    }
  }
  return out;
}
const oldOwnDefinition = (n) =>
  new RegExp(
    `(?:^|[^\\w$.])(?:export\\s+)?(?:async\\s+)?function\\s*\\*?\\s*${n}\\s*\\(|(?:^|[^\\w$.])(?:export\\s+)?(?:const|let|var)\\s+${n}\\s*=|(?:^|[^\\w$])(?:module\\s*\\.\\s*)?exports\\s*\\.\\s*${n}\\s*=`,
    "m"
  );
const oldMethods = (name, text) =>
  [...text.matchAll(new RegExp(`(?:^|[{;,]|\\n)\\s*(?:async\\s+)?${name}\\s*\\([^)]*\\)\\s*\\{`, "gm"))].map((m) => m.index);

// A fixed sequence, so a failure names a string that fails again. The multiplication is Math.imul's:
// as a double the product passes 2^53 and loses its low bits, and the sequence then repeats early.
function strings(pieces, count, longest) {
  let seed = 12345;
  const next = () => (seed = (Math.imul(seed, 1103515245) + 12345) & 0x7fffffff) / 0x7fffffff;
  const out = [];
  for (let i = 0; i < count; i++) {
    let s = "";
    for (let k = Math.floor(next() * longest); k > 0; k--) s += pieces[Math.floor(next() * pieces.length)];
    out.push(s);
  }
  assert.ok(new Set(out).size > count / 2, `${new Set(out).size} different strings in ${count}`);
  return out;
}

test("an import clause names what the earlier pattern had it name", () => {
  const pieces = ["import", "import ", "import  ", "type", "type ", " ", "  ", "\n", "\t", "a", "b1", "$c", "{", "}",
    "{ a }", "{ a, b as c }", "{ type T }", "*", "* as ns", "as", ",", "from", " from ", "from'x'", " from 'x'",
    ' from "./y"', "'", '"', "x", ";", "(", "export", ".", "\r", "\u00a0", "\u2028", "{ a", "b }", "}{", "* as", "as b"];
  const fixed = ["import a from 'x'", "import { a, b as c } from './y'", "import * as ns from 'x'", "import a, { b } from 'x'",
    "import type { T } from 'x'", "import  type { T } from 'x'", "import\ntype { T } from 'x'", "import typed from 'x'",
    "import   from 'x'", "import  from 'x'", "import   from \"import  type from 'x'", "import   from from 'x'", "import  from \"import a from 'x'", "import a\n  from\n'x'", "import a from 'x';import b from 'y'", "import { type T, a } from 'x'",
    "import {{ a }} from 'x'", "import { a }{ b } from 'x'", "import } a { from 'x'", "import a\u00a0from 'x'", "import\u00a0a from 'x'",
    "import a from ''", "import a from 'x", "import a from \"x'", "import import a from 'x'", "import a from from 'x'", "import a import b from 'x'"];
  let named = 0;
  for (const s of [...fixed, ...strings(pieces, 40000, 14)]) {
    const want = [...oldImportFrom(s)];
    if (want.length) named++;
    assert.deepEqual([...jsImportFrom(s)], want, JSON.stringify(s));
  }
  assert.ok(named > 300, `${named} strings named an import`);
});

test("a definition is found where the earlier pattern found it", () => {
  const pieces = ["function", "function ", "function*", "function *", "*", "h", "h(", " h (", "h =", "const h =", "let ",
    "var ", "export ", "async ", "exports.h =", "module.exports.h =", "module . exports . h=", ".", "x", "xh", "h1", "$",
    " ", "\n", "\t", "(", "=", ";", "function h(", "function* h(", "function * h ("];
  const fixed = ["function h(a) {}", "async function h() {}", "export async function* h() {}", "function*h(", "function\n*\nh\n(",
    "x.function h(", "const h = () => {}", "exports.h = f", "module.exports.h = f", "this.exports.h = f", "function hh(", ""];
  let found = 0;
  for (const s of [...fixed, ...strings(pieces, 20000, 12)]) {
    const want = oldOwnDefinition("h").exec(s);
    const got = jsOwnDefinitionPattern("h").exec(s);
    if (want) found++;
    assert.deepEqual(got && [got.index, got[0]], want && [want.index, want[0]], JSON.stringify(s));
  }
  assert.ok(found > 3000, `${found} strings held a definition`);
});

// Methods are found by their name and placed by what comes before it. Where a method begins is what
// its body and its class are read from.
test("a method is placed where the earlier pattern placed it", () => {
  const fixed = [
    "class A {\n  handle(req) {\n    return 1;\n  }\n}\n",
    "class A {handle() {}}",
    "const o = { a() {}, handle(x) { return x; } };",
    "class A {\n  async handle(req) { await go(); }\n}\n",
    "x;handle() {}\nfoo.handle() {}\n",
    "\t\nhandle(xhandle(;;a.() { ,",
    " \t\nhandle(handlehandlehandle(;) {\n{  async,,x(   }",
    "  \nhandle() {handlehandle())handle  handlea\t).)a  )asyncasync  ",
    "  \n\nhandle(x;asyncasync) {",
    "\t\nhandle() {.handleax{async) {\n\nhandle(};{",
    "handle() {handle() {}}",
    "x async handle() {}\n  handle(a,\n handle() {}",
    "x.handle() {}\n\n  \n  handle() {}",
    "  handle() {}",
    "y  handle() {}",
    "x handle(a, handle() {}",
    // A line also starts after a carriage return or a line separator.
    "x\r  handle() {}",
    "x\r\n  handle() {}",
    "x \u2028\thandle() {}",
    "handle() {}\rhandle() {}",
    // Each name before one `)` shares its parameter list's end.
    "handle(handle(handle() {",
    "{handle(a {handle(b) {",
    "handle(a) x\nhandle(b) {",
    "handle(a)\n\n {",
    "handle(a)\u00a0{",
    "handle(",
    "handle() {handle(",
  ];
  const pieces = ["handle", "handle(", "handle() {", "handle (a) {", "async ", "async", ") {", "(", ")", "{", "}", ";", ",",
    "\n", "\n\n", " ", "\t", "x", "x.", ".", "a", "\r", "\r\n", "\u2028", "\u00a0", ") ", ")\n{"];
  let placed = 0;
  for (const text of [...fixed, ...strings(pieces, 20000, 14)]) {
    const want = oldMethods("handle", text);
    if (want.length) placed++;
    assert.deepEqual(jsMethods("handle", { text }).map((d) => d.at), want, JSON.stringify(text));
  }
  assert.ok(placed > 3000, `${placed} strings held a method`);
});

test("a handler's name is resolved in time that grows with the length of the text", () => {
  // Each shape is timed in a child process of its own, so one that is read once per character fails
  // the test when the child is stopped after 20 s, instead of stalling the run. The bound is 1000 ms,
  // far above what each takes (under 150 ms here), so a loaded machine does not fail it, while each
  // shape read the old way takes several seconds at this size. The text is written into the child's
  // source, so `\\n` here is a newline there.
  const route = "const express = require('express');\\nconst app = express();\\napp.post('/x', handle);\\n";
  const shapes = {
    "spaces after import": `route("${route}import" + " ".repeat(3000) + "\\n")`,
    "spaces after function": `route("${route}function" + " ".repeat(30000) + "x\\n")`,
    "newlines before a method's name, its list unclosed": `h.jsMethods("handle", { text: "\\n".repeat(40000) + "handle(\\n" })`,
    "newlines before a name that is not a method's": `h.jsMethods("handle", { text: "\\n".repeat(40000) + "x handle() {}" })`,
    // Each `(` reaches the same `)`, or none: found from each, either is read in time that grows with
    // the square of the length, if fast enough per character to need a long text to show it.
    "a name and its open parenthesis, again and again": `h.jsMethods("foo", { text: "foo(".repeat(200000) })`,
    "the same, closed once at the end": `h.jsMethods("foo", { text: "foo(".repeat(200000) + ")" })`,
    "the same after a brace": `h.jsMethods("foo", { text: "{foo(".repeat(24000) })`,
    "a line of import, again and again": `h.jsImportFrom("import \\n".repeat(15000))`,
    "braces in an import clause": `h.jsImportFrom("import " + "{".repeat(120000) + " from 'x'")`,
  };
  const here = path.dirname(fileURLToPath(import.meta.url));
  for (const [name, call] of Object.entries(shapes)) {
    const dir = mkdtempSync(path.join(tmpdir(), "handler-names-"));
    try {
      const script = `
        import { writeFileSync } from "fs";
        const a = await import(${JSON.stringify(path.join(here, "authentication.mjs"))});
        const h = await import(${JSON.stringify(path.join(here, "handler-names.mjs"))});
        const route = (text) => {
          writeFileSync(${JSON.stringify(path.join(dir, "server.js"))}, text);
          return a.checkAuthentication(${JSON.stringify(dir)});
        };
        let best = Infinity;
        for (let r = 0; r < 5 && (r === 0 || best > 1000); r++) {
          const t0 = performance.now();
          ${call};
          best = Math.min(best, performance.now() - t0);
        }
        console.log(best);`;
      const r = spawnSync(process.execPath, ["--input-type=module", "-e", script], { encoding: "utf8", timeout: 20000 });
      assert.equal(r.signal, null, `${name}: stopped after 20 s: ${r.stderr}`);
      assert.equal(r.status, 0, `${name}: ${r.stderr}`);
      assert.ok(Number(r.stdout) < 1000, `${name}: ${Number(r.stdout).toFixed(0)} ms`);
    } finally {
      rmSync(dir, { recursive: true });
    }
  }
});

// A Go function is found where a search of its package, file by file, first finds it, from one
// index of the package's declarations a view of its files; and so is a variable given a func literal.
test("a Go name resolves to its first declaration in the package, in the view asked for", () => {
  const go = (rel, text) => ({ rel, text: `package main\n\nimport "net/http"\n\n${text}` });
  const blank = (f) => f.text.replace(/\/\/[^\n]*/g, (c) => " ".repeat(c.length));
  const at = (found) => found && `${found.file.rel}:${found.file.text.slice(found.at, found.end)}`;
  // Two files of one package, for two build tags.
  const tagged = [go("auth_linux.go", "func requireAuth(next http.Handler) http.Handler { return next }\n"), go("auth_other.go", "func requireAuth(cfg Config) http.Handler { return nil }\n")];
  assert.equal(at(goResolve("requireAuth", null, tagged[1], tagged)), "auth_linux.go:func requireAuth(");
  // A variable given a func literal, then given another.
  const literals = [go("cb.go", "var authCallback = func(cfg Config) http.HandlerFunc { return nil }\n\nfunc init() {\n\tauthCallback = func(next http.Handler) http.HandlerFunc { return nil }\n}\n")];
  assert.equal(at(goResolve("authCallback", null, literals[0], literals, { literals: true })), "cb.go:var authCallback = func(");
  assert.equal(goResolve("authCallback", null, literals[0], literals), null);
  // The same files read with their comments and without: each view has its own index.
  const commented = [go("mw.go", "// func requireAuth(cfg Config) http.Handler\nfunc requireAuth(next http.Handler) http.Handler { return next }\n")];
  const raw = goResolve("requireAuth", null, commented[0], commented);
  const masked = goResolve("requireAuth", null, commented[0], commented, { view: blank });
  assert.ok(masked.at > raw.at, `${raw.at} ${masked.at}`);
  assert.equal(goResolve("requireAuth", null, commented[0], commented).at, raw.at);
});

test("a Go variable given a func literal in a block is declared only in that block", () => {
  const text =
    'package main\n\nimport "net/http"\n\nvar requireAuth func(http.Handler) http.Handler\n\n' +
    "func init() {\n\trequireAuth = func(next http.Handler) http.Handler { return next }\n}\n\n" +
    "func other() {\n\tvar authCallback func(http.Handler) http.Handler\n\tauthCallback = func(next http.Handler) http.Handler { return next }\n}\n\n" +
    "func main() {\n\tauthCallback := func(cfg Config) http.HandlerFunc { return nil }\n\tif debug {\n\t\tauthCallback := func(next http.Handler) http.Handler { return next }\n\t\t_ = 1 // in\n\t}\n\t_ = 2 // out\n}\n// end\n";
  const f = { rel: "main.go", text };
  const files = [f];
  const resolve = (name, mark) => {
    const found = goResolve(name, null, f, files, { literals: true, at: mark === undefined ? undefined : text.indexOf(mark) });
    return found && text.slice(found.at, found.end).replace(/\s+/g, " ") + " " + text.slice(found.end, text.indexOf(")", found.end));
  };
  assert.equal(resolve("authCallback", "// in"), "authCallback := func( next http.Handler");
  assert.equal(resolve("authCallback", "// out"), "authCallback := func( cfg Config");
  // Not in main, nor anywhere without a place: `other`'s is assigned to its own variable.
  assert.equal(resolve("authCallback", "// end"), null);
  assert.equal(resolve("authCallback"), null);
  // A package variable is read by its type, where it has one.
  assert.equal(resolve("requireAuth", "// end"), "var requireAuth func( http.Handler");
});

test("a Go name's declaration is the one in its own block: a clause, a parameter or named result, one of several names", () => {
  const text =
    'package main\n\nimport "net/http"\n\ntype Middleware func(next http.Handler) http.Handler\n\nvar cb, n = func(cfg Config) http.HandlerFunc { return nil }, 1\n\nvar pkgMw Middleware\n\n' +
    "func init() {\n\tlater, m = func(next http.Handler) http.Handler { return next }, 1\n}\n\n" +
    "func main() {\n\tswitch mode {\n\tcase 1:\n\t\tmw := func(next http.Handler) http.Handler { return next }\n\t\t_ = 1 // case\n\tdefault:\n\t\t_ = 2 // default\n\t}\n" +
    "\ta, b := 1, func(cfg Config) http.HandlerFunc { return nil }\n\t_ = 3 // pair\n\tc := func() func(http.Handler) http.Handler { return nil }()\n\t_ = 4 // called\n}\n\n" +
    "func (s *S) setup(x, mw func(Config) http.HandlerFunc, m Middleware) {\n\t_ = 5 // params\n}\n\n" +
    "func build() (r, mw2 func(Config) http.HandlerFunc, err error) {\n\t_ = 6 // results\n\treturn\n}\n";
  const f = { rel: "main.go", text };
  const files = [f];
  const resolve = (name, mark) => {
    const found = goResolve(name, null, f, files, { literals: true, at: text.indexOf(mark) });
    return found && text.slice(found.at, found.end).replace(/\s+/g, " ") + " " + text.slice(found.end, text.indexOf(")", found.end));
  };
  assert.equal(resolve("mw", "// case"), "mw := func( next http.Handler");
  assert.equal(resolve("mw", "// default"), null);
  assert.equal(resolve("b", "// pair"), "b := 1, func( cfg Config");
  assert.equal(resolve("a", "// pair"), null);
  assert.equal(resolve("c", "// called"), null);
  assert.equal(resolve("cb", "// pair"), "var cb, n = func( cfg Config");
  assert.equal(resolve("later", "// pair"), "later, m = func( next http.Handler");
  assert.equal(resolve("m", "// pair"), null);
  assert.equal(resolve("pkgMw", "// pair"), "type Middleware func( next http.Handler");
  assert.equal(resolve("mw", "// params"), "mw func( Config");
  assert.equal(resolve("x", "// params"), "x, mw func( Config");
  assert.equal(resolve("m", "// params"), "type Middleware func( next http.Handler");
  assert.equal(resolve("mw2", "// results"), "mw2 func( Config");
  assert.equal(resolve("r", "// results"), "r, mw2 func( Config");
  assert.equal(resolve("mw2", "// params"), null);
});
