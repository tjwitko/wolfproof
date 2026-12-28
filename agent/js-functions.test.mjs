import test from "node:test";
import assert from "node:assert/strict";

import { readJs, boundNames, callsOf } from "./js-functions.mjs";
import { maskedJs, literalSpans } from "./literals.mjs";

const fns = (text, o) => readJs(text, o).functions.map((f) => `${f.name}/${f.kind}(${f.params.join(" | ")})`);
/** What the last `run(` in the text calls: the kinds of the bindings its name has there. */
const seen = (text, o) => {
  const js = readJs(text, o);
  const at = text.lastIndexOf("run(");
  return [...new Set(js.visible("run", at).map((b) => (b.type === "function" ? `line ${b.fn.line}` : b.type)))];
};

test("every way of writing a function under a name is read, with its parameters in order", () => {
  for (const [text, want] of [
    ["function run(a, b) {}", "run/name(a | b)"],
    ["export default async function run(a) {}", "run/name(a)"],
    ["function* run(a) {}", "run/name(a)"],
    ["const run = (a) => go(a);", "run/name(a)"],
    ["const run = a => go(a)", "run/name(a)"],
    ["const run = async a => { go(a); }", "run/name(a)"],
    ["const run = async (a) => { go(a); }", "run/name(a)"],
    ["const run = function (a) {}", "run/name(a)"],
    ["let run; run = (a) => a;", "run/name(a)"],
    ["exports.run = (a) => a;", "run/member(a)"],
    ["this.run = async (a) => a;", "run/member(a)"],
    ["Query.prototype.run = function (a) {};", "run/member(a)"],
    ["const o = { run: (a) => a };", "run/member(a)"],
    ["const o = { async run(a) {} };", "run/method(a)"],
    ["class A { static async run(a) {} }", "run/method(a)"],
    ["class A { #run(a) {} }", "run/method(a)"],
    ["class A { run = (a) => a; }", "run/member(a)"],
    // Words of the language can name a member.
    ["const o = { delete(a) {} };", "delete/method(a)"],
    ["class A { async delete(a) {} }", "delete/method(a)"],
    ["class A { catch(a) {} }", "catch/method(a)"],
    ["exports.delete = (a) => a;", "delete/member(a)"],
    ["const o = { delete: (a) => a };", "delete/member(a)"],
    ["class A { run: Handler = (a) => a; }", "run/member(a)"],
    ["const run: Handler = (a) => a;", "run/name(a)"],
    // Brackets, commas and arrows that are not the parameter list's own.
    ["const run = (o = f(1, (2)), x = g(3, [4, 5])) => x;", "run/name(o = f(1, (2)) | x = g(3, [4, 5]))"],
    ["const run = (x, cb = (e, f) => {}) => x;", "run/name(x | cb = (e, f) => {})"],
    ["const run = ({ a, b: { c } }, ...rest) => c;", "run/name({ a, b: { c } } | ...rest)"],
    ["const run = (s = ')', t = /[)]/) => s;", "run/name(s = ')' | t = /[)]/)"],
    ["const run = (a /* ) */, b) => a;", "run/name(a /* ) */ | b)"],
  ])
    assert.deepEqual(fns(text), [want], text);
  for (const [text, want] of [
    ["const run = (a: string, m: Map<string, number> = new Map()): Promise<void> => {};", "run/name(a: string | m: Map<string, number> = new Map())"],
    ["const run: (x: string) => void = (a) => {};", "run/name(a)"],
    ["const run = async <T,>(a: T): Promise<T> => a;", "run/name(a: T)"],
    ["function run<T extends { a: string }>(a: T): { b: T } { return { b: a }; }", "run/name(a: T)"],
    ["const run = ((a: string) => a) as unknown as Handler;", "run/name(a: string)"],
    ["const run = ((a) => a) satisfies Handler;", "run/name(a)"],
    ["const run = <T extends { a?: string; b: (c: string) => T }>(a: T) => a;", "run/name(a: T)"],
    ["function run<T extends { a: string; b: string | null }>(a: T, b: T[]) {}", "run/name(a: T | b: T[])"],
    ["class A { run<T extends (...x: never[]) => unknown, P extends Q<T>>(a: T): R<T> { return a; } }", "run/method(a: T)"],
    ["class A {\n  b = 1\n  private run: (x: string) => Promise<void> = async (a) => { const c: D = 1; };\n}", "run/member(a)"],
    ["class A {\n  b: string\n  run = (a) => a\n}", "run/member(a)"],
    ["class A {\n  b: Map<K, V>\n  run = (a) => a\n}", "run/member(a)"],
    ["class A {\n  b: C |\n    D = 1\n  run: (a: string) =>\n    void = (a) => {}\n}", "run/member(a)"],
    ["class A extends mixin(B) { run = (a) => a; }", "run/member(a)"],
    ["class A {\n  b: string; run = (a) => a\n}", "run/member(a)"],
    ["function run(this: Db, a: string) {}", "run/name(a: string)"],
    ["class A { private run(a: string): void {} }", "run/method(a: string)"],
  ])
    assert.deepEqual(fns(text), [want], text);
});

test("in a default value < and > compare or shift, and are brackets only around type arguments", () => {
  const read = (list, of = (l) => `const run = (${l}) => c;`) => readJs(of(list)).functions[0].params;
  for (const params of [
    ["a", "b = x < 3", "c"],
    ["a", "b = x<3", "c"],
    ["a", "b = x > 3", "c = f(1, 2)"],
    ["a", "b = x>3", "c = [1, 2]", "d"],
    ["a", "b = x <= y", "c"],
    ["a", "b = x >= y", "c = f(1, 2)"],
    ["a", "b = 1 << n", "c"],
    ["a", "b = n >> 1", "c = f(1, 2)", "d"],
    ["a", "b = n >>> 1", "c = { d: 1, e: 2 }"],
    ["a", "b = x < 3", "c = y > 2", "d"],
    ["a", "b = x<y", "c = y>(2)", "d"],
    ["a", "b = x < 3 ? [1, 2] : f(3, 4)", "c"],
    ["a", "b = f(x) < 3", "c"],
    ["a", "b = 's' < t", "c = u > 's'"],
    ["b = x < f(y > 2)", "c"],
    ["b = (y) => y < 3", "c"],
    ["b = y => y > 3", "c = f(1, 2)"],
    ["a", "{ b = x < 3, d }", "c"],
    // Type arguments, and comparisons beside them.
    ["m = new Map<K, V>()", "c"],
    ["m = new Map<K, Map<K, V[]>>()", "c"],
    ["m = f<{ a: 1, b: 2 }, (x: A, y: B) => C>(1)", "c"],
    ["m = y as Map<K, V>", "c"],
    ["m = <Map<K, V>>y", "c"],
    ["m = <T, U = V>(x: T) => x", "c"],
    ["m = async <T, U = V>(x: T) => x", "c"],
    ["m = function <T, U = V>(x: T) {}", "c"],
    ["m = function g<T, U = V>(x: T) {}", "c"],
    ["m = class A<T, U = V> {}", "c"],
    ["b = o.async < 3", "c = y > 2"],
    ["m = x < 3 ? new Map<K, V>() : null", "c"],
    ["a: Map<K, V>", "b: number = x < 3", "c: string"],
    ["a: Map<K, V> = new Map<K, V>()", "b = x < 3", "c: Map<K, V>"],
    ["a: Map<K, V>= x", "b: boolean = x<3", "c: (x: A, y: B) => Map<K, V>"],
    ["b: boolean = x > 3", "c: Map<K, V>"],
    ["a: Map<(x: A) => B, C>", "c"],
    ["a: <T, U = V>(x: T) => U", "c"],
    ["b: (x: A) => B = y", "c: Map<K, V>"],
  ]) {
    const list = params.join(", ");
    assert.deepEqual(read(list), params, list);
    assert.deepEqual(read(list, (l) => `function run(${l}) { return c; }`), params, `function: ${list}`);
  }
});

test("what only looks like a function is not read as one", () => {
  for (const text of [
    "run(a, (b) => { go(b); });",
    "run(a, function () {});",
    "if (run(a)) { go(); }",
    "{ if (a) { go(); } for (const b of c) { go(); } while (a) { go(); } switch (a) { } }",
    "try { go(); } catch (e) { go(); }",
    "obj.run(a);\n{ go(); }",
    "const s = 'function run(a) {}'; // const run = (a) => a;\n/* function run(a) {} */",
    "const s = `function run(a) {}`;",
    "const re = /function run(a) {}/;",
    "interface Q { run(a: string): void; run: (a: string) => void }",
    "type Q = { run(a: string): void; run: (a: string) => void };",
    "type Q<T = {}> = { run: (a: string) => void; run(a: string): void };",
    "declare function run(a: string): void;",
    "const run = make((a) => a);",
    "const run = ((a) => a)(1);",
    "const run = ((a) => a).bind(b);",
    "class A { run: Handler = make(); }",
    "const run = cond ? 1 : 2;",
  ])
    assert.deepEqual(fns(text), [], text);
});

test("a name means what the nearest scope says it does", () => {
  const def = "const run = (x) => x;\n";
  assert.deepEqual(seen(`${def}run(a);`), ["line 1"]);
  assert.deepEqual(seen(`${def}function h() { if (a) { run(a); } }`), ["line 1"]);
  assert.deepEqual(seen(`${def}function k() { const run = 1; }\nrun(a);`), ["line 1"], "another function's own name");
  assert.deepEqual(seen(`${def}for (const run of fs) { go(run); }\nrun(a);`), ["line 1"], "after the loop");
  assert.deepEqual(seen(`${def}const k = (run) => run;\nrun(a);`), ["line 1"]);
  assert.deepEqual(seen(`${def}function h() { const run = (y) => y; run(a); }`), ["line 2"]);
  assert.deepEqual(seen("function h(run) { run(b); }\nrun = (x) => x;\nrun(a);"), ["line 2"], "declared nowhere");
  assert.deepEqual(seen(`${def}{ const x = make(), run = 2; const f = (a) => a; }\nrun(a);`), ["line 1"], "a block's second declaration");
  // Shadowed.
  for (const [body, type] of [
    ["function h(run) { run(a); }", "param"],
    ["const h = ({ run }) => run(a);", "param"],
    ["const h = ({ b: [run] }) => { run(a); };", "param"],
    ["const h = run => run(a);", "param"],
    ["class A { h(run) { run(a); } }", "param"],
    ["try {} catch (run) { run(a); }", "param"],
    ["function h() { const run = make(); run(a); }", "value"],
    ["function h() { const { run } = tools; run(a); }", "value"],
    ["function h() { const { go: run = 1 } = tools; run(a); }", "value"],
    ["function h() { class run {} run(a); }", "value"],
    ["for (const run of fs) { run(a); }", "value"],
    ["function h() { if (b) { var run = 1; } run(a); }", "value"],
  ])
    assert.deepEqual(seen(def + body), [type], body);
  // Given a second value, here or in any function that sees the same name.
  for (const [body, types] of [
    ["let run = (x) => x;\nrun = other;\nrun(a);", ["line 1", "value"]],
    ["let run = (x) => x;\nrun ||= other;\nrun(a);", ["line 1", "value"]],
    ["let run = (x) => x;\n({ run } = tools);\nrun(a);", ["line 1", "value"]],
    ["let run = (x) => x;\n[run] = tools;\nrun(a);", ["line 1", "value"]],
    ["let run = (x) => x;\nfunction k() { run = (y) => y; }\nrun(a);", ["line 1", "line 2"]],
    ["function run(x) {}\nfunction run(y) {}\nrun(a);", ["line 1", "line 2"]],
  ])
    assert.deepEqual(seen(body), types, body);
  // These say nothing about it.
  assert.deepEqual(seen(`${def}list[run] = 1;\no.run = 2;\nif (run == 1) {}\nrun(a);`), ["line 1"]);
  assert.deepEqual(seen("let run;\nrun = (x) => x;\nrun(a);"), ["line 2"]);
});

test("an import is known by its module and the name it was exported under", () => {
  const b = (text) => readJs(text).visible("run", text.length - 1).map((x) => [x.type, x.imported, x.spec]);
  for (const text of [
    'import { run } from "./db.js";\n',
    'import x, { a, run } from "./db.js";\n',
    'const { run } = require("./db.js");\n',
    'const { run } = await import("./db.js");\n',
  ])
    assert.deepEqual(b(text), [["import", "run", "./db.js"]], text);
  assert.deepEqual(b('import { go as run } from "./db.js";\n'), [["import", "go", "./db.js"]]);
  assert.deepEqual(b('const { go: run } = require("./db.js");\n'), [["import", "go", "./db.js"]]);
  assert.deepEqual(b('import * as run from "./db.js";\n'), [["value", undefined, "./db.js"]]);
  assert.deepEqual(b('const run = require("./db.js").go;\n'), [["import", "go", "./db.js"]]);
  for (const text of ['const run = require("./db.js")(app);\n', 'const run = require("util").promisify(go);\n', 'const { run } = require("./db.js").tools;\n'])
    assert.deepEqual(b(text).map((x) => x[0]), ["value"], text);
});

test("a name given a module's member is an import of it, where the module and the name hold nothing else", () => {
  const b = (text) => readJs(`${text}\n`).visible("run", text.length).map((x) => (x.type === "import" ? `${x.imported} of ${x.spec}` : x.type));
  const libs = ['const lib = require("./lib");\n', 'import lib from "./lib";\n', 'import * as lib from "./lib";\n', 'let lib;\nlib = require("./lib");\n', 'const lib = await import("./lib");\n'];
  const one = {
    "const run = lib.run;": "run", "const run = lib . run": "run", "const { run } = lib;": "run", "const { a, run } = lib;": "run", "const { go: run } = lib;": "go", "const run = lib.go;": "go",
    "const run = lib.run.bind(lib);": "run", "const run = lib.run as Fn;": "run", "let run;\nrun = lib.run;": "run", "let run;\ntry { run = lib.run; } catch (e) {}\n": "run", "let run;\n({ run } = lib);": "run",
    'const run = lib["run"];': "run", "const run = lib [ 'run' ].bind(lib);": "run", "const run = (lib.run);": "run", "const run = ((lib).run);": "run", "const run = (lib as any).run;": "run", "const run = lib.run!;": "run", "const run = lib!.run;": "run", "const run = lib?.run;": "run", 'const run = lib?.["run"];': "run",
    "const own = lib;\nconst run = own.run;": "run", "const own = lib, { run } = own;": "run", "let own;\nown = (lib);\nconst run = own.run;": "run",
  };
  for (const lib of libs) for (const [text, name] of Object.entries(one)) assert.deepEqual(b(lib + text), [`${name} of ./lib`], lib + text);
  for (const text of ['const run = require("./lib").run.bind(null);', 'const run = require("./lib")["run"];', 'const run = (require("./lib")).run;', 'const run = (await import("./lib")).run;', 'const run = require("./lib")!.run!;', 'const { run } = (require("./lib"));', 'let run;\nrun = require("./lib").run;', 'let run;\n({ run } = require("./lib"));']) assert.deepEqual(b(text), ["run of ./lib"], text);
  const not = ["const run = lib.run(1);", "const run = lib.run.go;", "const run = lib[name];", "const run = lib.bind(o).run;", "const run = lib['run' + a];", "const run = lib['run'].go;", "const run = (lib, go).run;", "const run = (lib.run)(1);", "const run = lib.run != go;", "const own = lib.tools;\nconst run = own.run;", "const own = own2, own2 = own;\nconst run = own.run;", "const run = run.run;", "const run = lib.run.bind(lib, 1);", "const run = lib.run.bind(lib)(1);", "const [run] = lib;", "const { run } = lib.tools;", "const { run } = lib || go;", "const run = other.run;", "const run = this.run;", "let run;\n[run] = lib;"];
  for (const text of not) assert.deepEqual(b(libs[0] + text), ["value"], text);
  for (const text of ['const run = require("./lib").run.go;', 'const run = require("./lib")[name];', 'const run = require("./lib").bind(o).run;', 'const run = require("./lib").run.bind(null, 1);', 'const [run] = require("./lib");']) assert.deepEqual(b(text), ["value"], text);
  assert.deepEqual(b('let lib = require("./lib");\nlib = other;\nconst run = lib.run;'), ["value"]);
  // Each value it can be.
  for (const text of ["const run = lib.run || go;", "const run = lib.run\n  || go;", "const run = (lib.run || go);", "const run = lib.run ?? go;", "const run = a ? lib.run : go;", "const run = a?.b ? lib.run : go;", "const run = a && lib.run || go;", "const run = a ? lib.run : b ? go : null;", "const run = (lib.run as Fn) || go;", "const run = lib.run || null || ((x) => x);", "let run;\nrun = lib.run || go;"]) assert.deepEqual(b(libs[0] + text), ["run of ./lib", "value"], text);
  for (const text of ["const run = go || lib.run;", "const run = a ? go : lib.run;", "const run = a ? (x) => x : lib.run;"]) assert.deepEqual(b(libs[0] + text), ["value", "run of ./lib"], text);
  for (const text of ["const run = a && lib.run;", "const run = null || lib.run;", "const run = a ? lib.run : undefined;", "const run = a ? lib.run : lib.run;"]) assert.deepEqual(b(libs[0] + text), ["run of ./lib"], text);
  for (const text of ["const run = lib.run && go;", "const run = lib.run ? go : web;", "const run = (go, lib.run || go);", "const run = (lib.run || go, go);", "const run = a ? (x) => go || lib.run : go;", "const run = web = lib.run || go;", "const run = (lib.run || go)(1);", "const run = lib.run == go;", "const run = go < 2 || web.x;", "const run = undefined.go;", "const run = nullable;"]) assert.deepEqual(b(libs[0] + text), ["value"], text);
  // Nothing that can be called.
  for (const none of ["null", "undefined", "void 0", "null as any"]) {
    assert.deepEqual(b(`${libs[0]}let run = ${none};\nrun = lib.run;`), ["run of ./lib"], none);
    assert.deepEqual(b(`let run = ${none};`), ["empty"], none);
  }
  assert.deepEqual(b('let own = null;\nown = require("./lib");\nconst run = own.run;'), ["run of ./lib"]);
  assert.deepEqual(b(`${libs[0]}let run = a.go;\nrun = c.go;\nrun = lib.run;`), ["value", "run of ./lib"]);
  // The module itself is what a file's only export is called by.
  assert.deepEqual([b(`${libs[0]}const run = lib;`), b('const run = require("./lib");')], [["run of ./lib"], ["run of ./lib"]]);
  assert.deepEqual(b('const { go } = require("./lib");\nconst run = go;'), ["go of ./lib"]);
  assert.deepEqual(b(`${libs[0]}let own = lib;\nown = go;\nconst run = own.run;`), ["value"]);
  assert.deepEqual(b('const { lib } = require("./all");\nconst run = lib.run;'), ["value"]);
  assert.deepEqual(b("let run = null;\nrun = lib.run;"), ["value"]);
  assert.deepEqual(b(`${libs[0]}const { run = go } = lib;`), ["run of ./lib", "value"]);
  assert.deepEqual(b(`${libs[0]}let run = lib.run;\nrun = go;`), ["run of ./lib", "value"]);
  assert.deepEqual(b(`${libs[0]}let run = lib.run;\nrun = web.run;`), ["run of ./lib", "value"]);
  assert.deepEqual(b(`${libs[0]}let run = go;\nrun = lib.run;`), ["value", "run of ./lib"]);
});

test("a property's functions, and whether anything else is held under its name", () => {
  const m = (text) => {
    const r = readJs(text).members("run");
    return [r.functions.map((f) => f.line), r.other];
  };
  assert.deepEqual(m("class A { run(x) {} }"), [[1], false]);
  assert.deepEqual(m("class A { run(x) {} }\nclass B { run(x) {} }"), [[1, 2], false]);
  assert.deepEqual(m("class A { constructor() { this.run = this.run.bind(this); }\nrun(x) {} }"), [[2], false]);
  assert.deepEqual(m("const run = (x) => x;\nexports.run = run;"), [[1], false]);
  assert.deepEqual(m("const run = (x) => x;\nfunction A(run) { this.run = run; }"), [[], true]);
  assert.deepEqual(m("class A { constructor(o) { this.run = o.run; }\nrun(x) {} }"), [[2], true]);
  assert.deepEqual(m("const run = (x) => x;\nmodule.exports = { run: wrap(run) };"), [[], true]);
  assert.deepEqual(m("const run = (x) => x;\nmodule.exports = { run: run };"), [[], false]);
  assert.deepEqual(m("const run = (x) => x;\nfunction A() { this.run = run.bind(this); }"), [[1], false]);
  assert.deepEqual(m("const run = (x) => x;\nclass A { run = run\nh() {} }"), [[1], false]);
  for (const text of ["run.bind(this)(1)", "run.bind(this).go", "run.bind(this, 1)", "run(this)", "runs", "run.go", "wrap(run)"])
    assert.deepEqual(m(`const run = (x) => x;\nfunction A() { this.run = ${text}; }`), [[], true], text);
  for (const text of ["run\n|| go", "a ? go : run", "null; this.run = run"]) assert.deepEqual(m(`const run = (x) => x;\nfunction A() { this.run = ${text}; }`), [[1], false], text);
  assert.deepEqual(m("class A { run = null;\nrun(x) {} }"), [[2], false]);
  // By the object it is set on.
  const holders = (text) => readJs(text).members("run").each.map((p) => p.holder);
  for (const text of ["class A { run = go; constructor() { this.run = (x) => x; } }", "function A() { this.run = go; if (a) { this.run = (x) => x; } }", "class A { run = go; h() { const f = () => { this.run = (x) => x; }; } }"]) {
    const [one, two] = holders(text);
    assert.ok(one >= 0 && one === two, text);
  }
  for (const text of ["class A { run = go; }\nclass B { run = (x) => x; }", "function A() { this.run = go; }\nfunction B() { this.run = (x) => x; }"]) assert.notEqual(...holders(text), text);
  for (const text of ["function A() { exports.run = go; }", "function A(o) { o.run = (x) => x; }"]) assert.deepEqual(holders(text), [null], text);
  const got = (text) => readJs(text).members("run").imports.map((b) => [b.spec, b.imported]);
  const HEAD = 'const { run } = require("./lib");\n';
  for (const text of ["function A() { this.run = run; }", "function A() { this.run = run.bind(this); }", "class A { run = run; }", "class A { private run: Fn = run; }", "exports.run = run"]) assert.deepEqual(got(HEAD + text), [["./lib", "run"]], text);
  assert.deepEqual(got(`${HEAD}function A(run) { this.run = run; }`), []);
  for (const text of ["this.run = lib.run;", "this.run = lib.run.bind(lib)\ngo()", 'this.run = require("./lib").run;', 'this.run = require("./lib");', "class A { run = lib.run; }"]) assert.deepEqual(got(`const lib = require("./lib");\n${text}`), [["./lib", "run"]], text);
});

test("a class is known by its bracket, with the class it extends", () => {
  const at = (text) => {
    const { holder, name, parent } = readJs(text).thisAt(text.indexOf("this."));
    return [holder === null ? null : text.slice(holder, holder + 3), name || null, parent && [parent.object, parent.member].filter(Boolean).join(".")];
  };
  const body = "{ h() { this.run(1); } }";
  for (const [head, name, parent] of [
    ["class A", "A", undefined],
    ["class A extends Base", "A", "Base"],
    ["class A extends lib.Base", "A", "lib.Base"],
    ["class A extends Base implements I, J", "A", "Base"],
    ["class A extends Component<Props, { open: boolean }>", "A", "Component"],
    ["class A<T extends Foo<U>> extends Base<T>", "A", "Base"],
    ["class A<T extends Foo>", "A", undefined],
    ["class A<T = {}> extends Base", "A", "Base"],
    ["const B = class extends Base", null, "Base"],
    // Called, or read from something longer: not told.
    ["class A extends mixin(Base)", "A", ""],
    ["class A extends mixin(Base)<T>", "A", ""],
    ["class A extends a.b.Base", "A", ""],
    ["class A extends (Base)", "A", ""],
  ])
    assert.deepEqual(at(`${head} ${body}`), ["{ h", name, parent], head);
  assert.deepEqual(at("function A() {}\nA.prototype.h = function () { this.run(1); };"), ["{}\n", "A", undefined]);
  assert.deepEqual(at("A.prototype.h = function () { this.run(1); };"), [null, "A", undefined]);
  // Two of a name are not told apart.
  assert.equal(readJs("class A {}\nclass A extends B {}").classNamed("A"), null);
});

test("what a file exports: its class, and whether a name can be imported from it", () => {
  const cls = (text) => (({ cls, local } = {}) => (cls ? cls.name : local))(readJs(text).exportedAs("default") || undefined);
  for (const text of ["class B {}\nmodule.exports = B;", "class B {}\nmodule.exports = exports = B;", "class B {}\nexport default B;", "class B {}\nexport = B;", "export default class B extends C {}", "module.exports = class B {};", "export default function B() {}"]) assert.equal(cls(text), "B", text);
  for (const text of ["class B {}", "class B {}\nmodule.exports = { B };", "class B {}\nmodule.exports = new B();", "class B {}\nexports.B = B;"]) assert.equal(cls(text), undefined, text);
  const run = (text) => readJs(`const run = (x) => x;\n${text}`).exportsName("run");
  for (const text of ["export { run };", "export { run as go, other };", "module.exports = { go, run };", "export default wrap(run);", "exports.a = 1,\n  exports.run = run;", "Object.assign(exports, { run });", "export default run;"]) assert.equal(run(text), true, text);
  // A function that is exported and calls it does not export it.
  for (const text of ["", "export const go = () => run(1);", "export default function go(s) { return run(s); }", "module.exports = { go: () => run(1), at(x) { run(x); } };", "export const go = () => { const f = () => 1; run(2); };", "exports.runs = 1;"]) assert.equal(run(text), false, text);
});

test("what another file gets under a name, its own or passed on", () => {
  const as = (text, name = "Root") => {
    const v = readJs(text).exportedAs(name);
    return v && (v.cls ? ["class", v.cls.name ?? null] : v.spec ? [v.spec, v.whole ? "*" : v.imported] : [v.local, ...(v.member ? [v.member] : [])]);
  };
  for (const text of ["module.exports = { Root: B };", "module.exports = { a, Root: B, ...c };", "module.exports.Root = B;", "exports.Root = void 0;\nexports.Root = B;", "export { a, B as Root };", "exports.Root = exports.Other = B;", "exports.Root = B.bind(this);"]) assert.deepEqual(as(text), ["B"], text);
  assert.deepEqual(as("module.exports = { Root };"), ["Root"]);
  assert.deepEqual(as("module.exports = { Root: lib.B };"), ["lib", "B"]);
  for (const text of ['export { B as Root } from "./b";', 'module.exports = { Root: require("./b").B };', 'exports.Root = require("./b").B;']) assert.deepEqual(as(text), ["./b", "B"], text);
  for (const text of ['export { default as Root } from "./b";', 'export * as Root from "./b";', 'module.exports = { Root: require("./b") };']) assert.deepEqual(as(text), ["./b", "*"], text);
  // Something not read, or two things; and nothing at all.
  for (const text of ["module.exports = { Root: wrap(B) };", "exports.Root = new B();", "exports.Root = B;\nexports.Root = C;", "exports.Root = B.bind(null, 1);"]) assert.equal(as(text), null, text);
  for (const text of ["", "export class Root {}", 'export * from "./b";', "exports.Root = undefined;"]) assert.equal(as(text), undefined, text);
  for (const text of ["export default abstract class B extends C {}", "export default @dec({ a: 1 }) @a.b class B {}", "export default @dec() abstract class B {}", "export default class B<T extends { a: 1 }> {}"]) assert.deepEqual(as(text, "default"), ["class", "B"], text);
  assert.deepEqual(as("export default abstract class {}", "default"), ["class", null]);
  const all = (text) => readJs(text).passedOn();
  assert.deepEqual(all('export * from "./a";\nexport type * from "./b";\nexport * as c from "./c";\nexport { d } from "./d";'), ["./a", "./b"]);
  assert.deepEqual(all('module.exports = { ...require("./a"), ...b, c: require("./c") };'), ["./a"]);
  assert.deepEqual(all('module.exports = require("./a");\nexports.b = require("./b");'), ["./a"]);
  // A function written there is given by its text, which is all there is of one with no name.
  for (const [text, want] of [["exports.Root = (x) => go(x);", "(x) => go(x)"], ["exports.Root = function own(x) { go(x); };", "(x) { go(x); }"], ["export { B as Root };\nfunction B() {}", undefined]]) {
    const { fn } = readJs(text).exportedAs("Root");
    assert.equal(fn && text.slice(fn.from, fn.to), want, text);
  }
});

test("what a function uses that is not its own", () => {
  const used = (text, options) => {
    const js = readJs(text, options);
    return js.usedIn(js.functions.find((f) => f.name === "run")).map((u) => u.name + (u.spec === undefined ? "" : ` ${u.spec}`));
  };
  for (const [text, want] of [
    ["const run = (x) => go(x);", ["go"]],
    ["const run = (x, f = go) => f(x);", ["go"]],
    ["const run = (x) => [x].map(lib.go);", ["lib"]],
    ["const run = (x) => ({ ...a, b, [c]: d, e: 1 });", ["a", "b", "c", "d"]],
    ["const run = (x) => `go ${go(x)}`;", ["go"]],
    ["const run = (x) => (x ? go : x.go);", ["go"]],
    ["const run = (x) => { this.go(x); };", ["this"]],
    ["namespace N { export function go(x) { return x; } }\nconst run = (x) => N.go(x);", ["N"]],
    ['const run = (x) => { const { go } = require("./lib"); go(x); };', ["require ./lib"]],
    ['const run = (x) => import("./lib").then((m) => m.go(x));', ["import ./lib"]],
    ["const run = (x) => require(name).go(x);", ["require null", "name"]],
    ["const run = (x) => { x.a; top: for (;;) break top; };\n", ["break"]],
    // Its own: parameters, what it declares, itself, and what is no name of a value.
    ["const run = function me(x) { const go = (y) => y; try { go(x); } catch (e) { e.go; } for (const a of x) me(a) || run(a); };", ["of"]],
    ["const run = (x) => { /* go(x) */ return x.go('go', /go/gi, { go: x }); };", []],
    ["interface A {}\ntype B = string;\nimport type { C } from './c';\nimport { type D } from './d';\nconst run = (x: A, y: B, z: C): D => x;", []],
  ])
    assert.deepEqual(used(text), want, text);
  assert.deepEqual(used("const run = (x) => <Go a={b}>go</Go>;", { jsx: true }), ["b", "Go"]);
});

test("whether a function can call something it is given", () => {
  const calls = (f) => {
    const js = readJs(`const run = ${f};\nconst btoa = pkg;`);
    return js.callsGiven(js.functions.find((d) => d.name === "run"), 0);
  };
  // `f` or what it is in can be a function, and so can a part of the data.
  for (const f of [
    "(x, f) => f(x)",
    "(x, f) => f.go(x)",
    "(x, { f }) => f(x)",
    "({ x, f }) => f(x)",
    "({ x, f }) => x.trim()",
    "(x, f) => f?.(x)",
    "(x, f) => f?.go?.(x)",
    "(x, f) => f['go'](x)",
    "(x, f) => f[0](x)",
    "(x, f) => (f)(x)",
    "(x, f) => (f || g)(x)",
    "(x, f) => (0, f)(x)",
    "(x, f) => (f as Go)(x)",
    "(x, f) => f!(x)",
    "(x, f) => new f(x)",
    "(x, f) => f`${x}`",
    "(x, f) => [x].map(f)",
    "(x, f) => Promise.resolve(x).then(f)",
    "(x, f) => setTimeout(f, 1, x)",
    "(x, f) => Reflect.apply(f, null, [x])",
    "(x, f) => { const g = f; g(x); }",
    "(x, o) => { const { go } = o; go(x); }",
    "(x, ...fs) => { for (const f of fs) f(x); }",
    "(...a) => a[1](a[0])",
    "(...a) => a.pop()(a[0])",
    "(x) => x(1)",
    "(x) => x['go'](1)",
    "(x, f = go) => f(x)",
    "(x, f) => { return (f)(x); }",
    "(x, f) => ((f))(x)",
    "function (x, f) { if (f) f(x); }",
    "(x, f) => { [1].forEach(() => f(x)); }",
    "(x, f) => (x ? f : g)(x)",
    "(x, f) => f.a.b.call(null, x)",
    "(x, f) => f /* a */ (x)",
    "(x, n) => list[0](n).trim()",
    "(x, n) => x.all()(n).trim()",
    "(x, f) => ((f) => f(x))",
    "(x, f) => { const g = x && f; g(x); }",
    "(x, f) => { const g = null || f; g(x); }",
    "(x, f) => { const g = x ? f : null; g(x); }",
    "(x, f) => { let g; g = f; g(x); }",
    "(x, f) => (x && f)(x)",
    "(x, f) => { const o = { get: f }; o.get(x); }",
    "(x, f) => ({ get: f }).get(x)",
    "(x, f) => { const o = {}; o.get = f; o.get(x); }",
    "(x, f) => { const l = [f]; l[0](x); }",
    "(x, f) => { const l = []; l.push(f); l[0](x); }",
    "(x, f) => { const m = new Map([[\"a\", f]]); m.get(\"a\")(x); }",
    "(x, f) => { for (const g of new Set([f])) g(x); }",
    "(x, f) => { new Set([f]).forEach((g) => g(x)); }",
    "(x, o) => { Object.values(o)[0](x); }",
    "(x, o) => { const l = { ...o }; l.go(x); }",
    "(x, o) => { const l = { ...o }; l.get(x); }",
    "(x, f) => { const h = (g) => g(x); h(f); }",
    "(x, n) => { const f = (y) => y; return f(n); }",
    "(x, f) => { const h = () => f; h()(x); }",
    "(x, f) => { function h() { return f; } h()(x); }",
    "(x, f) => { const h = () => ({ get: f }); h().get(x); }",
    "(x, f) => { const { get } = { get: f }; get(x); }",
    "(x, f) => { emitter.on(\"a\", f); emitter.emit(\"a\", x); }",
    "(x, f) => promisify(f)(x)",
    "(x, f) => JSON.parse(x, f)",
    "(x, f) => { JSON.stringify({ x }, f); }",
    "(x, f) => x.replace(/a/, f)",
    "(x, f) => Array.from([x], f)",
    "(x, f) => [x].concat({ get: f }).at(1).get(x)",
    "(x, f) => x.go`${f}`",
    "(x, f) => new (class extends f {})(x)",
    "(x, f) => { with (f) { trim(x); } }",
    "(x, f = String) => f(x)",
    "(x, f, g = f) => g(x)",
    "(x, f, g = [x].map(f)) => g",
    "(x, f) => { x = f; x.trim(); }",
    "(x, f) => { const o = { get: <any>f }; o.get(x); }",
    "(x, f) => f<string>(x)",
    "(x, f) => { if (x) { f(x) } }",
    "(x, f) => { switch (x) { case 1: { const g = { get: f }; g.get(x); } } }",
    "(x, ...fs) => { fs.forEach((f) => f(x)); }",
    "(x, f) => { return void 0, f(x); }",
    "(x, f) => { try { throw f; } catch (g) { g(x); } }",
    "(x, f) => { f.on = x; f.emit(\"a\"); }",
    "(o) => o.go(o.a)",
    "(o) => o[\"go\"](o.a)",
    "(o) => o.exec(o.a)",
    "(o) => o.find(o.a)",
    "(o) => o.t.find(o.a)",
    "(l) => l[1](l[0])",
    "(l) => l.pop()(l[0])",
    "(o) => { const { a, go } = o; go(a); }",
    "(o) => { const { a, t } = o; t.find(a); }",
    "(o) => { const g = o.go; g(o.a); }",
    "(o) => { const g = { get: o.go }; g.get(o.a); }",
    "(o) => [o.a].map(o.go)",
    "(o) => _.map([o.a], o.go)",
    "(o) => Reflect.apply(o.go, null, [o.a])",
    "(o) => { setTimeout(o.go, 1, o.a); }",
    "(o) => Object.values(o)[1](o)",
    "(l) => l.reduce((a, f) => f(a))",
    "(l) => Reflect.apply(...l)",
    "(o) => { const c = { ...o }; c.find(c.a); }",
    "({ a, go }) => go(a)",
    "({ a, go }) => a.trim()",
    "(x) => { process.mainModule.require(\"./lib\").go(x); }",
    "(x) => { process.emit(\"go\", x); }",
    "(x) => { const h = { go(y) { return y; } }; h.go(x); }",
    "(x, f) => { let g = (y) => y; g = f; g(x); }",
    "(o) => { let g = (y) => y; g = o.go; g(o.a); }",
    "(o) => { let g = (y) => y; ({ g } = o); g(o.a); }",
    "(l) => { let g = (y) => y; [g] = l; g(l.pop()); }",
    "(l) => { let g = (y) => y; for (g of l) g(1); }",
    "(x, f) => { const g = (y = f) => y(x); g(); }",
    "(x, f) => { const g = async () => await f; g(); }",
    "(x, f) => { const g = (await f); g(x); }",
    "(x, o) => o?.go?.(x)",
    "(x, f) => { return [x, f][1](x); }",
    "(x, f) => { const g = f.bind(null, x); g(); }",
    "(x, f) => import(\"a\").then(f)",
    "(x, f) => require(\"a\")(f)",
    "({ x, f }) => { run2(x, f); }",
    "(x, f) => { pipe(() => x, f); }",
    "(x, f) => { const h = () => x; pipe(h, f); }",
    "(x, f) => { const l = [() => 1, f]; l[1](x); }",
    "(x, f) => { const m = { a: () => 1, get: f }; m.get(x); }",
    "(x, f) => { const m = { a: (y) => y, b: 1, get: f, c: f }; m.get(x); }",
    "(x, f) => { const r = (y) => y, g = { get: f }; g.get(x); }",
    "(x, f) => { bus.on(\"a\", f); bus.send(x); }",
    "(x, f) => { const p = pkg(f); p.get(x); }",
    "(x, f) => { x.map(f); }",
    "(x, f) => { tag`${f}`; tag(x); }",
    "(o) => { pkg.tap(o, o.get); }",
    "(o) => o.exec(o)",
    "(o) => o.exec({ a: [o] })",
    "(o) => o.find(String(o.a))",
    "(o) => { const c = o.t; c.find(encodeURI(o.a)); }",
    "(x) => { const b = x; b.exec(JSON.stringify(x)); }",
    "(o) => _.clone(o).exec(o)",
    "(o) => (o || {}).exec(o)",
    "(x, f) => { for (const z of [f]) z(x); }",
    "(x, f) => { for (const z of [[f]].flat()) Reflect.apply(z, null, [x]); }",
    "(o) => tag`${o.a}${o.go}`",
    "(x, f) => { if (x) (0, f)(x); }",
    "(x) => { x.of(1); }",
    "(x, f) => { ((y) => y)(f); }",
    "(x, f) => { const g = function () { return f; }; g()(x); }",
    "(x, f) => { (function (g) { g(x); })(f); }",
    "(x, l) => { const g = l.of[0]; g(x); }",
    "(x, f) => { this.#go(x); }",
    "(x, f) => { return [f.of[0]](x); }",
    "(x, f) => { pkg.of([f])[0](x); }",
    "(x, f) => { const g = x < 1 || f; g(x); }",
    "(x) => { const l = pkg.make(); l.go(x); }",
    "(x) => { pkg.make().go(x); }",
    "(x) => pkg.all[0].go(x)",
    "(x, f) => { const l = [...[f]]; l.pop()(x); }",
    "(x, f) => { switch (x) { case 1: { f; } } }",
    "(o) => { const g = o.go; g?.(o.a); }",
    "(x, f) => { (function (y) { _.each([x], y); })(f); }",
    "(x, f) => { return function (y) { _.each([x], y); }(f); }",
    "(o) => { with (o) String(a); }",
    "(o) => { class A extends o.B {} new A(o.a); }",
    "(x, f) => { btoa(f); pkg.send(x); }",
    "(x) => pkg.all?.[0].includes(x)",
    "(x) => \"\".go(x)",
    "(x, f) => { let o = {}; return o.exec = f, o.exec(x); }",
    "(x, f) => { let o = {}; return [o.exec = f, o.exec(x)]; }",
    "(x, f) => { if (!x) return x; f; }",
    "(x, f) => f!.exec(x)",
    "(x, f) => f?.exec(x)",
    "(x, f) => f?.a.exec(x)",
    "(x, f) => f['a'].exec(x)",
    "(x, f) => f.a[0].exec(x)",
    "(x, f) => { f }",
    "(o) => path.join(o?.go, \"a\")",
    "(o) => path.join(o[0], \"a\")",
    "(o) => path.join(...o)",
    "(o) => { for (const a of o) path.join(a); }",
    "(o) => path.join(o.a, \"a\")",
    "(x) => pkg.all()[0].includes(x)",
    "(x) => pkg.all[0][1].includes(x)",
  ])
    assert.equal(calls(f), true, f);
  // Each call is of its own, the language's or a package's, and nothing it is given is handed to what could call it.
  for (const f of [
    "(x) => x",
    "(x) => x.trim().length",
    "(x) => x?.a.trim()",
    "(x) => (x || '').trim()",
    "(x) => { const y = x; return y.trim(); }",
    "(x, n) => x.slice(0, n)",
    "(x, n) => x + n",
    "(x, n) => ({ x, n })",
    "(x, o) => o.a + x",
    "(x, n) => (n + 1) * x",
    "(x, n) => { if (n) (x); }",
    "(x, n) => { if (n) return x; }",
    "(x, n) => n === x",
    "(x, n) => { let t = 1; t += n; return t; }",
    "({ x }) => x.trim()",
    "({ a: x }) => x.trim()",
    "(x, n) => Math.max(x, n)",
    "(x) => [x].map(String)",
    "(x) => `${x}`",
    "(x, n) => `${n}`",
    "(x, n) => { while (n) { n--; } }",
    "(x, f) => o.f(x)",
    "(x, y) => { exec(y); }",
    "(x, y) => { exec(y); return x; }",
    "(x) => x.trim().replace(/a/g, `b ${x.length}`)",
    "(x) => Math.max(parseInt(x, 10), 1) + JSON.stringify({ x })",
    "(x) => path.join('a', x)",
    "(x) => { return require(\"path\").join(\"a\", x); }",
    "(x) => { const { join } = require(\"path\"); return join(\"a\", x); }",
    "(x) => { const p = require(\"path\"); return p.join(\"a\", x); }",
    "(x) => (y, n) => y.slice(0, n) + x",
    "(x, f) => { promisify(f); }",
    "(x, n) => x.slice(0, Math.max(n - 1, 0)).trim()",
    "(x, o) => x.slice(0, o.limit)",
    "(x, d) => x || d",
    "(x, d) => (x ? x : d)",
    "(x, n, m) => ({ a: () => 1, n, m, b: [m, n] })",
    "(x, n) => { return { a: (y) => y, n }; }",
    "(x, n) => { return { x, all: [n, { n }] }; }",
    "(x, o) => ({ ...o, x })",
    "(x, n) => { if (n && x) return x.trim(); return \"\"; }",
    "(x, n) => { if (!n) throw new Error(`no ${n}`); return x; }",
    "(x, n) => { throw new Error(n); }",
    "(x, n) => { for (let i = 0; i < n; i++) x += i; return x; }",
    "(x, n) => { n = n + 1; return x.repeat(n); }",
    "(x, n) => typeof n === \"string\" ? x : n",
    "(x, n) => { switch (n) { case 1: return x; default: return x.trim(); } }",
    "(x, n) => x[n]",
    "(x, n) => { console.log(x, n); }",
    "(x, { trim = true } = {}) => (trim ? x.trim() : x)",
    "(x) => x.map((y) => y.length)",
    "(x) => x.split(\",\").map((s) => s.trim()).filter(Boolean)",
    "(x) => { const go = (y) => y.trim(); return go(x); }",
    "(x) => { function go(y) { return y; } return go(x); }",
    "(x) => (() => x.trim())()",
    "(x) => (function () { return x; })()",
    "(x) => { const out = []; out.push(x); return out.join(\",\"); }",
    "(x) => { const m = new Map(); m.set(\"a\", x); return m.has(\"a\"); }",
    "(x) => /a/.test(x) && x",
    "(x) => new URL(x)",
    "(x) => { top: for (;;) { x.trim(); break top; } }",
    "(o) => o.a.trim()",
    "(o) => `${o.a} ${o.b}`",
    "(o) => { const { a } = o; return a.trim(); }",
    "(o) => { const go = (y) => y; return go(o.a); }",
    "(o) => String(o.a) + Number(o.b)",
    "(o) => path.join('a', String(o.a))",
    "(x) => { try { return JSON.parse(x); } catch (e) { return null; } }",
    "(x, n) => { const m = n * 2; return x.slice(m); }",
    "(x) => { if (x) (x).trim(); }",
    "(x) => { if (x > (3)) return x; }",
    "async (x) => { await (x); return x; }",
    "(x, f) => JSON.stringify({ x, f })",
    "(x) => { require(\"debug\")(\"a\"); }",
    "(x, n: number) => x.slice(0, n as number)",
    "(x) => x.slice(0, x.length - 1)",
    "(x) => { const [a] = x; return path.join(\"a\", \"b\") + a; }",
    "(x, f) => { a < 1 && b > (f); }",
    "(x, n) => { x.of[n]; return x; }",
    "(o) => { const t = { go(y) { return y.a; } }; return t; }",
    "(o) => { if (o.next) run(o.next); return o.a; }",
    "(x) => require(\"path\").resolve(x)",
    "(x) => { return [1].includes(x); }",
    "(x) => [...path.parse(x)]",
    "(x) => path?.posix.parse(x)",
    "(x, n) => { const t = Array.isArray(n); return x + t; }",
    "(x, n) => { const t = x[n]; return t; }",
    "(x, n) => { const t = x?.[n]; return t; }",
    "(x, n) => { const t = x > n; return t; }",
    "(x, n) => { const t = 1 < 2 && x > n; return t; }",
    "(x, n) => x || { n }",
    "(x, n) => x && { n }",
    "(x, n) => (x ? { n } : { a: { n } })",
    "(x, n) => [1, { n }]",
    "(x, n) => [{ n }]",
    "(x, n) => { return { n }; }",
    "(x, { a, b }) => x + a + b",
    "(x, [a, b]) => x + a + b",
    "(x, { a: b }) => x + b",
    "(x, ...n) => x + n",
    "(x, n) => Math.max(...n)",
    "(o) => pkg.run(() => o.a)",
    "(x) => { const h = (y) => y; return h?.(x); }",
    "(x) => { return function (y) { return y; }(x); }",
  ])
    assert.equal(calls(f), false, f);
  // What makes a number, a text or a yes or no of it, on either side; and what gives one of its sides.
  const kept = (e) => calls(`(x, n) => { let t = 1; t = ${e}; return x; }`);
  for (const op of ["+", "-", "*", "/", "%", "**", "^", "&", "|", "<", ">", "<=", ">=", "==", "!=", "===", "!==", "<<", ">>", "in", "instanceof"]) {
    for (const e of [`1 ${op} n`, `n ${op} 1`]) assert.equal(kept(e), false, e);
    // What stands before it in what is given back; and the data itself, which is no other name for it.
    assert.equal(calls(`(x, n) => { return x ${op} 1 && n; }`), false, op);
    assert.equal(calls(`(x) => path.join("a", 1 ${op} x)`), false, op);
  }
  for (const op of ["&&", "||", "??"]) for (const e of [`1 ${op} n`, `n ${op} 1`]) assert.equal(kept(e), true, e);
  for (const op of ["typeof", "void", "!", "~", "-"]) assert.equal(kept(`${op} n`), false, op);
  for (const op of ["+", "-", "*", "/", "%"]) assert.equal(calls(`(x, n) => { let t = 1; t ${op}= n; return x; }`), false, op);
  for (const s of ["delete n.a;", "switch (x) { case n: }", "switch (n) {}", "while (n) {}", "if (n) {}", "n++;", "n = 1;"]) assert.equal(calls(`(x, n) => { ${s} return x; }`), false, s);
  // Of the language's methods: those that take a part out of the data, those that only read what they are given,
  // and those that reach what is put somewhere else.
  const words = (s) => s.split(" ");
  for (const m of words("pop shift splice at flat concat with get next values entries find findLast filter map flatMap forEach some every findIndex findLastIndex reduce reduceRight sort toSorted")) assert.equal(calls(`(l) => { const t = l.${m}(0); t.includes(l); }`), true, m);
  assert.equal(calls("(l) => { const t = l.trim(0); t.includes(l); }"), false);
  for (const m of words("slice substring substr charAt charCodeAt codePointAt padStart padEnd repeat startsWith endsWith includes indexOf lastIndexOf split join localeCompare normalize toFixed toPrecision")) assert.equal(calls(`(x, n) => x.${m}(n)`), false, m);
  for (const m of words("require emit dispatchEvent postMessage")) assert.equal(calls(`(x) => { pkg.${m}(x); }`), true, m);
});

test("a type a function is said to return is not read as what it does", { timeout: 60_000 }, () => {
  // Each way to write a function, with `T` for the type.
  const FORMS = {
    "an arrow": "const run = (x, n): T => { B };",
    "an arrow of a value": "const run = (x, n): T => B;",
    "an async arrow": "const run = async (x, n): T => { B };",
    "an arrow with a type of its own": "const run = <K>(x: K, n: K): T => { B };",
    "a declaration": "function run(x, n): T { B }",
    "an expression": "const run = function (x, n): T { B };",
    "a method of an object": "const o = { run(x, n): T { B } };",
    "a method of a class": "class A { run(x, n): T { B } }",
    "a field of a class": "class A { run = (x, n): T => { B }; }",
    "one inside": "const run = (x, n) => { const h = (y): T => { return y; }; B };",
  };
  const TYPES = ["n is string", "x is string", "asserts n", "asserts n is Key", "typeof n", "Promise<typeof n>", "(y: typeof n) => void", "{ a: typeof n }", "typeof n[]", 'typeof import("a").n'];
  const ask = (text) => {
    const js = readJs(text);
    const run = js.functions.find((d) => d.name === "run");
    return [0, 1].map((k) => js.callsGiven(run, k)).concat(js.usedIn(run).some((u) => /^(?:Key|Promise|import)$/.test(u.name)));
  };
  for (const [name, form] of Object.entries(FORMS))
    for (const type of TYPES) {
      const text = (body) => form.replace("T", () => type).replace("B", () => body);
      assert.deepEqual(ask(text("x + n")), [false, false, false], `${name}: ${type}`);
      for (const body of ["n(x)", "pkg.on(n, x)"]) assert.equal(ask(text(body))[0], true, `${name}: ${type}: ${body}`);
    }
});

test("a call is bare, through this, or through something else", () => {
  const form = (text) => readJs(text).calleeAt("run", text.indexOf("ARG"))?.form;
  for (const [text, want] of [
    ["run(ARG)", "bare"],
    ["await run(1, { a: [ARG] })", "bare"],
    ["run<Map<string, T>>(ARG)", "bare"],
    ["run?.(ARG)", "bare"],
    ["this.run(ARG)", "this"],
    ["this?.run(ARG)", "this"],
    ["this\n  .run(ARG)", "this"],
    ["this.#run(ARG)", "this"],
    ["o.run(ARG)", "receiver"],
    ["o.this.run(ARG)", "receiver"],
    ["exports.run(ARG)", "receiver"],
    ["make().run(ARG)", "receiver"],
  ])
    assert.equal(form(text), want, text);
  assert.equal(form("other(ARG)"), undefined);
});

test("a source that cannot be followed gives null, and JSX can be", () => {
  for (const text of ["function run(x) {", "const s = 'open;\n", "run(]);", "const s = `open"]) assert.equal(readJs(text), null, text);
  const page = `const run = (x) => { go(x); };
const T = () => <>
  <Row<Item> title="it's" // don't
    onClick={(e) => { run(e); }} render={() => <b>{"}"}</b>} />
  isn't {items.map((i) => <Li key={i}>{i.a /* ' */}</Li>)} a /b
</>;
const less = a < b && c > d;
function after(y) {}
`;
  assert.equal(readJs(page), null, "a .ts file has no elements");
  assert.deepEqual(fns(page, { jsx: true }), ["run/name(x)", "T/name()", "after/name(y)"]);
  assert.deepEqual(fns("const run = <T,>(x: T) => x;\nconst b = <T extends object>(x: T) => x;", { jsx: true }), ["run/name(x: T)", "b/name(x: T)"]);
  const masked = maskedJs(page, { jsx: true });
  assert.equal(masked.length, page.length);
  assert.deepEqual([...masked.matchAll(/\n/g)].map((m) => m.index), [...page.matchAll(/\n/g)].map((m) => m.index));
  assert.ok(!/don|isn|title/.test(masked));
  // Reading a file over the size limit is as it was: an element is not followed there.
  assert.equal(literalSpans(page, "js"), null);
});

test("boundNames reads a pattern's own names, and where each is taken from", () => {
  assert.deepEqual(boundNames("{ a, b: c, d = f(1, 2), e: { g }, ...h }: T"), [
    { name: "a", from: "a" },
    { name: "c", from: "b" },
    { name: "d", from: "d" },
    { name: "g", from: "e" },
    { name: "h", from: "h" },
  ]);
  assert.deepEqual(boundNames("[a, , b = 1]").map((b) => b.name), ["a", "b"]);
  for (const [pattern, names] of [
    ["{ a = x < 3, b }", "a b"],
    ["{ a = x > 3 ? [1, 2] : y, b }", "a b"],
    ["{ a = x << 3, b: c = y < 4, d }", "a c d"],
    ["[a = x < 3, b = y > 4, c]", "a b c"],
    ["{ a = new Map<K, V>(), b }", "a b"],
    ["{ a = x ? y : z, b }", "a b"],
    // A pattern's type names nothing.
    ["{ a, b }: { a: string; c: D }", "a b"],
    ["[a, b]: [string, number]", "a b"],
    ["{ a: { b } }: { a: { b: C } } = { a: { b: d } }", "b"],
    ["{ a }: Map<K, V>= { b: c }", "a"],
  ])
    assert.equal(boundNames(pattern).map((b) => b.name).join(" "), names, pattern);
  assert.deepEqual(boundNames("private readonly db: Db"), [{ name: "db", from: "db" }]);
});

test("a large file is read in one pass", () => {
  // One line of nested functions, as a bundle is written: reading it once per name took minutes.
  const one = "function(e,t,n){var r=n(1);t.run=function(e){return r(e)};var o=(e,t)=>{r(e,t)}},";
  const bundle = `!function(m){}([${one.repeat(8000)}]);`;
  const start = process.hrtime.bigint();
  assert.equal(readJs(bundle).functions.length, 16000);
  assert.ok(Number(process.hrtime.bigint() - start) / 1e9 < 10);
});

test("the calls a text could hold are found without following it", () => {
  const args = (text) => callsOf(text, "run").map((c) => [text.slice(c.index, c.index + 3), text.slice(c.open, c.open + 3)].join(" "));
  for (const text of ["run(x)", "run (x)", "run?.(x)", "run<T>(x)", "run<Map<K, V>>(x)", "run<(a: A) => B>(x)", "run<{ a: A; b: B }>(x)", "run<T>?.(x)", "run<'<'>(x)", "o.run(x)", "const run2 = 1; run<T>(x)", "f(a < b); run<T>(x)"])
    assert.deepEqual(args(text), ["run (x)"], text);
  for (const text of ["run<(a: A) => B, { c: D }>(x)", "// a\nrun(x)", "// run(a)\nrun(x)", "'http://a' + run(x)", "run(x); // run(y)", " * a\n run(x)",
    // What only looks like a comment around it: closed before it, or in a string, a template or JSX.
    "/* a */ run(x)", "/** @type {any} */ run(x)", "/**\n * a\n */ run(x)", "/* a\n * b */ run(x)", "/* a // b */ run(x)", "const u = 'a // b'; run(x)", 'const u = "/* a"; run(x)',
    "a\n  * run(x)", "const g = 'a/*';\nb\n * run(x)", "`\n// a` + run(x)", "`\n // ${run(x)}`", "`\n/*\n* a`\n* run(x)", "<p> // {run(x)}</p>", "<p> // </p>; run(x)", "a / b // c\nrun(x)", "/[/*]/.test(a); run(x)", "// { a\nrun(x)", "// a\rrun(x)", "`\n/*\n* a`; run(x)", "b\n/* a */\n * run(x)"]) assert.deepEqual(args(text), ["run (x)"], text);
  assert.deepEqual(args("/run(x)[//]/; run(y)"), ["run (x)", "run (y)"], "in a regular expression");
  for (const text of ["run", "run<T>", "run < 3; f(x)", "if (run < 3) { a > (b); }", "function run(x) {}", "function* run(x) {}", "rerun(x)", "run<T; a>(x)", "a > (b) && run < 3", "// run(x) run(y)", "a; // b run(x)", "if (a) { // run(x)", "/* run(x)\n * run(y)", "/**\n * @param {A} a\n * don't run(x)\n   * go({ a: 1 }); run(x) */", "run<T extends (a) => (b)"]) assert.deepEqual(args(text), [], text);
  assert.deepEqual(callsOf("$r(x)", "$r"), [{ index: 0, open: 2 }]);
  assert.equal(callsOf("run(a); run<T>(b); run(c)", "run").length, 3);
});

test("the time to read a file grows with its length, whatever it repeats", () => {
  // Each of these read the rest of the file, or every name before it, again at each repeat: 200 KB took
  // from seconds to minutes.
  const size = 1_000_000;
  const all = {};
  const time = (name, text, read) => {
    const start = performance.now();
    read(text);
    all[name] = Math.round(performance.now() - start);
  };
  for (const [head, unit, tail] of [
    ["const run = (a = ", "x<", ") => a;"],
    ["const run = (", "a = b<c, ", ") => a;"],
    ["const run = (x = ", "<T = ", ") => x;"],
    ["", "class a ", ""],
    ["", "interface a ", ""],
    ["", "type a<", ""],
    ["", "a => ", ""],
    ["", "(a) => ", ""],
    ["", "(a): b => ", ""],
    ["", "a = ", ""],
    ["", "import a ", ""],
    ["", "import { a } ", ""],
    ["", "import a ", " from 'b';"],
    ["", "this.a = ", ""],
    ["", "for (const a of b) ", ""],
    ["const run =", "\n", ""],
    ["", `a =${" ".repeat(500)}`, ""],
    ["class A {\n", "a = 1\n", "}"],
    ["", "function h(run) { run(a); }\n", ""],
    ["", "a = b.a.bind(", ""],
    ["", "const { a } = b;\n", ""],
    ["a =", " b ||", " c;"],
    ["", "a = b || ", "c;"],
    ["a =", " b ? c :", " d;"],
    ["", "a = b ? ", "c;"],
    ["", "a = c.b;\n", ""],
    ["", "(a = b.a) => ", ""],
    ["const run = (", "a = b.a, ", ") => a;"],
    ["", "class A { constructor() { this.a = b.a || this.a; } }\n", ""],
    ["class A { constructor() {", "this.a = b.a; ", "} }"],
  ])
    time(head + unit.slice(0, 40), head + unit.repeat(size / unit.length) + tail, (t) => readJs(t));
  for (const unit of ["run<", "run<a;", "run<a>", "run(", "run<a>(", ">("]) time(`calls: ${unit}`, unit.repeat(size / unit.length), (t) => callsOf(t, "run"));
  for (const [unit, type] of [["function h(run) { run(a); }\n", "param"], ["run = 1; run(a);\n", "value"], ["exports.run = run; this.run(a);\n", undefined], ["run = lib.run; this.run = lib.run; run(a);\n", "value"], ["class A { constructor() { this.run = run || this.run; }\nh() { this.run(a); } }\n", undefined], ["class A<T extends B<C>> extends D<T> { run = () => 1; h() { this.run(a); } }\nexport const go = () => run(1);\n", undefined]]) {
    const text = unit.repeat((3 * size) / unit.length);
    const js = readJs(text);
    time(`what each call means: ${unit}`, text, () => {
      for (const { index, open } of callsOf(text, "run")) {
        assert.equal(js.visible("run", index)[0]?.type, type);
        js.visible("run", text.length);
        js.calleeAt("run", open + 1);
        js.members("run");
        js.onClass("run", js.thisAt(index));
        js.exportsName("run");
        js.exportedAs("run");
        js.passedOn();
      }
    });
  }
  time("what a file exports, in one block", `(() => {\n${"exports.a = () => 1;\n".repeat(size / 21)}})();`, (t) => readJs(t).exportsName("run"));
  // One statement that names `exports` again and again is read once.
  time("what a file exports, in one statement", `const run = (x) => x;\n${"exports.a = ".repeat(size / 12)}void 0;`, (t) => assert.equal(readJs(t).exportsName("run"), false));
  time("what a function uses", `const run = (x) => {\n${"go(x, /a/g);\n".repeat(size / 13)}};\n`, (t) => {
    const js = readJs(t);
    js.usedIn(js.functions[0]);
  });
  for (const unit of ["f.a;", "f.a", "(f)", "f + 1;", "(", "x.a;", "x.trim().trim();", ".trim()", "`${x}`;", "() => x, ", "{ x }", "x, ", "f, ", "[f], ", "[x.a, go(x.a)]; ", "f || ", "((x) => x)(x);"]) {
    const many = unit.repeat(Math.floor(size / 2 / unit.length));
    time(`what a function calls: ${unit}`, `const run = (x, ${Array.from({ length: size / 80 }, (_, i) => `a${i}`)}, f) => {\nreturn ${unit === "(" ? `${"(".repeat(900)}f${")".repeat(900)};`.repeat(size / 3600) : many}};\n`, (t) => {
      const js = readJs(t);
      js.callsGiven(js.functions[0], 0);
    });
  }
  time("what a file passes on", 'export * from "./a";\n'.repeat(size / 21), (t) => readJs(t).exportedAs("run"));
  assert.deepEqual(Object.entries(all).filter(([, ms]) => ms > 15_000), []);
  // Brackets past any depth a source has are not followed.
  for (const text of [`${"(".repeat(size / 2)}${")".repeat(size / 2)}`, `const run = (${"{a:".repeat(size / 4)}b${"}".repeat(size / 4)}) => b;`]) assert.equal(readJs(text), null);
  assert.equal(readJs(`const run = (a) => ${"(".repeat(900)}a${")".repeat(900)};`).functions.length, 1);
});

test("a source the reader fails on is one it cannot follow, and does not end the scan", () => {
  const text = new String("function run(a) { exec(a); }");
  assert.equal(readJs(text).functions.length, 1);
  text.charCodeAt = text.slice = text.replace = text[Symbol.iterator] = () => {
    throw new RangeError("a shape nobody tried");
  };
  Object.defineProperty(text, "length", { value: text.length });
  assert.equal(readJs(text), null);
});
