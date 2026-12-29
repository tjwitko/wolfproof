// Injection through a JavaScript or TypeScript helper, however the helper is written (sast-hops.mjs,
// js-functions.mjs). One project and one scan for all of them: each case is a directory of its own,
// and RUN in it becomes a name no other case has.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from "fs";
import { spawnSync } from "child_process";
import { tmpdir } from "os";
import path from "path";

import { sastScan } from "./sast.mjs";
import { setting } from "../lib/settings.mjs";

const haveSemgrep = spawnSync("semgrep", ["--version"], { env: { ...process.env, SEMGREP_ENABLE_VERSION_CHECK: "0" } }).status === 0;
const required = setting(process.env, "REQUIRE_SCANNERS") === "1";
const scanner = (name, fn) =>
  test(name, { skip: !haveSemgrep && !required && "semgrep not installed" }, () => {
    assert.ok(haveSemgrep, "WOLFPROOF_REQUIRE_SCANNERS is set and semgrep is not on PATH");
    fn();
  });

const HEAD = 'const { exec } = require("child_process");\n';
const ESM = 'import { exec } from "child_process";\n';
const route = (call) => `app.get("/x", (req, res) => { ${call} });\n`;
const CALL = route("RUN(req.query.a);");
const one = (helper, call = CALL, ext = "js") => ({ [`a.${ext}`]: `${HEAD}${helper}\n${call}` });
const LIB = { "lib.js": `${HEAD}function RUN(x) { exec(x); }\nmodule.exports = { RUN };\n` };
const BY_THIS = "(req, res) => { this.RUN(req.query.a); }";
const CLASS = "class B extends Base { h(req, res) { this.RUN(req.query.a); } }\n";
/** A helper in packages/lib, whose name is `name`, and an app beside it that lists `app` and imports `spec`. */
const workspace = (app, name, spec, root = {}, mark = "") => ({
  "package.json": JSON.stringify({ private: true, workspaces: ["packages/*"], ...root }),
  "packages/lib/package.json": mark + JSON.stringify({ name, version: "1.0.0" }),
  "packages/lib/lib/run.js": `${HEAD}const RUN = (x) => exec(x);\nmodule.exports = { RUN };\n`,
  "packages/app/package.json": JSON.stringify({ name: "app-RUN", ...app }),
  "packages/app/a.js": `const { RUN } = require("${spec}");\n${CALL}`,
});

const BLOCKS = {
  declaration: one("function RUN(x) { exec(x); }"),
  "async declaration": one("async function RUN(x) { exec(x); }"),
  arrow: one("const RUN = (x) => exec(x);"),
  "arrow, one bare parameter": one("const RUN = x => exec(x);"),
  "async arrow": one("const RUN = async (x) => { await exec(x); };"),
  "function expression": one("const RUN = function (x) { exec(x); };"),
  "declared, then assigned": one("let RUN;\nRUN = (x) => exec(x);"),
  "typed arrow": one("const RUN = async (x: string, n: Map<string, number> = new Map()): Promise<void> => { exec(x); };", CALL, "ts"),
  "annotated arrow": one("const RUN: (x: string) => void = (x) => { exec(x); };", CALL, "ts"),
  overloads: one("function RUN(x: string): void;\nfunction RUN(x: any) { exec(x); }", CALL, "ts"),
  "brackets in defaults": one("const RUN = (o = f(1, (2)), x = g(3, 4)) => exec(x);", route("RUN(1, req.query.a);")),
  "a comparison in a default": one("const RUN = (a, b = n < 3, x) => exec(x);", route("RUN(1, 2, req.query.a);")),
  "a comparison in a declaration's default": one("function RUN(a, b = n<3, x) { exec(x); }", route("RUN(1, 2, req.query.a);")),
  "a > in a default": one("const RUN = (b = n > 3, o = [1, 2], x) => exec(x);", route("RUN(1, 2, req.query.a);")),
  "a shift in a typed default": one("const RUN = (m: Map<string, number>, b: number = 1<<n, x: string) => exec(x);", route("RUN(1, 2, req.query.a);"), "ts"),
  "a comparison in a pattern's default": one("const RUN = ({ b = n < 3, x }) => exec(x);", route("RUN({ x: req.query.a });")),
  destructured: one("const RUN = ({ x }) => exec(x);", route("RUN({ x: req.query.a });")),
  "a $ in the name": one("const $RUN = (x) => exec(x);", route("$RUN(req.query.a);")),
  "text that is not ASCII above it": one("// ééééé 😀😀😀😀😀😀\nconst RUN = (x) => exec(x);\nconst other = (x) => x;"),
  "JSX in the file": one("const RUN = (x) => exec(x);\nconst T = () => <p title=\"it's\">don't {a && <b/>}</p>;", CALL, "jsx"),
  "a callback after it": one("function RUN(x) { exec(x); }", route("RUN(req.query.a, (e) => { res.send(e); });")),
  "a callback to an arrow": one("const RUN = (x, cb) => { exec(x, cb); };", route("RUN(req.query.a, (e, o) => { res.send(o); });")),
  "an optional call": one("const RUN = (x) => exec(x);", route("RUN?.(req.query.a);")),
  "a call with type arguments": one("function RUN<T>(x: T) { exec(x); }", route("RUN<string>(req.query.a);"), "ts"),
  "this, a method": one("class A { RUN(x) { exec(x); }\nh(req, res) { this.RUN(req.query.a); } }", ""),
  "this, a method bound to itself": one("class A { constructor() { this.RUN = this.RUN.bind(this); }\nRUN(x) { exec(x); }\nh(req, res) { this.RUN(req.query.a); } }", ""),
  "this, a private method": one("class A { #RUN(x) { exec(x); }\nh(req, res) { this.#RUN(req.query.a); } }", ""),
  "this, a function set on it": one("function A() { this.RUN = (x) => { exec(x); };\nthis.h = (req, res) => { this.RUN(req.query.a); }; }", ""),
  "this, a property of the object": one("const o = { RUN: async (x) => { exec(x); }, h(req, res) { this.RUN(req.query.a); } };", ""),
  "this, an imported helper set on it": { ...LIB, "a.js": `const { RUN } = require("./lib");\nfunction A() { this.RUN = RUN; this.h = ${BY_THIS}; }\n` },
  "this, an imported helper bound to it": { ...LIB, "a.js": `const { RUN } = require("./lib");\nfunction A() { this.RUN = RUN.bind(this); this.h = ${BY_THIS}; }\n` },
  "this, an imported helper as a class's field": { ...LIB, "a.js": `const { RUN } = require("./lib");\nclass A { RUN = RUN; h(req, res) { this.RUN(req.query.a); } }\n` },
  "this, an imported helper as a class's typed field": { ...LIB, "a.ts": `import { RUN } from "./lib";\nclass A { private RUN: Fn = RUN; h(req, res) { this.RUN(req.query.a); } }\n` },
  "this, an imported helper on a prototype": { ...LIB, "a.js": `const { RUN } = require("./lib");\nfunction A() {}\nA.prototype.RUN = RUN;\nA.prototype.h = function (req, res) { this.RUN(req.query.a); };\n` },
  "this, an imported helper among an object's methods": { ...LIB, "a.js": `const { RUN } = require("./lib");\nmodule.exports = { methods: { RUN, h(req, res) { this.RUN(req.query.a); } } };\n` },
  "this, the file's helper bound to it": one(`function RUN(x) { exec(x); }\nfunction A() { this.RUN = RUN.bind(this); this.h = ${BY_THIS}; }`, ""),
  "this, the file's helper named among an object's methods": one("function RUN(x) { exec(x); }\nconst o = { RUN: RUN, h(req, res) { this.RUN(req.query.a); } };", ""),
  "this, the file's helper among an object's methods": one("function RUN(x) { exec(x); }\nconst o = { methods: { RUN }, h(req, res) { this.RUN(req.query.a); } };", ""),
  "this, a module's member set on it": { ...LIB, "a.js": `const lib = require("./lib");\nfunction A() { this.RUN = lib.RUN; this.h = ${BY_THIS}; }\n` },
  "this, a required member set on it": { ...LIB, "a.js": `function A() { this.RUN = require("./lib").RUN; this.h = ${BY_THIS}; }\n` },
  "this, a file's only export set on it": { "lib.js": `${HEAD}function RUN(x) { exec(x); }\nmodule.exports = RUN;\n`, "a.js": `function A() { this.RUN = require("./lib"); this.h = ${BY_THIS}; }\n` },
  "this, a file of helpers put on a prototype": { ...LIB, "a.js": `function A() {}\nObject.assign(A.prototype, require("./lib"));\nA.prototype.h = function (req, res) { this.RUN(req.query.a); };\n` },
  "this, a method of a class in another file": { "lib.js": `${HEAD}class Base { RUN(x) { exec(x); } }\nmodule.exports = Base;\n`, "a.js": `const Base = require("./lib");\n${CLASS}` },
  "helper of a helper": one("const RUN = (x) => exec(x);\nconst outerRUN = async (y) => { RUN(y); };", route("outerRUN(req.query.a);")),
  "another scope's own name": one("const RUN = (x) => exec(x);\nfunction k() { const RUN = 1; return RUN; }"),
  "from TypeScript, a JavaScript helper": { "lib.js": `${ESM}export const RUN = (x) => { exec(x); };\n`, "a.ts": `import { RUN } from "./lib";\n${CALL}` },
  imported: { "lib.js": `${ESM}export const RUN = async (x) => { exec(x); };\n`, "a.js": `import { RUN } from "./lib.js";\n${CALL}` },
  "required from exports": { "lib.js": `${HEAD}exports.RUN = (x) => exec(x);\n`, "a.js": `const { RUN } = require("./lib");\n${CALL}` },
  "required from an object": { "lib/index.js": `${HEAD}const RUN = (x) => exec(x);\nmodule.exports = { RUN };\n`, "a.js": `const { RUN } = require("./lib");\n${CALL}` },
  "imported, the name defined in another file too": {
    "lib.js": `${ESM}export const RUN = (x) => exec(x);\n`,
    "web.js": "export const RUN = (x) => x;\n",
    "a.js": `import { RUN } from "./lib.js";\n${CALL}`,
  },
  "imported from a package of the workspace": {
    "package.json": '{ "dependencies": { "pkg": "workspace:*" } }',
    "lib.js": `${HEAD}const RUN = (x) => exec(x);\nmodule.exports = { RUN };\n`,
    "a.js": `const { RUN } = require("pkg");\n${CALL}`,
  },
  ...Object.fromEntries(
    [
      ["*", "dependencies", "pkg-RUN"],
      ["1.0.0", "devDependencies", "pkg-RUN"],
      ["^1.0.0", "peerDependencies", "@org/RUN"],
      ["*", "optionalDependencies", "@org/RUN", "/lib/run.js"],
      ["^1.0.0", "dependencies", "pkg-RUN", "/lib/run"],
    ].map(([version, kind, name, file = ""]) => [`imported from the project's own package${file && ", a file of it"}, listed as ${version} in ${kind}`, workspace({ [kind]: { [name]: version } }, name, name + file)])
  ),
  "imported from the project's own package, listed by the root": workspace({}, "pkg-RUN", "pkg-RUN", { dependencies: { "pkg-RUN": "*" } }),
  "imported from the project's own package, its package.json with a byte order mark": workspace({ dependencies: { "pkg-RUN": "*" } }, "pkg-RUN", "pkg-RUN", {}, "\uFEFF"),
  "a module's member under the name": { ...LIB, "a.js": `const lib = require("./lib");\nconst RUN = lib.RUN;\n${CALL}` },
  "a module's member, bound": { ...LIB, "a.js": `const lib = require("./lib");\nconst RUN = lib.RUN.bind(lib);\n${CALL}` },
  "a module's member in square brackets": { ...LIB, "a.js": `const lib = require("./lib");\nconst RUN = lib["RUN"];\n${CALL}` },
  "a module's member in round brackets": { ...LIB, "a.js": `const lib = require("./lib");\nconst RUN = (lib.RUN);\n${CALL}` },
  "a module's member with a !": { "lib.ts": `${ESM}export function RUN(x: string) { exec(x); }\n`, "a.ts": `import * as lib from "./lib";\nconst RUN = lib.RUN!;\n${CALL}` },
  "a module's member by a second name of the module": { ...LIB, "a.js": `const lib = require("./lib");\nconst own = lib;\nconst { RUN } = own;\n${CALL}` },
  "a file's only export by a second name": { "lib.js": `${HEAD}function RUN(x) { exec(x); }\nmodule.exports = RUN;\n`, "a.js": `const lib = require("./lib");\nconst RUN = lib;\n${CALL}` },
  "this, a module's member in round brackets set on it": { ...LIB, "a.js": `const lib = require("./lib");\nfunction A() { this.RUN = (lib["RUN"]); this.h = ${BY_THIS}; }\n` },
  "taken from a module inside the handler": { "lib.ts": `${ESM}export function RUN(x: string) { exec(x); }\n`, "a.ts": `import * as lib from "./lib";\n${route("const { RUN } = lib; RUN(req.query.a);")}` },
  "taken from a default import": { "lib.js": `${ESM}const RUN = (x) => exec(x);\nexport default { RUN };\n`, "a.js": `import lib from "./lib.js";\nconst { RUN } = lib;\n${CALL}` },
  "required later, in a try": { ...LIB, "a.js": `let RUN;\ntry { RUN = require("./lib").RUN; } catch (e) { console.error(e); }\n${CALL}` },
  "called in a file nested too deep to follow": { "lib.js": `${HEAD}const RUN = (x) => exec(x);\nmodule.exports = { RUN };\n`, "a.js": `const { RUN } = require("./lib");\nconst deep = ${"[".repeat(1100)}${"]".repeat(1100)};\n${CALL}` },
  "a declaration in a file nested too deep to follow": one(`const deep = ${"[".repeat(1100)}${"]".repeat(1100)};\nfunction RUN(x) { exec(x); }`),
  reassigned: one("let RUN = (x) => exec(x);\nRUN = safe;"),
  "reassigned in another function": one("let RUN = (x) => exec(x);\nfunction mock() { RUN = () => {}; }"),
  "reassigned by a pattern": one("let RUN = (x) => exec(x);\n({ RUN } = tools);"),
  "a module's member or another": { ...LIB, "a.js": `const lib = require("./lib");\nconst RUN = lib.RUN || safe;\n${CALL}` },
  "a module's member, then another value": { ...LIB, "a.js": `let RUN = require("./lib").RUN;\nRUN = safe;\n${CALL}` },
  "this, given one or the other": { ...LIB, "a.js": `const { RUN } = require("./lib");\nfunction A(o) { this.RUN = o.RUN || RUN; this.h = ${BY_THIS}; }\n` },
  "null, then the file's helper": one("let RUN = null;\nRUN = (x) => exec(x);"),
  "a placeholder, then the file's helper": one("let RUN = () => {};\nif (process.env.X) RUN = (x) => { exec(x); };"),
  "declared, then given something else": one("function RUN(x) { exec(x); }\nif (process.env.X) RUN = make();"),
  "null, then a module's member": { ...LIB, "a.js": `let RUN = null;\nRUN = require("./lib").RUN;\n${CALL}` },
  "undefined, then a module's member": { ...LIB, "a.js": `let RUN = undefined;\nRUN = require("./lib").RUN;\n${CALL}` },
  "declared twice, null first": { ...LIB, "a.js": `var RUN = void 0;\nvar RUN = require("./lib").RUN;\n${CALL}` },
  "required when first needed, in the handler": { ...LIB, "a.js": `let RUN = null;\n${route('if (!RUN) RUN = require("./lib").RUN; RUN(req.query.a);')}` },
  "null, then a module whose member it is": { ...LIB, "a.js": `let lib = null;\nlib = require("./lib");\nconst RUN = lib.RUN;\n${CALL}` },
  "a placeholder, then a module's member": { ...LIB, "a.js": `let RUN = () => {};\nif (process.env.X) RUN = require("./lib").RUN;\n${CALL}` },
  "a placeholder, then a member of a file nested too deep to follow": { "lib.js": `${HEAD}const deep = ${"[".repeat(1100)}${"]".repeat(1100)};\nfunction RUN(x) { exec(x); }\nmodule.exports = { RUN };\n`, "a.js": `let RUN = () => {};\nif (process.env.X) RUN = require("./lib").RUN;\n${CALL}` },
  "one module's member or another's": { ...LIB, "web.js": "exports.go = (x) => x;\n", "a.js": `let RUN = require("./lib").RUN;\nif (process.env.X) RUN = require("./web").go;\n${CALL}` },
  "the third module's member it is given": { ...LIB, "a.js": `let RUN;\nconst a = require("./a1"), b = require("./b1"), lib = require("./lib");\nif (x) RUN = a.go; else if (y) RUN = b.go; else RUN = lib.RUN;\n${CALL}` },
  "a module's member or a function": { ...LIB, "a.js": `const lib = require("./lib");\nconst RUN = process.env.X ? () => {} : lib.RUN;\n${CALL}` },
  "exported under a name given something else too": { "lib.js": `${HEAD}let RUN = (x) => exec(x);\nif (process.env.X) RUN = make();\nexports.RUN = RUN;\n`, "a.js": `const { RUN } = require("./lib");\n${CALL}` },
  "this, null and then an imported helper": { ...LIB, "a.js": `const { RUN } = require("./lib");\nclass A { RUN = null; constructor() { this.RUN = RUN; }\nh(req, res) { this.RUN(req.query.a); } }\n` },
  "this, a placeholder and then an imported helper": { ...LIB, "a.js": `const { RUN } = require("./lib");\nclass A { constructor(o) { this.RUN = () => {}; if (o) this.RUN = RUN; }\nh(req, res) { this.RUN(req.query.a); } }\n` },
  "this, an imported helper and then a parameter's": { ...LIB, "a.js": `const { RUN } = require("./lib");\nfunction A(o) { this.RUN = RUN; if (o) { this.RUN = o.RUN; } this.h = ${BY_THIS}; }\n` },
  "this, a method, replaced or what it was": one("class A { constructor(o) { this.RUN = o.RUN || this.RUN; }\nRUN(x) { exec(x); }\nh(req, res) { this.RUN(req.query.a); } }", ""),
  "this, a method, replaced or what it was, bound": one("class A { constructor(o) { this.RUN = o.RUN ? o.RUN : this.RUN.bind(this); }\nRUN(x) { exec(x); }\nh(req, res) { this.RUN(req.query.a); } }", ""),
  "this, a method, replaced in an if": one("class A { constructor(o) { if (o.RUN) this.RUN = o.RUN; }\nRUN(x) { exec(x); }\nh(req, res) { this.RUN(req.query.a); } }", ""),
  "this, a method, replaced in an if's block": one("class A { constructor(o) { if (o.RUN) { this.RUN = o.RUN; } }\nRUN(x) { exec(x); }\nh(req, res) { this.RUN(req.query.a); } }", ""),
  "this, a method, replaced where it is not set": one("class A { constructor(o) { this.RUN ??= o.RUN; }\nRUN(x) { exec(x); }\nh(req, res) { this.RUN(req.query.a); } }", ""),
  "this, a method, replaced after a return": one("class A { constructor(o) { if (!o) return;\nthis.RUN = o.RUN; }\nRUN(x) { exec(x); }\nh(req, res) { this.RUN(req.query.a); } }", ""),
  "this, a method, or what it is given, bound": one("class A { constructor(o) { this.RUN = (o.RUN || this.RUN).bind(this); }\nRUN(x) { exec(x); }\nh(req, res) { this.RUN(req.query.a); } }", ""),
  "this, a method, replaced on one side of a condition": one("class A { constructor(o) { o.RUN ?\n this.RUN = o.RUN :\n 0; }\nRUN(x) { exec(x); }\nh(req, res) { this.RUN(req.query.a); } }", ""),
  "this, a method, replaced by another method": one("class A { constructor(o) {  }\nuse(f) { this.RUN = f; }\nRUN(x) { exec(x); }\nh(req, res) { this.RUN(req.query.a); } }", ""),
  "this, an object's method, replaced in an if": one("const o = { RUN(x) { exec(x); }, use(f) { if (f) this.RUN = f; }, h(req, res) { this.RUN(req.query.a); } };", ""),
  "this, a method of a class in another file, or something else": { "lib.js": `${HEAD}class Base { RUN(x) { exec(x); } }\nmodule.exports = Base;\n`, "a.js": `const Base = require("./lib");\nclass A extends Base { constructor(o) { super(); this.RUN = o.RUN || this.RUN; }\nh(req, res) { this.RUN(req.query.a); } }\n` },
  "this, a method of a class in another file, replaced in an if": { "lib.js": `${HEAD}class Base { RUN(x) { exec(x); } }\nmodule.exports = Base;\n`, "a.js": `const Base = require("./lib");\nclass A extends Base { constructor(o) { super(); if (o.RUN) this.RUN = o.RUN; }\nh(req, res) { this.RUN(req.query.a); } }\n` },
  "a parameter whose default it is": { ...LIB, "a.js": `const lib = require("./lib");\nmodule.exports = function (app, RUN = lib.RUN) {\n${CALL}};\n` },
  "an arrow's parameter whose default it is": { ...LIB, "a.js": `const { RUN: own } = require("./lib");\nmodule.exports = (app, RUN = own) => {\n${CALL}};\n` },
  "a typed parameter whose default it is": { "lib.ts": `${ESM}export function RUN(x: string) { exec(x); }\n`, "a.ts": `import * as lib from "./lib";\nexport default (app: App, RUN: (x: string) => void = lib.RUN) => {\n${CALL}};\n` },
  "a parameter's pattern whose default it is": { ...LIB, "a.js": `const lib = require("./lib");\nmodule.exports = (app, { RUN = lib.RUN } = {}) => {\n${CALL}};\n` },
  "this, a method, or another module's member": { "web.js": "exports.go = (x) => x;\n", "a.js": `${HEAD}const web = require("./web");\nclass A { constructor() { this.RUN = web.go || this.RUN; }\nRUN(x) { exec(x); }\nh(req, res) { this.RUN(req.query.a); } }\n` },
  "exported after a placeholder": { "lib.js": `${HEAD}let RUN = () => {};\nif (process.env.X) RUN = (x) => { exec(x); };\nexports.RUN = RUN;\n`, "a.js": `const { RUN } = require("./lib");\n${CALL}` },
  "imported by a path alias": { "lib.ts": `${ESM}export const RUN = (x) => exec(x);\n`, "a.ts": `import { RUN } from "@/lib";\n${CALL}` },
};

const ADVISES = {
  "declared twice": one("function RUN(x) { exec(x); }\nfunction RUN(x) { return x; }"),
  "shadowed by a parameter": one("const RUN = (x) => exec(x);", "app.get('/x', (req, res, RUN) => { RUN(req.query.a); });\n"),
  "shadowed by a typed pattern": one("const RUN = (x) => exec(x);", "app.get('/x', (req, res, { RUN }: { RUN: Fn }) => { RUN(req.query.a); });\n", "ts"),
  "shadowed by a pattern": one("const RUN = (x) => exec(x);", route("const { RUN } = tools; RUN(req.query.a);")),
  "shadowed by a second function": one("const RUN = (x) => exec(x);", route("const RUN = (x) => x; RUN(req.query.a);")),
  "a loop's own name": one("const RUN = (x) => exec(x);", route("for (const RUN of fns) { RUN(req.query.a); }")),
  "a method, called bare": one("class A { RUN(x) { exec(x); } }\nconst RUN = make();"),
  "this, two classes": one("class A { RUN(x) { exec(x); } }\nclass B { RUN(x) { return x; }\nh(req, res) { this.RUN(req.query.a); } }", ""),
  "this, replaced": one("class A { constructor(o) { this.RUN = o.RUN; }\nRUN(x) { exec(x); }\nh(req, res) { this.RUN(req.query.a); } }", ""),
  "this, a function of the file that no object holds": one("function RUN(x) { exec(x); }", CLASS),
  "this, an arrow of the file that no object holds": one("const RUN = (x) => exec(x);", CLASS),
  "this, a function of a file not named here": { ...LIB, "a.js": CLASS },
  "this, an arrow of a file not named here": { "lib.ts": `${ESM}export const RUN = (x: string) => exec(x);\n`, "a.ts": CLASS },
  "this, given a package's function": { "package.json": '{ "dependencies": { "pkg": "^1.0.0" } }', ...LIB, "a.js": `const { RUN } = require("pkg");\nfunction A() { this.RUN = RUN; this.h = ${BY_THIS}; }\n` },
  "this, given the helper wrapped": { ...LIB, "a.js": `const { RUN } = require("./lib");\nfunction A() { this.RUN = wrap(RUN); this.h = ${BY_THIS}; }\n` },
  "this, given what a call of the bound helper returns": one(`function RUN(x) { exec(x); }\nfunction A() { this.RUN = RUN.bind(this)(1); this.h = ${BY_THIS}; }`, ""),
  "imported from a file that has the name from elsewhere on its exports": { "lib.js": `${HEAD}function RUN(x) { exec(x); }\n{ const { RUN } = require("other"); exports.RUN = RUN; }\n`, "a.js": `const { RUN } = require("./lib");\n${CALL}` },
  "a member of an outside package": { "package.json": '{ "dependencies": { "pkg": "^1.0.0" } }', ...LIB, "a.js": `const lib = require("pkg");\nconst RUN = lib.RUN;\n${CALL}` },
  "a member of a file whose own is harmless": { ...LIB, "web.js": "exports.RUN = (x) => x;\n", "a.js": `const web = require("./web");\nconst { RUN } = web;\n${CALL}` },
  "a member of a parameter": { ...LIB, "a.js": `module.exports = (lib) => { const RUN = lib.RUN; ${CALL} };\n` },
  "a member the call chooses": { ...LIB, "a.js": `const lib = require("./lib");\nconst RUN = lib[name];\n${CALL}` },
  "a second name of the module, given something else": { ...LIB, "a.js": `let own = require("./lib");\nown = safe;\nconst RUN = own.RUN;\n${CALL}` },
  "a module's member with its first argument bound": { ...LIB, "a.js": `const lib = require("./lib");\nconst RUN = lib.RUN.bind(null, "ls");\n${CALL}` },
  "given the helper wrapped": { ...LIB, "a.js": `const RUN = wrap(require("./lib").RUN);\n${CALL}` },
  "null alone": { ...LIB, "a.js": `const RUN = null;\n${CALL}` },
  "chosen between two that are not the helper": { ...LIB, "a.js": `const RUN = web.RUN || tools.RUN;\n${CALL}` },
  "a function that chooses the helper": { ...LIB, "a.js": `const lib = require("./lib");\nconst RUN = () => web || lib.RUN;\n${CALL}` },
  "given what the helper is only a condition of": { ...LIB, "a.js": `const lib = require("./lib");\nconst RUN = lib.RUN && safe;\n${CALL}` },
  "this, set on two classes": { ...LIB, "a.js": `const { RUN } = require("./lib");\nclass B { constructor() { this.RUN = RUN; } }\nclass A { constructor(o) { this.RUN = o.RUN; }\nh(req, res) { this.RUN(req.query.a); } }\n` },
  "a parameter with another default": { ...LIB, "a.js": `module.exports = (app, RUN = safe) => {\n${CALL}};\n` },
  "a parameter whose default is the helper wrapped": { ...LIB, "a.js": `const lib = require("./lib");\nmodule.exports = (app, RUN = wrap(lib.RUN)) => {\n${CALL}};\n` },
  "a parameter beside one whose default it is": { ...LIB, "a.js": `const lib = require("./lib");\nmodule.exports = (app, RUN, go = lib.RUN) => {\n${CALL}};\n` },
  "this, replaced, on a line of its own": one("class A { constructor(o) { go(o)\nthis.RUN = o.RUN }\nRUN(x) { exec(x); }\nh(req, res) { this.RUN(req.query.a); } }", ""),
  "this, replaced by a field": one("class A { RUN = safe;\nRUN(x) { exec(x); }\nh(req, res) { this.RUN(req.query.a); } }", ""),
  "this, replaced by itself wrapped": one("class A { constructor(o) { this.RUN = wrap(this.RUN); }\nRUN(x) { exec(x); }\nh(req, res) { this.RUN(req.query.a); } }", ""),
  "this, the helper set over a harmless method": { ...LIB, "a.js": `const { RUN } = require("./lib");\nclass A { constructor(o) { if (o) this.RUN = RUN; }\nRUN(x) { return x; }\nh(req, res) { this.RUN(req.query.a); } }\n` },
  "this, a harmless method replaced in an if": one("class A { constructor(o) { if (o) this.RUN = o.RUN; }\nRUN(x) { return x; } }\nclass B { RUN(x) { exec(x); }\nh(req, res) { this.RUN(req.query.a); } }", ""),
  "through an object": one("const o = { RUN: (x) => exec(x) };", route("o.RUN(req.query.a);")),
  "through exports": one("exports.RUN = (x) => exec(x);", route("exports.RUN(req.query.a);")),
  "imported from the other file": {
    "lib.js": `${ESM}export const RUN = (x) => exec(x);\n`,
    "web.js": "export const RUN = (x) => x;\n",
    "a.js": `import { RUN } from "./web.js";\n${CALL}`,
  },
  "exported wrapped": { "lib.js": `${HEAD}const RUN = (x) => exec(x);\nmodule.exports = { RUN: wrap(RUN) };\n`, "a.js": `const { RUN } = require("./lib");\n${CALL}` },
  "imported by an alias, only a method has the name": { "lib.ts": `${ESM}export class A { RUN(x) { exec(x); } }\n`, "a.ts": `import { RUN } from "@/tools";\n${CALL}` },
  "imported under another name than it has": { "lib.js": `${HEAD}exports.RUN = (x) => exec(x);\n`, "a.js": `const { other: RUN } = require("./lib");\n${CALL}` },
  "from a module of Node's": { "lib.js": `${HEAD}exports.RUN = (x) => exec(x);\n`, "a.js": `const { RUN } = require("node:util");\n${CALL}` },
  "imported, but only inside another function": { "lib.js": `${HEAD}module.exports = function () { const RUN = (x) => exec(x); return RUN; };\n`, "a.js": `const { RUN } = require("./lib");\n${CALL}` },
  "imported by an alias, only inside another function": { "lib.ts": `${HEAD}export function make() { const RUN = (x) => exec(x); return RUN; }\n`, "a.ts": `import { RUN } from "@/tools";\n${CALL}` },
  "from a package of the same name": {
    "package.json": '{ "dependencies": { "pkg": "^1.0.0" } }',
    "lib.js": `${HEAD}const RUN = (x) => exec(x);\nmodule.exports = { RUN };\n`,
    "a.js": `const { RUN } = require("pkg");\n${CALL}`,
  },
  "from an outside package, in a project with workspaces": workspace({ dependencies: { "out-RUN": "*", "pkg-RUN": "*" } }, "pkg-RUN", "out-RUN"),
  "from an outside package of another scope, in a project with workspaces": workspace({ dependencies: { "@out/RUN": "^1.0.0", "@org/RUN": "*" } }, "@org/RUN", "@out/RUN/lib/run"),
};

// The value goes to a parameter that reaches no sink.
const QUIET = {
  "the other parameter": one("const RUN = (o = f(1, (2)), x) => exec(x);", route("RUN(req.query.a, 1);")),
  "the parameter before a comparison": one("const RUN = (a, b = n < 3, x) => exec(x);", route("RUN(req.query.a, 2, 3);")),
  "the parameter after a comparison": one("const RUN = (x, b = n < 3, c) => exec(x);", route("RUN(1, 2, req.query.a);")),
  "a constant": one("const RUN = (x) => exec(x);", route("RUN('ls');")),
  "overwritten first": one("const RUN = (x) => { x = 'ls'; exec(x); };"),
};

function scan(groups, fn) {
  const dir = mkdtempSync(path.join(tmpdir(), "sast-js-"));
  try {
    const cases = groups.flatMap((g, k) => Object.entries(g).map(([name, files], i) => ({ name, files, group: k, id: `g${k}c${i}` })));
    for (const { id, files } of cases)
      for (const [rel, body] of Object.entries(files)) {
        const at = path.join(dir, id, rel);
        mkdirSync(path.dirname(at), { recursive: true });
        writeFileSync(at, body.replaceAll("RUN", `run_${id}`));
      }
    const r = sastScan(dir);
    fn(r, cases, (id) => r.findings.filter((f) => f.via && f.at.startsWith(`${id}/`)));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

scanner("request data passed to a JavaScript or TypeScript helper blocks, however the helper is written, when the name means that helper", () => {
  scan([BLOCKS, ADVISES, QUIET], (r, cases, found) => {
    assert.equal(r.couldNotRun, undefined);
    assert.deepEqual(r.unparsed, []);
    const got = Object.fromEntries(cases.map((c) => [`${c.group} ${c.name}`, found(c.id).some((f) => f.blocking) ? "blocks" : found(c.id).length ? "advises" : "quiet"]));
    const want = Object.fromEntries(cases.map((c) => [`${c.group} ${c.name}`, ["blocks", "advises", "quiet"][c.group]]));
    assert.deepEqual(got, want);
    const nonAscii = cases.find((c) => c.name.startsWith("text that is not ASCII"));
    assert.match(found(nonAscii.id)[0].via, /a\.js:3$/);
  });
});

// A regular expression after `if (...)` is one the reader takes for a division, and the quote in it
// for a string that does not end. Semgrep reads the file.
scanner("a helper whose definition could not be read is named as not checked, and a declaration beside it is still followed", () => {
  const odd = "if (a) /'/.test(b);\n";
  scan([{ arrow: { "a.js": `${HEAD}${odd}const RUN = (x) => exec(x);\n${CALL}` } }], (r, [c], found) => {
    assert.deepEqual(found(c.id), []);
    assert.equal(r.couldNotRun.length, 1);
    assert.match(r.couldNotRun[0], new RegExp(`^1 file\\(s\\) define a helper that is called and whose definition could not be read, so request data passed to it was not checked: run_${c.id} in ${c.id}/a\\.js\\.$`));
  });
  // Only where a call could mean the helper: not where nothing calls it, or the name is something else's.
  const lib = `${HEAD}${odd}const RUN = (x) => exec(x);\n`;
  const other = 'export function RUN(x) { return x; }\n';
  const ts = "interface Cache { RUN(key: string): string; }\nabstract class Base { abstract RUN(key: string): string; }\n";
  const not = {
    "nothing's": { "b.js": "class A { RUN(x) { return x; } }\nfunction RUN(x) { return x; }\nexport { RUN };\n" },
    "a global's": { "a.js": `${HEAD}${odd}const fetch = (x) => exec(x);\n`, "b.js": route("fetch(req.query.a);") },
    "an object's": { "b.js": "const o = { RUN(x) { return x; } };\n" },
    "after a dot on the line above": { "b.js": route("app.locals.db.\n    RUN(req.query.a);") },
    "a folder's": { "lib/index.js": other, "b.js": `import { RUN } from "./lib";\n${CALL}` },
    "in a file already named as not parsed": { "a.js": `${lib}${CALL}function broken( { = ;\n` },
    "a map's": { "b.js": route("cache.RUN(req.query.a); cache?.RUN(req.query.a); app.locals.db\n    .RUN(req.query.a);") },
    "in its own file, a map's": { "a.js": `${lib}${route("cache.RUN(req.query.a);")}` },
    "the file's own": { "b.js": `${other}${CALL}` },
    "a parameter": { "b.js": "module.exports = (RUN) => { app.get('/x', (req, res) => RUN(req.query.a)); };\n" },
    "another file's": { "lib.js": other, "b.js": `import { RUN } from "./lib";\n${CALL}` },
    "another file's or a function": { "lib.js": other, "b.js": `let RUN = () => {};\nif (process.env.X) RUN = require("./lib").RUN;\n${CALL}` },
    "a package's": { "package.json": '{"dependencies":{"lodash":"4"}}', "b.js": `import { RUN } from "lodash";\n${CALL}` },
    "a built-in module's": { "b.js": `import { RUN } from "node:fs";\n${CALL}` },
    "the class's own": { "b.js": "class A { RUN(x) { return x; } b(req) { return this.RUN(req.query.a); } }\n" },
    "the class's it extends": { "base.js": "class Base { RUN = (x) => x; }\nmodule.exports = Base;\n", "b.js": 'const Base = require("./base");\nclass B extends Base { b(req) { return this.RUN(req.query.a); } }\n' },
    "a signature": { "b.ts": ts },
    "a function with no name, exported": { "a.js": `${ESM}export default (x) => exec(x);\n`, "b.js": `import RUN from "./a";\n${CALL}` },
    "an operator that is written like a call": { "a.js": `${HEAD}${odd}const o = { delete: (x) => exec(x) };\ndelete (o.b);\n` },
    "with no argument": { "b.js": 'import { RUN } from "./a";\nRUN();\n' },
    "in a comment": { "b.js": "// RUN(x) and\n/*\n * RUN(y)\n */\n" },
  };
  const withLib = (cases) => Object.fromEntries(Object.entries(cases).map(([name, files]) => [name, { "a.js": lib, ...files }]));
  scan([withLib(not)], (r) => assert.equal(r.couldNotRun, undefined));
  const its = {
    "in its own file": { "a.js": `${lib}${CALL}` },
    "in its own file, where the name was read and the function was not": { "a.js": "", "a.ts": `${HEAD}const RUN = (x: string): { ${"a: string; ".repeat(200)} } => { return exec(x); };\n${CALL}` },
    "through this, in a class of another file": { "b.js": "class B extends A { b(req) { return this.RUN(req.query.a); } }\n" },
    "after a comment on its line": { "b.js": route("/* x */ RUN(req.query.a);") },
    "after a string that looks like a comment": { "b.js": route('const u = "a // b"; RUN(req.query.a);') },
    "through this, on the line above": { "b.js": "class B extends A { b(req) { return this\n  .RUN(req.query.a); } }\n" },
    "in a file nested too deep to follow": { "a.js": `${HEAD}const deep = ${"[".repeat(1100)}${"]".repeat(1100)};\nconst RUN = function (x) { exec(x); };\nmodule.exports = { RUN };\n`, "b.js": `const { RUN } = require("./a");\n${CALL}` },
    "set on this, in a file nested too deep to follow": { "a.js": `${HEAD}const deep = ${"[".repeat(1100)}${"]".repeat(1100)};\nclass A { constructor() { this.RUN = (x) => { exec(x); }; }\nb(req) { this.RUN(req.query.a); } }\n` },
    imported: { "b.js": `import { RUN } from "./a";\n${CALL}` },
    "imported from the project's own package, listed by version": { "package.json": '{"name":"pkg-RUN"}', "app/package.json": '{"dependencies":{"pkg-RUN":"^1.0.0"}}', "app/b.js": `import { RUN } from "pkg-RUN";\n${CALL}` },
    required: { "b.js": `const { RUN } = require("./a");\n${CALL}` },
    "required after null": { "b.js": `let RUN = null;\nRUN = require("./a").RUN;\n${CALL}` },
    "required after a placeholder": { "b.js": `let RUN = () => {};\nif (process.env.X) RUN = require("./a").RUN;\n${CALL}` },
    "as a parameter's default": { "b.js": `const lib = require("./a");\nmodule.exports = (app, RUN = lib.RUN) => {\n${CALL}};\n` },
    "set on this after a placeholder": { "b.js": `class B { constructor() { this.RUN = () => {}; this.RUN = require("./a").RUN; }\nb(req) { return this.RUN(req.query.a); } }\n` },
    "set on this after a placeholder, in the class it extends": { "base.js": 'class Base { constructor() { this.RUN = () => {}; this.RUN = require("./a").RUN; } }\nmodule.exports = Base;\n', "b.js": 'const Base = require("./base");\nclass B extends Base { b(req) { return this.RUN(req.query.a); } }\n' },
    "handed on by another file": { "index.js": 'export * from "./a";\n', "b.js": `import { RUN } from "./index";\n${CALL}` },
    "as a script's global": { "b.js": CALL },
    "in a class's field": { "b.js": "class A { v = RUN(q); }\n" },
    "where the caller could not be read either": { "b.js": `${odd}${CALL}` },
  };
  // The line names ten files at most.
  for (const some of [Object.entries(its).slice(0, 10), Object.entries(its).slice(10)])
    scan([withLib(Object.fromEntries(some))], (r, cases) => {
      const [line, ...rest] = r.couldNotRun;
      assert.deepEqual(rest, []);
      assert.deepEqual(cases.filter((c) => !new RegExp(`run_${c.id} in ${c.id}/a\\.[jt]s\\b`).test(line)).map((c) => c.name), []);
    });
  const words = {
    delete: { "a.js": `${HEAD}${odd}const o = { delete: (x) => exec(x), b(req) { return this.delete(req.query.a); } };\n` },
    of: { "a.js": `${HEAD}${odd}const of = (x) => exec(x);\n${route("of(req.query.a);")}` },
  };
  scan([words], (r, cases) => {
    for (const c of cases) assert.match(r.couldNotRun[0], new RegExp(`[:;] ${c.name} in ${c.id}/a\\.js[.;]`));
  });
  scan([{ declaration: { "a.js": `${HEAD}${odd}function RUN(x) { exec(x); }\n${CALL}` } }], (r, [c], found) => {
    assert.equal(r.couldNotRun, undefined);
    assert.equal(found(c.id)[0]?.blocking, true);
  });
});

scanner("a package.json above the project says nothing about it, however the project's path is written", () => {
  const above = mkdtempSync(path.join(tmpdir(), "sast-js-above-"));
  try {
    const dir = path.join(above, "proj");
    mkdirSync(dir);
    writeFileSync(path.join(above, "package.json"), '{ "dependencies": { "helpers": "1.0.0" } }');
    writeFileSync(path.join(dir, "lib.js"), `${HEAD}function run(x) { exec(x); }\nexports.run = run;\n`);
    writeFileSync(path.join(dir, "a.js"), `const { run } = require("helpers");\n${route("run(req.query.a);")}`);
    for (const as of [dir, `${dir}/`, `${above}/proj/../proj`, `${above}//proj`, path.relative(process.cwd(), dir)])
      assert.deepEqual(sastScan(as).findings.filter((f) => f.via).map((f) => [f.at, f.blocking]), [["a.js:2", true]], as);
  } finally {
    rmSync(above, { recursive: true, force: true });
  }
});
