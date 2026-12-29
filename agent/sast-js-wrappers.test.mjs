// A function of the helper's name that is not the helper itself, in the calling file, an imported one or a
// class. Where it is shown to be harmless the call is not of a helper. Where it uses anything written in the
// project it can hand on what it is given, in more ways than are followed, and the helper of that name
// elsewhere decides as it did in v1.26.0: the call blocks where the project has no other.
// One project and one scan for all: each case is a directory, and RUN in it a name no other case has.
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
const skip = !haveSemgrep && !required && "semgrep not installed";

const EXEC = 'import { exec } from "child_process";\n';
const GO = `${EXEC}export function go_RUN(x) { exec(x); }\n`;
const LIB = { "lib_RUN.ts": GO };
// What stands before the function, its body, and the project's other files.
const REACHES = {
  "a helper": [GO, "go_RUN(x);"],
  "a helper, two functions down": [`${GO}function two_RUN(x) { go_RUN(x); }\nfunction three_RUN(x) { two_RUN(x); }\n`, "three_RUN(x);"],
  "a helper under another name": ['import { go_RUN as other_RUN } from "./lib_RUN";\n', "other_RUN(x);", LIB],
  "a helper given another name": [`${GO}const other_RUN = go_RUN;\n`, "other_RUN(x);"],
  "a module's member": ['import * as lib_RUN from "./lib_RUN";\n', "lib_RUN.go_RUN(x);", LIB],
  "a module asked for there": ["", 'require("./lib_RUN").go_RUN(x);', LIB],
  "a module loaded there": ["", 'import("./lib_RUN").then((m) => m.go_RUN(x));', LIB],
  "an object's method": [`${EXEC}const tools_RUN = { go(x) { exec(x); } };\n`, "tools_RUN.go(x);"],
  "a class's method": [`${EXEC}class Tools_RUN { go(x) { exec(x); } }\n`, "new Tools_RUN().go(x);"],
  "a helper as a value": [GO, "[x].forEach(go_RUN);"],
  "a helper as a parameter's default": [GO, "((f = go_RUN) => f(x))();"],
  "what is on the exports": [`${EXEC}exports.go_RUN = (x) => { exec(x); };\n`, "exports.go_RUN(x);"],
  "a global": ["", "globalThis.go_RUN(x);", { "lib_RUN.ts": `${EXEC}globalThis.go_RUN = (x) => { exec(x); };\n` }],
};
const HARMLESS = {
  "its parameter": ["", "return x;"],
  "its parameter's members": ["", "return x.trim().replace(/a/g, `b ${x.length}`);"],
  "the language's": ["", "return Math.max(parseInt(x, 10), 1) + JSON.stringify({ x });"],
  "a package's": ['import path from "path";\n', "return path.join('a', x);"],
  "a package asked for there": ["", 'return require("path").join("a", x);'],
  "a second parameter it does not call": ["", "return (y, n) => y.slice(0, n) + x;"],
  "a method of its own list": ["", "const all = []; all.push(x); return all.join(',');"],
  "parts of the data": ["", "const { a } = x; return a.trim() + `${x.b}`;"],
  "names of its own": ["", "const go_RUN = (y) => y; return go_RUN(x);"],
  "a type": ["interface Out_RUN { a: string }\n", "const y: Out_RUN = { a: x }; return y;"],
  "a helper's name in a comment, a string and a key": [GO, "/* go_RUN(x) */ return { go_RUN: 'go_RUN' + x.trim() };"],
};
const CALL = 'app.get("/x", (req, res) => { RUN(req.query.a); });\n';
const imports = (file) => `import { RUN } from "./${file}_RUN";\n${CALL}`;
const METHOD = "h(req, res) { this.RUN(req.query.a); }";
const PLACES = {
  "in the file": (top, f) => ({ "a.ts": `${top}const RUN = ${f};\n${CALL}` }),
  imported: (top, f) => ({ "m_RUN.ts": `${top}export const RUN = ${f};\n`, "a.ts": imports("m") }),
  "through an index": (top, f) => ({ "m_RUN.ts": `${top}export const RUN = ${f};\n`, "i_RUN.ts": 'export * from "./m_RUN";\n', "a.ts": imports("i") }),
  "with no name": (top, f) => ({ "m_RUN.ts": `${top}exports.RUN = ${f};\n`, "a.ts": imports("m") }),
  renamed: (top, f) => ({ "m_RUN.ts": `${top}const wrap_RUN = ${f};\nexport { wrap_RUN as RUN };\n`, "a.ts": imports("m") }),
  "renamed by an index": (top, f) => ({ "m_RUN.ts": `${top}export const wrap_RUN = ${f};\n`, "i_RUN.ts": 'export { wrap_RUN as RUN } from "./m_RUN";\n', "a.ts": imports("i") }),
  "set in the class": (top, f) => ({ "a.ts": `${top}class A { constructor() { this.RUN = ${f}; } ${METHOD} }\n` }),
  inherited: (top, f) => ({ "m_RUN.ts": `${top}export class B { constructor() { this.RUN = ${f}; } }\n`, "a.ts": `import { B } from "./m_RUN";\nclass A extends B { ${METHOD} }\n` }),
};
const HELPER = { "a function": `${EXEC}export function RUN(x) { exec(x); }\n`, "a method": `${EXEC}class Q { RUN(x) { exec(x); } }\n` };

function verdicts(cases) {
  const dir = mkdtempSync(path.join(tmpdir(), "sast-js-wrappers-"));
  try {
    cases.forEach(({ files }, i) => {
      const own = (text) => text.replace(/([A-Za-z]+)_RUN/g, `$1_c${i}`).replaceAll("RUN", `run_c${i}`);
      for (const [name, text] of Object.entries(files)) {
        const file = path.join(dir, `c${i}`, own(name));
        mkdirSync(path.dirname(file), { recursive: true });
        writeFileSync(file, own(text));
      }
    });
    const r = sastScan(dir);
    assert.equal(r.couldNotRun, undefined);
    return cases.map((_, i) => {
      const found = r.findings.filter((f) => f.via && f.at.startsWith(`c${i}/a.`));
      return found.some((f) => f.blocking) ? "blocks" : "does not";
    });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}
const wrong = (cases) => {
  const got = verdicts(cases);
  return cases.map(({ name, want }, i) => [name, got[i], want]).filter(([, is, want]) => is !== want);
};
const each = (o, f) => Object.entries(o).flatMap(([k, v]) => f(k, v));
// Every way in two of the places, and in the others the first three.
const some = (ways, place) => (place === "imported" || place === "renamed" ? ways : Object.fromEntries(Object.entries(ways).slice(0, 3)));
const arrow = (body) => `(x) => { ${body} }`;

test("a function that can reach a helper in a way not followed does not overrule the helper of its name", { skip }, () => {
  assert.ok(haveSemgrep, "WOLFPROOF_REQUIRE_SCANNERS is set and semgrep is not on PATH");
  const cases = each(PLACES, (place, files) => each(some(REACHES, place), (what, [top, body, more = {}]) => [{ name: `${place} | ${what}`, files: { ...files(top, arrow(body)), ...more, "o.ts": HELPER["a function"] }, want: "blocks" }]));
  // A helper that is a class's method counts too, and a second declaration, which is no helper, leaves it open.
  const [top, body] = REACHES["an object's method"];
  cases.push(...each(PLACES, (place, files) => [{ name: `${place} | a method elsewhere`, files: { ...files(top, arrow(body)), "o.ts": HELPER["a method"] }, want: "blocks" }]));
  cases.push(...each(PLACES, (place, files) => [{ name: `${place} | and a harmless one elsewhere`, files: { ...files(top, arrow(body)), "o.ts": HELPER["a function"], "p.ts": "export function RUN(x) { return x; }\n" }, want: "does not" }]));
  // It is given the helper, beside the data or in one argument with it.
  const [WITH, IN, ONE] = ["req.query.a, go_RUN", "req.query.a, { go: go_RUN }", "{ a: req.query.a, go: go_RUN, find: go_RUN }"];
  const GIVEN = {
    "a parameter": ["(x, f) => f(x)", WITH],
    "a parameter's method": ["(x, f) => f.call(null, x)", WITH],
    "one in a pattern": ["(x, { go }) => go(x)", IN],
    "one it hands on": ["(x, f) => [x].map(f)", WITH],
    "its arguments": ["function () { return arguments[1](arguments[0]); }", WITH],
    "one of two values": ["(x, f) => { const g = x && f; g(x); }", WITH],
    "one put in an object": ["(x, f) => { const o = { get: f }; o.get(x); }", WITH],
    "one put in a map": ['(x, f) => { const m = new Map([["a", f]]); m.get("a")(x); }', WITH],
    "one of an object's values": ["(x, o) => Object.values(o)[0](x)", IN],
    "what its own function gives": ["(x, f) => { const h = () => f; h()(x); }", WITH],
    "what its own function calls": ["(x, f) => { const h = (g) => g(x); h(f); }", WITH],
    "one the language calls": ["(x, f) => JSON.parse(x, f)", WITH],
    "a method of the data": ["(o) => o.go(o.a)", ONE],
    "a method of the data with a built-in's name": ["(o) => o.find(o.a)", ONE],
    "a part of the data": ["(o) => { const { a, go } = o; go(a); }", ONE],
    "a part of the data it hands on": ["(o) => [o.a].map(o.go)", ONE],
  };
  const pass = (files, args) => ({ ...files, "a.ts": `import { go_RUN } from "./lib_RUN";\n${files["a.ts"].replace("req.query.a", args)}`, ...LIB });
  for (const place of ["in the file", "imported", "renamed", "set in the class"]) cases.push(...each(GIVEN, (what, [f, args]) => [{ name: `${place} | ${what}`, files: { ...pass(PLACES[place]("", f), args), "o.ts": HELPER["a function"] }, want: "blocks" }]));
  assert.deepEqual(wrong(cases), []);
});

test("a function shown to be harmless does, wherever a helper of its name is", { skip }, () => {
  assert.ok(haveSemgrep, "WOLFPROOF_REQUIRE_SCANNERS is set and semgrep is not on PATH");
  const cases = each(PLACES, (place, files) => each(some(HARMLESS, place), (what, [top, body]) => [{ name: `${place} | ${what}`, files: { ...files(top, arrow(body)), "o.ts": HELPER["a function"] }, want: "does not" }]));
  cases.push(...each(PLACES, (place, files) => [{ name: `${place} | a method elsewhere`, files: { ...files("", arrow("return x;")), "o.ts": HELPER["a method"] }, want: "does not" }]));
  // It takes nothing it could hand on, but by `arguments`.
  const takes = (f) => ({ ...PLACES["in the file"](GO, f), "o.ts": HELPER["a function"] });
  cases.push({ name: "takes nothing", files: takes("() => go_RUN"), want: "does not" });
  cases.push({ name: "takes its arguments", files: takes("function () { [...arguments].forEach(go_RUN); }"), want: "blocks" });
  assert.deepEqual(wrong(cases), []);
});
