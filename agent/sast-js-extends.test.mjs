// `this.RUN(x)` in a class that has it from the one it extends: every way to extend a class, beside what that
// class has and what else in the project has the name. And imports through a file that only passes them on.
// One project and one scan for all: each case is a directory, and RUN in it a name no other case has.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from "fs";
import { spawnSync } from "child_process";
import { tmpdir } from "os";
import path from "path";

import { readJs } from "./js-functions.mjs";
import { sastScan } from "./sast.mjs";
import { setting } from "../lib/settings.mjs";

const haveSemgrep = spawnSync("semgrep", ["--version"], { env: { ...process.env, SEMGREP_ENABLE_VERSION_CHECK: "0" } }).status === 0;
const required = setting(process.env, "REQUIRE_SCANNERS") === "1";
const skip = !haveSemgrep && !required && "semgrep not installed";

const EXEC = 'import { exec } from "child_process";\n';
const HELPER = `${EXEC}export function RUN(x) { exec(x); }\n`;
const CALL = 'app.get("/x", (req, res) => { RUN(req.query.a); });\n';
const A = (from) => `class A extends ${from} { h(req, res) { this.RUN(req.query.a); } }\n`;

// `base` is the text of a class body, `top` what its file has before it. In base_RUN and index_RUN the names
// are the case's own, so that an alias finds one file.
const extend = (file, passed) => (base, top) => ({ [`base_RUN${path.extname(file)}`]: `${top}${passed.base(base)}\n`, ...(passed.index && { "index_RUN/index.js": passed.index }), [file]: passed.a });
const KNOWN = {
  "in the file": (base, top) => ({ "a.js": `${top}class Base { ${base} }\n${A("Base")}` }),
  "2 classes up": (base, top) => ({ "a.js": `${top}class Base { ${base} }\nclass Mid extends Base {}\n${A("Mid")}` }),
  whole: extend("a.js", { base: (b) => `class Base { ${b} }\nmodule.exports = Base;`, a: `const Base = require("./base_RUN");\n${A("Base")}` }),
  "by its name": extend("a.js", { base: (b) => `export class Base { ${b} }`, a: `import { Base } from "./base_RUN";\n${A("Base")}` }),
  "read from a module": extend("a.js", { base: (b) => `class Base { ${b} }\nmodule.exports = { Base };`, a: `const lib = require("./base_RUN");\n${A("lib.Base")}` }),
  "by another name": extend("a.js", { base: (b) => `class Base { ${b} }\nmodule.exports = { Root: Base };`, a: `const { Root } = require("./base_RUN");\n${A("Root")}` }),
  "a default export": extend("a.js", { base: (b) => `export default class Base { ${b} }`, a: `import Base from "./base_RUN";\n${A("Base")}` }),
  "a name as the default": extend("a.js", { base: (b) => `class Base { ${b} }\nexport { Base as default };`, a: `import Base from "./base_RUN";\n${A("Base")}` }),
  "an abstract default": extend("a.ts", { base: (b) => `export default abstract class Base { ${b} }`, a: `import Base from "./base_RUN";\n${A("Base")}` }),
  "an abstract default with no name": extend("a.ts", { base: (b) => `export default abstract class { ${b} }`, a: `import Base from "./base_RUN";\n${A("Base")}` }),
  "a decorated default": extend("a.ts", { base: (b) => `export default @dec() class Base { ${b} }`, a: `import Base from "./base_RUN";\n${A("Base")}` }),
  "an index that passes all on": extend("a.js", { base: (b) => `export class Base { ${b} }`, index: 'export * from "../base_RUN";\n', a: `import { Base } from "./index_RUN";\n${A("Base")}` }),
  "an index that renames it": extend("a.js", { base: (b) => `export default class { ${b} }`, index: 'export { default as Base } from "../base_RUN";\n', a: `import { Base } from "@/index_RUN";\n${A("Base")}` }),
  "an index that imports it": extend("a.js", { base: (b) => `export class Base { ${b} }`, index: 'import { Base } from "../base_RUN";\nexport { Base };\n', a: `import { Base } from "~/index_RUN";\n${A("Base")}` }),
};
const NOT_FOUND = {
  "a mixin": (base, top) => ({ "a.js": `${top}class Base { ${base} }\n${A("mix(Base)")}` }),
  "a package's": extend("a.js", { base: (b) => `class Base { ${b} }`, a: `import { Base } from "pkg";\n${A("Base")}` }),
  "an index that is not read": extend("a.js", { base: (b) => `export class Base { ${b} }`, index: 'module.exports = load("../base_RUN");\n', a: `import { Base } from "./index_RUN";\n${A("Base")}` }),
};
const HELPERS = {
  "a method": ["RUN(x) { exec(x); }", EXEC],
  "an imported helper on this": ["constructor() { this.RUN = lib.RUN; }", 'const lib = require("./lib_RUN");\n', { "lib_RUN.js": HELPER }],
};
// None of these is a second method of the name.
const ELSE = {
  nothing: {},
  "a class's field": { "o.js": "class Q { RUN = (x) => x; }\n" },
  "a class's own": { "o.js": "class Q { constructor() { this.RUN = (x) => x; } }\n" },
  "a prototype's": { "o.js": "function Q() {}\nQ.prototype.RUN = function (x) { return x; };\n" },
  "an exported arrow": { "o.js": "export const RUN = (x) => x;\n" },
  "an arrow that is a helper": { "o.js": `${EXEC}export const RUN = (x) => { exec(x); };\n` },
};
const METHOD = { "o.js": "class Q { RUN(x) { return x; } }\n" };

function verdicts(cases, options) {
  const dir = mkdtempSync(path.join(tmpdir(), "sast-js-extends-"));
  try {
    cases.forEach(({ files }, i) => {
      const own = (text) => text.replace(/([a-z]+)_RUN/g, `$1_c${i}`).replaceAll("RUN", `run_c${i}`);
      for (const [name, text] of Object.entries(files)) {
        const file = path.join(dir, `c${i}`, own(name));
        mkdirSync(path.dirname(file), { recursive: true });
        writeFileSync(file, own(text));
      }
    });
    const r = sastScan(dir, options);
    const got = cases.map((_, i) => {
      const found = r.findings.filter((f) => f.via && f.at.startsWith(`c${i}/a.`));
      return found.some((f) => f.blocking) ? "blocks" : found.length ? "advises" : "quiet";
    });
    return { got, couldNotRun: r.couldNotRun };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}
/** The cases whose verdict is not `want`, which is one, or one of two. */
const wrong = (cases) => {
  const { got, couldNotRun } = verdicts(cases);
  assert.equal(couldNotRun, undefined);
  return cases.map(({ name, want }, i) => [name, got[i], want]).filter(([, is, want]) => !want.split("|").includes(is));
};
const each = (o, f) => Object.entries(o).flatMap(([k, v]) => f(k, v));

test("a helper a class inherits blocks, however the class is found and whatever else has the name", { skip }, () => {
  assert.ok(haveSemgrep, "WOLFPROOF_REQUIRE_SCANNERS is set and semgrep is not on PATH");
  const cases = each({ ...KNOWN, ...NOT_FOUND }, (way, files) => each(HELPERS, (has, [base, top, lib = {}]) => each(has === "a method" ? ELSE : { nothing: {}, "a class's own": ELSE["a class's own"] }, (other, more) => [{ name: `${way} | ${has} | ${other}`, files: { ...files(base, top), ...lib, ...more }, want: "blocks" }])));
  // With a second method, which one a class that is not found has is not told, but for the calling file's own.
  cases.push(...each(NOT_FOUND, (way, files) => [{ name: `${way} | a method | another method`, files: { ...files(...HELPERS["a method"]), ...METHOD }, want: way === "a mixin" ? "blocks" : "advises" }]));
  // In a file that cannot be followed, whatever looks like a method or a declaration of the name counts.
  const odd = (text) => `${text}const s = \`open;\n`;
  const a = `import { Base } from "pkg";\n${A("Base")}`;
  const helper = `${EXEC}class Q { RUN(x) { exec(x); } }\n`;
  cases.push({ name: "a helper in a file not followed", files: { "a.js": a, "o.js": odd(helper) }, want: "blocks" });
  cases.push({ name: "a second one in a file not followed", files: { "a.js": a, "o.js": helper, "p.js": odd(METHOD["o.js"]) }, want: "advises" });
  // A class that extends nothing has no function another class is given.
  cases.push({ name: "extends nothing", files: { "a.js": "class A { h(req, res) { this.RUN(req.query.a); } }\n", "lib_RUN.js": HELPER, "o.js": 'const lib = require("./lib_RUN");\nclass Q { constructor() { this.RUN = lib.RUN; } }\n' }, want: "advises|quiet" });
  assert.deepEqual(wrong(cases), []);
});

test("a harmless function a class inherits does not block, however the class is found and wherever a helper is", { skip }, () => {
  assert.ok(haveSemgrep, "WOLFPROOF_REQUIRE_SCANNERS is set and semgrep is not on PATH");
  const SAFE = { "a field": "RUN = (x) => x;", "its own": "constructor() { this.RUN = (x) => x; }" };
  const PLACES = { "a function": { "o.js": HELPER }, "a method": { "o.js": `${EXEC}class Q { RUN(x) { exec(x); } }\n` }, "an arrow": { "o.js": `${EXEC}export const RUN = (x) => { exec(x); };\n` } };
  const cases = each(KNOWN, (way, files) => each(SAFE, (has, base) => each(PLACES, (other, more) => [{ name: `${way} | ${has} | ${other}`, files: { ...files(base, ""), ...more }, want: "advises|quiet" }])));
  cases.push(...each(KNOWN, (way, files) => [{ name: `${way} | a method | a method`, files: { ...files("RUN(x) { return x; }", ""), ...PLACES["a method"] }, want: "advises|quiet" }]));
  assert.deepEqual(wrong(cases), []);
});

test("an import through a file that only passes it on is of the function that file has it from", { skip }, () => {
  assert.ok(haveSemgrep, "WOLFPROOF_REQUIRE_SCANNERS is set and semgrep is not on PATH");
  const INDEX = {
    "all of it": 'export * from "./from_RUN";\n',
    "by its name": 'export { RUN } from "./from_RUN";\n',
    "imported and exported": 'import { RUN } from "./from_RUN";\nexport { RUN };\n',
    "a module's own": 'module.exports = require("./from_RUN");\n',
    "in an object": 'module.exports = { ...require("./from_RUN"), other };\n',
    "beside another": 'export * from "./other_RUN";\nexport * from "./from_RUN";\n',
  };
  const ARROW = "export const RUN = (x) => x;\n";
  const cases = each(INDEX, (way, index) =>
    ["./index_RUN", "@/index_RUN", "~/index_RUN"].flatMap((spec) => {
      const files = (from, other) => ({ "index_RUN/index.js": index, "index_RUN/from_RUN.js": from, "index_RUN/other_RUN.js": "export const other = 1;\n", "o.js": other, "a.js": `import { RUN } from "${spec}";\n${CALL}` });
      return [
        { name: `${way} ${spec} | a helper | an arrow`, files: files(HELPER, ARROW), want: "blocks" },
        { name: `${way} ${spec} | a helper that is an arrow | a function`, files: files(HELPER.replace("function RUN(x)", "const RUN = (x) =>"), "export function RUN(x) { return x; }\n"), want: "blocks" },
        { name: `${way} ${spec} | an arrow | a helper`, files: files(ARROW, HELPER), want: "advises|quiet" },
      ];
    })
  );
  // Where what the file passes on is not read, an arrow somewhere else is no second one, and a function is.
  const unread = (other) => ({ "index_RUN/index.js": 'module.exports = load("./from_RUN");\n', "index_RUN/from_RUN.js": HELPER, "o.js": other, "a.js": `import { RUN } from "./index_RUN";\n${CALL}` });
  const arrow = HELPER.replace("function RUN(x)", "const RUN = (x) =>");
  cases.push({ name: "not read | an arrow", files: unread(ARROW), want: "blocks" });
  cases.push({ name: "not read, an arrow | nothing", files: { ...unread(""), "index_RUN/from_RUN.js": arrow }, want: "blocks" });
  cases.push({ name: "not read | an arrow that is a helper", files: { ...unread(arrow), "index_RUN/from_RUN.js": ARROW }, want: "advises|quiet" });
  cases.push({ name: "not read | a function", files: unread("export function RUN(x) { return x; }\n"), want: "advises" });
  // A file that wraps it has it from the one it names, and what is the file's own and not exported is no matter.
  const through = (index, other) => ({ "index_RUN.js": index, "from_RUN.js": HELPER, "o.js": other, "a.js": `import { RUN } from "./index_RUN";\n${CALL}` });
  for (const [name, index] of Object.entries({
    "wrapped in a const": 'import * as from from "./from_RUN";\nexport const RUN = promisify(from.RUN);\n',
    "wrapped and listed": 'const from = require("./from_RUN");\nconst RUN = promisify(from.RUN);\nexport { RUN };\n',
    "wrapped on exports": 'const from = require("./from_RUN");\nexports.RUN = promisify(from.RUN);\n',
    "beside a method of its own": 'export * from "./from_RUN";\nclass Q { RUN(x) { return x; } }\n',
    "beside an arrow of its own": 'export * from "./from_RUN";\nconst RUN = (x) => x;\nexport const go = () => RUN(1);\n',
  }))
    cases.push({ name, files: through(index, ARROW), want: "blocks" });
  cases.push({ name: "its own arrow", files: through(ARROW, ""), want: "advises|quiet" });
  // Where a file can have it from two places, or from one not read, it is not taken for the first one's.
  const both = (files) => ({ "from_RUN.js": ARROW, "o_RUN.js": HELPER, "a.js": `import { RUN } from "./index_RUN";\n${CALL}`, ...files });
  for (const [name, files] of Object.entries({
    "from a member of what it imports": { "from_RUN.js": `${ARROW}export const from = other;\n`, "index_RUN.js": 'import { from } from "./from_RUN";\nexports.RUN = from.RUN;\n' },
    "from a name given twice": { "index_RUN.js": 'let from = require("./from_RUN");\nif (y) from = require("./o_RUN");\nexports.RUN = from.RUN;\n' },
    "what a call gives, beside all of another": { "index_RUN.js": 'export * from "./from_RUN";\nexports.RUN = make();\n' },
    "all of two": { "index_RUN.js": 'module.exports = { ...require("./from_RUN"), ...require("./o_RUN") };\n' },
    "two files at the path": { "b/index_RUN.js": 'export { RUN } from "../from_RUN";\n', "c/index_RUN.js": 'export { RUN } from "../o_RUN";\n', "a.js": `import { RUN } from "@/index_RUN";\n${CALL}` },
  }))
    cases.push({ name, files: both(files), want: "blocks" });
  const twice = { "b/index_RUN.js": ARROW, "c/index_RUN.js": HELPER, "a.js": `import { RUN } from "@/index_RUN";\n${CALL}` };
  cases.push({ name: "two files at the path have it", files: twice, want: "advises" });
  const own = "let RUN = (x) => x;\nif (y) RUN = (x) => y;\nexport { RUN };\n";
  cases.push({ name: "two of its own", files: both({ "index_RUN.js": own, "from_RUN.js": "" }), want: "advises" });
  // Round in a circle.
  cases.push({ name: "a circle", files: { "x_RUN.js": 'export * from "./y_RUN";\n', "y_RUN.js": 'export * from "./x_RUN";\n', "o.js": HELPER, "a.js": `import { RUN } from "./x_RUN";\n${CALL}` }, want: "blocks" });
  assert.deepEqual(wrong(cases), []);
});

test("an import is of what the file exports under the name, whatever else it has", { skip }, () => {
  assert.ok(haveSemgrep, "WOLFPROOF_REQUIRE_SCANNERS is set and semgrep is not on PATH");
  const RUN = "function RUN(x) { exec(x); }\n";
  // What m_RUN.ts has, and i_RUN.ts where the import is of that.
  const NOT = {
    "another, listed": [`${EXEC}${RUN}function safe(x) { return x; }\nexport { safe as RUN };\n`],
    "another, on exports": [`${EXEC}${RUN}const safe = (x) => x;\nexports.RUN = safe;\n`],
    "one with no name": [`${EXEC}${RUN}exports.RUN = (x) => x;\n`],
    "a class": [`${EXEC}${RUN}export class Safe {}\n`, 'export { Safe as RUN } from "./m_RUN";\n'],
    "a class with no name": [`${EXEC}${RUN}exports.Safe = class {};\n`, 'export { Safe as RUN } from "./m_RUN";\n'],
    "one with a method of its name elsewhere": [`${EXEC}export ${RUN}class Q { safe(x) { exec(x); } }\nexport function safe(x) { return x; }\n`, 'export { safe as RUN } from "./m_RUN";\n'],
    "one that is a helper with its second parameter": [`${EXEC}${RUN}function bad(x, y) { exec(y); }\nexport { bad as RUN };\n`],
    "another, through an index": [`${EXEC}export ${RUN}export function safe(x) { return x; }\n`, 'export { safe as RUN } from "./m_RUN";\n'],
    "another, imported by an index": [`${EXEC}export ${RUN}export const safe = (x) => x;\n`, 'import { safe } from "./m_RUN";\nexport { safe as RUN };\n'],
    "another, listed, through an index": [`${EXEC}${RUN}function safe(x) { return x; }\nexport { safe as RUN };\n`, 'export * from "./m_RUN";\n'],
    "one of another file, over its own": ["export function safe(x) { return x; }\n", `${EXEC}${RUN}export { safe as RUN } from "./m_RUN";\n`],
  };
  const IS = {
    "the helper, listed twice": [`${EXEC}${RUN}export { RUN, RUN as go };\n`],
    "the helper, wrapped": [`${EXEC}${RUN}const later = promisify(RUN);\nexport { later as RUN };\n`],
    "another helper, a method of the object": [`${EXEC}${RUN}module.exports = { RUN, bad(y) { exec(y); } };\n`, 'export { bad as RUN } from "./m_RUN";\n'],
    "another helper, listed": [`${EXEC}${RUN}function bad(y) { exec(y); }\nexport { bad as RUN };\n`],
    "another helper, through an index": [`${EXEC}export ${RUN}export function bad(y) { exec(y); }\n`, 'export { bad as RUN } from "./m_RUN";\n'],
    "another helper with no name, through an index": [`${EXEC}${RUN}exports.RUN = RUN;\nexports.bad = (y) => { exec(y); };\n`, 'exports.RUN = require("./m_RUN").bad;\n'],
    "a helper with no name, through an index": [`${EXEC}exports.RUN = (x) => { exec(x); };\n`, 'export * from "./m_RUN";\n'],
    "a helper with a name of its own, through an index": [`${EXEC}exports.RUN = function go(x) { exec(x); };\n`, 'module.exports = require("./m_RUN");\n'],
  };
  // One that calls the helper or hands it on, is a helper of another kind, or is not found is not told from it.
  const CALLS = {
    "calls it": [`${EXEC}${RUN}function wrap(x) { RUN(x); }\nexport { wrap as RUN };\n`],
    "another kind of helper": [`${EXEC}import { readFileSync } from "fs";\n${RUN}function read(y) { return readFileSync(y); }\nexport { read as RUN };\n`],
    "in an object that is wrapped": [`${EXEC}${RUN}module.exports = Object.freeze({ RUN, bad: (y) => { exec(y); } });\n`, 'export { bad as RUN } from "./m_RUN";\n'],
    "hands it on, through an index": [`${EXEC}export ${RUN}export const wrap = (x) => [x].map(RUN);\n`, 'export { wrap as RUN } from "./m_RUN";\n'],
  };
  const OTHERS = { nothing: "", "an arrow": "export const RUN = (x) => x;\n", "a function": "export function RUN(x) { return x; }\n", "a method": "class Q { RUN(x) { return x; } }\n" };
  const given = (ways, want) =>
    each(ways, (way, [m, i]) =>
      ["./", "@/"].flatMap((at) =>
        each(OTHERS, (other, text) => [{ name: `${way} ${at} | ${other}`, files: { "m_RUN.ts": m, ...(i && { "i_RUN.ts": i }), "o.ts": text, "a.ts": `import { RUN } from "${at}${i ? "i" : "m"}_RUN";\n${CALL}` }, want: want(other) }])
      )
    );
  const alone = (other) => (other === "nothing" || other === "an arrow" ? "blocks" : "advises");
  assert.deepEqual(wrong([...given(NOT, () => "advises|quiet"), ...given(IS, () => "blocks"), ...given(CALLS, alone)]), []);
});

test("a script whose reader fails on a question is named as not checked, and the rest is scanned", { skip }, () => {
  assert.ok(haveSemgrep, "WOLFPROOF_REQUIRE_SCANNERS is set and semgrep is not on PATH");
  // Where the import does not say, every file with the name is asked.
  const files = { "lib.js": HELPER, "a.js": `import { RUN } from "@/tools";\n${CALL}` };
  const readScript = (text, options) => {
    const js = readJs(text, options);
    const fail = () => {
      throw new RangeError("Invalid string length\nand more");
    };
    return text.includes("odd") ? { ...js, visible: fail, exportsName: fail } : js;
  };
  const { got, couldNotRun } = verdicts([{ files }, { files: { ...files, "odd.js": "const odd = 1;\nconst RUN = (x) => x;\n" } }], { readScript });
  assert.deepEqual(got, ["blocks", "blocks"]);
  assert.equal(couldNotRun.length, 1);
  // The file, why, whose fault it is, and what may have been missed.
  assert.match(couldNotRun[0], /^1 file\(s\) could not be followed .* wolfproof's own JavaScript reader failed on them: c1\/odd\.js \(Invalid string length\)\. This is a defect in wolfproof, not in your code\. /);
  assert.match(couldNotRun[0], /a shell command, SQL, evaluated code or a file path through a project helper called or defined there may have been reported only as an advisory instead of blocking\.$/);
});
