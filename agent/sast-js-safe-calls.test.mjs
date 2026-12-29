// JavaScript calls that never reach a helper of the same name, beside every place such a helper can be: none
// of them blocks. And imports by a path alias, which name the file whatever another one defines.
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

const EXEC = 'const { exec } = require("child_process");\n';
const CALL = 'app.get("/x", (req, res) => { RUN(req.query.a); });\n';
const H = "h(req, res) { this.RUN(req.query.a); }";
const A = `class A extends Base { ${H} }\n`;

// A class or a function used as one, whose own RUN is harmless.
const BASES = {
  method: "class Base { RUN(x) { return x; } }\n",
  "arrow field": "class Base { RUN = (x) => x; }\n",
  "arrow on this": "class Base { constructor() { this.RUN = (x) => x; } }\n",
  prototype: "class Base {}\nBase.prototype.RUN = function (x) { return x; };\n",
  "function's prototype": "function Base() {}\nBase.prototype.RUN = function (x) { return x; };\n",
  "function's this": "function Base() { this.RUN = (x) => x; }\n",
};
const SAFE = {
  "an imported function": { "base.js": "function RUN(x) { return x; }\nmodule.exports = { RUN };\n", "a.js": `const { RUN } = require("./base");\n${CALL}` },
  "an arrow imported by an alias": { "base.js": "export const RUN = (x) => x;\n", "a.js": `import { RUN } from "@/base";\n${CALL}` },
  "a parameter": { "a.js": 'module.exports = (app, RUN) => app.get("/x", (req, res) => { RUN(req.query.a); });\n' },
  "a local arrow": { "a.js": 'app.get("/x", (req, res) => { const RUN = (x) => x; RUN(req.query.a); });\n' },
  "an own arrow": { "a.js": `class A { RUN = (x) => x;\n${H} }\n` },
  "2 classes up": { "a.js": `${BASES["arrow field"]}class Mid extends Base {}\nclass A extends Mid { ${H} }\n` },
  "a class read from a module": { "base.js": `${BASES.prototype}module.exports = { Base };\n`, "a.js": `const lib = require("./base");\nclass A extends lib.Base { ${H} }\n` },
  "a class with type arguments": { "base.ts": `export ${BASES["arrow field"].replace("Base", "Base<T, U = {}>")}`, "a.ts": `import { Base } from "./base";\nclass A<T extends Other<T>> extends Base<T, { open: boolean }> { ${H} }\n` },
};
for (const [form, text] of Object.entries(BASES)) {
  SAFE[`inherited in the file: ${form}`] = { "a.js": text + A };
  SAFE[`inherited from a file: ${form}`] = { "base.js": `${text}module.exports = Base;\n`, "a.js": `const Base = require("./base");\n${A}` };
}
SAFE["inherited from a file: a default export"] = { "base.js": `export default ${BASES["arrow on this"]}`, "a.js": `import Base from "./base";\n${A}` };
SAFE["inherited from a file: an alias"] = { "RUN/base.js": `export ${BASES["arrow on this"]}`, "a.js": `import { Base } from "~/RUN/base";\n${A}` };
// Ways to inherit that are not read, and an object with no function of the name.
const BY_PROTOTYPE = "A.prototype.h = function (req, res) { this.RUN(req.query.a); };\n";
const UNREAD = {
  "util.inherits": `${BASES["function's prototype"]}function A() {}\nutil.inherits(A, Base);\n${BY_PROTOTYPE}`,
  "Object.create": `${BASES["function's prototype"]}function A() {}\nA.prototype = Object.create(Base.prototype);\n${BY_PROTOTYPE}`,
  "nothing found": `class A { ${H} }\n`,
};

const LIB = `${EXEC}function RUN(x) { exec(x); }\nmodule.exports = { RUN };\n`;
const ARROW = `${EXEC}const RUN = (x) => { exec(x); };\nmodule.exports = { RUN };\n`;
const GIVEN = 'const tools = require("./lib");\n';
const PLACES = {
  "a file's function": { "lib.js": LIB },
  "a file's arrow": { "lib.js": ARROW },
  "a file's class": { "lib.js": `${EXEC}class Z { RUN(x) { exec(x); } }\nmodule.exports = Z;\n` },
  "a file's class field": { "lib.js": `${EXEC}class Z { RUN = (x) => { exec(x); }; }\nmodule.exports = Z;\n` },
  "another class": { a: `${EXEC}class Z { RUN(x) { exec(x); } }\n` },
  "another prototype": { a: `${EXEC}function Z() {}\nZ.prototype.RUN = function (x) { exec(x); };\n` },
  "an object given it": { "lib.js": ARROW, a: `${GIVEN}state.RUN = tools.RUN;\n` },
  "another class given it": { "lib.js": LIB, a: `${GIVEN}class Z { constructor() { this.RUN = tools.RUN; } }\n` },
  "an object beside the base": { base: `${EXEC}state.RUN = (x) => { exec(x); };\n` },
};

function verdicts(cases) {
  const dir = mkdtempSync(path.join(tmpdir(), "sast-js-safe-calls-"));
  try {
    cases.forEach(({ files }, i) => {
      for (const [name, text] of Object.entries(files)) {
        const file = path.join(dir, `c${i}`, name.replace("RUN", `run_c${i}`));
        mkdirSync(path.dirname(file), { recursive: true });
        writeFileSync(file, text.replaceAll("RUN", `run_c${i}`));
      }
    });
    const r = sastScan(dir);
    assert.equal(r.couldNotRun, undefined);
    return cases.map(({ name }, i) => {
      const found = r.findings.filter((f) => f.via && f.at.startsWith(`c${i}/a.`));
      return [name, found.some((f) => f.blocking) ? "blocks" : found.length ? "advises" : "quiet"];
    });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

test("a call that never reaches the helper of its name does not block, wherever the helper is", { skip }, () => {
  assert.ok(haveSemgrep, "WOLFPROOF_REQUIRE_SCANNERS is set and semgrep is not on PATH");
  const cases = [];
  for (const [call, files] of Object.entries(SAFE))
    for (const [place, { a = "", base = "", ...rest }] of Object.entries(PLACES)) {
      const its = Object.keys(files);
      if (base && !its.some((f) => f.includes("base."))) continue;
      const put = Object.fromEntries(its.map((f) => [f, (f.startsWith("a.") ? a : base) + files[f]]));
      cases.push({ name: `${call} | ${place}`, files: { ...rest, ...put } });
    }
  // A class that is not found here has what cannot be told; an object given an arrow says nothing of it.
  for (const from of ["mixin(Base)", "a.b.Base", "Unknown"]) cases.push({ name: `${from} | an object given it`, files: { "lib.js": ARROW, "a.js": `${GIVEN}state.RUN = tools.RUN;\n${A.replace("Base", from)}` } });
  for (const [name, text] of Object.entries(UNREAD))
    for (const [place, files] of Object.entries({
      "a file's arrow": { "lib.js": `${EXEC}module.exports = { RUN: (x) => { exec(x); } };\n`, "a.js": text },
      "another prototype": { "a.js": PLACES["another prototype"].a + text },
      "an object given an arrow": { "lib.js": ARROW, "a.js": `${GIVEN}state.RUN = tools.RUN;\n${text}` },
    }))
      cases.push({ name: `${name} | ${place}`, files });
  // Nor is a name that holds one of two classes.
  const two = `class Base { constructor() { this.RUN = (x) => { exec(x); }; } }\nmodule.exports = Base;\n`;
  cases.push({ name: "one of two classes", files: { "lib.js": EXEC + two, "a.js": `let Base = require("./lib");\nif (process.env.X) Base = require("./other");\n${A}` } });
  assert.deepEqual(verdicts(cases).filter(([, v]) => v === "blocks"), []);
});

test("an import by an alias names the file its path ends in, whatever another file has under the name", { skip }, () => {
  assert.ok(haveSemgrep, "WOLFPROOF_REQUIRE_SCANNERS is set and semgrep is not on PATH");
  const OTHER = {
    "an exported arrow": "export const RUN = (x) => x;\n",
    "a private arrow": "const RUN = (x) => x;\nexport const go = () => RUN(1);\nexport default function (s) { return RUN(s); }\n",
    "an exported function": "export function RUN(x) { return x; }\n",
    "a class's method": "export class Z { RUN(x) { return x; } }\n",
  };
  const at = (spec, other, lib = "src/lib/shell.js") => ({ [lib]: `import { exec } from "child_process";\nexport function RUN(x) { exec(x); }\n`, "other.js": other, "a.js": `import { RUN } from "${spec}";\n${CALL}` });
  const cases = [];
  for (const spec of ["@/lib/shell", "~/lib/shell", "@app/lib/shell", "lib/shell", "#lib/shell", "@/lib/shell.js"])
    for (const [other, text] of Object.entries(OTHER)) cases.push({ name: `${spec} | ${other}`, files: at(spec, text), want: "blocks" });
  cases.push(
    { name: "a directory's index", files: at("@/lib/shell", OTHER["an exported arrow"], "src/lib/shell/index.js"), want: "blocks" },
    // The path ends in no file's: the one function another file can import.
    { name: "no file | a private arrow", files: at("@/tools", OTHER["a private arrow"]), want: "blocks" },
    { name: "no file | an exported arrow", files: at("@/tools", OTHER["an exported arrow"]), want: "advises" },
    { name: "no file | an exported function", files: at("@/tools", OTHER["an exported function"]), want: "advises" },
    // A name that only ends the same is another file's, and two files can end in the path.
    { name: "part of a name", files: at("@/RUN", OTHER["an exported arrow"], "src/lib/my-RUN.js"), want: "advises" },
    { name: "part of a path", files: at("@/lib/RUN", OTHER["an exported arrow"], "src/RUN.js"), want: "advises" },
    // A package of the project's own, by its name and the path in it.
    { name: "a scoped package", files: { ...at("@acme/tools/lib/shell", OTHER["an exported arrow"], "packages/kit/lib/shell.js"), "packages/kit/package.json": '{ "name": "@acme/tools" }' }, want: "blocks" },
    { name: "a package", files: { ...at("acme-tools/lib/shell", OTHER["an exported arrow"], "tools/lib/shell.js"), "tools/package.json": '{ "name": "acme-tools" }' }, want: "blocks" },
    { name: "two files", files: { ...at("@/lib/shell", ""), "web/lib/shell.js": OTHER["an exported function"] }, want: "advises" }
  );
  const got = verdicts(cases);
  assert.deepEqual(cases.map(({ name, want }, i) => [name, got[i][1], want]).filter(([, is, want]) => is !== want), []);
});
