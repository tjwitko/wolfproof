// A JavaScript helper beside an unrelated use of its name: what another object holds under the name does
// not change what a call means. Every way of defining and calling one beside every use, in either file.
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

const HEAD = 'const { exec } = require("child_process");\n';
const RUN = `${HEAD}function RUN(x) { exec(x); }\n`;
const CALL = 'app.get("/x", (req, res) => { RUN(req.query.a); });\n';
const H = "h(req, res) { this.RUN(req.query.a); }";
const BY_PROTOTYPE = "A.prototype.h = function (req, res) { this.RUN(req.query.a); };\n";
const LIB = `${RUN}exports.RUN = RUN;\n`;

const FORMS = {
  imported: { "lib.js": LIB, "a.js": `const { RUN } = require("./lib");\n${CALL}` },
  "a file's only export": { "lib.js": `${RUN}module.exports = RUN;\n`, "a.js": `const RUN = require("./lib");\n${CALL}` },
  "imported by an alias": { "lib.js": LIB, "a.js": `import { RUN } from "@/lib";\n${CALL}` },
  "a method of the object a file exports": { "lib.js": `${HEAD}const tools = { RUN(x) { exec(x); } };\nmodule.exports = tools;\n`, "a.js": `const { RUN } = require("./lib");\n${CALL}` },
  "a class's method": { "a.js": `${HEAD}class A { RUN(x) { exec(x); }\n${H} }\n` },
  "a method of a class in another file": { "lib.js": `${HEAD}class Base { RUN(x) { exec(x); } }\nmodule.exports = Base;\n`, "a.js": `const Base = require("./lib");\nclass A extends Base { ${H} }\n` },
  "a method of another class in the file": { "a.js": `${HEAD}class Base { RUN(x) { exec(x); } }\nclass A extends Base { ${H} }\n` },
  "set on this in a class": { "lib.js": LIB, "a.js": `const { RUN } = require("./lib");\nclass A { constructor() { this.RUN = RUN; }\n${H} }\n` },
  "set on this in a function": { "lib.js": LIB, "a.js": `const { RUN } = require("./lib");\nfunction A() { this.RUN = RUN; }\n${BY_PROTOTYPE}` },
  "on a prototype": { "a.js": `${RUN}function A() {}\nA.prototype.RUN = RUN;\n${BY_PROTOTYPE}` },
  "an object's method": { "a.js": `${HEAD}module.exports = { RUN(x) { exec(x); }, ${H} };\n` },
};
const USES = {
  "a value on an object": "state.RUN = false;",
  "a value on an object, or what it was": 'o.RUN = o.RUN || "x";',
  "a name's value on an object": "ctx.state.RUN = other;",
  "an arrow on an object": "state.RUN = () => 1;",
  "a function on an object": "state.RUN = function (x) { return x; };",
  "another class's own": "class Z { constructor(o) { this.RUN = o.RUN; } }",
  "another class's field": "class Z { RUN = 0; }",
  "another class's arrow": "class Z { RUN = () => 0; }",
  "another function's own": "function Z() { this.RUN = () => 0; }",
  "another prototype's": "function Z() {}\nZ.prototype.RUN = function (x) { return x; };",
  "an object's function": "const z = { RUN: function (x) { return x; } };",
};

function verdicts(cases) {
  const dir = mkdtempSync(path.join(tmpdir(), "sast-js-unrelated-"));
  try {
    cases.forEach(({ files }, i) => {
      mkdirSync(path.join(dir, `c${i}`));
      for (const [name, text] of Object.entries(files)) writeFileSync(path.join(dir, `c${i}`, name), text.replaceAll("RUN", `run_c${i}`));
    });
    const r = sastScan(dir);
    assert.equal(r.couldNotRun, undefined);
    return Object.fromEntries(
      cases.map(({ name }, i) => {
        const found = r.findings.filter((f) => f.via && f.at.startsWith(`c${i}/`));
        return [name, found.some((f) => f.blocking) ? "blocks" : found.length ? "advises" : "quiet"];
      })
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}
const beside = (files, file, text) => ({ ...files, [file]: `${files[file] || ""}${text}\n` });

test("a JavaScript helper's call blocks beside any unrelated use of its name, in either file", { skip: !haveSemgrep && !required && "semgrep not installed" }, () => {
  assert.ok(haveSemgrep, "WOLFPROOF_REQUIRE_SCANNERS is set and semgrep is not on PATH");
  const cases = Object.entries(FORMS).flatMap(([form, files]) =>
    Object.entries(USES).flatMap(([use, text]) => Object.keys(files).map((file) => ({ name: `${form} | ${use} | ${file}`, files: beside(files, file, text) })))
  );
  // In a file that takes no part.
  for (const form of ["imported by an alias", "a method of a class in another file"])
    for (const use of ["an arrow on an object", "another class's arrow", "an object's function"]) cases.push({ name: `${form} | ${use} | web.js`, files: beside(FORMS[form], "web.js", USES[use]) });
  // Where the file itself says which it is.
  cases.push(
    { name: "a method of another class in the file | another file's function", files: beside(FORMS["a method of another class in the file"], "web.js", "function RUN(x) { return x; }\nexports.RUN = RUN;") },
    { name: "an exported object's method | the file's own arrow", files: { ...FORMS.imported, "lib.js": `${HEAD}const RUN = (x) => x.length;\nmodule.exports = { RUN(x) { exec(x); } };\n` } },
    { name: "on a prototype | something else first", files: { "a.js": `${RUN}function A() {}\nA.prototype.RUN = safe;\nif (process.env.X) A.prototype.RUN = RUN;\n${BY_PROTOTYPE}` } }
  );
  assert.deepEqual(Object.entries(verdicts(cases)).filter(([, v]) => v !== "blocks"), []);
});

test("a use of the name that can be what is called keeps the call an advisory", { skip: !haveSemgrep && !required && "semgrep not installed" }, () => {
  assert.ok(haveSemgrep, "WOLFPROOF_REQUIRE_SCANNERS is set and semgrep is not on PATH");
  const method = "class Z { RUN(x) { return x; } }";
  const cases = [
    ["imported", "lib.js", "exports.RUN = wrap(RUN);", "exports.RUN = RUN;\n"],
    ["imported", "lib.js", "module.exports = { RUN: wrap(RUN) };", "exports.RUN = RUN;\n"],
    ["imported", "lib.js", "module.exports = { RUN: (x) => x };", "exports.RUN = RUN;\n"],
    ["imported", "lib.js", method],
    ["imported by an alias", "web.js", "exports.RUN = (x) => x;"],
    ["imported by an alias", "web.js", "module.exports = { RUN: (x) => x };"],
    ["a class's method", "a.js", method],
    ["a method of a class in another file", "a.js", method],
    ["a method of a class in another file", "web.js", method],
    ["a method of another class in the file", "a.js", method],
    ["on a prototype", "a.js", "A.prototype.RUN = safe;", "A.prototype.RUN = RUN;\n"],
    ["a method of a class in another file", "a.js", `function A() {}\nA.prototype.RUN = safe;\n${BY_PROTOTYPE}`, `class A extends Base { ${H} }\n`],
    ["on a prototype", "a.js", "function A(o) { if (o.RUN) this.RUN = o.RUN; }", "function A() {}\n"],
  ].map(([form, file, text, without = ""], i) => ({ name: `${i} ${form} | ${text}`, files: beside({ ...FORMS[form], [file]: (FORMS[form][file] || "").replace(without, "") }, file, text) }));
  assert.deepEqual(Object.entries(verdicts(cases)).filter(([, v]) => v !== "advises"), []);
});
