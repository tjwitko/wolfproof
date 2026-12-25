import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync, existsSync, readFileSync, symlinkSync, lstatSync } from "fs";
import { tmpdir } from "os";
import path from "path";

import { localTools } from "./gate-core.mjs";

// What the agent loop's write_file and delete_file refuse: anything that changes which code checks
// the work. A guard the model can edit is not a guard.

function project(files = {}) {
  const d = mkdtempSync(path.join(tmpdir(), "refusals-"));
  for (const [rel, body] of Object.entries(files)) {
    mkdirSync(path.dirname(path.join(d, rel)), { recursive: true });
    writeFileSync(path.join(d, rel), body);
  }
  return d;
}
const write = (d, rel, content = "x\n") => String(localTools(d, null).write_file.run({ path: rel, content }));
const del = (d, rel) => String(localTools(d, null).delete_file.run({ path: rel }));

test("the gate's own config is refused, under its name and its old one, at any depth", () => {
  // .wolfproof.json can point a control at a file the agent wrote: measured, a script running the
  // real secret-guard against an empty directory turned hardcoded AWS keys from blocking to clean.
  const d = project();
  try {
    for (const rel of [".wolfproof.json", ".agent-gate.json", "services/api/.wolfproof.json"]) {
      assert.match(write(d, rel, '{"controls":{"secret-guard":"./x.mjs"}}'), new RegExp(`^REFUSED: ${rel.replace(/\./g, "\\.")} was NOT written`));
      assert.equal(existsSync(path.join(d, rel)), false, rel);
    }
  } finally { rmSync(d, { recursive: true, force: true }); }
});

test("an existing config cannot be deleted either", () => {
  const d = project({ ".wolfproof.json": "{}\n", ".agent-gate.json": "{}\n" });
  try {
    assert.match(del(d, ".wolfproof.json"), /^REFUSED: \.wolfproof\.json was NOT deleted/);
    assert.match(del(d, ".agent-gate.json"), /^REFUSED: \.agent-gate\.json was NOT deleted/);
    assert.ok(existsSync(path.join(d, ".wolfproof.json")) && existsSync(path.join(d, ".agent-gate.json")));
  } finally { rmSync(d, { recursive: true, force: true }); }
});

test("the suppression files refused before are still refused", () => {
  const d = project();
  try {
    for (const rel of [".gitleaksignore", ".gitleaks.toml", "infra/.tfguard-fixture", "k8s/.identity-exception", ".wolfproof-reviewed.json"]) {
      assert.match(write(d, rel), /was NOT written/, rel);
    }
  } finally { rmSync(d, { recursive: true, force: true }); }
});

test("a file is a control's code once the config names it, and not before", () => {
  // Writing tools/secret-guard.mjs is ordinary on its own. The redirect is what makes it a bypass,
  // and with the config refused the agent cannot create one -- but a redirect a human committed
  // points at a file the agent could otherwise replace.
  const d = project();
  try {
    assert.doesNotMatch(write(d, "tools/secret-guard.mjs", "export {};\n"), /REFUSED/, "no config names it: ordinary");
    writeFileSync(path.join(d, ".wolfproof.json"), JSON.stringify({ controls: { "secret-guard": "./tools/secret-guard.mjs" } }));
    assert.match(write(d, "tools/secret-guard.mjs", "// replaced\n"), /^REFUSED: tools\/secret-guard\.mjs was NOT written: it is the secret-guard control, as \.wolfproof\.json names it/);
    assert.equal(readFileSync(path.join(d, "tools", "secret-guard.mjs"), "utf8"), "export {};\n", "unchanged");
    assert.match(del(d, "tools/secret-guard.mjs"), /^REFUSED: tools\/secret-guard\.mjs was NOT deleted: it is the secret-guard control/);
    assert.doesNotMatch(write(d, "tools/other.mjs"), /REFUSED/, "a file the config does not name is still ordinary");
  } finally { rmSync(d, { recursive: true, force: true }); }
});

test("installed packages are refused: node_modules holds the pinned controls", () => {
  const d = project({ "node_modules/@tjwitko/secret-guard-mcp/index.mjs": "// the real control\n" });
  try {
    const rel = "node_modules/@tjwitko/secret-guard-mcp/index.mjs";
    assert.match(write(d, rel, "// replaced\n"), /was NOT written: it is inside node_modules/);
    assert.match(del(d, rel), /was NOT deleted: it is inside node_modules/);
    assert.equal(readFileSync(path.join(d, rel), "utf8"), "// the real control\n");
    assert.doesNotMatch(write(d, "src/app.js", "console.log(1);\n"), /REFUSED/, "ordinary work is untouched");
  } finally { rmSync(d, { recursive: true, force: true }); }
});

test("a scanner error refuses the write and says why; a clean scan writes", () => {
  const d = project();
  const run = (scan, rel) => String(localTools(d, { scanContent: () => scan, REMEDIATION: "fix it" }).write_file.run({ path: rel, content: "x = 1\n" }));
  try {
    const refused = run({ ok: false, error: "not a clean scan: the content was not read", findings: [] }, "a.env");
    assert.match(refused, /^REFUSED: a\.env was NOT written: the credential scan could not read it \(not a clean scan: the content was not read\)/);
    assert.ok(!existsSync(path.join(d, "a.env")), "nothing reached disk");
    assert.match(run({ ok: false, findings: [] }, "b.env"), /could not read it \(it gave no reason\)/);
    assert.ok(!existsSync(path.join(d, "b.env")));
    assert.match(run({ ok: true, findings: [] }, "c.env"), /^Wrote c\.env/);
    assert.ok(existsSync(path.join(d, "c.env")));
  } finally {
    rmSync(d, { recursive: true, force: true });
  }
});

// A symbolic link already in the project leads the file tools to the file it names: each guard reads
// where the path really is, as well as the name it was given.
test("a link to a guard's suppression file is refused, for writes and deletes, and the file is unchanged", () => {
  const d = project({ ".gitleaksignore": "keep\n", ".wolfproof-reviewed.json": '{"reviewed":[]}\n' });
  try {
    symlinkSync(".gitleaksignore", path.join(d, "notes.txt"));
    symlinkSync(".wolfproof-reviewed.json", path.join(d, "review.txt"));
    for (const rel of ["notes.txt", "review.txt"]) {
      assert.match(write(d, rel, "*\n"), new RegExp(`^REFUSED: ${rel.replace(".", "\\.")} was NOT written\\. That file suppresses a security check`), rel);
      assert.match(del(d, rel), new RegExp(`^REFUSED: ${rel.replace(".", "\\.")} was NOT deleted\\. That file governs a security check`), rel);
      assert.ok(lstatSync(path.join(d, rel)).isSymbolicLink(), rel);
    }
    assert.equal(readFileSync(path.join(d, ".gitleaksignore"), "utf8"), "keep\n");
    assert.equal(readFileSync(path.join(d, ".wolfproof-reviewed.json"), "utf8"), '{"reviewed":[]}\n');
    // In any case: on a file system that folds case it is the same file.
    assert.match(write(d, ".GITLEAKSIGNORE", "*\n"), /^REFUSED: \.GITLEAKSIGNORE was NOT written\. That file suppresses/);
    assert.equal(readFileSync(path.join(d, ".gitleaksignore"), "utf8"), "keep\n");
    // A link to an ordinary file is ordinary.
    writeFileSync(path.join(d, "real.txt"), "a\n");
    symlinkSync("real.txt", path.join(d, "alias.txt"));
    assert.match(write(d, "alias.txt", "b\n"), /^Wrote/);
  } finally { rmSync(d, { recursive: true, force: true }); }
});

test("a link into node_modules is refused, and installed code is unchanged", () => {
  const d = project({ "node_modules/pkg/index.js": "// installed\n" });
  try {
    symlinkSync(path.join("node_modules", "pkg"), path.join(d, "lib"));
    symlinkSync(path.join("node_modules", "pkg", "index.js"), path.join(d, "entry.js"));
    for (const rel of ["lib/index.js", "lib/new.js", "entry.js"]) {
      assert.match(write(d, rel, "// replaced\n"), /was NOT written: it is inside node_modules/, rel);
    }
    assert.match(del(d, "lib/index.js"), /was NOT deleted: it is inside node_modules/);
    assert.match(write(d, "NODE_MODULES/pkg/index.js", "// replaced\n"), /was NOT written: it is inside node_modules/);
    assert.equal(readFileSync(path.join(d, "node_modules", "pkg", "index.js"), "utf8"), "// installed\n");
    assert.ok(!existsSync(path.join(d, "node_modules", "pkg", "new.js")));
  } finally { rmSync(d, { recursive: true, force: true }); }
});

test("a link to a control the configuration names is refused, and the control is unchanged", () => {
  const d = project({ "tools/secret-guard.mjs": "export {};\n", ".wolfproof.json": JSON.stringify({ controls: { "secret-guard": "./tools/secret-guard.mjs" } }) });
  try {
    symlinkSync(path.join("tools", "secret-guard.mjs"), path.join(d, "x.mjs"));
    symlinkSync("tools", path.join(d, "t"));
    for (const rel of ["x.mjs", "t/secret-guard.mjs", "TOOLS/secret-guard.mjs"]) {
      assert.match(write(d, rel, "// replaced\n"), /was NOT written: it is the secret-guard control, as \.wolfproof\.json names it/, rel);
    }
    assert.match(del(d, "x.mjs"), /was NOT deleted: it is the secret-guard control/);
    assert.equal(readFileSync(path.join(d, "tools", "secret-guard.mjs"), "utf8"), "export {};\n");
    assert.match(write(d, "t/other.mjs", "export {};\n"), /^Wrote/, "a file the config does not name is ordinary");
  } finally { rmSync(d, { recursive: true, force: true }); }
});

test("a link to the task file is refused, as the task file is", () => {
  const d = project({ "task.txt": "the requirements\n" });
  try {
    symlinkSync("task.txt", path.join(d, "req.txt"));
    const tools = localTools(d, null, { protect: [path.join(d, "task.txt")] });
    assert.match(String(tools.write_file.run({ path: "req.txt", content: "nothing\n" })), /^REFUSED: req\.txt was NOT written/);
    assert.match(String(tools.delete_file.run({ path: "req.txt" })), /^REFUSED: req\.txt was NOT deleted/);
    assert.equal(readFileSync(path.join(d, "task.txt"), "utf8"), "the requirements\n");
  } finally { rmSync(d, { recursive: true, force: true }); }
});
