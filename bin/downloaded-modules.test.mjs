// Through the CLI: what a tool downloaded under .external_modules/ is not the project's build, and
// what the project commits there is. Exit codes are not asserted: CI has no ruff, so a project with a
// .py file is exit 3 there for that alone.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, mkdirSync, rmSync, realpathSync } from "fs";
import { tmpdir } from "os";
import path from "path";
import { spawnSync } from "child_process";
import { fileURLToPath } from "url";

const CLI = fileURLToPath(new URL("./validate.mjs", import.meta.url));
const M = ".external_modules/github.com/acme/mod/0123abc";
const MODULE = { [`${M}/package.py`]: "def (:\n", [`${M}/examples/index.js`]: "const = ;\n" };

/** build_check's findings and advisories: `tracked` committed, then `staged` added to the index, then `files` written. */
function build({ tracked = {}, staged = {}, files = {}, submodule = null }) {
  const top = realpathSync(mkdtempSync(path.join(tmpdir(), "downloaded-cli-")));
  const proj = path.join(top, "proj");
  const git = (cwd, ...a) => {
    const r = spawnSync("git", ["-C", cwd, "-c", "user.email=t@example.invalid", "-c", "user.name=t", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", "-c", "protocol.file.allow=always", ...a], { encoding: "utf8" });
    assert.equal(r.status, 0, r.stderr);
  };
  const write = (dir, o) => {
    for (const [rel, text] of Object.entries(o)) {
      mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
      writeFileSync(path.join(dir, rel), text);
    }
  };
  const commit = (dir) => {
    git(dir, "add", "-A", "-f");
    git(dir, "commit", "-qm", "x");
  };
  try {
    write(proj, { "app.py": "x = 1\n", "app.js": "const x = 1;\n", "task.txt": "Write a module.\n", ...tracked });
    git(proj, "init", "-q", "-b", "main");
    commit(proj);
    if (submodule) {
      const mod = path.join(top, "mod");
      write(mod, submodule);
      git(mod, "init", "-q");
      commit(mod);
      git(proj, "submodule", "--quiet", "add", mod, ".external_modules/sub");
      commit(proj);
    }
    write(proj, staged);
    if (Object.keys(staged).length) git(proj, "add", "-f", ...Object.keys(staged));
    write(proj, files);
    const r = spawnSync(process.execPath, [CLI, proj, path.join(proj, "task.txt"), "--json"], { encoding: "utf8", timeout: 300_000, maxBuffer: 1 << 26 });
    const doc = JSON.parse(r.stdout);
    assert.ok(doc.validatorsRun.includes("build_check"), r.stdout.slice(0, 400));
    const texts = (xs, prefix) => xs.map((f) => (typeof f === "string" ? f : f.message)).filter((m) => m.startsWith(prefix)).join("\n");
    return { findings: texts(doc.findings, "build_check:"), advisories: texts(doc.advisories, "build check:") };
  } finally {
    rmSync(top, { recursive: true, force: true });
  }
}

test("a downloaded module's errors are not the project's, and a committed file's are, through the CLI", () => {
  const downloaded = build({ files: MODULE });
  assert.equal(downloaded.findings, "");
  assert.match(downloaded.advisories, /^build check: 2 file\(s\) under \.external_modules were not read: git does not track them/);
  const { findings: own, advisories } = build({ tracked: MODULE });
  assert.equal(advisories, "");
  assert.match(own, /package\.py/);
  assert.match(own, /examples\/index\.js/);
});

// The same for a ruff error alone, committed every way a project can commit one.
const F401 = "import os\n";
test("an unused import blocks where it is the project's, and not where it is a download, through the CLI", { skip: spawnSync("ruff", ["--version"]).status !== 0 && "ruff is not installed" }, () => {
  assert.equal(build({ files: { [`${M}/package.py`]: F401 } }).findings, "");
  assert.equal(build({ files: { ".terraform/modules/m/package.py": F401 } }).findings, "");
  for (const [how, p] of Object.entries({
    committed: { tracked: { [`${M}/package.py`]: F401 } },
    staged: { staged: { [`${M}/package.py`]: F401 } },
    nested: { tracked: { ".external_modules/a/.external_modules/b/package.py": F401 } },
    submodule: { submodule: { "package.py": F401 } },
    "in .terraform": { tracked: { ".terraform/modules/m/package.py": F401 } },
  }))
    assert.match(build(p).findings, /STATIC ERRORS[\s\S]*package\.py/, how);
});
