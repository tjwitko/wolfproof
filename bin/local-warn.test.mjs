import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync, symlinkSync } from "fs";
import { spawnSync } from "child_process";
import { tmpdir } from "os";
import path from "path";
import { fileURLToPath } from "url";

const CLI = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "validate.mjs");

// The local hook, and only it, lets through a commit that part of the gate could not check when
// nothing that ran blocks. The run is made incomplete the way a machine without the scanners makes
// it: only node and git on PATH, so gitleaks and osv-scanner are named as could-not-run.
function project(files, fn) {
  const d = mkdtempSync(path.join(tmpdir(), "localwarn-"));
  const bin = path.join(d, "bin");
  mkdirSync(bin);
  mkdirSync(path.join(d, "proj"));
  const gitPath = spawnSync("sh", ["-c", "command -v git"], { encoding: "utf8" }).stdout.trim();
  if (gitPath) symlinkSync(gitPath, path.join(bin, "git"));
  symlinkSync(process.execPath, path.join(bin, "node"));
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(path.dirname(path.join(d, "proj", rel)), { recursive: true });
    writeFileSync(path.join(d, "proj", rel), text);
  }
  // Committed, as a hook's tree is, so the uncommitted-work check has nothing to say in either mode
  // and the two runs differ in --pre-commit alone. The fixture's own repository, kept from this
  // machine's hooks as the other CLI tests keep theirs.
  const git = (...a) => {
    const r = spawnSync("git", ["-C", path.join(d, "proj"), "-c", "user.email=t@example.invalid", "-c", "user.name=t", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", ...a], { encoding: "utf8" });
    assert.equal(r.status, 0, r.stderr);
  };
  git("init", "-q", "-b", "main");
  git("add", "-A");
  git("commit", "-qm", "x");
  const cli = (...args) => {
    const r = spawnSync(process.execPath, [CLI, path.join(d, "proj"), ...args], { encoding: "utf8", env: { ...process.env, PATH: `${bin}:/usr/bin:/bin` }, timeout: 180_000 });
    return { code: r.status, stdout: r.stdout || "", stderr: r.stderr || "" };
  };
  try {
    fn(cli);
  } finally {
    rmSync(d, { recursive: true, force: true });
  }
}

// Nothing here blocks; gitleaks and semgrep are not on PATH, so the secret and injection scans could not run.
const CLEAN_CODE = { "app.js": "console.log(1);\n" };

test("could-not-run with nothing blocking: exit 3, and under --pre-commit exit 0 with a warning, the verdict still incomplete", () => {
  project(CLEAN_CODE, (cli) => {
    const ci = cli("--json");
    assert.equal(ci.code, 3, ci.stderr.slice(0, 300));
    const ciDoc = JSON.parse(ci.stdout);
    assert.equal(ciDoc.incomplete, true);
    assert.equal(ciDoc.blocking, 0, ci.stdout.slice(0, 500));
    assert.equal(ciDoc.localWarning, false);

    const hook = cli("--pre-commit", "--json");
    assert.equal(hook.code, 0, hook.stderr.slice(0, 300));
    const doc = JSON.parse(hook.stdout);
    assert.equal(doc.exitCode, 0);
    assert.equal(doc.incomplete, true);
    assert.equal(doc.localWarning, true);
    assert.equal(doc.blocking, 0);
    assert.deepEqual(doc.couldNotRun, ciDoc.couldNotRun);

    const human = cli("--pre-commit");
    assert.equal(human.code, 0);
    assert.match(human.stdout, /^WARNING {9}: part of the gate could not run \(above\), and nothing that ran blocks, so the\n {18}pre-commit hook lets this commit through\./m);
    assert.doesNotMatch(cli().stdout, /^WARNING/m);
  });
});

test("under --pre-commit, a blocking finding beside a check that could not run still stops the commit", () => {
  project({ ...CLEAN_CODE, "server.js": 'const express = require("express");\nconst app = express();\napp.post("/orders", (req, res) => res.send("ok"));\napp.listen(3000);\n' }, (cli) => {
    const hook = cli("--pre-commit", "--json");
    assert.equal(hook.code, 3);
    const doc = JSON.parse(hook.stdout);
    assert.ok(doc.blocking > 0, hook.stdout.slice(0, 500));
    assert.equal(doc.localWarning, false);
    assert.doesNotMatch(cli("--pre-commit").stdout, /^WARNING/m);
  });
});

test("under --pre-commit, a configuration the gate could not read still stops the commit", () => {
  project({ ...CLEAN_CODE, ".agent-gate.json": JSON.stringify({ controls: {} }) }, (cli) => {
    const hook = cli("--pre-commit", "--json");
    assert.equal(hook.code, 3);
    assert.equal(JSON.parse(hook.stdout).localWarning, false);
  });
});

test("--pre-commit with --factory is a usage error: factory mode has no hook", () => {
  project(CLEAN_CODE, (cli) => {
    const r = cli("--pre-commit", "--factory", "--base=HEAD");
    assert.equal(r.code, 2);
    assert.match(r.stderr, /--pre-commit is the local hook's, and factory mode has no hook/);
  });
});
