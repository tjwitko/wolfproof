import test from "node:test";
import assert from "node:assert/strict";
import { chmodSync, mkdtempSync, mkdirSync, rmSync, writeFileSync } from "fs";
import { spawnSync } from "child_process";
import { tmpdir } from "os";
import path from "path";
import { fileURLToPath } from "url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CLI = path.resolve(__dirname, "validate.mjs");

// TMPDIR a regular file, so that no temporary directory can be made: each check that needs one names
// the directory and the reason as could-not-run, the run is exit 3 in every mode, and the other checks
// still report. These run the real CLI, because an exit code is a property of a process.

function cli(args, env) {
  const r = spawnSync(process.execPath, [CLI, ...args], { encoding: "utf8", timeout: 240_000, env: { ...process.env, ...env } });
  let doc = null;
  try {
    doc = JSON.parse(r.stdout);
  } catch {
    /* it did not get that far */
  }
  return { code: r.status, stderr: r.stderr || "", doc };
}

// An open route the authentication check blocks on whatever TMPDIR is, a package.json with no
// lockfile, and a requirements file that does not pin, in a repository of two commits.
function repo() {
  const own = mkdtempSync(path.join(tmpdir(), "temp-dir-cli-"));
  const dir = path.join(own, "p");
  mkdirSync(dir);
  const git = (...args) => {
    const r = spawnSync("git", ["-C", dir, "-c", "user.email=t@example.invalid", "-c", "user.name=t", "-c", "commit.gpgsign=false", ...args], { encoding: "utf8" });
    assert.equal(r.status, 0, `git ${args.join(" ")}: ${r.stderr}`);
    return r.stdout.trim();
  };
  git("init", "-q");
  writeFileSync(path.join(dir, "app.py"), 'from flask import Flask\napp = Flask(__name__)\n\n@app.route("/admin", methods=["POST"])\ndef admin():\n    return "ok"\n');
  git("add", "-A");
  git("commit", "-qm", "base");
  writeFileSync(path.join(dir, "package.json"), JSON.stringify({ dependencies: { "left-pad": "^1.3.0" } }));
  writeFileSync(path.join(dir, "requirements.txt"), "flask>=2.0\n");
  git("add", "-A");
  git("commit", "-qm", "change");
  const file = path.join(own, "tmp");
  writeFileSync(file, "a file, not a directory\n");
  const codeql = path.join(own, "codeql");
  writeFileSync(codeql, `#!/bin/sh\necho '{"version":"2.27.3","unpackedLocation":"${path.join(own, "dist")}"}'\n`);
  chmodSync(codeql, 0o755);
  return { dir, file, codeql, base: git("rev-parse", "HEAD~1"), done: () => rmSync(own, { recursive: true, force: true }) };
}

const authBlocks = (doc) => doc.findings.some((f) => /^authentication:/.test(f.message ?? f));

test("with TMPDIR a file, each check that needs a temporary directory names it, the rest report, and the run is exit 3", () => {
  const r = repo();
  try {
    const run = cli([r.dir, "--json", "--codeql", "--trivy-image=registry.invalid/app:1"], { TMPDIR: r.file, WOLFPROOF_CODEQL: r.codeql });
    assert.doesNotMatch(run.stderr, /the gate itself failed/);
    assert.equal(run.code, 3, `exit ${run.code}: ${run.stderr.slice(-2000)}`);
    const lines = run.doc.couldNotRun;
    for (const want of [
      `check_dependencies: 1 package.json file(s) with no lockfile were not scanned at the lowest version each range allows — could not make a temporary directory under ${r.file} (ENOTDIR): package.json.`,
      `check_dependencies: the requirements a requirements file does not pin could not be checked at their lowest versions — could not make a temporary directory under ${r.file} (ENOTDIR).`,
      `trivy (registry.invalid/app:1): the image was not scanned — could not make a temporary directory under ${r.file} (ENOTDIR).`,
      `codeql: the source was not analysed — could not make a temporary directory under ${r.file} (ENOTDIR).`,
    ]) {
      assert.ok(lines.includes(want), `${want}\nnot in\n${lines.join("\n")}`);
    }
    assert.ok(authBlocks(run.doc), "the authentication check still reports");
  } finally {
    r.done();
  }
});

// What a factory run with no base did not do, said whole: the commits were not scanned for credentials.
const NOT_JUDGED = " Not judged: the exemptions and snapshot entries it granted itself, code it wrote or moved where no check looks, its edits to the workflows and to the agents' instruction files, the dependencies it added, routes exempt by name that it added, files it wrote that the secret scan could not read, and directories it set aside with an ignore rule. The commits between the base and the head were not scanned for credentials, and the requirements were read as they are now, so an edit to them was not caught.";

test("in factory mode with TMPDIR a file, the base is named as not read and what that means, the rest report, and the run is exit 3", () => {
  const r = repo();
  try {
    const run = cli([r.dir, "--json", "--factory", `--base=${r.base}`], { TMPDIR: r.file });
    assert.doesNotMatch(run.stderr, /the gate itself failed/);
    assert.equal(run.code, 3, `exit ${run.code}: ${run.stderr.slice(-2000)}`);
    assert.ok(
      run.doc.couldNotRun.includes(
        `factory: the base ${r.base.slice(0, 12)} could not be read (could not make a temporary directory under ${r.file} (ENOTDIR)), so what predates this change cannot be told apart ` +
          "from what it added." + NOT_JUDGED
      ),
      run.doc.couldNotRun.join("\n")
    );
    assert.deepEqual(run.doc.factory.grants, []);
    assert.ok(authBlocks(run.doc), "the authentication check still reports");
  } finally {
    r.done();
  }
});
