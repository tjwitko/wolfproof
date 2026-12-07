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
  // CI's own variables are left out unless a test sets them, so these runs are local ones in CI too.
  const { CI: _ci, GITHUB_ACTIONS: _gha, ...base } = process.env;
  const cli = (...args) => {
    const extra = typeof args[0] === "object" ? args.shift() : {};
    const r = spawnSync(process.execPath, [CLI, path.join(d, "proj"), ...args], { encoding: "utf8", env: { ...base, PATH: `${bin}:/usr/bin:/bin`, ...extra }, timeout: 180_000 });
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

test("could-not-run with nothing blocking: exit 3, and under --pre-commit the process exits 0 with a warning while the JSON verdict stays 3", () => {
  project(CLEAN_CODE, (cli) => {
    // Without --pre-commit, CI's variables set: no warning about the flag, and exit 3.
    const ci = cli({ CI: "true", GITHUB_ACTIONS: "true" }, "--json");
    assert.equal(ci.code, 3, ci.stderr.slice(0, 300));
    const ciDoc = JSON.parse(ci.stdout);
    assert.equal(ciDoc.exitCode, 3);
    assert.equal(ciDoc.processExit, 3);
    assert.equal(ciDoc.incomplete, true);
    assert.equal(ciDoc.blocking, 0, ci.stdout.slice(0, 500));
    assert.equal(ciDoc.localWarning, false);
    assert.doesNotMatch(ci.stderr, /--pre-commit is for the local pre-commit hook/);

    // The hook's run: the process returns 0, and the document's verdict is still could-not-run.
    const hook = cli("--pre-commit", "--json");
    assert.equal(hook.code, 0, hook.stderr.slice(0, 300));
    const doc = JSON.parse(hook.stdout);
    assert.equal(doc.exitCode, 3);
    assert.equal(doc.processExit, 0);
    assert.equal(doc.incomplete, true);
    assert.equal(doc.localWarning, true);
    assert.equal(doc.blocking, 0);
    assert.deepEqual(doc.couldNotRun, ciDoc.couldNotRun);
    assert.doesNotMatch(hook.stderr, /--pre-commit is for the local pre-commit hook/);

    // --pre-commit where the environment says CI: warned on stderr, and the exit is not changed by it.
    const human = cli({ CI: "true" }, "--pre-commit");
    assert.equal(human.code, 0);
    assert.match(human.stdout, /^WARNING {9}: part of the gate could not run \(above\), and nothing that ran blocks, so the\n {18}pre-commit hook lets this commit through\./m);
    assert.match(human.stderr, /^wolfproof: WARNING: --pre-commit is for the local pre-commit hook, and this looks like CI\./m);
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
    assert.equal(doc.exitCode, 3);
    assert.equal(doc.processExit, 3);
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

// An MCP server that answers and lists no tools: it connects, and the scan it should provide never runs.
const SILENT_SERVER = `let buf = "";
process.stdin.setEncoding("utf8");
process.stdin.on("data", (d) => {
  buf += d;
  let i;
  while ((i = buf.indexOf("\\n")) >= 0) {
    const line = buf.slice(0, i);
    buf = buf.slice(i + 1);
    if (!line.trim()) continue;
    const m = JSON.parse(line);
    if (m.id === undefined) continue;
    const result = m.method === "initialize"
      ? { protocolVersion: "2024-11-05", capabilities: { tools: {} }, serverInfo: { name: "stub", version: "0.0.0" } }
      : m.method === "tools/list" ? { tools: [] } : {};
    process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: m.id, result }) + "\\n");
  }
});
`;

// The project's config can name where a control is (controls.<name>), and the work being committed
// can edit it: pointing a control at a file that does not exist, or at one that never answers, is
// the project switching a check off, so the hook stops the commit. The same control missing from an
// environment variable is the machine's doing, and gets the warning.
test("under --pre-commit, a control the project's config names that did not run still stops the commit", () => {
  for (const [files, why] of [
    [{ ".wolfproof.json": JSON.stringify({ controls: { "secret-guard": "nope.mjs" } }) }, "a path that does not exist"],
    [{ ".wolfproof.json": JSON.stringify({ controls: { "secret-guard": "guard.mjs" } }), "guard.mjs": "process.exit(1);\n" }, "a file that exits at once"],
    [{ ".wolfproof.json": JSON.stringify({ controls: { "secret-guard": "guard.mjs" } }), "guard.mjs": SILENT_SERVER }, "a server that answers and offers no tool"],
  ]) {
    project({ ...CLEAN_CODE, ...files }, (cli) => {
      const hook = cli("--pre-commit", "--json");
      assert.equal(hook.code, 3, `${why}: ${hook.stderr.slice(0, 300)}`);
      const doc = JSON.parse(hook.stdout);
      assert.equal(doc.localWarning, false, why);
      assert.equal(doc.processExit, 3, why);
      assert.equal(doc.controls.find((c) => c.name === "secret-guard").status, "could-not-run", why);
      assert.doesNotMatch(cli("--pre-commit").stdout, /^WARNING/m, why);
    });
  }
  project(CLEAN_CODE, (cli) => {
    const hook = cli({ SECRETGUARD_SERVER: "/nonexistent/secret-guard.mjs" }, "--pre-commit", "--json");
    assert.equal(hook.code, 0, hook.stderr.slice(0, 300));
    const doc = JSON.parse(hook.stdout);
    assert.equal(doc.localWarning, true);
    assert.equal(doc.controls.find((c) => c.name === "secret-guard").status, "could-not-run");
  });
});

test("--pre-commit with --factory is a usage error: factory mode has no hook", () => {
  project(CLEAN_CODE, (cli) => {
    const r = cli("--pre-commit", "--factory", "--base=HEAD");
    assert.equal(r.code, 2);
    assert.match(r.stderr, /--pre-commit is the local hook's, and factory mode has no hook/);
  });
});

test("what counts as CI for the --pre-commit warning: CI or GITHUB_ACTIONS set, to anything but false, 0 or nothing", async () => {
  const { runningInCi } = await import("./validate.mjs");
  for (const env of [{ CI: "true" }, { CI: "1" }, { GITHUB_ACTIONS: "true" }, { CI: "false", GITHUB_ACTIONS: "true" }]) {
    assert.equal(runningInCi(env), true, JSON.stringify(env));
  }
  for (const env of [{}, { CI: "false" }, { CI: "0" }, { CI: "" }, { GITHUB_ACTIONS: "FALSE" }, { CONTINUOUS: "true" }]) {
    assert.equal(runningInCi(env), false, JSON.stringify(env));
  }
});

// A crash is a defect in the gate, or project content that makes a check fail, which the work under
// check can write: a 70,000-character credential name crashed the authentication check and left an
// open admin route unjudged. Any crash project content can cause today is a defect due to be fixed,
// so the decision is tested here with the text a crashed check leaves, rather than through one.
test("under --pre-commit, a check that crashed stops the commit, as a tool this machine lacks does not", async () => {
  const { localWarningFor } = await import("./validate.mjs");
  const missingTool = "sast: semgrep is not installed, so nothing was checked for injection.";
  const crash = "authentication: the check itself crashed and did not run — Invalid regular expression: /x/: Regular expression too large";
  const run = { preCommit: true, factory: null, incomplete: true, configError: null, projectChosen: [], couldNotRun: [missingTool], failures: [] };
  assert.equal(localWarningFor(run), true, "a tool this machine lacks gets the warning");
  assert.equal(localWarningFor({ ...run, couldNotRun: [crash] }), false, "a crash alone");
  assert.equal(localWarningFor({ ...run, couldNotRun: [missingTool, crash] }), false, "a crash beside a missing tool");
  // Each of the other conditions, one at a time.
  assert.equal(localWarningFor({ ...run, preCommit: false }), false, "without --pre-commit");
  assert.equal(localWarningFor({ ...run, factory: {} }), false, "factory mode");
  assert.equal(localWarningFor({ ...run, incomplete: false }), false, "a complete run");
  assert.equal(localWarningFor({ ...run, configError: "bad JSON" }), false, "a configuration that could not be read");
  assert.equal(localWarningFor({ ...run, projectChosen: [{ name: "secret-guard" }] }), false, "a control the configuration names");
  assert.equal(localWarningFor({ ...run, failures: ["authentication: open"] }), false, "a blocking finding");
});
