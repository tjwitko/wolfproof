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

    // The hook's human report.
    const local = cli("--pre-commit");
    assert.equal(local.code, 0);
    assert.match(local.stdout, /^WARNING {9}: part of the gate is not on this machine \(above\), and nothing that ran blocks,\n {18}so the pre-commit hook lets this commit through\./m);
    assert.doesNotMatch(cli().stdout, /^WARNING/m);

    // --pre-commit where the environment says CI: ignored for the verdict, which is CI's, and said so.
    for (const env of [{ CI: "true" }, { GITHUB_ACTIONS: "true" }]) {
      const inCi = cli(env, "--pre-commit", "--json");
      assert.equal(inCi.code, 3, JSON.stringify(env));
      const ciHook = JSON.parse(inCi.stdout);
      assert.equal(ciHook.localWarning, false);
      assert.equal(ciHook.exitCode, 3);
      assert.equal(ciHook.processExit, 3);
      assert.match(inCi.stderr, /^wolfproof: WARNING: --pre-commit is for the local pre-commit hook, and this looks like CI, so it is\n {11}ignored for the verdict: a check that could not run exits 3, as in CI\./m);
      const human = cli(env, "--pre-commit");
      assert.equal(human.code, 3);
      assert.doesNotMatch(human.stdout, /^WARNING {9}:/m);
    }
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

// A file too large for the checks to read is the project's doing: a change can make one, and the
// route in it is never judged. So the hook stops the commit, as CI does, even with nothing that ran
// blocking and the only other parts that could not run being tools this machine lacks.
test("under --pre-commit, a source file too large to read still stops the commit, beside tools this machine lacks", () => {
  const route = 'const express = require("express");\nconst app = express();\napp.delete("/admin/users/:id", (req, res) => res.send("gone"));\napp.listen(3000);\n';
  const big = route + `// ${"x".repeat(600 * 1024)}\n`;
  project({ ...CLEAN_CODE, "server.js": big }, (cli) => {
    const hook = cli("--pre-commit", "--json");
    assert.equal(hook.code, 3, hook.stderr.slice(0, 300));
    const doc = JSON.parse(hook.stdout);
    assert.equal(doc.blocking, 0, "nothing that ran blocks: the route was never read");
    assert.ok(doc.couldNotRun.some((c) => /^source_files: .*server\.js/.test(c)), doc.couldNotRun.join("\n"));
    assert.ok(doc.couldNotRun.some((c) => c.startsWith("sast: semgrep is not installed")), "a tool this machine lacks, beside it");
    assert.equal(doc.localWarning, false);
    assert.equal(doc.processExit, 3);
    assert.doesNotMatch(cli("--pre-commit").stdout, /^WARNING/m);
  });
  // The same route at a size the checks read: blocked on the route itself.
  project({ ...CLEAN_CODE, "server.js": route }, (cli) => {
    const doc = JSON.parse(cli("--pre-commit", "--json").stdout);
    assert.ok(doc.blocking > 0, "the open route is read and blocks");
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

// An MCP server offering scan_path whose result does not say what it scanned.
const NO_TARGET_SERVER = SILENT_SERVER.replace(
  'm.method === "tools/list" ? { tools: [] } : {};',
  'm.method === "tools/list" ? { tools: [{ name: "scan_path", description: "scan", inputSchema: { type: "object" } }] }\n      : m.method === "tools/call" ? { content: [{ type: "text", text: JSON.stringify({ clean: true, findings: [] }) }] } : {};'
);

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

// A control the config names that runs, and answers with a result the gate cannot use: a result that
// does not say what it scanned is a line of a class a machine can cause (an old control version), and
// from a control the project chose it is the project's doing all the same. The same answer from a
// control an environment variable names gets the warning.
test("under --pre-commit, anything a control the project's config names answered that could not be used stops the commit", () => {
  const NO_TARGET = /^scan_path: secret-guard's result does not say what it scanned/;
  project({ ...CLEAN_CODE, ".wolfproof.json": JSON.stringify({ controls: { "secret-guard": "guard.mjs" } }), "guard.mjs": NO_TARGET_SERVER }, (cli) => {
    const hook = cli("--pre-commit", "--json");
    assert.equal(hook.code, 3, hook.stderr.slice(0, 300));
    const doc = JSON.parse(hook.stdout);
    assert.equal(doc.controls.find((c) => c.name === "secret-guard").status, "ran");
    assert.ok(doc.couldNotRun.some((c) => NO_TARGET.test(c)), doc.couldNotRun.join("\n"));
    assert.equal(doc.localWarning, false);
    assert.equal(doc.processExit, 3);
  });
  const elsewhere = mkdtempSync(path.join(tmpdir(), "localwarn-guard-"));
  try {
    writeFileSync(path.join(elsewhere, "guard.mjs"), NO_TARGET_SERVER);
    project(CLEAN_CODE, (cli) => {
      const hook = cli({ SECRETGUARD_SERVER: path.join(elsewhere, "guard.mjs") }, "--pre-commit", "--json");
      assert.equal(hook.code, 0, hook.stderr.slice(0, 300));
      const doc = JSON.parse(hook.stdout);
      assert.ok(doc.couldNotRun.some((c) => NO_TARGET.test(c)), doc.couldNotRun.join("\n"));
      assert.equal(doc.localWarning, true);
    });
  } finally {
    rmSync(elsewhere, { recursive: true, force: true });
  }
});

// An MCP server offering scan_path that answers as secret-guard does on a machine without gitleaks.
const NO_GITLEAKS_SERVER = NO_TARGET_SERVER.replace(
  "JSON.stringify({ clean: true, findings: [] })",
  JSON.stringify("ERROR: gitleaks is not installed or not on PATH. Install it with `brew install gitleaks` and retry.")
);

// A control the config names is the project's own program, and it can say anything, a part this
// machine lacks included: "gitleaks is not installed" from it stops the commit, as anything else it
// leaves undone does. The same line from the control an environment variable names gets the warning.
test("under --pre-commit, a config-named control saying a part this machine lacks is missing still stops the commit", async () => {
  const { machineClassOf } = await import("../lib/could-not-run-classes.mjs");
  const NO_GITLEAKS = /^scan_path: secret-guard could not scan — gitleaks is not installed/;
  project({ ...CLEAN_CODE, ".wolfproof.json": JSON.stringify({ controls: { "secret-guard": "guard.mjs" } }), "guard.mjs": NO_GITLEAKS_SERVER }, (cli) => {
    const hook = cli("--pre-commit", "--json");
    assert.equal(hook.code, 3, hook.stderr.slice(0, 300));
    const doc = JSON.parse(hook.stdout);
    const line = doc.couldNotRun.find((c) => NO_GITLEAKS.test(c));
    assert.ok(line, doc.couldNotRun.join("\n"));
    assert.equal(machineClassOf(line), "gitleaks-absent");
    assert.equal(doc.localWarning, false);
    assert.equal(doc.processExit, 3);
    // Nor is it called this machine's in the output: the project chose that control.
    const advice = doc.couldNotRunAdvice[doc.couldNotRun.indexOf(line)];
    assert.deepEqual([advice.line, advice.onThisMachine, advice.note], [line, false, null]);
    const text = cli("--pre-commit");
    const at = text.stdout.indexOf(line);
    assert.ok(at >= 0, text.stdout.slice(0, 2000));
    assert.doesNotMatch(text.stdout.slice(at).split("\n")[1], /on this machine, not in the project/);
  });
  const elsewhere = mkdtempSync(path.join(tmpdir(), "localwarn-guard-"));
  try {
    writeFileSync(path.join(elsewhere, "guard.mjs"), NO_GITLEAKS_SERVER);
    project(CLEAN_CODE, (cli) => {
      const hook = cli({ SECRETGUARD_SERVER: path.join(elsewhere, "guard.mjs") }, "--pre-commit", "--json");
      assert.equal(hook.code, 0, hook.stderr.slice(0, 300));
      const doc = JSON.parse(hook.stdout);
      assert.ok(doc.couldNotRun.some((c) => NO_GITLEAKS.test(c)), doc.couldNotRun.join("\n"));
      assert.equal(doc.localWarning, true);
      // Each line has its reading, in order, and this one is this machine's: an agent reading the JSON
      // or the text is told not to change the project to get past it.
      assert.equal(doc.couldNotRunAdvice.length, doc.couldNotRun.length);
      const i = doc.couldNotRun.findIndex((c) => NO_GITLEAKS.test(c));
      assert.equal(doc.couldNotRunAdvice[i].line, doc.couldNotRun[i]);
      assert.equal(doc.couldNotRunAdvice[i].onThisMachine, true);
      assert.equal(doc.couldNotRunAdvice[i].class, "gitleaks-absent");
      const text = cli({ SECRETGUARD_SERVER: path.join(elsewhere, "guard.mjs") }, "--pre-commit");
      const at = text.stdout.indexOf(doc.couldNotRun[i]);
      assert.ok(at >= 0, text.stdout.slice(0, 2000));
      assert.match(text.stdout.slice(at), /^[^\n]+\n {5}on this machine, not in the project\. Do not change the project to get past this line\.\n/);
    });
  } finally {
    rmSync(elsewhere, { recursive: true, force: true });
  }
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

// The warning is for parts of the gate this machine lacks (lib/could-not-run-classes.mjs). Anything
// else that could not run stops the commit: a crash, which project content can cause (a
// 70,000-character credential name crashed the authentication check and left an open admin route
// unjudged), a file too large to read, a scan that timed out, and any reason the table does not
// name, which is what a new source of could-not-run is until it is classed.
test("under --pre-commit, only parts of the gate this machine lacks get the warning", async () => {
  const { localWarningFor } = await import("./validate.mjs");
  const missingTool = "sast: semgrep is not installed, so 1 JavaScript/TypeScript file(s) were not checked for injection. Install it — `brew install semgrep` or `pipx install semgrep` — and re-run.";
  const noGitleaks = "scan_path: secret-guard could not scan — gitleaks is not installed or not on PATH. Install it with `brew install gitleaks` and retry. No file was checked for credentials.";
  const crash = "authentication: the check itself crashed and did not run — Invalid regular expression: /x/: Regular expression too large";
  const tooLarge = "source_files: 1 code file was not read by any check, because it is larger than 512 KB: server.js";
  const timedOut = "sast: semgrep timed out on 1 file(s), so injection in them was not checked, nor injection through the helpers they define: big.js";
  const unclassed = "new_check: something this table has never seen";
  const run = { preCommit: true, factory: null, incomplete: true, configError: null, projectChosen: [], couldNotRun: [missingTool], failures: [] };
  assert.equal(localWarningFor(run), true, "a tool this machine lacks gets the warning");
  assert.equal(localWarningFor({ ...run, couldNotRun: [missingTool, noGitleaks] }), true, "two tools this machine lacks");
  assert.equal(localWarningFor({ ...run, couldNotRun: [] }), true, "a control that did not resolve from the gate's own install, and no line");
  for (const [line, why] of [[crash, "a crash"], [tooLarge, "a file too large to read"], [timedOut, "a scan that timed out"], [unclassed, "a reason with no class"]]) {
    assert.equal(localWarningFor({ ...run, couldNotRun: [line] }), false, `${why} alone`);
    assert.equal(localWarningFor({ ...run, couldNotRun: [missingTool, line] }), false, `${why} beside a missing tool`);
  }
  // Each of the other conditions, one at a time.
  assert.equal(localWarningFor({ ...run, preCommit: false }), false, "without --pre-commit");
  assert.equal(localWarningFor({ ...run, ci: true }), false, "where the environment says CI");
  assert.equal(localWarningFor({ ...run, factory: {} }), false, "factory mode");
  assert.equal(localWarningFor({ ...run, incomplete: false }), false, "a complete run");
  assert.equal(localWarningFor({ ...run, configError: "bad JSON" }), false, "a configuration that could not be read");
  assert.equal(localWarningFor({ ...run, projectChosen: [{ name: "secret-guard" }] }), false, "a control the configuration names");
  assert.equal(localWarningFor({ ...run, failures: ["authentication: open"] }), false, "a blocking finding");
});

test("what a control the project's config names leaves undone is the project's, by the tools it provides", async () => {
  const { chosenByConfig } = await import("./validate.mjs");
  const controls = [
    { name: "terraform-guard", provides: ["terraform_plan"], source: ".wolfproof.json controls.terraform-guard" },
    { name: "secret-guard", provides: ["scan_path"], source: "env SECRETGUARD_SERVER" },
    { name: "dep-audit", provides: ["check_dependencies"], source: ".wolfproof.json controls.dep-audit" },
    { name: "identity-guard", provides: ["check_auth_posture"], source: "node_modules @tjwitko/identity-guard-mcp" },
  ];
  const tf = "terraform_plan(infra): terraform-guard's answer is not the report of a scan (terraform is not installed or not on PATH. Install it with `brew install hashicorp/tap/terraform` and retry.), so no Terraform rule is known to have run against this configuration.";
  const deps = "check_dependencies: dep-audit's result does not say which directory it scanned, so it is not evidence about this project. No dependency was checked.";
  const secrets = "scan_path: secret-guard's result does not say what it scanned, so it is not evidence about this project. No file was checked for credentials.";
  const ident = "check_auth_posture: identity-guard's result does not say which directory it scanned, so it is not evidence about this project. No workload identity was checked.";
  const chosen = chosenByConfig({ controls, configFile: ".wolfproof.json", couldNotRun: [tf, deps, secrets, ident, "sast: semgrep is not installed"] });
  assert.deepEqual(chosen, [{ line: tf }, { line: deps }]);
  assert.deepEqual(
    chosenByConfig({ controls, configFile: ".wolfproof.json", unreachable: [{ name: "dep-audit" }, { name: "secret-guard" }], silent: [{ name: "terraform-guard" }] }),
    [{ name: "dep-audit" }, { name: "terraform-guard" }]
  );
  // A tool whose name another starts with is not that tool.
  assert.deepEqual(chosenByConfig({ controls, configFile: ".wolfproof.json", couldNotRun: ["terraform_plan_extra: x", "check_dependencies_x: y"] }), []);
});
