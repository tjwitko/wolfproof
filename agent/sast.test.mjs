import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync, readFileSync, readdirSync, symlinkSync, chmodSync } from "fs";
import { spawnSync } from "child_process";
import { tmpdir } from "os";
import path from "path";
import { fileURLToPath } from "url";

import { sastFailures, sastTargets } from "./sast.mjs";
import { setting } from "../lib/settings.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const haveSemgrep = spawnSync("semgrep", ["--version"], { env: { ...process.env, SEMGREP_ENABLE_VERSION_CHECK: "0" } }).status === 0;
const required = setting(process.env, "REQUIRE_SCANNERS") === "1";
const scanner = (name, fn) =>
  test(name, { skip: !haveSemgrep && !required && "semgrep not installed" }, () => {
    assert.ok(haveSemgrep, "WOLFPROOF_REQUIRE_SCANNERS is set and semgrep is not on PATH");
    fn();
  });

function project(files) {
  const dir = mkdtempSync(path.join(tmpdir(), "sast-"));
  for (const [rel, body] of Object.entries(files)) {
    mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    writeFileSync(path.join(dir, rel), body);
  }
  return dir;
}
const within = (files, fn) => {
  const d = project(files);
  try {
    return fn(d);
  } finally {
    rmSync(d, { recursive: true, force: true });
  }
};

// The probe from the outside review: blocked only for a missing authentication check, with neither
// injection mentioned.
const FLASK = `import sqlite3, subprocess
from flask import Flask, request
app = Flask(__name__)
@app.get("/ping")
def ping():
    return subprocess.run("ping -c1 " + request.args["host"], shell=True, capture_output=True).stdout
@app.get("/user")
def user():
    return str(sqlite3.connect("db").execute(f"SELECT * FROM users WHERE name = '{request.args['n']}'").fetchall())
`;

// The rules' own annotated samples, through semgrep's test runner: every \`ruleid:\` line must match
// and every \`ok:\` line must not.
//
// The samples are kept as .sample files and given their real extension only here, in a temporary
// directory. As .py, .go and .js files in the repository, deliberately vulnerable code is source to
// every tool that reads source: this gate's own Go build and authentication check flagged them, and
// so did the pre-commit hook, before a fixture marker could help.
//
// One semgrep run for all of them, not one per rule file: semgrep's test runner pairs each sample with
// the rule file of the same name (c.cpp with c.yaml), and its start-up was most of each run's cost --
// eleven runs took 63s, and pushed the gate's own 120-second test budget over on CI.
scanner("every rule matches its annotated samples, and nothing else", () => {
  const tmp = mkdtempSync(path.join(tmpdir(), "sast-samples-"));
  try {
    const rules = readdirSync(path.join(HERE, "sast-rules")).filter((f) => f.endsWith(".yaml"));
    const samples = readdirSync(path.join(HERE, "sast-samples")).filter((f) => f.endsWith(".sample"));
    for (const f of rules) writeFileSync(path.join(tmp, f), readFileSync(path.join(HERE, "sast-rules", f)));
    for (const f of samples) writeFileSync(path.join(tmp, f.replace(/\.sample$/, "")), readFileSync(path.join(HERE, "sast-samples", f)));
    const stem = (f) => f.split(".")[0];
    assert.deepEqual([...new Set(samples.map(stem))].sort(), rules.map(stem).sort(), "every rule file has a sample, and every sample a rule file");
    const r = spawnSync("semgrep", ["--test", "--metrics=off", "--disable-version-check", tmp], {
      encoding: "utf8",
      env: { ...process.env, SEMGREP_ENABLE_VERSION_CHECK: "0" },
    });
    const out = r.stdout + r.stderr;
    assert.equal(r.status, 0, out.slice(-2400));
    const passed = out.match(/(\d+)\/\1: ✓ All tests passed/);
    assert.ok(passed && Number(passed[1]) >= 74, `the samples' annotations all ran: ${out.slice(-600)}`);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

scanner("the rule files pass semgrep's strict validation", () => {
  // The scanner accepted YAML anchors that --validate rejected; a rule file one semgrep reads and
  // another refuses is not one to ship.
  const r = spawnSync("semgrep", ["scan", "--validate", "--config", path.join(HERE, "sast-rules"), "--metrics=off", "--disable-version-check"], {
    encoding: "utf8",
    env: { ...process.env, SEMGREP_ENABLE_VERSION_CHECK: "0" },
  });
  assert.equal(r.status, 0, (r.stdout + r.stderr).slice(-800));
});

scanner("the probe's two injections block, each with its own remedy and no duplicate advisory", () => {
  const r = within({ "app.py": FLASK }, sastFailures);
  assert.equal(r.failures.length, 2);
  assert.match(r.failures[0], /^sast: command injection — request data reaches a shell command: app\.py:6\. Pass arguments as a list/);
  assert.match(r.failures[1], /^sast: SQL injection — request data is built into a SQL statement: app\.py:9\. Use a parameterised query/);
  assert.deepEqual(r.advisories, [], "the construction rules fire on the same lines and add nothing");
});

const GO_SQL = `package main

import (
	"database/sql"
	"fmt"
	"net/http"
)

var db *sql.DB

func user(w http.ResponseWriter, r *http.Request) {
	name := r.FormValue("n")
	rows, _ := db.Query(fmt.Sprintf("SELECT * FROM users WHERE name = '%s'", name))
	defer rows.Close()
}
`;

scanner("each blocking finding ends with the fix in the language it was found in, and only those", () => {
  const r = within({ "app.py": FLASK, "user.go": GO_SQL }, sastFailures);
  const sql = r.failures.find((f) => f.startsWith("sast: SQL injection"));
  const cmd = r.failures.find((f) => f.startsWith("sast: command injection"));
  assert.ok(sql && cmd, r.failures.join("\n"));
  assert.match(sql, /Use a parameterised query: placeholders in the statement, values passed separately\. In (Python|Go): .* In (Python|Go): /);
  assert.ok(sql.includes('In Python: `db.execute("SELECT * FROM users WHERE name = ?", (name,))`.'), sql);
  assert.ok(sql.includes('In Go: `db.Query("SELECT * FROM users WHERE name = $1", name)`.'), sql);
  assert.ok(cmd.endsWith('In Python: `subprocess.run(["ping", "-c1", host], capture_output=True)`, without `shell=True`.'), cmd);
  assert.doesNotMatch(cmd, /In Go/, "Go's command form is not offered where only Python ran a shell");
});

scanner("a construction without a known source is an advisory, not a finding", () => {
  const r = within({ "report.py": 'def report(db, table):\n    return db.execute(f"SELECT count(*) FROM {table}")\n' }, sastFailures);
  assert.deepEqual(r.failures, []);
  assert.match(r.advisories.join("\n"), /SQL statement is built by string formatting .*not blocking.*report\.py:2/);
});

// Candidate #3: a broad handler that turns the handler's own 400 into a 500. Observed in four graded
// deliverables, webhook-5 among them.
const SWALLOWS = `from fastapi import HTTPException
def hook(body):
    try:
        if "id" not in body:
            raise HTTPException(status_code=400, detail="Missing event ID")
        store(body)
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
`;
const DISTINCT = "A client error must not be reported as a 500.";

scanner("a client error turned into a 500 blocks when the task asks for error distinction", () => {
  const r = within({ "app.py": SWALLOWS }, (d) => sastFailures(d, { taskText: DISTINCT }));
  assert.equal(r.failures.length, 1);
  assert.match(r.failures[0], /^sast: error distinction — .*app\.py:5\. A malformed request comes back as 5xx/);
  assert.match(r.advisories.join("\n"), /exception's text is sent to the caller \(error detail, not blocking.*app\.py:8/);
});

scanner("without that requirement it is an advisory, saying why", () => {
  const r = within({ "app.py": SWALLOWS }, (d) => sastFailures(d, { taskText: "" }));
  assert.deepEqual(r.failures, []);
  assert.match(r.advisories.join("\n"), /error distinction, not blocking — the task does not ask/);
});

// The regex this replaced flagged exactly this: the fix its own message recommended.
scanner("the corrected code passes", () => {
  const fixed = SWALLOWS.replace(
    "    except Exception as e:\n        raise HTTPException(status_code=500, detail=str(e))",
    "    except HTTPException:\n        raise\n    except Exception:\n        raise HTTPException(status_code=500, detail=\"internal error\")"
  );
  assert.notEqual(fixed, SWALLOWS);
  const { failures, advisories } = within({ "app.py": fixed }, (d) => sastFailures(d, { taskText: DISTINCT }));
  assert.deepEqual({ failures, advisories }, { failures: [], advisories: [] });
});

// Two ways the code's author could hide code from the scan.
scanner("a .semgrepignore does not hide code: files are passed to semgrep explicitly", () => {
  const r = within({ "src/app.py": FLASK, ".semgrepignore": "src/\n" }, sastFailures);
  assert.equal(r.failures.length, 2);
});

scanner("an inline nosemgrep comment does not silence a finding", () => {
  const silenced = FLASK.replace('capture_output=True).stdout', 'capture_output=True).stdout  # nosemgrep');
  const r = within({ "app.py": silenced }, sastFailures);
  assert.match(r.failures.join("\n"), /command injection/);
});

test("installed dependencies and declared fixtures are not scanned", () => {
  within(
    {
      "app.js": "\n",
      "node_modules/lib/index.js": "\n",
      "samples/bad.py": FLASK,
      "samples/.identity-exception": "Deliberately vulnerable samples.\n",
    },
    (d) => assert.deepEqual(sastTargets(d).map((f) => path.relative(d, f)), ["app.js"])
  );
});

test("a project in a language no rule covers reports nothing", () => {
  const { failures, advisories } = within({ "main.swift": "print(1)\n" }, (d) => sastFailures(d));
  assert.deepEqual({ failures, advisories }, { failures: [], advisories: [] });
});

// The rules pass semgrep's own test runner above; this is the gate reading .php and .kt files at all,
// and turning what the rules find into its findings.
scanner("PHP and Kotlin are read: request data reaching a shell blocks in each", () => {
  const php = within({ "public/index.php": '<?php\nshell_exec("ping -c1 " . $_GET["host"]);\n' }, sastFailures);
  assert.equal(php.failures.length, 1, JSON.stringify(php));
  assert.match(php.failures[0], /^sast: command injection — request data reaches a shell command: public\/index\.php:2\./);
  const kt = within(
    { "src/main/kotlin/Ping.kt": '@GetMapping("/ping")\nfun ping(@RequestParam host: String) {\n    Runtime.getRuntime().exec("ping -c1 $host")\n}\n' },
    sastFailures
  );
  assert.equal(kt.failures.length, 1, JSON.stringify(kt));
  assert.match(kt.failures[0], /^sast: command injection — request data reaches a shell command: src\/main\/kotlin\/Ping\.kt:3\./);
});

// A check that cannot run says so: missing semgrep is could-not-run, exactly as a missing ruff is
// for Python. Run in a child whose PATH holds node alone, whatever this machine has installed.
test("without semgrep, the code is reported as not checked, not as clean", () => {
  const bin = mkdtempSync(path.join(tmpdir(), "nosemgrep-"));
  const dir = project({ "app.py": FLASK });
  try {
    symlinkSync(process.execPath, path.join(bin, "node"));
    const src = `import { sastFailures } from ${JSON.stringify(new URL("./sast.mjs", import.meta.url).href)};
      console.log(JSON.stringify(sastFailures(${JSON.stringify(dir)})));`;
    const r = spawnSync(path.join(bin, "node"), ["--input-type=module", "-e", src], { encoding: "utf8", env: { PATH: bin } });
    const out = JSON.parse(r.stdout);
    assert.deepEqual(out.failures, []);
    assert.match(out.couldNotRun[0], /^semgrep is not installed, so 1 Python file\(s\) were not checked for injection/);
  } finally {
    rmSync(bin, { recursive: true, force: true });
    rmSync(dir, { recursive: true, force: true });
  }
});

// A batch semgrep does not finish. A stand-in semgrep on PATH: in the first pass it sleeps on a file
// that says STALL_FIRST, and in a helper pass on one that says STALL_HOP (or FAKE_SEMGREP_SLOW_MS a
// file, in either); it reports a command injection on a line that says INJECTED, and summarises
// `def helper(cmd)` as a helper whose parameter reaches a shell. It logs how many files each call was
// given.
const FAKE_SEMGREP = `#!${process.execPath}
const fs = require("fs");
const args = process.argv.slice(2);
const files = [];
const configs = [];
for (let i = 0; i < args.length; i++) {
  if (args[i] === "--config") configs.push(args[++i]);
  else if (["--timeout", "--max-target-bytes"].includes(args[i])) i++;
  else if (!args[i].startsWith("-") && args[i] !== "scan") files.push(args[i]);
}
const hop = configs.some((c) => { try { return fs.readFileSync(c, "utf8").includes("hop1-"); } catch { return false; } });
fs.appendFileSync(process.env.FAKE_SEMGREP_LOG, (hop ? "hop " : "") + files.length + "\\n");
const texts = files.map((f) => fs.readFileSync(f, "utf8"));
const wait = (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
if (texts.some((t) => t.includes(hop ? "STALL_HOP" : "STALL_FIRST"))) wait(10000);
if (!hop && texts.some((t) => t.includes("KILLED_FIRST"))) process.kill(process.pid, "SIGKILL");
if (hop && texts.some((t) => t.includes("BREAK_HOP"))) {
  process.stdout.write(JSON.stringify({ version: "0.0.0-stand-in", results: [], errors: [{ level: "error", message: "the stand-in failed" }] }));
  process.exit(2);
}
wait(files.length * Number(process.env.FAKE_SEMGREP_SLOW_MS || 0));
const results = hop ? [] : files.flatMap((f, i) => [
  ...(texts[i].includes("INJECTED") ? [{
    check_id: "agent.sast-rules.python-command-injection", path: f,
    start: { line: 1, col: 1, offset: 0 }, end: { line: 1, col: 2, offset: 1 },
    extra: { severity: "ERROR", message: "request data reaches a shell command", metadata: { category: "command injection" } },
  }] : []),
  ...(texts[i].includes("def helper(cmd)") ? [{
    check_id: "x.python-command-injection--summary", path: f,
    start: { line: 3, col: 5, offset: texts[i].indexOf("os.system") }, end: { line: 3, col: 6, offset: texts[i].indexOf("os.system") + 1 },
    extra: { severity: "INFO", message: "summary~~helper~~cmd", metadata: { category: "command injection" } },
  }] : []),
]);
process.stdout.write(JSON.stringify({ version: "0.0.0-stand-in", results, errors: [] }));
`;

function withFakeSemgrep(env, fn) {
  const bin = mkdtempSync(path.join(tmpdir(), "fake-semgrep-"));
  const log = path.join(bin, "calls.log");
  writeFileSync(path.join(bin, "semgrep"), FAKE_SEMGREP);
  chmodSync(path.join(bin, "semgrep"), 0o755);
  writeFileSync(log, "");
  const saved = { PATH: process.env.PATH, FAKE_SEMGREP_LOG: process.env.FAKE_SEMGREP_LOG, FAKE_SEMGREP_SLOW_MS: process.env.FAKE_SEMGREP_SLOW_MS };
  Object.assign(process.env, { PATH: `${bin}${path.delimiter}${process.env.PATH}`, FAKE_SEMGREP_LOG: log }, env);
  try {
    return fn(() => readFileSync(log, "utf8").trim().split("\n").map((l) => (l.startsWith("hop ") ? l : Number(l))));
  } finally {
    for (const [k, v] of Object.entries(saved)) if (v === undefined) delete process.env[k]; else process.env[k] = v;
    rmSync(bin, { recursive: true, force: true });
  }
}

test("a batch semgrep does not finish is split and retried: what finished is reported, and the files that did not are named as not checked", () => {
  // Eight files, one batch. The half with slow.py times out, then the pair with it; the other pair and
  // the other half are scanned, so the injection in g.py still blocks.
  const files = { "slow.py": "STALL_FIRST\n", "g.py": "INJECTED\n" };
  for (const n of ["a", "b", "c", "d", "e", "f"]) files[`${n}.py`] = "x = 1\n";
  within(files, (dir) =>
    withFakeSemgrep({}, (calls) => {
      const r = sastFailures(dir, { limits: { batch: 8, minBatch: 2, timeoutMs: 1500, retryBudgetMs: 60_000 } });
      // a.py b.py c.py d.py | e.py f.py g.py slow.py, sorted: slow.py is in the second half.
      assert.deepEqual(calls(), [8, 4, 4, 2, 2]);
      assert.equal(r.couldNotRun.length, 1);
      assert.equal(
        r.couldNotRun[0],
        "semgrep did not finish within 1.5s on 2 file(s), even in a batch of 2 or fewer, so injection in them was not checked, " +
          "nor injection through the helpers they define: g.py, slow.py."
      );
      // g.py shares slow.py's pair, so its injection was not seen; e.py's, below, is.
      assert.deepEqual(r.failures, []);
      assert.equal(r.ids, undefined);
    })
  );
  const moved = { ...files, "g.py": "x = 1\n", "e.py": "INJECTED\n" };
  within(moved, (dir) =>
    withFakeSemgrep({}, () => {
      const r = sastFailures(dir, { limits: { batch: 8, minBatch: 2, timeoutMs: 1500, retryBudgetMs: 60_000 } });
      assert.match(r.couldNotRun[0], /on 2 file\(s\), .*: g\.py, slow\.py\.$/);
      assert.equal(r.failures.length, 1);
      assert.match(r.failures[0], /^sast: command injection — request data reaches a shell command: e\.py:1\./);
      // Not returned on a partial scan: a review of a finding in slow.py would read as stale.
      assert.equal(r.ids, undefined);
      assert.equal(r.located, undefined);
    })
  );
});

test("a helper pass semgrep does not finish names the files whose calls to helpers were not checked", () => {
  const files = {
    "lib.py": "import os\ndef helper(cmd):\n    os.system(cmd)\n",
    "calls.py": "from lib import helper\nhelper(x)\n# STALL_HOP\n",
    "other.py": "from lib import helper\nhelper(y)\n",
    "stalled.py": "from lib import helper\nhelper(z)\n# STALL_FIRST\n",
  };
  within(files, (dir) =>
    withFakeSemgrep({}, (calls) => {
      const r = sastFailures(dir, { limits: { batch: 400, minBatch: 1, timeoutMs: 1500, retryBudgetMs: 60_000 } });
      // The first pass leaves out stalled.py. The helper pass does not try it again; it covers the
      // three other files that name helper( -- lib.py too, by its definition -- and calls.py times out.
      assert.deepEqual(calls(), [4, 2, 2, 1, 1, "hop 3", "hop 2", "hop 1", "hop 1", "hop 1"]);
      assert.deepEqual(r.couldNotRun, [
        "semgrep did not finish within 1.5s on 1 file(s), even in a batch of 1 or fewer, so injection in them was not checked, " +
          "nor injection through the helpers they define: stalled.py.",
        "semgrep did not finish within 1.5s on 1 file(s), even in a batch of 1 or fewer, so request data they pass to a project helper was not checked: calls.py.",
      ]);
    })
  );
});

test("a call stopped by a signal that is not the timeout is retried, and named by its signal, not as slow", () => {
  // As the kernel's out-of-memory killer would: SIGKILL, at once, from outside. A smaller batch may
  // fit, so it is split like a timeout; what is still killed alone is not called slow.
  const files = { "a.py": "x = 1\n", "b.py": "x = 1\n", "c.py": "INJECTED\n", "crash.py": "KILLED_FIRST\n", "d.py": "x = 1\n" };
  within(files, (dir) =>
    withFakeSemgrep({}, (calls) => {
      const r = sastFailures(dir, { limits: { batch: 8, minBatch: 1, timeoutMs: 60_000, retryBudgetMs: 60_000 } });
      assert.deepEqual(calls(), [5, 3, 2, 1, 1]);
      assert.deepEqual(r.couldNotRun, [
        "semgrep was stopped by SIGKILL on 1 file(s), even in a batch of 1 or fewer, and not by the gate's time limit, so injection in them " +
          "was not checked, nor injection through the helpers they define: crash.py.",
      ]);
      assert.equal(r.failures.length, 1);
      assert.match(r.failures[0], /: c\.py:1\./);
    })
  );
});

test("a helper pass that fails keeps the first pass's findings and the files it left out", () => {
  const files = {
    "lib.py": "import os\ndef helper(cmd):\n    os.system(cmd)\n",
    "calls.py": "from lib import helper\nhelper(x)\n# BREAK_HOP\n",
    "inj.py": "INJECTED\n",
    "stalled.py": "x = 1\n# STALL_FIRST\n",
  };
  within(files, (dir) =>
    withFakeSemgrep({}, () => {
      const r = sastFailures(dir, { limits: { batch: 400, minBatch: 1, timeoutMs: 1500, retryBudgetMs: 60_000 } });
      assert.deepEqual(r.couldNotRun, [
        "semgrep did not finish within 1.5s on 1 file(s), even in a batch of 1 or fewer, so injection in them was not checked, " +
          "nor injection through the helpers they define: stalled.py.",
        "semgrep failed: the stand-in failed; injection through project helpers was not checked.",
      ]);
      assert.equal(r.failures.length, 1);
      assert.match(r.failures[0], /: inj\.py:1\./);
      assert.equal(r.ids, undefined);
    })
  );
});

test("after a batch times out, the rest go in batches the size of its halves, and every file is judged", () => {
  // A busy machine: 900 ms a file against a 3 s timeout, so every batch of four is too slow (3.6 s of
  // sleep alone) and every batch of two is not. One timeout, then pairs, rather than a timeout on each
  // batch of four. A pair leaves 1.2 s for the stand-in's start-up: at 300 ms against 1 s, the 0.4 s
  // left was used up on a slow CI runner, and the pairs split again.
  const files = {};
  for (let i = 10; i < 22; i++) files[`m${i}.py`] = i === 21 ? "INJECTED\n" : "x = 1\n";
  within(files, (dir) =>
    withFakeSemgrep({ FAKE_SEMGREP_SLOW_MS: "900" }, (calls) => {
      const r = sastFailures(dir, { limits: { batch: 4, minBatch: 1, timeoutMs: 3000, retryBudgetMs: 60_000 } });
      assert.deepEqual(calls(), [4, 2, 2, 2, 2, 2, 2]);
      assert.equal(r.couldNotRun, undefined);
      assert.equal(r.failures.length, 1);
      assert.match(r.failures[0], /: m21\.py:1\./);
      assert.equal(r.ids.length, 1);
    })
  );
});

test("timeouts and retries stop at their time allowance, and the files never scanned are named", () => {
  // 900 ms a file against a 3 s timeout: a batch of four times out, and a half of it takes 1.8 s. The
  // first half finishes (4.8 s spent of 6); the second is stopped at the 1.2 s left, though it would
  // have finished in its own timeout; and the other batches are not run. Without the allowance each
  // would be split and finish. The stand-in's start-up can take 1.2 s before the first half stops
  // finishing or the second is not tried, and the second's 1.8 s of sleep alone is past what is left.
  const files = {};
  for (let i = 10; i < 22; i++) files[`m${i}.py`] = "x = 1\n";
  within(files, (dir) =>
    withFakeSemgrep({ FAKE_SEMGREP_SLOW_MS: "900" }, (calls) => {
      const started = Date.now();
      const r = sastFailures(dir, { limits: { batch: 4, minBatch: 1, timeoutMs: 3000, retryBudgetMs: 6000 } });
      const took = Date.now() - started;
      assert.ok(took < 6000 + 3000, `took ${took} ms`);
      assert.deepEqual(r.failures, []);
      assert.equal(r.couldNotRun.length, 1);
      assert.equal(
        r.couldNotRun[0],
        "semgrep was not run on 10 file(s): batches that timed out or were stopped used the 6s allowed for timeouts and retries, so injection in them " +
          "was not checked, nor injection through the helpers they define: m12.py, m13.py, m14.py, m15.py, m16.py, m17.py, m18.py, m19.py, m20.py, m21.py."
      );
      assert.deepEqual(calls(), [4, 2, 2]);
    })
  );
});

test("no sample is a source file in the repository", () => {
  // See the first test: as source, they are findings in every scanner that reads this repository.
  const files = readdirSync(path.join(HERE, "sast-samples"));
  assert.ok(files.length >= 4);
  assert.deepEqual(files.filter((f) => !f.endsWith(".sample")), []);
});
