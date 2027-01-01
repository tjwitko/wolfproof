import test from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, mkdirSync, writeFileSync, rmSync, readFileSync, readdirSync, symlinkSync, readlinkSync, chmodSync } from "fs";
import { spawnSync } from "child_process";
import fsModule from "fs";
import { syncBuiltinESMExports } from "module";
import { tmpdir } from "os";
import path from "path";
import { fileURLToPath } from "url";

import { sastFailures, sastScan, sastTargets, semgrepOwnFailure, ocamlUnquote } from "./sast.mjs";
import { builtSteps, WARNING } from "./sast-lost.mjs";
import { loadTaintRules } from "./sast-hops.mjs";
import { loadProjectKnown } from "../lib/known.mjs";
import { lineFingerprint } from "../lib/reviewed.mjs";
import { classifyAdvisory } from "../lib/advisory-classes.mjs";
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

// Runs fn with TMPDIR set to dir, so a test can list a directory no other test file writes to.
const withTmpdir = (dir, fn) => {
  const saved = process.env.TMPDIR;
  process.env.TMPDIR = dir;
  try {
    return fn();
  } finally {
    // Assigning undefined would set it to the string "undefined", which os.tmpdir() then returns.
    if (saved === undefined) delete process.env.TMPDIR;
    else process.env.TMPDIR = saved;
  }
};

// A file over semgrep's 1 MB only for its string literals is scanned as a copy with them replaced,
// the copy the other checks read; findings name the file itself, on its own lines.
scanner("code between two huge string literals is scanned for injection, and named by its own path and line", () => {
  const b64 = (n) => "QUJDRGVm".repeat(Math.ceil(n / 8)).slice(0, n);
  const py = `A = """${b64(800 * 1024)}"""\n${FLASK}B = '${b64(800 * 1024)}'\n`;
  // Its own TMPDIR: test files run in parallel, and another's copies in the shared one are not this scan's.
  const own = mkdtempSync(path.join(tmpdir(), "sast-own-"));
  try {
    withTmpdir(own, () => within({ "src/app.py": py, "small.py": "x = 1\n" }, (d) => {
      assert.deepEqual(sastTargets(d).map((f) => path.relative(d, f)), ["small.py", "src/app.py"]);
      const r = sastFailures(d);
      assert.equal(r.failures.length, 2, r.failures.join("\n"));
      assert.match(r.failures.join("\n"), /command injection — [^:]+: src\/app\.py:7\b/);
      assert.match(r.failures.join("\n"), /SQL injection — [^:]+: src\/app\.py:10\b/);
      assert.ok(!r.failures.join("\n").includes("wolfproof-literals-"), "no finding names the copy");
    }));
    assert.deepEqual(readdirSync(own).filter((f) => f.startsWith("wolfproof-literals-")), [], "the copies are removed");
  } finally {
    rmSync(own, { recursive: true, force: true });
  }
});

// A copy that cannot be written leaves that file out, named as not checked, scans the rest, and leaves
// no temporary directory behind. TMPDIR is made so deep that the project's file is under this
// system's PATH_MAX and its copy is not: getconf gives 1,024 on macOS and 4,096 on Linux, so a depth
// that fails on one may not on the other.
const PATH_MAX = Number(spawnSync("getconf", ["PATH_MAX", "/"], { encoding: "utf8" }).stdout);
const notCopied = (r, why) => {
  // small.py is scanned, and app.py, whose copy was not written, is not.
  const failures = r.failures.join("\n");
  assert.match(failures, /command injection — .*\bsmall\.py:6\b/, "the rest is scanned");
  assert.doesNotMatch(failures, /app\.py/, "the file not copied is not scanned whole");
  const line = (r.couldNotRun || []).find((c) => /could not be copied/.test(c));
  assert.ok(line, JSON.stringify(r));
  assert.match(line, new RegExp(`^1 file\\(s\\) over 1 MB could not be copied without their base64 and hex literals for semgrep \\(${why}\\), so injection in them was not checked: (a+/b+/)?app\\.py\\.$`));
};
const b64 = (n) => "QUJDRGVm".repeat(Math.ceil(n / 8)).slice(0, n);

scanner("a copy that cannot be written is named as not checked, and nothing is left in TMPDIR", () => {
  assert.ok(PATH_MAX >= 1024, `getconf PATH_MAX gave ${PATH_MAX}`);
  const base = mkdtempSync(path.join(tmpdir(), "sast-deep-"));
  try {
    // TMPDIR 160 short of PATH_MAX: room for semgrep's own files, none for a 300-character path.
    let deep = base;
    for (let i = 0; deep.length < PATH_MAX - 160; i++) deep = path.join(deep, String.fromCharCode(116 + (i % 6)).repeat(Math.min(200, PATH_MAX - 160 - deep.length)));
    mkdirSync(deep, { recursive: true });
    const rel = path.join("a".repeat(150), "b".repeat(150), "app.py");
    within({ [rel]: `A = """${b64(1100 * 1024)}"""\n${FLASK}`, "small.py": FLASK }, (d) => {
      assert.ok(path.join(d, rel).length < PATH_MAX && path.join(deep, "wolfproof-literals-XXXXXX", rel).length > PATH_MAX);
      notCopied(withTmpdir(deep, () => sastFailures(d)), "ENAMETOOLONG");
      assert.deepEqual(readdirSync(deep).filter((f) => f.startsWith("wolfproof-literals-")), [], "nothing left behind");
    });
  } finally {
    rmSync(base, { recursive: true, force: true });
  }
});

// A temporary directory that cannot be made, TMPDIR a file say, is a could-not-run line naming the
// directory and the error, not a crash of the check: the helper pass's rules and the copies of files
// over 1 MB each need one, and what does not need one is still scanned and reported.
const ownTmp = (fn) => {
  const own = mkdtempSync(path.join(tmpdir(), "sast-tmpfile-"));
  try {
    return fn(own);
  } finally {
    rmSync(own, { recursive: true, force: true });
  }
};
const noDir = (file) => `could not make a temporary directory under ${file} (ENOTDIR)`;

scanner("with no temporary directory for the helper pass, the direct pass still runs and reports, and the helper pass is not checked", () => {
  ownTmp((own) => {
    const file = path.join(own, "tmp");
    writeFileSync(file, "a file, not a directory\n");
    within({ "small.py": FLASK }, (d) => {
      const r = withTmpdir(file, () => sastFailures(d));
      assert.equal(r.failures.length, 2, r.failures.join("\n"));
      assert.match(r.failures.join("\n"), /command injection — .*\bsmall\.py:6\b/);
      assert.match(r.failures.join("\n"), /SQL injection — .*\bsmall\.py:9\b/);
      assert.deepEqual(r.couldNotRun, [`${noDir(file)}; injection through project helpers was not checked.`]);
    });
    assert.deepEqual(readdirSync(own), ["tmp"], "nothing left behind");
  });
});

scanner("with no temporary directory at all, the helper pass and the files over 1 MB are each named as not checked, and the rest is reported", () => {
  ownTmp((own) => {
    const file = path.join(own, "tmp");
    writeFileSync(file, "a file, not a directory\n");
    within({ "big/app.py": `A = """${b64(1100 * 1024)}"""\n${FLASK}`, "small.py": FLASK }, (d) => {
      const r = withTmpdir(file, () => sastFailures(d));
      const failures = r.failures.join("\n");
      assert.match(failures, /command injection — .*\bsmall\.py:6\b/, "the rest is scanned");
      assert.doesNotMatch(failures, /app\.py/, "the file not copied is not scanned whole");
      assert.deepEqual(r.couldNotRun, [
        `${noDir(file)}; injection through project helpers was not checked.`,
        `${noDir(file)} for copies of 1 file(s) over 1 MB without their base64 and hex literals, so injection in them was not checked: big/app.py.`,
      ]);
    });
    assert.deepEqual(readdirSync(own), ["tmp"], "nothing left behind");
  });
});

// A file over 1 MB with no copy is not given to semgrep whole, where it would be skipped without a
// word: only the rest is, in one call, and no helper pass runs.
test("with no temporary directory for the copies, a file over 1 MB is not given to semgrep at all", () => {
  ownTmp((own) => {
    const file = path.join(own, "tmp");
    writeFileSync(file, "a file, not a directory\n");
    within({ "big.py": `A = """${b64(1100 * 1024)}"""\nINJECTED\n`, "a.py": "INJECTED\n" }, (d) =>
      withFakeSemgrep({}, (calls) => {
        const r = withTmpdir(file, () => sastFailures(d));
        assert.deepEqual(calls(), [1]);
        assert.match(r.failures.join("\n"), /command injection — .*\ba\.py:1\b/);
        assert.equal(r.couldNotRun.length, 2, JSON.stringify(r.couldNotRun));
        assert.match(r.couldNotRun[1], /so injection in them was not checked: big\.py\.$/);
      })
    );
  });
});

// Semgrep writes temporary files of its own under TMPDIR for some rules, JavaScript's and
// TypeScript's among them. A file it could not check for that is named as not checked, with its
// reason, and not as unparsed; a file with a real syntax error is still unparsed.
const EXPRESS = `const express = require("express");
const { exec } = require("child_process");
const app = express();
app.get("/run", (req, res) => {
  exec(req.query.cmd, (err, out) => res.send(out));
});
`;
scanner("with TMPDIR a file, the JavaScript and TypeScript files semgrep could not check are named as not checked, not as unparsed", () => {
  const files = { "app.js": EXPRESS, "web/app.ts": EXPRESS, "bad.js": "function ( {\n", "small.py": FLASK };
  ownTmp((own) => {
    within(files, (d) => {
      const whole = withTmpdir(own, () => sastFailures(d));
      assert.match(whole.failures.join("\n"), /command injection — [^\n]*\bapp\.js:5\b[^\n]*\bweb\/app\.ts:5\b/, "both are found with a usable TMPDIR");
      assert.equal(whole.couldNotRun, undefined);
      const file = path.join(own, "tmp");
      writeFileSync(file, "a file, not a directory\n");
      const r = withTmpdir(file, () => sastFailures(d));
      const failures = r.failures.join("\n");
      assert.match(failures, /command injection — .*\bsmall\.py:6\b/, "Python is still reported");
      assert.doesNotMatch(failures, /app\.[jt]s/);
      assert.deepEqual(r.couldNotRun, [
        `semgrep could not use a temporary file of its own under ${file} (Not a directory), so injection in 2 file(s) was not checked, ` +
          "nor injection through the helpers they define: app.js, web/app.ts.",
        `${noDir(file)}; injection through project helpers was not checked.`,
      ]);
      const unparsed = r.advisories.filter((a) => /could not be fully parsed/.test(a));
      assert.equal(unparsed.length, 1, r.advisories.join("\n"));
      assert.match(unparsed[0], /^sast: 1 file\(s\) could not be fully parsed, so parts of them were not checked — bad\.js\.$/);
    });
  });
});

// An operating system error is never a syntax error, whatever path it names: a temporary file of
// semgrep's own under TMPDIR is named as that, one elsewhere by its whole error, and either way the
// file was not checked, whatever else semgrep said of it, and is not given to the helper pass. A
// syntax error, even one whose quoted source reads as an operating system error, is still a file that
// could not be fully parsed.
test("every operating system error semgrep gives for a file is named as not checked, and its file is left out of the helper pass", () => {
  const files = {
    "lib.py": "import os\ndef helper(cmd):\n    os.system(cmd)\n",
    "t.py": "TEMP_FAIL ALSO_SYNTAX\nfrom lib import helper\nhelper(x)\n",
    "e.py": "TEMP_FAIL ELSEWHERE\n",
    "q.py": "QUOTED_SYNTAX\n",
    "g.py": "INJECTED\n",
  };
  ownTmp((own) =>
    within(files, (d) =>
      withFakeSemgrep({}, (calls) => {
        const r = withTmpdir(own, () => sastFailures(d));
        assert.deepEqual(calls(), [5, "hop 1"], "the helper pass is given lib.py, not t.py");
        assert.match(r.failures.join("\n"), /command injection — .*\bg\.py:1\b/);
        assert.deepEqual(r.couldNotRun, [
          `semgrep could not use a temporary file of its own under ${own} (Not a directory), so injection in 1 file(s) was not checked, nor injection through the helpers they define: t.py.`,
          `semgrep failed with an operating system error (${own}-other/semgrep-core1-a.mvar-pattern: Not a directory), so injection in 1 file(s) was not checked, nor injection through the helpers they define: e.py.`,
        ]);
        assert.deepEqual(r.advisories.filter((a) => /could not be fully parsed/.test(a)), ["sast: 1 file(s) could not be fully parsed, so parts of them were not checked — q.py."]);
      })
    )
  );
});

// Semgrep quotes the path as OCaml quotes a string: a byte outside ASCII in decimal, a quote and a
// backslash escaped. Read back, a TMPDIR with any of them is still TMPDIR.
test("semgrep's quoted path is read back before it is compared with TMPDIR", () => {
  assert.equal(ocamlUnquote(String.raw`t\195\169\"b\\q`), 't\u00e9"b\\q');
  assert.equal(ocamlUnquote(String.raw`a\nb\tc\x41\o101\'`), "a\nb\tcAA'");
  assert.equal(ocamlUnquote("plain"), "plain");
  const sys = (text) => ({ type: "Other syntax error", message: `Other syntax error at line app.js:1:\n Sys_error("${text}")` });
  const odd = path.join(tmpdir(), 't\u00e9"b\\q');
  const quoted = odd.split("\\").join("\\\\").split('"').join('\\"').split("\u00e9").join("\\195\\169");
  withTmpdir(odd, () => {
    assert.deepEqual(semgrepOwnFailure(sys(`${quoted}/semgrep-core1-a.mvar-pattern: Not a directory`)), { why: "Not a directory", temp: true });
    assert.deepEqual(semgrepOwnFailure(sys(`${quoted}-other/semgrep-core1-a.mvar-pattern: Not a directory`)), { why: `${odd}-other/semgrep-core1-a.mvar-pattern: Not a directory`, temp: false }, "beside TMPDIR is not under it");
    assert.equal(semgrepOwnFailure(sys(`${odd}/semgrep-core1-a.mvar-pattern: Not a directory`)), null, "unquoted, the quote ends the string early");
  });
  assert.deepEqual(semgrepOwnFailure(sys("No space left on device")), { why: "No space left on device", temp: false });
  assert.deepEqual(semgrepOwnFailure(sys("")), { why: "an error", temp: false });
  // Only the whole text of an error of this type: a syntax error quotes the source, which may read the same.
  assert.equal(semgrepOwnFailure({ ...sys("No space left on device"), type: ["PartialParsing", []] }), null);
  assert.equal(semgrepOwnFailure({ type: "Other syntax error", message: 'Other syntax error at line app.js:1:\n `x(Sys_error("No space left on device"))` was unexpected' }), null);
  assert.equal(semgrepOwnFailure({ type: "Other syntax error", message: 'Other syntax error at line app.js:1:\n Sys_error("No space left on device") and more' }), null);
  assert.equal(semgrepOwnFailure({ type: "Other syntax error", message: 'Other syntax error at line app.js:1:\n Failure("bad")' }), null);
  assert.equal(semgrepOwnFailure({ type: "Other syntax error", message: 'Other syntax error at line app.js:1:\n x Sys_error("No space left on device")' }), null);
  assert.equal(semgrepOwnFailure({ type: "Other syntax error", message: 'Sys_error("No space left on device")' }), null);
});

scanner("with TMPDIR a file whose name has a byte outside ASCII, a quote and a backslash, the files semgrep could not check are named", () => {
  ownTmp((own) => {
    const file = path.join(own, 't\u00e9"b\\q');
    writeFileSync(file, "a file, not a directory\n");
    within({ "app.js": EXPRESS, "small.py": FLASK }, (d) => {
      const r = withTmpdir(file, () => sastFailures(d));
      assert.match(r.failures.join("\n"), /command injection — .*\bsmall\.py:6\b/);
      assert.deepEqual(r.couldNotRun, [
        `semgrep could not use a temporary file of its own under ${file} (Not a directory), so injection in 1 file(s) was not checked, ` +
          "nor injection through the helpers they define: app.js.",
        `${noDir(file)}; injection through project helpers was not checked.`,
      ]);
      assert.equal(r.advisories.filter((a) => /could not be fully parsed/.test(a)).length, 0, r.advisories.join("\n"));
    });
  });
});

// A syntax error quotes the source, and semgrep gives it another type: one whose line reads as an
// operating system error is still a file that could not be fully parsed.
scanner("a syntax error whose source reads as an operating system error is a file that could not be fully parsed", () => {
  within({ "a.js": 'function ( { Sys_error("No space left on device")\n', "small.py": FLASK }, (d) => {
    const r = sastFailures(d);
    assert.equal(r.couldNotRun, undefined);
    assert.ok(r.advisories.includes("sast: 1 file(s) could not be fully parsed, so parts of them were not checked — a.js."), r.advisories.join("\n"));
  });
});

// A write that fails after the open (a full disk) gives an error that names no file:
// `Sys_error("No space left on device")`, as semgrep reports it with TMPDIR on a full volume. That file
// is not checked either, and is named so rather than as unparsed.
test("an error of semgrep's own that names no file is named as not checked, not as unparsed", () => {
  const files = {
    "lib.py": "import os\ndef helper(cmd):\n    os.system(cmd)\n",
    "n.py": "FULL_FIRST\nfrom lib import helper\nhelper(x)\n",
    "g.py": "INJECTED\n",
  };
  within(files, (d) =>
    withFakeSemgrep({}, (calls) => {
      const r = sastFailures(d);
      assert.deepEqual(calls(), [3, "hop 1"], "the helper pass is given lib.py, not n.py");
      assert.match(r.failures.join("\n"), /command injection — .*\bg\.py:1\b/);
      assert.deepEqual(r.couldNotRun, [
        "semgrep failed with an operating system error (No space left on device), so injection in 1 file(s) was not checked, nor injection through the helpers they define: n.py.",
      ]);
      assert.equal(r.advisories.filter((a) => /could not be fully parsed/.test(a)).length, 0, r.advisories.join("\n"));
    })
  );
});

// A file semgrep fails in one helper pass is not given to the next: a helper found in the first helper
// pass is looked for in a second, and the file that failed is named once, for the first.
test("a file semgrep fails in a helper pass is not given to a later one, and is named once", () => {
  const files = {
    "lib.py": "import os\ndef helper(cmd):\n    os.system(cmd)\n",
    "mid.py": "from lib import helper\ndef wrap(c):\n    helper(c)\n# HOP_SUMMARY\n",
    "x.py": "from lib import helper\nfrom mid import wrap\nhelper(a)\nwrap(b)\n# FULL_HOP\n",
    "y.py": "from mid import wrap\nwrap(d)\n",
  };
  ownTmp((own) =>
    within(files, (d) =>
      withFakeSemgrep({}, (calls) => {
        const r = withTmpdir(own, () => sastFailures(d));
        assert.deepEqual(calls(), [4, "hop 3", "hop 2"], "the second helper pass is given mid.py and y.py, not x.py");
        assert.deepEqual(r.couldNotRun, [
          "semgrep failed with an operating system error (No space left on device), so request data 1 file(s) pass to a project helper was not checked: x.py.",
        ]);
      })
    )
  );
});

// The same errors in a helper pass: the file's calls to a helper were not checked, and are named.
test("a file semgrep fails with an operating system error in a helper pass only is named for its helper calls", () => {
  const files = {
    "lib.py": "import os\ndef helper(cmd):\n    os.system(cmd)\n",
    "calls.py": "from lib import helper\nhelper(x)\n# FAIL_HOP\n",
    "full.py": "from lib import helper\nhelper(y)\n# FULL_HOP\n",
    "syntax.py": "from lib import helper\nhelper(w)\n# SYNTAX_HOP\n",
    "both.py": "FULL_FIRST\nfrom lib import helper\nhelper(v)\n# FULL_HOP\n",
    "other.py": "from lib import helper\nhelper(z)\n",
  };
  ownTmp((own) =>
    within(files, (d) =>
      withFakeSemgrep({}, (calls) => {
        const r = withTmpdir(own, () => sastFailures(d));
        // both.py, failed in the first pass, is not given to the helper pass, and is named once.
        assert.deepEqual(calls(), [6, "hop 5"]);
        assert.deepEqual(r.couldNotRun, [
          "semgrep failed with an operating system error (No space left on device), so injection in 1 file(s) was not checked, nor injection through the helpers they define: both.py.",
          `semgrep could not use a temporary file of its own under ${own} (Not a directory), so request data 1 file(s) pass to a project helper was not checked: calls.py.`,
          "semgrep failed with an operating system error (No space left on device), so request data 1 file(s) pass to a project helper was not checked: full.py.",
        ]);
        // A syntax error in the helper pass was the first pass's to report, and is not reported twice.
        assert.equal(r.advisories.filter((a) => /could not be fully parsed/.test(a)).length, 0, r.advisories.join("\n"));
      })
    )
  );
});

// The copies' directory made but not resolved: the files over 1 MB are named as not checked with the
// error, the rest is reported, and the directory is removed.
scanner("a directory for the copies that cannot be resolved is named, and removed", () => {
  ownTmp((own) => {
    within({ "big/app.py": `A = """${b64(1100 * 1024)}"""\n${FLASK}`, "small.py": FLASK }, (d) => {
      const real = fsModule.realpathSync;
      fsModule.realpathSync = (p, ...rest) => {
        if (path.basename(String(p)).startsWith("wolfproof-literals-")) throw Object.assign(new Error("EIO: i/o error"), { code: "EIO" });
        return real(p, ...rest);
      };
      syncBuiltinESMExports();
      let r;
      try {
        r = withTmpdir(own, () => sastFailures(d));
      } finally {
        fsModule.realpathSync = real;
        syncBuiltinESMExports();
      }
      const failures = r.failures.join("\n");
      assert.match(failures, /command injection — .*\bsmall\.py:6\b/, "the rest is scanned");
      assert.doesNotMatch(failures, /app\.py/);
      assert.equal(r.couldNotRun.length, 1, JSON.stringify(r.couldNotRun));
      const dir = (own + path.sep + "wolfproof-literals-").replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      assert.match(r.couldNotRun[0], new RegExp(`^could not resolve the temporary directory ${dir}\\w+ \\(EIO\\) for copies of 1 file\\(s\\) over 1 MB without their base64 and hex literals, so injection in them was not checked: big/app\\.py\\.$`));
    });
    assert.deepEqual(readdirSync(own).filter((e) => /^(?:sast-hops|wolfproof-literals)-/.test(e)), [], "nothing left behind");
  });
});

// A directory that was made but whose rules file cannot be written (a full disk) is removed, and the
// helper pass named as not checked: in the first pass, and in a hop after the first pass's helpers
// were found.
const failingWrite = (nth, fn) => {
  const real = fsModule.writeFileSync;
  let n = 0;
  fsModule.writeFileSync = (p, ...rest) => {
    if (String(p).endsWith(`${path.sep}rules.yaml`) && path.basename(path.dirname(String(p))).startsWith("sast-hops-") && ++n === nth) {
      throw Object.assign(new Error("ENOSPC: no space left on device"), { code: "ENOSPC" });
    }
    return real(p, ...rest);
  };
  syncBuiltinESMExports();
  try {
    return fn();
  } finally {
    fsModule.writeFileSync = real;
    syncBuiltinESMExports();
  }
};
const HELPER = {
  "lib.py": "import os\ndef helper(cmd):\n    os.system(cmd)\n",
  "app.py": `from flask import Flask, request\nfrom lib import helper\napp = Flask(__name__)\n@app.get("/h")\ndef h():\n    helper(request.args["c"])\n    return "ok"\n${FLASK.split("\n").slice(1).join("\n")}`,
};

scanner("a rules file that cannot be written leaves no directory behind, and the helper pass is named as not checked", () => {
  ownTmp((own) => {
    within(HELPER, (d) => {
      const whole = withTmpdir(own, () => sastFailures(d));
      assert.match(whole.failures.join("\n"), /command injection — .*\bapp\.py:6\b/, "the helper pass finds the call through helper()");
      assert.equal(whole.couldNotRun, undefined);
      for (const nth of [1, 2]) {
        const r = withTmpdir(own, () => failingWrite(nth, () => sastFailures(d)));
        const failures = r.failures.join("\n");
        assert.match(failures, /command injection — .*\bapp\.py:12\b/, `write ${nth}: the direct pass is reported`);
        assert.doesNotMatch(failures, /\bapp\.py:6\b/, `write ${nth}: no finding through the helper`);
        assert.deepEqual(r.couldNotRun, [`could not write a file in a temporary directory under ${own} (ENOSPC); injection through project helpers was not checked.`], `write ${nth}`);
        // semgrep keeps its own files there; none of ours is left.
        assert.deepEqual(readdirSync(own).filter((e) => /^(?:sast-hops|wolfproof-literals)-/.test(e)), [], `write ${nth}: nothing left behind`);
      }
    });
  });
});

test("a file over 1 MB that is still over without its literals is not a target", () => {
  within({ "big.py": `${"x = f(1)\n".repeat(120_000)}s = "${b64(1100 * 1024)}"\n`, "go.go": `package main\nvar s = "${b64(1100 * 1024)}"\n` }, (d) =>
    assert.deepEqual(sastTargets(d), [])
  );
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

// Semgrep refuses a target that is itself a symbolic link, and one refused target failed the whole
// scan: "nothing was checked for injection" for every file.
scanner("a symbolic link to a file in the project is scanned as that file, once, and the rest of the project with it", () => {
  within({ "app.py": FLASK, "other.py": "x = 1\n" }, (d) => {
    symlinkSync("app.py", path.join(d, "link.py"));
    const r = sastFailures(d);
    assert.equal(r.couldNotRun, undefined);
    assert.equal(r.failures.filter((f) => /command injection/.test(f)).length, 1);
    assert.match(r.failures.join("\n"), /command injection — .*: app\.py:6\./);
    assert.doesNotMatch(r.failures.join("\n"), /link\.py/);
  });
});

test("a symbolic link is given to semgrep as the file it points to, when that file is in the project and named as code", () => {
  const outside = project({ "shared.py": "x = 1\n" });
  try {
    within({ "app.py": "\n", "..config.py": "\n", "data.txt": "\n", "node_modules/lib/vendored.js": "\n" }, (d) => {
      symlinkSync("app.py", path.join(d, "same.py"));
      // A file in the project whose name begins with two dots is in the project.
      symlinkSync("..config.py", path.join(d, "dots.py"));
      symlinkSync("node_modules/lib/vendored.js", path.join(d, "vendored.js"));
      symlinkSync(path.join(outside, "shared.py"), path.join(d, "shared.py"));
      symlinkSync("data.txt", path.join(d, "data.py"));
      symlinkSync("gone.py", path.join(d, "dangling.py"));
      // A link to a directory is not walked, named like code or not, as no directory link is.
      mkdirSync(path.join(d, "lib"));
      writeFileSync(path.join(d, "lib", "inner.py"), "\n");
      symlinkSync("lib", path.join(d, "lib.py"));
      symlinkSync("lib", path.join(d, "libdir"));
      // Nor a link to a directory whose own name is code's.
      mkdirSync(path.join(d, "pkg.py"));
      symlinkSync("pkg.py", path.join(d, "alias.py"));
      assert.deepEqual(sastTargets(d).map((f) => path.relative(d, f)), ["..config.py", "app.py", "lib/inner.py", "node_modules/lib/vendored.js"]);
    });
  } finally {
    rmSync(outside, { recursive: true, force: true });
  }
});

test("a symbolic link semgrep cannot be given is named as not checked, and the rest is scanned", () => {
  const outside = project({ "shared.py": "x = 1\n" });
  try {
    within({ "g.py": "INJECTED\n" }, (dir) => {
      symlinkSync(path.join(outside, "shared.py"), path.join(dir, "shared.py"));
      // A link to a directory outside, named like code, is a directory link: not walked, not named.
      mkdirSync(path.join(outside, "pkg.py"));
      symlinkSync(path.join(outside, "pkg.py"), path.join(dir, "pkg.py"));
      withFakeSemgrep({}, (calls) => {
        const r = sastFailures(dir);
        assert.deepEqual(calls(), [1]);
        assert.deepEqual(r.couldNotRun, [
          "1 file(s) are symbolic links to a file outside the project or not named as code, which semgrep cannot be given, " +
            "so injection in them was not checked: shared.py.",
        ]);
        assert.match(r.failures[0], /^sast: command injection — request data reaches a shell command: g\.py:1\./);
      });
    });
    // A link to a file in the project whose name begins with two dots is that file, and is not
    // named; a link by a relative path up out of the project still is.
    within({ "..config.py": "x = 1\n" }, (dir) => {
      symlinkSync("..config.py", path.join(dir, "dots.py"));
      symlinkSync(path.relative(dir, path.join(outside, "shared.py")), path.join(dir, "up.py"));
      assert.match(readlinkSync(path.join(dir, "up.py")), /^\.\.\//);
      withFakeSemgrep({}, (calls) => {
        const r = sastFailures(dir);
        assert.deepEqual(calls(), [1]);
        assert.deepEqual(r.couldNotRun, [
          "1 file(s) are symbolic links to a file outside the project or not named as code, which semgrep cannot be given, " +
            "so injection in them was not checked: up.py.",
        ]);
      });
    });
    // Only such a link: nothing to scan, and still not checked.
    within({}, (dir) => {
      symlinkSync(path.join(outside, "shared.py"), path.join(dir, "shared.py"));
      withFakeSemgrep({}, (calls) => {
        const r = sastFailures(dir);
        // semgrep is not called: its log is empty, which reads as one 0.
        assert.deepEqual(calls(), [0]);
        assert.match(r.couldNotRun.join("\n"), /symbolic links .*: shared\.py\.$/);
      });
    });
  } finally {
    rmSync(outside, { recursive: true, force: true });
  }
});

test("a target semgrep refuses is left out and named, and the rest of its batch is scanned again", () => {
  const files = { "a.py": "x = 1\n", "b.py": "REFUSED_ROOT\n", "c.py": "INJECTED\n", "d.py": "REFUSED_ROOT\n" };
  within(files, (dir) =>
    withFakeSemgrep({}, (calls) => {
      const r = sastFailures(dir);
      // All four; without b.py; without d.py too.
      assert.deepEqual(calls(), [4, 3, 2]);
      assert.deepEqual(r.couldNotRun, [
        "semgrep would not take 2 file(s) as targets -- gone since the walk, or a path it will not scan -- so injection in them " +
          "was not checked, nor injection through the helpers they define: b.py, d.py.",
      ]);
      assert.equal(r.failures.length, 1);
      assert.match(r.failures[0], /: c\.py:1\./);
    })
  );
  // Every file refused: nothing scanned, each named.
  within({ "b.py": "REFUSED_ROOT\n" }, (dir) =>
    withFakeSemgrep({}, (calls) => {
      const r = sastFailures(dir);
      assert.deepEqual(calls(), [1]);
      assert.match(r.couldNotRun[0], /would not take 1 file\(s\) .*: b\.py\.$/);
    })
  );
});

test("a file refused in the first pass is not given to the helper pass, and one refused there is named for its helper calls", () => {
  const files = {
    "lib.py": "import os\ndef helper(cmd):\n    os.system(cmd)\n",
    "calls.py": "from lib import helper\nhelper(x)\n# REFUSED_HOP\n",
    "other.py": "from lib import helper\nhelper(y)\n",
    "refused.py": "from lib import helper\nhelper(z)\n# REFUSED_ROOT\n",
  };
  within(files, (dir) =>
    withFakeSemgrep({}, (calls) => {
      const r = sastFailures(dir);
      // First pass: all four, then without refused.py. Helper pass: the three others, then without calls.py.
      assert.deepEqual(calls(), [4, 3, "hop 3", "hop 2"]);
      assert.deepEqual(r.couldNotRun, [
        "semgrep would not take 1 file(s) as targets -- gone since the walk, or a path it will not scan -- so injection in them " +
          "was not checked, nor injection through the helpers they define: refused.py.",
        "semgrep would not take 1 file(s) as targets -- gone since the walk, or a path it will not scan -- so request data they " +
          "pass to a project helper was not checked: calls.py.",
      ]);
    })
  );
});

test("refusedRoot names the file a refusal names whole, and only an invalid scanning root", async () => {
  const { refusedRoot } = await import("./sast.mjs");
  const files = ["/p/a.py", "/p/a.py.py", "/p/b c.py"];
  assert.equal(refusedRoot("Invalid scanning root: /p/a.py", files), "/p/a.py");
  assert.equal(refusedRoot("Invalid scanning root: /p/a.py is a symbolic link.\n  Semgrep skips", files), "/p/a.py");
  assert.equal(refusedRoot("Invalid scanning root: /p/a.py.py", files), "/p/a.py.py");
  assert.equal(refusedRoot("Invalid scanning root: /p/b c.py", files), "/p/b c.py");
  assert.equal(refusedRoot("Invalid scanning root: /p/other.py", files), null);
  assert.equal(refusedRoot("Rule parse error in rule x: /p/a.py", files), null);
  assert.equal(refusedRoot("Invalid scanning root: /p/a.pyc", files), null);
  // Another error whose text happens to put a file's path where the root's would be.
  assert.equal(refusedRoot("Could not read target: /p/a.py", files), null);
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
// each `def helper(cmd)`, `def helper2(cmd)` and so on as a helper whose parameter reaches a shell. It
// logs how many files each call was given. A function in a file that says SLOW_FIRST, or SLOW_HOP in a
// helper pass, uses up the time it is allowed; and of a SLOW_HOP file the call on line 1 is reported by
// rules with two helpers in one, and the call on line 2 by rules with one. A file that says CALL_HOP has a
// call to a helper on the line with the number of the first rule the call was given.
const FAKE_SEMGREP = `#!${process.execPath}
const fs = require("fs");
const args = process.argv.slice(2);
const files = [];
const configs = [];
for (let i = 0; i < args.length; i++) {
  if (args[i] === "--config") configs.push(args[++i]);
  else if (["--timeout", "--timeout-threshold", "--max-target-bytes", "--jobs"].includes(args[i])) i++;
  else if (!args[i].startsWith("-") && args[i] !== "scan") files.push(args[i]);
}
const configText = configs.map((c) => { try { return fs.readFileSync(c, "utf8"); } catch { return ""; } }).join("\\n");
const hop = /\\bhop\\d+-/.test(configText);
const texts = files.map((f) => fs.readFileSync(f, "utf8"));
// Where a call is said to stand: its first character, or, in a file that says AT_ARGUMENT, what it is given.
const spanAt = (text, at) => (text.includes("AT_ARGUMENT") ? [text.indexOf("(", at) + 1, text.indexOf(")", at)] : [at, at + 1]);
// The searches a scan makes for a file with a function it stopped early in (sast-unread.mjs): where a rule's
// calls and request data stand, by os.system( and request.args in a file, and a helper by its name.
if (/- id: search-\\d/.test(configText)) {
  fs.appendFileSync(process.env.FAKE_SEMGREP_LOG, "search " + files.length + "\\n");
  // SEARCH_WAITS: a search that is given this file does not come to an end.
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, texts.some((t) => t.includes("SEARCH_WAITS")) ? 60000 : Number(process.env.FAKE_SEMGREP_SEARCH_MS || 0));
  const found = [];
  for (const block of configText.split(/^ *- id: /m).slice(1)) {
    const wanted = [...new Set([...block.matchAll(/pattern: (os\\.system|eval|request\\.args|helper\\d*|wrap\\d*)(?![\\w.])/g)].map((m) => m[1]))];
    // As semgrep does, a rule of another language says nothing of a Python file.
    const alias = /languages: \\*(\\w+)/.exec(block)?.[1];
    const languages = (alias ? configText.slice(configText.indexOf("languages: &" + alias + "\\n")) : block.slice(block.indexOf("languages:"))).split(/severity:/)[0];
    const python = languages.includes("- python");
    files.forEach((f, i) => (python || !f.endsWith(".py") ? wanted : []).forEach((w) => {
      for (let at = texts[i].indexOf(w + (w === "request.args" ? "" : "(")); at >= 0; at = texts[i].indexOf(w + (w === "request.args" ? "" : "("), at + 1)) {
        if (/def $/.test(texts[i].slice(0, at))) continue;
        found.push({ check_id: "x." + block.split("\\n")[0].trim(), path: f, start: { line: texts[i].slice(0, at).split("\\n").length, col: 1, offset: spanAt(texts[i], at)[0] }, end: { line: 1, col: 2, offset: spanAt(texts[i], at)[1] }, extra: { severity: "INFO", message: "x" } });
      }
    }));
  }
  // A file that rules run out of time on is not searched to its end either, but for LATE_FIRST_ONLY
  // and LATE_HOP_ONLY.
  const late = files.filter((f, i) => /LATE(?!_(?:FIRST|HOP)_ONLY)/.test(texts[i])).map((f) => ({ code: 2, level: "warn", type: "Timeout", rule_id: "x.search-0", path: f, message: "Timeout" }));
  // SEARCH_SKIPS: a file the search leaves out of those it says it read, and says nothing else of.
  process.stdout.write(JSON.stringify({ version: "0.0.0-stand-in", results: found.filter((x) => !late.some((e) => e.path === x.path)), errors: late, paths: { scanned: files.filter((f, i) => !texts[i].includes("SEARCH_SKIPS")) }, time: { fixpoint_timeouts: [] } }));
  process.exit(0);
}
// And where its functions end, which is said of none of them: then a call in it counts wherever it stands.
if (/- id: functions-/.test(configText)) {
  process.stdout.write(JSON.stringify({ version: "0.0.0-stand-in", results: [], errors: [], paths: { scanned: files }, time: { fixpoint_timeouts: [] } }));
  process.exit(0);
}
fs.appendFileSync(process.env.FAKE_SEMGREP_LOG, (hop ? "hop " : "") + files.length + "\\n");
// As semgrep does with a target it will not scan: the whole call fails, naming the first such file.
// REFUSED_HOP is refused in a helper pass only.
const refused = files.find((f, i) => texts[i].includes("REFUSED_ROOT") || (hop && texts[i].includes("REFUSED_HOP")));
if (refused) {
  process.stdout.write(JSON.stringify({ version: "0.0.0-stand-in", results: [], errors: [{ code: 2, level: "error", type: "SemgrepError", message: "Invalid scanning root: " + refused }] }));
  process.exit(2);
}
const wait = (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
// semgrep's scan is a process it starts, which holds its output open.
if (texts.some((t) => /STALL_|KILLED_/.test(t))) {
  const worker = require("child_process").spawn("sleep", ["60"], { stdio: ["ignore", "inherit", "inherit"] });
  fs.appendFileSync(process.env.FAKE_SEMGREP_LOG + ".workers", worker.pid + "\\n");
  worker.unref();
}
if (texts.some((t) => t.includes(hop ? "STALL_HOP" : "STALL_FIRST"))) wait(10000);
if (!hop && texts.some((t) => t.includes("KILLED_FIRST"))) process.kill(process.pid, "SIGKILL");
if (hop && texts.some((t) => t.includes("BREAK_HOP"))) {
  process.stdout.write(JSON.stringify({ version: "0.0.0-stand-in", results: [], errors: [{ level: "error", message: "the stand-in failed" }] }));
  process.exit(2);
}
// REFUSE_FIRST, or REFUSE_HOP in a helper pass: a rule is refused, with FAKE_SEMGREP_REFUSED as its error,
// and a file parsed in part after it makes the exit status 0, or 2 with EXIT_2.
if (texts.some((t) => t.includes(hop ? "REFUSE_HOP" : "REFUSE_FIRST"))) {
  const part = { code: 3, level: "warn", type: ["PartialParsing", []], path: files[0], message: "Syntax error" };
  process.stdout.write(JSON.stringify({ version: "0.0.0-stand-in", results: [], errors: [JSON.parse(process.env.FAKE_SEMGREP_REFUSED), part] }));
  process.exit(texts.some((t) => t.includes("EXIT_2")) ? 2 : 0);
}
wait(files.length * Number(process.env.FAKE_SEMGREP_SLOW_MS || 0));
// WAITS_ALONE: a second look at this file by itself, which is given one process, does not come to an end.
if (files.length === 1 && args[args.indexOf("--jobs") + 1] === "1" && texts[0].includes("WAITS_ALONE")) wait(60000);
const only = configs.length === 1 && !fs.statSync(configs[0]).isDirectory();
const ids = [...configText.matchAll(/^ *- id: (\\S+)$/gm)].map((m) => m[1]);
const asks = (rule) => !only || ids.includes(rule);
if (only && !hop) fs.appendFileSync(process.env.FAKE_SEMGREP_LOG + ".rules", ids.join(" ") + "\\n");
// HOP_SUMMARY: in a helper pass, a helper \`wrap(c)\` that passes its parameter to \`helper\`, as the pass's
// summary rule reports one, so that a second pass looks for calls to it. HOP_THEN: in that one, a helper
// \`wrap2(c)\` that passes its parameter to \`wrap\`, for a third pass, the last there is.
const summaryRule = /\\bid: (\\S*hop\\d+-\\d+--summary)\\b/.exec(configText)?.[1];
const findingRule = /\\bid: (\\S*hop\\d+-\\d+)\\s/.exec(configText)?.[1];
const results = hop ? files.flatMap((f, i) => (texts[i].includes("HOP_SUMMARY") && summaryRule ? [{
    check_id: summaryRule, path: f,
    start: { line: texts[i].slice(0, texts[i].indexOf("helper(c)")).split("\\n").length, col: 5, offset: texts[i].indexOf("helper(c)") },
    end: { line: 3, col: 6, offset: texts[i].indexOf("helper(c)") + 1 },
    extra: { severity: "INFO", message: "summary~~wrap~~c", metadata: { category: "command injection" } },
  }] : texts[i].includes("HOP_THEN") && summaryRule && configText.includes("wrap") ? [{
    check_id: summaryRule, path: f,
    start: { line: 2, col: 5, offset: texts[i].indexOf("    wrap(c)") + 4 }, end: { line: 2, col: 6, offset: texts[i].indexOf("    wrap(c)") + 5 },
    extra: { severity: "INFO", message: "summary~~wrap2~~c", metadata: { category: "command injection" } },
  }] : texts[i].includes("SLOW_HOP") ? [{
    check_id: findingRule, path: f,
    start: { line: configText.includes("$HOPARG_01") ? 1 : 2, col: 1, offset: 0 }, end: { line: 2, col: 2, offset: 1 },
    extra: { severity: "ERROR", message: "helper call", metadata: { category: "command injection" } },
  }] : texts[i].includes("CALL_HOP") && findingRule ? [{
    check_id: findingRule, path: f,
    start: { line: Number(/-(\\d+)$/.exec(findingRule)[1]), col: 1, offset: 0 }, end: { line: 2, col: 2, offset: 1 },
    extra: { severity: "ERROR", message: "helper call", metadata: { category: "command injection" } },
  }] : [])) : files.flatMap((f, i) => [
  ...(texts[i].includes("INJECTED") && asks("python-command-injection") ? [{
    check_id: "agent.sast-rules.python-command-injection", path: f,
    start: { line: 1, col: 1, offset: 0 }, end: { line: 1, col: 2, offset: 1 },
    extra: { severity: "ERROR", message: "request data reaches a shell command", metadata: { category: "command injection" } },
  }] : []),
  // SECOND_ONLY: a command injection on line 2 that only a second look at the file finds.
  ...(texts[i].includes("SECOND_ONLY") && only && asks("python-command-injection") ? [{
    check_id: "x.python-command-injection", path: f,
    start: { line: 2, col: 1, offset: 10 }, end: { line: 2, col: 2, offset: 11 },
    extra: { severity: "ERROR", message: "request data reaches a shell command", metadata: { category: "command injection" } },
  }] : []),
  // SAYS_SYSTEM: the shell command itself, where the search says it stands. ADVISES: the advisory rule for one.
  ...["python-command-injection", "python-shell-nonliteral"].filter((id, k) => texts[i].includes(["SAYS_SYSTEM", "ADVISES"][k]) && asks(id)).map((id) => ({
    check_id: "x." + id, path: f,
    start: { line: 2, col: 1, offset: texts[i].indexOf("os.system(") }, end: { line: 2, col: 2, offset: texts[i].indexOf("os.system(") + 1 },
    extra: { severity: id.endsWith("injection") ? "ERROR" : "WARNING", message: "a shell command", metadata: { category: "command injection" } },
  })),
  ...[...texts[i].matchAll(/def (helper\\d*)\\((cmd|url)\\)/g)].map((m) => [m, ...(m[2] === "cmd" ? ["python-command-injection", "command injection"] : ["python-ssrf", "SSRF"])]).filter(([, rule]) => asks(rule + "--summary")).map(([m, rule, category]) => ({
    check_id: "x." + rule + "--summary", path: f,
    start: { line: 3, col: 5, offset: spanAt(texts[i], texts[i].indexOf("os.system", m.index))[0] }, end: { line: 3, col: 6, offset: spanAt(texts[i], texts[i].indexOf("os.system", m.index))[1] },
    extra: { severity: "INFO", message: "summary~~" + m[1] + "~~" + m[2], metadata: { category } },
  })),
]);
// TEMP_FAIL: semgrep's error for a temporary file of its own it could not open, under TMPDIR, or
// in a directory beside it whose name starts with TMPDIR's with ELSEWHERE; ALSO_SYNTAX: a syntax
// error, in the shape semgrep gives one; QUOTED_SYNTAX: a syntax error whose quoted source reads as
// an operating system error. FULL_FIRST: semgrep's error for a temporary file it opened and could not
// write, which names no file, captured from a real run with TMPDIR on a full disk. FAIL_HOP, FULL_HOP
// and SYNTAX_HOP: the same in a helper pass only.
const tempDir = require("os").tmpdir();
const sysError = (f, text) => ({ code: 3, level: "warn", type: "Other syntax error", path: f, message: "Other syntax error at line " + f + ":1:\\n Sys_error(\\"" + text + "\\")" });
const openFailed = (dir) => dir + "/semgrep-core1-a.mvar-pattern: Not a directory";
const syntaxError = (f, text) => ({ code: 3, level: "warn", type: ["PartialParsing", [{ path: f, start: { line: 2, col: 1, offset: 0 }, end: { line: 2, col: 2, offset: 1 } }]], path: f, message: "Syntax error at line " + f + ":2:\\n \\u0060" + text + "\\u0060 was unexpected" });
const errors = files.flatMap((f, i) => hop ? [
  ...(texts[i].includes("FAIL_HOP") ? [sysError(f, openFailed(tempDir))] : []),
  ...(texts[i].includes("FULL_HOP") ? [sysError(f, "No space left on device")] : []),
  ...(texts[i].includes("SYNTAX_HOP") ? [syntaxError(f, "function ( {")] : []),
] : [
  ...(texts[i].includes("TEMP_FAIL") ? [sysError(f, openFailed(texts[i].includes("ELSEWHERE") ? tempDir + "-other" : tempDir))] : []),
  ...(texts[i].includes("FULL_FIRST") ? [sysError(f, "No space left on device")] : []),
  ...(texts[i].includes("ALSO_SYNTAX") ? [syntaxError(f, "function ( {")] : []),
  ...(texts[i].includes("QUOTED_SYNTAX") ? [syntaxError(f, 'function ( { Sys_error(\\"No space left on device\\")')] : []),
]);
// MANY_FIRST, or MANY_HOP in a helper pass: too many matches in the file, with more than one rule or helper
// in the call. NEVER_FIRST and NEVER_HOP: so with one as well. LATE_FIRST and LATE_HOP: three rules run out
// of time and the file is left, or, by itself with no threshold, only one rule does, and with AND_SSRF
// another as well, with AND_HELPERS the one that finds helpers with a shell command, and with AND_ALL_HOP every
// rule for a helper. ODD_HOP: an error of a type nobody knows.
const alone = only && ids.length === 1 && !configText.includes("$HOPARG_01");
const patient = args.includes("--timeout-threshold");
const gaveUp = (f, type, rule) => ({ code: 2, level: "warn", type, rule_id: "x." + rule, path: f, message: type + " when running x." + rule + " on " + f + ":\\n " });
const now = hop ? "HOP" : "FIRST";
files.forEach((f, i) => {
  const drop = () => { for (let k = results.length - 1; k >= 0; k--) if (results[k].path === f) results.splice(k, 1); };
  if (texts[i].includes("NEVER_" + now) || (texts[i].includes("MANY_" + now) && !alone)) { drop(); errors.push(gaveUp(f, "Too many matches", hop ? findingRule || summaryRule : "python-command-injection")); }
  // Too many matches with a rule for many helpers, then, by itself, one that runs out of time and a function that does.
  if (texts[i].includes("BOTH_" + now) && (patient || configText.includes("$HOPARG_01"))) { drop(); errors.push(gaveUp(f, patient ? "Timeout" : "Too many matches", findingRule || summaryRule)); }
  if (texts[i].includes("ODD_" + now)) { drop(); errors.push(gaveUp(f, "Out of patience", "any")); }
  if (texts[i].includes("LATE_" + now)) {
    if (!patient) { drop(); for (const r of ["python-command-injection", "python-sql-injection", "python-ssrf"]) errors.push(gaveUp(f, "Timeout", r)); }
    else if (hop || asks("python-code-injection")) errors.push(gaveUp(f, "Timeout", hop ? findingRule || summaryRule : "python-code-injection"));
    if (patient && !hop && asks("python-command-injection--summary") && texts[i].includes("AND_HELPERS")) errors.push(gaveUp(f, "Timeout", "python-command-injection--summary"));
    if (patient && !hop && asks("python-ssrf") && texts[i].includes("AND_SSRF")) errors.push(gaveUp(f, "Timeout", "python-ssrf"));
    if (patient && hop && texts[i].includes("AND_ALL_HOP")) for (const id of ids.filter((id) => id !== findingRule)) errors.push(gaveUp(f, "Timeout", id));
  }
});
// JS_LATE: every rule runs out of time on a JavaScript file, and none does on it as .tsx, which JS_ONLY keeps
// semgrep from reading at all. JS_FOUND: request data reaches a shell command in it.
// JS_SWAP: while it is scanned, a link to other.txt is put in its place. The mode of a .tsx copy is written down.
files.forEach((f, i) => {
  if (f.endsWith(".tsx")) fs.appendFileSync(process.env.FAKE_SEMGREP_LOG + ".modes", (fs.statSync(f).mode & 0o777).toString(8) + " " + (fs.statSync(require("path").dirname(f)).mode & 0o777).toString(8) + "\\n");
  if (texts[i].includes("JS_SWAP")) {
    fs.unlinkSync(f);
    fs.symlinkSync("other.txt", f);
  }
  if (!texts[i].includes("JS_LATE")) return;
  if (!f.endsWith(".tsx")) for (const r of ["javascript-command-injection", "javascript-sql-injection", "javascript-ssrf"]) errors.push(gaveUp(f, "Timeout", r));
  else if (texts[i].includes("JS_ONLY")) errors.push({ code: 3, level: "warn", type: "Syntax error", path: f, message: "Syntax error at line " + f + ":1" });
  else if (!hop && texts[i].includes("JS_FOUND")) results.push({
    check_id: "x.javascript-command-injection", path: f, start: { line: 1, col: 1, offset: 0 }, end: { line: 1, col: 2, offset: 1 },
    extra: { severity: "ERROR", message: "request data reaches a shell command", metadata: { category: "command injection" } },
  });
});
// SLOW_TOO: a helper pass stops at a function in a file it drops the results of as well.
// SLOW_ONCE: the first time a call that gives the file's results stops at a function, and not after that.
const onceOnly = (f, i) => {
  if (hop || !texts[i].includes("SLOW_ONCE") || errors.some((e) => e.path === f)) return false;
  const seen = process.env.FAKE_SEMGREP_LOG + "." + require("path").basename(f) + ".once";
  if (fs.existsSync(seen)) return false;
  fs.writeFileSync(seen, "");
  return true;
};
const slow = files.filter((f, i) => onceOnly(f, i) || (texts[i].includes(hop ? "SLOW_HOP" : "SLOW_FIRST") && !errors.some((e) => e.path === f && e.type === "Too many matches")) || (texts[i].includes("BOTH_HOP") && hop && patient) || (hop && texts[i].includes("SLOW_TOO")));
const time = { fixpoint_timeouts: slow.map((f) => ({ error_type: "Fixpoint timeout", location: { path: f, start: { line: 1 } } })) };
// FAKE_SEMGREP_TURNED: the same said in the other order.
if (process.env.FAKE_SEMGREP_TURNED) for (const list of [results, errors, time.fixpoint_timeouts]) list.reverse();
process.stdout.write(JSON.stringify({ version: "0.0.0-stand-in", results, errors, time }));
`;

function withFakeSemgrep(env, fn) {
  const bin = mkdtempSync(path.join(tmpdir(), "fake-semgrep-"));
  const log = path.join(bin, "calls.log");
  writeFileSync(path.join(bin, "semgrep"), FAKE_SEMGREP);
  chmodSync(path.join(bin, "semgrep"), 0o755);
  writeFileSync(log, "");
  const saved = { PATH: process.env.PATH, FAKE_SEMGREP_LOG: process.env.FAKE_SEMGREP_LOG, FAKE_SEMGREP_SLOW_MS: process.env.FAKE_SEMGREP_SLOW_MS, FAKE_SEMGREP_SEARCH_MS: process.env.FAKE_SEMGREP_SEARCH_MS, FAKE_SEMGREP_REFUSED: process.env.FAKE_SEMGREP_REFUSED, FAKE_SEMGREP_TURNED: process.env.FAKE_SEMGREP_TURNED };
  Object.assign(process.env, { PATH: `${bin}${path.delimiter}${process.env.PATH}`, FAKE_SEMGREP_LOG: log }, env);
  try {
    return fn(
      () => readFileSync(log, "utf8").trim().split("\n").filter((l) => !l.startsWith("search")).map((l) => (l.startsWith("hop ") ? l : Number(l))),
      () => readFileSync(log + ".workers", "utf8").trim().split("\n").map(Number),
      () => readFileSync(log, "utf8").split("\n").filter((l) => l.startsWith("search")).length,
      () => readFileSync(log + ".rules", "utf8").trim().split("\n").map((l) => l.split(" ").sort())
    );
  } finally {
    for (const [k, v] of Object.entries(saved)) if (v === undefined) delete process.env[k]; else process.env[k] = v;
    rmSync(bin, { recursive: true, force: true });
  }
}

// Forty helpers in one rule ask more of the time Semgrep allows a function than one does, so a file with
// a function that used it up is read with a rule for each helper, and only what those say of it counts.
test("a file with a function that used up its time is read with a rule for each helper, and the others are not", () => {
  const files = {
    "lib.py": "import os\ndef helper(cmd):\n    os.system(cmd)\ndef helper2(cmd):\n    os.system(cmd)\n",
    "fast.py": "helper(a)\n",
    "was.py": "helper(b)\n# SLOW_FIRST\n",
    "now.py": "helper(c)\nhelper2(c)\n# SLOW_HOP\n",
  };
  within(files, (d) =>
    withFakeSemgrep({}, (calls) => {
      const r = sastFailures(d);
      assert.deepEqual(calls(), [4, "hop 3", "hop 2"], "lib.py, fast.py and now.py; then now.py and was.py");
      assert.equal(r.couldNotRun, undefined);
      assert.match(r.failures.join("\n"), /now\.py:2 \(via helper\d?\(\) at lib\.py:\d\)/);
      assert.doesNotMatch(r.failures.join("\n"), /now\.py:1 /, "from the rules it used up its time under");
    })
  );
});

test("a file that used up its time and that semgrep then failed is not read again, and is named", () => {
  const files = { "lib.py": "import os\ndef helper(cmd):\n    os.system(cmd)\n", "both.py": "helper(a)\n# SLOW_HOP FULL_HOP\n" };
  within(files, (d) =>
    withFakeSemgrep({}, (calls) => {
      const r = sastFailures(d);
      assert.deepEqual(calls(), [2, "hop 2"]);
      assert.match(r.couldNotRun.join("\n"), /No space left on device\), so request data 1 file\(s\) pass to a project helper was not checked: both\.py\.$/);
    })
  );
});

test("a rule for each of many helpers is given to semgrep a part at a time", () => {
  const helpers = Array.from({ length: 60 }, (_, i) => `def helper${i}(cmd):\n    os.system(cmd)\n`);
  const files = { "lib.py": `import os\n${helpers.join("")}`, "was.py": "helper1(b)\n# SLOW_FIRST CALL_HOP\n" };
  within(files, (d) =>
    withFakeSemgrep({}, (calls) => {
      const r = sastFailures(d);
      assert.equal(r.couldNotRun, undefined);
      assert.deepEqual(calls(), [2, "hop 1", "hop 1", "hop 1"], "lib.py with shared rules; was.py with 300, 150 at a time");
      assert.equal(new Set(r.failures.join("\n").match(/was\.py:\d+/g)).size, 2, "the first rules and the next, not the first again");
    })
  );
});

test("what semgrep finds with a rule for each helper is put with the rest in the order of the files", () => {
  const files = { "lib.py": "import os\ndef helper(cmd):\n    os.system(cmd)\n", "a.py": "helper(a)\n# SLOW_FIRST CALL_HOP\n", "b.py": "helper(b)\n# CALL_HOP\n", "c.py": "helper(c)\n# SLOW_FIRST CALL_HOP\n" };
  within(files, (d) =>
    withFakeSemgrep({}, (calls) => {
      const r = sastFailures(d);
      assert.deepEqual(calls(), [4, "hop 2", "hop 2"], "lib.py and b.py; then a.py and c.py");
      assert.deepEqual(r.failures.join("\n").match(/\b[abc]\.py(?=:\d+ \(via)/g), ["a.py", "b.py", "c.py"]);
    })
  );
});

test("where semgrep fails with a rule for each helper, the helper pass is named as not checked", () => {
  const files = { "lib.py": "import os\ndef helper(cmd):\n    os.system(cmd)\n", "b.py": "helper(b)\n", "was.py": "helper(c)\n# SLOW_FIRST BREAK_HOP\n" };
  within(files, (d) =>
    withFakeSemgrep({}, (calls) => {
      const r = sastFailures(d);
      assert.deepEqual(calls(), [3, "hop 2", "hop 1"]);
      assert.match(r.couldNotRun.join("\n"), /the stand-in failed/);
    })
  );
});

test("a file over 1 MB with a function that used up its time is read with a rule for each helper", () => {
  const files = { "lib.py": "import os\ndef helper(cmd):\n    os.system(cmd)\n", "big.py": `helper(c)\n# SLOW_FIRST\nICON = "${"iVBORw0K".repeat(140_000)}"\n` };
  within(files, (d) =>
    withFakeSemgrep({}, (calls) => {
      assert.equal(sastFailures(d).couldNotRun, undefined);
      assert.deepEqual(calls(), [2, "hop 1", "hop 1"], "lib.py; then big.py");
    })
  );
});

// Semgrep drops all it found in a file with too many matches, or with three rules out of time, says so in a
// warning and exits 0 (sast-lost.mjs).
const DEFINES = "import os\ndef helper(cmd):\n    os.system(cmd)\n";

test("an injection in a file whose first results semgrep dropped blocks, once the file is scanned again by itself", () => {
  for (const word of ["MANY_FIRST", "LATE_FIRST"]) {
    within({ "a.py": `INJECTED\neval(request.args["c"])\n# ${word}\n`, "b.py": "INJECTED\n" }, (d) =>
      withFakeSemgrep({}, (calls) => {
        const r = sastFailures(d);
        assert.match(r.failures.join("\n"), /command injection .*: b\.py:1, a\.py:1\./, word);
        assert.equal(calls()[0], 2);
        assert.ok(calls().length > 1 && calls().slice(1).every((n) => n === 1), `${word}: ${calls()}`);
        assert.doesNotMatch(r.advisories.join("\n"), /could not be fully parsed/, word);
        if (word === "MANY_FIRST") assert.equal(r.couldNotRun, undefined);
        else {
          assert.equal(r.couldNotRun.length, 1);
          assert.match(r.couldNotRun[0], /^a\.py was not fully checked for injection\. Reason: semgrep ran out of the 30 seconds .* did not help\. May be missed: code injection \(request data run as code\) in the call on line 2\. To fix: split /);
        }
      })
    );
  }
});

test("a file semgrep gives up on however it is asked is could-not-run, with what may have been missed, and the others are reported", () => {
  within({ "lib.py": `${DEFINES}# NEVER_FIRST\n`, "b.py": "INJECTED\n" }, (d) =>
    withFakeSemgrep({}, () => {
      const r = sastFailures(d);
      assert.match(r.failures.join("\n"), /command injection .*: b\.py:1\./);
      assert.equal(r.couldNotRun.length, 1);
      assert.match(r.couldNotRun[0], /^lib\.py was not fully checked .*limit on matches in one file.* May be missed: command injection \(.*\), SQL injection \(.*\), code injection \(.*\); and in calls to its functions, from any file: command injection, SQL injection, code injection, SSRF, path traversal\. /);
      assert.doesNotMatch(r.advisories.join("\n"), /fully parsed/);
      assert.equal(r.ids, undefined, "nothing is judged stale against half a scan");
    })
  );
});

test("a helper that is defined in a file semgrep first gave up on is followed all the same", () => {
  within({ "lib.py": `${DEFINES}# MANY_FIRST\n`, "a.py": "helper(a)\n# CALL_HOP\n" }, (d) =>
    withFakeSemgrep({}, () => {
      const r = sastFailures(d);
      assert.equal(r.couldNotRun, undefined);
      assert.match(r.failures.join("\n"), /a\.py:\d+ \(via helper\(\) at lib\.py:2\)/);
    })
  );
});

test("calls to a helper that semgrep dropped are found when the file is scanned again by itself", () => {
  within({ "lib.py": DEFINES, "a.py": "helper(a)\n# CALL_HOP MANY_HOP\n", "b.py": "helper(b)\n# CALL_HOP\n" }, (d) =>
    withFakeSemgrep({}, (calls) => {
      const r = sastFailures(d);
      assert.equal(r.couldNotRun, undefined);
      assert.match(r.failures.join("\n"), /b\.py:\d+ \(via helper/);
      assert.match(r.failures.join("\n"), /a\.py:\d+ \(via helper/);
      assert.deepEqual(calls().slice(0, 2), [3, "hop 3"]);
      assert.ok(calls().slice(2).every((c) => c === "hop 1"));
    })
  );
});

test("calls to a helper that semgrep gives up on however it is asked are could-not-run, and those in other files block", () => {
  const why = { NEVER_HOP: /reached its limit on matches in one file/, LATE_HOP: /ran out of the 30 seconds/, ODD_HOP: /failed with "Out of patience"/ };
  for (const [word, reason] of Object.entries(why)) {
    within({ "lib.py": DEFINES, "a.py": `helper(request.args["c"])\n# CALL_HOP ${word}\n`, "b.py": "helper(b)\n# CALL_HOP\n" }, (d) =>
      withFakeSemgrep({}, () => {
        const r = sastFailures(d);
        assert.match(r.failures.join("\n"), /b\.py:\d+ \(via helper/, word);
        assert.equal(r.couldNotRun.length, 1, word);
        // Where semgrep did not read the file, its text says where the call is.
        assert.match(r.couldNotRun[0], /^calls to project helpers in a\.py were not all checked\. Reason: .* May be missed: command injection \(request data run as a command on the server\) through helper \(lib\.py:2\)(, in the call on line 1)?\. To fix: split /, word);
        if (word === "LATE_HOP") assert.match(r.couldNotRun[0], /in the call on line 1\./);
        assert.match(r.couldNotRun[0], reason);
      })
    );
  }
});

test("a file is read with a rule for each helper where its second scan says a function in it used up its time", () => {
  const two = `${DEFINES}def helper2(cmd):\n    os.system(cmd)\n`;
  within({ "lib.py": two, "a.py": "helper(a)\nhelper2(a)\n# MANY_FIRST SLOW_ONCE\n", "b.py": "helper(b)\n" }, (d) =>
    withFakeSemgrep({}, (calls) => {
      assert.equal(sastFailures(d).couldNotRun, undefined, "the next scan of it went through the function");
      assert.deepEqual(calls().filter((c) => /hop/.test(c)), ["hop 3"], "so it needs no rule for each helper");
    })
  );
  within({ "lib.py": two, "a.py": "helper(a)\nhelper2(a)\n# MANY_FIRST SLOW_FIRST\n", "b.py": "helper(b)\n" }, (d) =>
    withFakeSemgrep({}, (calls) => {
      sastFailures(d);
      assert.deepEqual(calls().filter((c) => /hop/.test(c)), ["hop 2", "hop 1"], "lib.py and b.py; then a.py");
    })
  );
  // What was lost with the shared rules is not named once a rule for each helper has read it.
  within({ "lib.py": two, "a.py": "helper(a)\nhelper2(a)\nhelper3(a)\n# BOTH_HOP\n", "lib2.py": `${DEFINES.replace("helper", "helper3")}` }, (d) =>
    withFakeSemgrep({}, (calls) => {
      assert.equal(sastFailures(d).couldNotRun, undefined);
      assert.ok(calls().length > 3, `${calls()}`);
    })
  );
  within({ "lib.py": DEFINES, "a.py": "helper(a)\n# SLOW_FIRST NEVER_HOP\n" }, (d) =>
    withFakeSemgrep({}, () => assert.match(sastFailures(d).couldNotRun.join("\n"), /^calls to project helpers in a\.py were not all checked/))
  );
});

test("a file semgrep had no temporary file for is named for that, and not scanned again", () => {
  within({ "a.py": "x = 1\n# TEMP_FAIL MANY_FIRST\n" }, (d) =>
    withFakeSemgrep({}, (calls) => {
      const r = sastFailures(d);
      assert.deepEqual(calls(), [1]);
      assert.equal(r.couldNotRun.length, 1);
      assert.match(r.couldNotRun[0], /^semgrep could not use a temporary file/);
    })
  );
});

test("a JavaScript file rules ran out of time on is read as TypeScript, and reported by its own name", () => {
  const temps = () => readdirSync(tmpdir()).filter((n) => n.startsWith("wolfproof-tsx-"));
  const before = temps();
  for (const name of ["app.js", "app.jsx", "app.mjs", "app.cjs"])
    within({ [name]: "x = 1 // JS_LATE JS_FOUND\n" }, (d) =>
      withFakeSemgrep({}, (calls) => {
        const r = sastFailures(d);
        assert.deepEqual(calls(), [1, 1], "once each way");
        assert.equal(r.couldNotRun, undefined);
        assert.equal(r.failures.length, 1);
        assert.match(r.failures[0], new RegExp(`command injection .*: ${name.replace(".", "\\.")}:1\\.`));
        // The entry `wolfproof review` or `wolfproof known` writes, of the project's file and not of the copy.
        const [id] = r.blockingIds;
        assert.equal(id, `sast:javascript-command-injection:${name}:${lineFingerprint("x = 1 // JS_LATE JS_FOUND")}`);
        const again = sastFailures(d, { reviews: [{ id, reason: "read" }] });
        assert.deepEqual([again.failures, again.reviewed.length], [[], 1]);
        // The snapshot, as it is read from the project.
        writeFileSync(path.join(d, ".wolfproof-known.json"), JSON.stringify({ known: [{ id }] }));
        const { entries, ignored } = loadProjectKnown(d);
        const known = sastFailures(d, { reviews: entries });
        assert.deepEqual([ignored, known.failures, known.reviewed.map((x) => x.review.kind)], [[], [], ["known"]]);
      })
    );
  assert.deepEqual(temps(), before, "and the copies are removed");
});

test("a link put in the place of a JavaScript file during the scan is not read, and a copy is its owner's alone", () => {
  within({ "app.js": "x = 1 // JS_LATE JS_SWAP\n", "other.txt": "x = 1 // JS_LATE JS_FOUND\n" }, (d) =>
    withFakeSemgrep({}, () => {
      const r = sastFailures(d);
      assert.deepEqual(r.failures, [], "what the link leads to is not the project's file");
      assert.match(r.couldNotRun.join("\n"), /^app\.js was not fully checked for injection\./);
      assert.equal(existsSync(`${process.env.FAKE_SEMGREP_LOG}.modes`), false, "no copy was made");
    })
  );
  within({ "app.js": "x = 1 // JS_LATE JS_FOUND\n" }, (d) =>
    withFakeSemgrep({}, () => {
      sastFailures(d);
      assert.equal(readFileSync(`${process.env.FAKE_SEMGREP_LOG}.modes`, "utf8"), "600 700\n");
    })
  );
});

test("a JavaScript file that cannot be read as TypeScript either is could-not-run", () => {
  within({ "app.js": "require('child_process').exec(req.query.c) // JS_LATE JS_ONLY JS_FOUND\n" }, (d) =>
    withFakeSemgrep({}, () => {
      const r = sastFailures(d);
      assert.equal(r.failures.length, 0);
      assert.equal(r.couldNotRun.length, 1);
      assert.match(r.couldNotRun[0], /^app\.js was not fully checked for injection\. Reason: semgrep ran out of the 30 seconds /);
    })
  );
});

test("a function semgrep stops early in, each time, is could-not-run in a file it dropped, or one whose calls to a helper are unread", () => {
  const cut = (files) =>
    within({ "lib.py": DEFINES, ...files }, (d) =>
      withFakeSemgrep({}, () => {
        const r = sastFailures(d);
        return { blocks: r.failures.join("\n"), lines: r.couldNotRun || [] };
      })
    );
  // Dropped in the first pass, and stopped early in the second scan of it.
  const direct = cut({ "a.py": "INJECTED\nos.system(request.args['c'])\n# MANY_FIRST SLOW_FIRST\n" });
  assert.match(direct.blocks, /a\.py:1/, "what was found is reported all the same");
  assert.equal(direct.lines.length, 1, direct.lines.join("\n"));
  assert.match(direct.lines[0], /^a\.py was not fully checked for injection\. Reason: semgrep stopped reading 1 function\(s\) in it early \(at line 1\), and scanning the file again by itself did not help\./);
  assert.match(direct.lines[0], /May be missed: command injection \([^()]*\) in the call on line 2; and in calls/, "only what the file holds a call for");
  // Never dropped.
  const full = cut({ "a.py": "helper(a)\nhelper(request.args['c'])\n# CALL_HOP SLOW_HOP\n" });
  assert.match(full.blocks, /a\.py:/);
  assert.equal(full.lines.length, 1, full.lines.join("\n"));
  assert.match(full.lines[0], /^calls to project helpers in a\.py were not all checked\. Reason: semgrep stopped reading 1 function\(s\) in it early \(at line 1\), and scanning the file again by itself did not help\. .* through helper \(lib\.py:2\), in the calls? on line [12]/);
  assert.deepEqual(cut({ "a.py": "helper(request.args['c'])\n# CALL_HOP\n" }).lines, [], "one read to its end is not");
  // Dropped again in the helper pass, and stopped early in there: it is asked again once, for what was dropped.
  const both = cut({ "a.py": "helper(a)\n# CALL_HOP MANY_FIRST SLOW_FIRST SLOW_TOO NEVER_HOP\n" }).lines.filter((l) => l.startsWith("calls to"));
  assert.equal(both.length, 1);
  assert.match(both[0], /Reason: semgrep reached its limit on matches in one file and dropped its results for it, and scanning/);
});

/** What a run says of `files`, and the calls it took. */
const stopped = (files, limits) =>
  within(files, (d) =>
    withFakeSemgrep({}, (calls) => {
      const r = sastFailures(d, limits ? { limits: { batch: 400, minBatch: 25, timeoutMs: 300_000, retryBudgetMs: 60_000, againMs: 60_000, ...limits } } : {});
      return { blocks: r.failures.join("\n"), lines: r.couldNotRun || [], unread: r.advisories.filter((a) => a.startsWith("sast: semgrep stopped early")), calls: calls() };
    })
  );
const ASKS = "import os\nos.system(request.args['c'])\n";
const OPEN = "import os\ndef run(c):\n    os.system(c)\n# SLOW_FIRST\n";

test("a file semgrep stopped early in is read again with the others and by itself, and then named for the calls still unread", () => {
  const r = stopped({ "a.py": `${ASKS}# SLOW_FIRST\n`, "b.py": "x = 1\n" });
  assert.deepEqual(r.calls, [2, 1, 1], "both; then a.py, twice");
  assert.equal(r.lines.length, 1, r.lines.join("\n"));
  assert.match(r.lines[0], /^a\.py was not fully checked for injection\. Reason: semgrep stopped reading 1 function\(s\) in it early \(at line 1\), and scanning the file again by itself did not help\. May be missed: command injection \([^()]*\) in the call on line 2; and in calls to its functions, from any file: command injection in the call on line 2\. To fix: /);
  assert.deepEqual(r.unread, []);
});

test("the second look at a file is with the rules that have a dangerous call in it, and with all where that is not told", () => {
  // The stand-in finds a call for a rule of any language.
  const look = (files) => within(files, (d) => withFakeSemgrep({}, (calls, workers, searches, rules) => ({ ...sastFailures(d), rules: rules().map((ids) => ids.filter((id) => id.startsWith("python-"))) })));
  const both = (id) => [id, `${id}--summary`];
  const r = look({ "a.py": `${ASKS}# SLOW_ONCE SECOND_ONLY\n` });
  assert.deepEqual(r.rules, [both("python-command-injection")]);
  assert.match(r.failures.join("\n"), /a\.py:2/, "what only the second look finds is reported");
  // Semgrep is given a copy of this one, over 1 MB, and names that.
  const big = look({ "a.py": `${ASKS}# SLOW_ONCE\nICON = "${"iVBORw0K".repeat(140_000)}"\n` });
  assert.deepEqual(big.rules, [both("python-command-injection")]);
  // Read with another file, it is read with that one's rules as well; and by itself with its own.
  const two = look({ "a.py": `${ASKS}# SLOW_FIRST\n`, "b.py": "eval(request.args['c'])\n# SLOW_ONCE\n" });
  assert.deepEqual(two.rules, [[...both("python-code-injection"), ...both("python-command-injection")], both("python-command-injection")]);
  // The search itself ran out of time in this one, and its text says it could hold a call.
  const late = look({ "a.py": `${ASKS}# SLOW_ONCE SECOND_ONLY SEARCH_LATE\n` });
  const all = loadTaintRules().filter((x) => x.languages.includes("python")).flatMap((x) => both(x.id));
  assert.ok(all.length > 4 && all.every((id) => late.rules[0].includes(id)), late.rules[0].join(" "));
  assert.match(late.failures.join("\n"), /a\.py:2/);
});

test("a file semgrep reads to its end the second time is not named, and what both looks found is said once", () => {
  const r = stopped({ "a.py": `INJECTED\n${ASKS}# SLOW_ONCE\n` });
  assert.deepEqual(r.calls, [1, 1]);
  assert.deepEqual([r.lines, r.unread], [[], []]);
  assert.equal(r.blocks.match(/a\.py:1/g).length, 1);
  within({ "a.py": `INJECTED\n${ASKS}# SLOW_ONCE\n` }, (d) => withFakeSemgrep({}, () => assert.equal(sastScan(d).findings.length, 1)));
});

test("a file semgrep stopped early in that holds no dangerous call is not read again or named", () => {
  const r = stopped({ "a.py": "x = request.args['c']\n# SLOW_FIRST\n" });
  assert.deepEqual([r.calls, r.lines, r.unread], [[1], [], []]);
});

test("a call semgrep did not read to the end is an advisory where the project has no request data, and could-not-run where it could", () => {
  const none = stopped({ "a.py": OPEN });
  assert.deepEqual(none.lines, []);
  assert.equal(none.unread.length, 1);
  assert.match(none.unread[0], /in 1 file\(s\), so .*: a\.py \(command injection at line 3\)\. No request data in a form that rule knows was found in this project's Python\./);
  assert.equal(classifyAdvisory(none.unread[0]).class, "finding", "and factory mode does not block on it");
  const view = "x = request.args['c']\n";
  for (const [name, more] of Object.entries({
    "another file": { "view.py": view },
    "a marked fixture": { "tests/fix/view.py": view, "tests/fix/.tfguard-fixture": "insecure on purpose, for a test\n" },
    "a file over the size limit": { "view.py": `${view}${"# padding, line after line\n".repeat(60_000)}` },
    "a file that rules run out of time on": { "view.py": `${view}# LATE\n` },
    "a file that is not UTF-8": { "view.py": Buffer.from([0x23, 0xe9, 0x0a]) },
    "a file with a NUL": { "view.py": "x = 1\n\0" },
  })) {
    const r = stopped({ "a.py": OPEN, ...more });
    assert.equal(r.lines.filter((l) => l.startsWith("a.py ")).length, 1, `${name}: ${r.lines.join("\n")}`);
    assert.match(r.lines.find((l) => l.startsWith("a.py ")), /May be missed: in calls to its functions, from any file: command injection \([^()]*\) in the call on line 3\. /, name);
    assert.deepEqual(r.unread, [], name);
    // Where semgrep did not find it, the line says by what it is taken to be there.
    const by = { "a file over the size limit": /because view\.py, which semgrep did not read or not all of, holds "request" and "args"\. To fix/, "a file with a NUL": /because view\.py, .*, could hold it: it could not be read as text\. To fix/ }[name];
    if (by) assert.match(r.lines[0], by);
    else if (name === "another file") assert.doesNotMatch(r.lines[0], /taken to be/);
  }
});

test("words of request data count in a file semgrep is not given only where they stand close together, and the call is said either way", () => {
  const view = (n) => `x = request${";x".repeat(n / 2)};args\n${"# padding, line after line\n".repeat(60_000)}`;
  const close = stopped({ "a.py": OPEN, "view.py": view(150) });
  assert.match(close.lines.join("\n"), /^a\.py was not fully checked .*because view\.py, .* holds "request" and "args"/);
  assert.deepEqual(close.unread, []);
  const apart = stopped({ "a.py": OPEN, "view.py": view(250) });
  assert.deepEqual(apart.lines.filter((l) => l.startsWith("a.py ")), []);
  assert.match(apart.unread.join("\n"), /: a\.py \(command injection at line 3\)\. No request data /);
});

// What a helper is given is read, and what the tool in it is made of is not, in a project that has request data.
const IN_PART = "import os\ndef helper(cmd):\n    cmd = tool.trim(cmd)\n    os.system(cmd)\n# SLOW_FIRST AT_ARGUMENT\n";
const VIEW = "x = request.args['q']\n";

test("a call semgrep followed only in part, in a project with request data, is an advisory factory mode blocks on, and says what to do", () => {
  const own = stopped({ "a.py": IN_PART, "view.py": VIEW });
  assert.deepEqual(own.lines, []);
  assert.deepEqual(own.unread, [
    "sast: semgrep stopped early in 1 file(s), so what reaches these calls was followed only in part: a.py (command injection at line 4). The function around each call was read, and what its value is built with was not. Have someone read these calls. " +
      "To fix: split the longest functions, or move them to files of their own, and run again.",
  ]);
  const { id, class: is } = classifyAdvisory(own.unread[0]);
  assert.deepEqual([id, is], ["sast-read-in-part", "not-checked"]);
  const built = stopped({ "js/a.min.py": IN_PART, "view.py": VIEW });
  assert.ok(built.unread[0].endsWith(` To fix: it ${builtSteps(["js/a.min.py"])} ${WARNING}`), built.unread[0]);
  const none = stopped({ "a.py": IN_PART });
  assert.match(none.unread.join("\n"), /was not followed to the end: a\.py .* No request data /);
  assert.equal(classifyAdvisory(none.unread[0]).id, "sast-unread");
});

test("an advisory for calls followed only in part does not stand for a rule that ran out of time, which is named", () => {
  const r = stopped({ "a.py": `${IN_PART.replace("SLOW_FIRST", "LATE_FIRST_ONLY AND_HELPERS SEARCH_SKIPS")}`, "view.py": VIEW });
  assert.equal(r.unread.length, 1);
  assert.match(r.unread[0], /was followed only in part: a\.py \(command injection at line 4\)/);
  assert.equal(r.lines.length, 1, r.lines.join("\n"));
  assert.match(r.lines[0], /^a\.py was not fully checked for injection\. Reason: semgrep ran out of the 30 seconds .*May be missed: code injection /);
});

test("through the gate, factory mode blocks on calls followed only in part and not on those with no request data, and a normal run on neither", () => {
  const cli = fileURLToPath(new URL("../bin/validate.mjs", import.meta.url));
  const gate = (files) =>
    within(files, (d) =>
      withFakeSemgrep({}, () => {
        const git = (...a) => assert.equal(spawnSync("git", ["-C", d, "-c", "user.email=t@example.invalid", "-c", "user.name=t", ...a]).status, 0, a[0]);
        git("init", "-q");
        git("add", "-A");
        git("commit", "-q", "-m", "x");
        return [[], ["--factory", "--base=HEAD"]].map((extra) => {
          const r = spawnSync(process.execPath, [cli, ".", "--json", ...extra], { cwd: d, encoding: "utf8", timeout: 120_000 });
          const doc = JSON.parse(r.stdout);
          const of = (list) => list.map((l) => l.message ?? l).filter((l) => l.includes("semgrep stopped early"));
          return { blocks: of(doc.findings), notes: of(doc.advisories), stops: of(doc.couldNotRun), ids: doc.factory?.advisories.classified.filter((c) => c.id.startsWith("sast-")) };
        });
      })
    );
  const [normal, factory] = gate({ "js/a.min.py": IN_PART, "view.py": VIEW });
  assert.deepEqual([normal.blocks, normal.stops, normal.notes.length], [[], [], 1]);
  assert.doesNotMatch(normal.notes[0], /factory/);
  assert.deepEqual([factory.notes, factory.stops], [[], []]);
  assert.deepEqual(factory.ids, [{ id: "sast-read-in-part", class: "not-checked", action: "block" }]);
  assert.deepEqual(factory.blocks, [`factory: nothing was checked — ${normal.notes[0].replace(` ${WARNING}`, () => ` In factory mode the allowlist must also grant it. ${WARNING}`)}`]);
  const [quiet, still] = gate({ "a.py": IN_PART });
  assert.deepEqual([quiet.blocks, quiet.stops, quiet.notes.length], [[], [], 1]);
  assert.deepEqual([still.blocks, still.stops], [[], []]);
  assert.deepEqual(still.ids, [{ id: "sast-unread", class: "finding", action: "drop" }]);
});

test("a file that rules ran out of time on, and that was searched to its end, is not told by its words", () => {
  const r = stopped({ "a.py": OPEN, "view.py": "# the request, and its args\n# LATE_FIRST_ONLY\n" });
  assert.deepEqual(r.lines, []);
  assert.match(r.unread.join("\n"), /: a\.py \(command injection at line 3\)\. No request data /);
});

test("one of the files whose text may hold request data is named, with the number of the others", () => {
  const nul = "x = 1\n\0";
  const r = stopped({ "a.py": OPEN, "c.py": nul, "b.py": nul, "d.py": nul });
  assert.match(r.lines[0], /because b\.py, .*: it could not be read as text, and because of 2 other file\(s\) like it\. To fix/);
});

test("the advisory names the folders no check reads that hold code the project keeps in git", () => {
  const files = { "a.py": OPEN, "build/gen.py": "x = 1\n", "dist/a.js": "x = 1\n", "venv/lib.py": "x = 1\n" };
  within(files, (d) => {
    const unread = () => withFakeSemgrep({}, () => sastFailures(d).advisories.find((a) => a.startsWith("sast: semgrep stopped early")));
    assert.doesNotMatch(unread(), /not searched/, "no repository");
    const git = (...a) => assert.equal(spawnSync("git", ["-C", d, ...a]).status, 0, a.join(" "));
    git("init", "-q");
    git("add", "a.py", "build", "dist");
    assert.match(unread(), /project's Python; not searched, as no check reads them, but in the project's git: build\. If/, "not dist, which holds no Python, nor venv, which is not in git");
  });
});

test("where git cannot list its files, the advisory names the folders no check reads and says why", () => {
  within({ "a.py": OPEN, "build/gen.py": "x = 1\n", "web/dist/a.js": "x = 1\n" }, (d) => {
    const unread = () => withFakeSemgrep({}, () => sastFailures(d).advisories.find((a) => a.startsWith("sast: semgrep stopped early")));
    assert.equal(spawnSync("git", ["-C", d, "init", "-q"]).status, 0);
    assert.doesNotMatch(unread(), /not searched/, "nothing in git");
    writeFileSync(path.join(d, ".git", "index"), "not an index");
    const said = unread();
    assert.match(said, /project's Python; not searched, as no check reads them: build, web\/dist, and whether the project keeps code there could not be told \(git: .*index.*\)\. If/);
    assert.equal(classifyAdvisory(said).id, "sast-unread");
  });
});

test("more folders no check reads than a command line holds are all asked about", () => {
  const long = `${"d".repeat(240)}/${"e".repeat(240)}`;
  within({ "a.py": OPEN, [`${long}/4999/build/lib/gen.py`]: "x = 1\n" }, (d) => {
    for (let i = 0; i < 4999; i++) mkdirSync(path.join(d, long, String(i), "build"), { recursive: true });
    for (const a of [["init", "-q"], ["add", "."]]) assert.equal(spawnSync("git", ["-C", d, ...a]).status, 0, a[0]);
    const said = withFakeSemgrep({}, () => sastFailures(d).advisories.find((a) => a.startsWith("sast: semgrep stopped early")));
    assert.ok(said.includes(`but in the project's git: ${long}/4999/build. If`), said.slice(-400));
  });
});

test("a rule that ran out of its time is an advisory where there is a call for it and no request data, and nothing only where a search read the whole file", () => {
  const call = stopped({ "a.py": "def run(c):\n    eval(c)\n# LATE_FIRST\n" });
  assert.deepEqual(call.lines, []);
  assert.match(call.unread.join("\n"), /a\.py \(code injection at line 2\)/);
  const other = stopped({ "a.py": "def run(c):\n    eval(c)\n# LATE_FIRST\n", "view.py": "x = request.args['c']\n" });
  // Only the rule for that call ran out of time in this one, and the rule for addresses in the next as well.
  assert.doesNotMatch(call.unread.join("\n"), /not all the calls/);
  const more = stopped({ "a.py": "def run(c):\n    eval(c)\n# LATE_FIRST AND_SSRF\n" });
  assert.deepEqual(more.lines, []);
  // So does the line of a file the run stops for, by name. A search that finished tells that there are none.
  const open = "def run(c):\n    eval(c)\neval(request.args['c'])\n";
  const all = / That may not be all: rules for SSRF ran out of time there as well, so calls of that kind may be unread too\./;
  assert.match(stopped({ "a.py": `${open}# LATE_FIRST AND_SSRF\n` }).lines.join("\n"), all);
  for (const word of ["LATE_FIRST", "LATE_FIRST_ONLY AND_SSRF"]) {
    const [line, ...rest] = stopped({ "a.py": `${open}# ${word}\n` }).lines;
    assert.deepEqual(rest, []);
    assert.match(line, /May be missed: code injection/);
    assert.doesNotMatch(line, /That may not be all/, word);
  }
  assert.match(more.unread.join("\n"), /These are not all the calls there may be: rules for other kinds of calls ran out of time on a\.py, so calls of those kinds in this file may be unread as well\.$/m);
  // Another file holds the words of request data far apart. Only a search that finished there says it holds none.
  const words = `request = 1\n${"x = 1\n".repeat(60)}args = 2\n`;
  const finished = stopped({ "a.py": "def run(c):\n    eval(c)\n# LATE_FIRST\n", "view.py": words });
  assert.deepEqual([finished.lines, finished.unread], [[], call.unread]);
  const unfinished = stopped({ "a.py": "def run(c):\n    eval(c)\n# LATE_FIRST\n", "view.py": `${words}# LATE\n` });
  // Its text shows no call, or none that request data in the file could reach. The file is still named, for the
  // rule that ran out of time.
  const named = /^a\.py was not fully checked for injection\. Reason: semgrep ran out of the 30 seconds .*\. May be missed: code injection \(request data run as code\)\. To fix: /;
  const no = stopped({ "a.py": "x = 1\n# LATE_FIRST\n" });
  for (const r of [other, no, unfinished]) {
    assert.equal(r.lines.length, 1);
    assert.match(r.lines[0], named);
    assert.deepEqual(r.unread, []);
  }
  // The search was not late in these, so what it did not find is not there.
  for (const files of [{ "a.py": "x = 1\n# LATE_FIRST_ONLY\n" }, { "a.py": "def run(c):\n    eval(c)\n# LATE_FIRST_ONLY\n", "view.py": "x = request.args['c']\n" }]) {
    const r = stopped(files);
    assert.deepEqual([r.lines, r.unread], [[], []], files["a.py"]);
  }
});

test("a file whose calls to a helper ran out of time is named, whatever an advisory says of it, unless a search read the whole file", () => {
  const said = (text) => stopped({ "lib.py": DEFINES, "a.py": text });
  const named = /^calls to project helpers in a\.py were not all checked\. Reason: semgrep ran out of the 30 seconds .* through helper \(lib\.py:2\)\. To fix: /;
  for (const text of ["# helper(c)\n# LATE_HOP\n", "helper(c)\n# LATE_HOP\n"]) assert.match(said(text).lines.join("\n"), named, text);
  assert.deepEqual(said("helper(c)\n# LATE_HOP_ONLY\n").lines, [], "no request data in the file, as the search read it");
  // Semgrep read these by themselves, but for a function it stopped early in, and their text shows no such call.
  assert.deepEqual(said("x = 1\n# MANY_FIRST SLOW_FIRST LATE\n").lines, []);
  assert.deepEqual(said("# helper(c)\n# MANY_HOP SLOW_HOP LATE\n").lines, []);
  // The search does not say it read this one, so what it did not find is not known to be absent.
  assert.match(said("# helper (c)\n# LATE_HOP_ONLY SEARCH_SKIPS\n").lines.join("\n"), named);
  assert.deepEqual(said("# helper (c)\n# SLOW_HOP SEARCH_SKIPS\n").lines, [], "semgrep read this one, but for a function");
  // In the last pass too.
  const last = { "lib.py": DEFINES, "wrap.py": "def wrap(c):\n    helper(c)\n# HOP_SUMMARY\n", "wrap2.py": "def wrap2(c):\n    wrap(c)\n# HOP_THEN\n" };
  assert.match(stopped({ ...last, "a.py": "# wrap2(c)\n# LATE_HOP\n" }).lines.join("\n"), /^calls to project helpers in a\.py were not all checked\. .* through wrap2 \(wrap2\.py:1\)/);
  // Every rule for the helper ran out of time, and no request data is in the file: an advisory names it.
  const all = said("def run(c):\n    helper(c)\n# LATE_HOP AND_ALL_HOP\n");
  assert.deepEqual(all.lines, []);
  assert.match(all.unread.join("\n"), /a\.py \(/);
  // The call to one helper is named, and a mention of another, which no search told of, is said to be unread too.
  // A helper whose name is nowhere in the file is not called there.
  const both2 = (text) => stopped({ "lib.py": `${DEFINES}def helper2(url):\n    os.system(url)\n`, "a.py": text }).lines.join("\n");
  const two = both2("helper(request.args['c'])\n# helper2 (c)\n# LATE_HOP_ONLY AND_ALL_HOP SEARCH_SKIPS\n");
  assert.match(two, /May be missed: command injection \([^()]*\) through helper \(lib\.py:2\), in the call on line 1\. That may not be all: rules for SSRF ran out of time there as well, so calls of that kind may be unread too\./);
  const one = both2("helper(request.args['c'])\n# LATE_HOP_ONLY AND_ALL_HOP SEARCH_SKIPS\n");
  assert.match(one, /May be missed: command injection \([^()]*\) through helper \(lib\.py:2\), in the call on line 1\. (?!That may)/);
  // One that rules ran out of time on before is named for that as well.
  const twice = said("# helper(c)\n# LATE_FIRST LATE_HOP\n").lines;
  assert.equal(twice.length, 2, twice.join("\n"));
  assert.match(twice[0], /^a\.py was not fully checked/);
  assert.match(twice[1], named);
  // The advisory is for the function semgrep stopped early in, and not for the call to the helper.
  const both = said("import os\ndef run(c):\n    os.system(c)\nhelper(c)\n# SLOW_FIRST LATE_HOP\n");
  assert.match(both.unread.join("\n"), /a\.py \(command injection at line 3/);
  assert.match(both.lines.join("\n"), named);
});

test("the order semgrep names files, helpers and errors in changes nothing of what is said", () => {
  const files = {
    "lib.py": `${DEFINES}def helper2(url):\n    os.system(url)\ndef helper3(cmd):\n    os.system(cmd)\n`,
    "a.py": "helper(request.args['c'])\nhelper3(c)\nhelper2(request.args['c'])\n# LATE_HOP AND_ALL_HOP\n",
    "b.py": "helper3(c)\nhelper(c)\n# SLOW_HOP\n",
    "c.py": "import os\nos.system(request.args['c'])\neval(request.args['e'])\n# LATE_FIRST AND_SSRF\n",
    "d.py": "def run(c):\n    eval(c)\nos.system(c)\n# SLOW_FIRST\n",
    "e.py": "x = 1\n# NEVER_FIRST\n",
  };
  // The stand-in reports b.py's call under whichever helper it is given first, so the findings are left out.
  const said = (env) => within(files, (d) => withFakeSemgrep(env, () => (({ advisories, couldNotRun }) => ({ advisories, couldNotRun }))(sastFailures(d))));
  const one = said({});
  assert.ok(one.couldNotRun.length > 3, one.couldNotRun.join("\n"));
  assert.deepEqual(said({ FAKE_SEMGREP_TURNED: "1" }), one);
});

test("of two rules with a call in the file, only the one whose call was not reported is named", () => {
  const files = { "a.py": "import os\nos.system(request.args['c'])\neval(request.args['e'])\n# SLOW_FIRST SAYS_SYSTEM\n" };
  const [line, ...rest] = stopped(files).lines;
  assert.deepEqual(rest, []);
  assert.match(line, /May be missed: code injection \([^()]*\) in the call on line 3; and in calls/);
  assert.doesNotMatch(line.split("; and in calls")[0], /command injection/);
});

test("a call that only an advisory names is still named as unread", () => {
  const r = stopped({ "a.py": `${ASKS}# SLOW_FIRST ADVISES\n` });
  assert.equal(r.blocks, "");
  assert.match(r.lines.join("\n"), /^a\.py was not fully checked .* command injection \([^()]*\) in the call on line 2; and/);
});

test("a file whose calls to a helper are unread is told by the request data that could reach them", () => {
  const helper = (text, more = {}) => stopped({ "lib.py": DEFINES, "a.py": `${text}# SLOW_HOP\n`, ...more });
  const own = helper("helper(request.args['c'])\n");
  assert.match(own.lines.join("\n"), /^calls to project helpers in a\.py were not all checked\..* through helper \(lib\.py:2\), in the call on line 1\. /);
  assert.deepEqual(own.calls, [2, "hop 2", "hop 1", "hop 1", "hop 1"], "with shared rules, with one for each helper, and then twice more");
  const passed = "def go(c):\n    helper(c)\n";
  const there = helper(passed, { "view.py": "x = request.args['c']\n" });
  assert.deepEqual(there.unread, [], "said once");
  assert.match(there.lines.join("\n"), /^calls to project helpers in a\.py .*, in the call on line 2\. /);
  const none = helper(passed);
  assert.deepEqual(none.lines, []);
  assert.match(none.unread.join("\n"), /: a\.py \(command injection at line 2\)\. No request data /);
});

test("a second look has a time of its own, and what it had none left for is named", () => {
  const r = stopped({ "a.py": `${ASKS}# SLOW_FIRST\n` }, { earlyMs: 0 });
  assert.deepEqual(r.calls, [1]);
  assert.match(r.lines[0], /^a\.py was not fully checked .*, and the 0 minutes for scanning such files again, all of them together, ran out before this was done\. May be missed: command injection /);
});

test("a second look whose time runs out part of the way says so of each file it had not finished, and not of those it had", () => {
  const r = stopped({ "a.py": `${ASKS}# SLOW_FIRST\n`, "b.py": `${ASKS}# SLOW_FIRST WAITS_ALONE\n`, "c.py": `${ASKS}# SLOW_FIRST\n`, "d.py": "x = 1\n# SLOW_FIRST\n" }, { earlyMs: 5000 });
  assert.deepEqual(r.calls, [4, 3, 1, 1], "all; the three with a call; a.py; b.py, which is stopped; and c.py not at all");
  assert.equal(r.lines.length, 3, r.lines.join("\n"));
  assert.match(r.lines[0], /^a\.py was not fully checked .*, and scanning the file again by itself did not help\. May be missed: command injection /);
  for (const [i, f] of [[1, "b"], [2, "c"]]) assert.match(r.lines[i], new RegExp(`^${f}\\.py was not fully checked for injection\\. Reason: semgrep stopped reading 1 function\\(s\\) in it early \\(at line 1\\), and the 5s for scanning such files again, all of them together, ran out before this was done\\. May be missed: command injection .* in the call on line 2`));
  // The same of a pass for helpers.
  const hop = stopped({ "lib.py": DEFINES, "a.py": "helper(request.args['c'])\n# CALL_HOP SLOW_HOP WAITS_ALONE\n", "b.py": "helper(b)\n" }, { earlyMs: 5000 });
  assert.equal(hop.lines.length, 1, hop.lines.join("\n"));
  assert.match(hop.lines[0], /^calls to project helpers in a\.py were not all checked\. Reason: semgrep stopped reading 1 function\(s\) in it early \(at line 1\), and the 5s for scanning such files again, all of them together, ran out before this was done\. May be missed: /);
});

test("a search for request data that is stopped by the time finds none only where no file holds the words for it", () => {
  // The stand-in finds no request data in a string, as semgrep finds none.
  const view = "x = 1\ns = 'request.form'\n";
  const done = stopped({ "a.py": OPEN, "view.py": view }, { earlyMs: 5000 });
  assert.deepEqual([done.lines, done.unread.length], [[], 1]);
  const cut = stopped({ "a.py": OPEN, "view.py": `${view}# SEARCH_WAITS\n` }, { earlyMs: 5000 });
  assert.deepEqual([cut.lines.length, cut.unread], [1, []]);
  assert.match(cut.lines[0], /^a\.py was not fully checked .*, and the 5s for scanning such files again, all of them together, ran out before this was done\. .*command injection \([^()]*\) in the call on line 3\. Request data is taken to be in the project because view\.py, which semgrep did not read or not all of, holds /);
  const comment = stopped({ "a.py": OPEN, "view.py": "x = 1\n# request.form['c'] SEARCH_WAITS\n" }, { earlyMs: 5000 });
  assert.match(comment.lines[0], /because view\.py, which semgrep did not read or not all of, could hold it: the search for it did not finish there\./);
  // No search is needed to know that there is none, so the time does not matter.
  const none = stopped({ "a.py": OPEN, "view.py": "x = 1\n" }, { earlyMs: 0 });
  assert.deepEqual([none.lines, none.unread.length], [[], 1]);
});

// Every way the stand-in gives up on a file, in the first pass and in a helper pass, on files that differ in
// what they hold. `given` says of a.py in each whether the run stops for it, an advisory names it, or neither.
const FIRST_PASS = ["LATE_FIRST", "NEVER_FIRST", "ODD_FIRST", "KILLED_FIRST", "STALL_FIRST", "REFUSED_ROOT", "FULL_FIRST", "TEMP_FAIL", "ALSO_SYNTAX", "SLOW_FIRST", "TOO_LARGE"];
const HELPER_PASS = ["LATE_HOP", "NEVER_HOP", "ODD_HOP", "STALL_HOP", "REFUSED_HOP", "FULL_HOP", "FAIL_HOP", "SYNTAX_HOP", "SLOW_HOP"];
const HOLDS = {
  FIRST: { nothing: "x = 1\n", call: "eval(c)\n", both: "eval(request.args['c'])\n" },
  HOP: { nothing: "# helper(c)\n", call: "helper(c)\n", both: "helper(request.args['c'])\n" },
};
function given() {
  const out = {};
  for (const [pass, words] of [["FIRST", FIRST_PASS], ["HOP", HELPER_PASS]])
    for (const word of words)
      out[word] = Object.entries(HOLDS[pass]).map(([, text]) => {
        const large = word === "TOO_LARGE" ? "y = 1\n".repeat(200_000) : "";
        return within({ ...(pass === "HOP" ? { "lib.py": DEFINES } : {}), "a.py": `${text}# ${word}\n${large}` }, (d) =>
          withFakeSemgrep({}, () => {
            const r = sastFailures(d, { limits: { batch: 400, minBatch: 25, timeoutMs: 1500, retryBudgetMs: 3000, againMs: 60_000, earlyMs: 60_000 } });
            const named = (lines) => (lines || []).some((l) => /(?<![\w/])a\.py/.test(l));
            return named(r.couldNotRun) ? "stops" : named(r.advisories) ? "advises" : "neither";
          })
        );
      }).join(" ");
  return out;
}

// A helper semgrep reports with the parameter its call is given, and that gives it something else as well: in the
// first pass, and one that passes its own on to it, in a helper pass. `request.args` is in another file.
const GIVEN_MORE = {
  FIRST: (more) => `import os\ndef helper(cmd):\n    ${more}\n    os.system(cmd)\n`,
  HOP: (more) => `def wrap(c):\n    ${more}\n    helper(c)\n# HOP_SUMMARY\n`,
};
const WAYS_IN = ["NAME = last", "NAME.x = last", "NAME['x'] = last", "x, NAME = last", "(x, (y, NAME)) = last", "NAME: str = last", "NAME = 'a' \\\n      + last", "for x, NAME in last: pass", "with last as NAME: pass"];

// What v1.26.2 (commit 578477f) says in each: its own output, made by running `given` with its code.
const IN_1_26_2 = {
  LATE_FIRST: "stops stops stops",
  NEVER_FIRST: "stops stops stops",
  ODD_FIRST: "stops stops stops",
  KILLED_FIRST: "stops stops stops",
  STALL_FIRST: "stops stops stops",
  REFUSED_ROOT: "stops stops stops",
  FULL_FIRST: "stops stops stops",
  TEMP_FAIL: "stops stops stops",
  ALSO_SYNTAX: "advises advises advises",
  SLOW_FIRST: "neither neither neither",
  TOO_LARGE: "neither neither neither",
  LATE_HOP: "stops stops stops",
  NEVER_HOP: "stops stops stops",
  ODD_HOP: "stops stops stops",
  STALL_HOP: "stops stops stops",
  REFUSED_HOP: "stops stops stops",
  FULL_HOP: "stops stops stops",
  FAIL_HOP: "stops stops stops",
  SYNTAX_HOP: "neither neither neither",
  SLOW_HOP: "neither neither neither",
};

test("whatever way semgrep gives up on a file, no less is said of it than v1.26.2 said", () => {
  const now = given();
  const rank = ["neither", "advises", "stops"];
  // Where no file of the project holds request data, a call in a file that rules ran out of time on is for a
  // person to read, and does not stop the run.
  const byChoice = { LATE_FIRST: "stops advises stops" };
  assert.deepEqual(Object.keys(now), Object.keys(IN_1_26_2));
  for (const [word, was] of Object.entries(IN_1_26_2)) {
    if (byChoice[word]) assert.equal(now[word], byChoice[word], word);
    else now[word].split(" ").forEach((is, i) => assert.ok(rank.indexOf(is) >= rank.indexOf(was.split(" ")[i]), `${word}: ${now[word]}, and was ${was}`));
  }
});

test("a file whose results semgrep dropped, and that it stops early in when it reads it again, is named as v1.26.2 named it", () => {
  // Which of the files, one for each of `ways`, are not named in a line the run stops for.
  const unnamed = (pass, ways, word) => {
    const name = pass === "HOP" ? "c" : "cmd";
    const files = Object.fromEntries(ways.map((more, i) => [`a${i}.py`, `${GIVEN_MORE[pass](more.replaceAll("NAME", name))}# ${word} AT_ARGUMENT\n`]));
    const r = stopped({ "view.py": VIEW, ...(pass === "HOP" ? { "lib.py": DEFINES } : {}), ...files });
    return ways.filter((_, i) => !r.lines.some((l) => new RegExp(`(?<![\\w/])a${i}\\.py`).test(l)));
  };
  // v1.26.2 named every such file, whatever is in it.
  assert.deepEqual(unnamed("FIRST", WAYS_IN.slice(1, 3), "MANY_FIRST SLOW_FIRST"), []);
  assert.deepEqual(unnamed("HOP", WAYS_IN.slice(1, 3), "MANY_HOP SLOW_TOO"), []);
  // It said nothing of one semgrep did not drop.
  assert.deepEqual(unnamed("FIRST", WAYS_IN, "SLOW_FIRST"), []);
  // Where nothing else is given to it, what was read is all there is.
  assert.deepEqual(unnamed("FIRST", ["NAME = NAME.strip()"], "SLOW_FIRST"), ["NAME = NAME.strip()"]);
});

test("the search for request data does not use up the time for scanning files again", () => {
  within({ "a.py": "def run(c):\n    eval(c)\n# LATE_FIRST\n", "view.py": "x = request.args['c']\n", "b.py": "INJECTED\n# MANY_FIRST\n" }, (d) =>
    withFakeSemgrep({ FAKE_SEMGREP_SEARCH_MS: "8000" }, (calls, workers, searches) => {
      const r = sastFailures(d, { limits: { batch: 400, minBatch: 25, timeoutMs: 300_000, retryBudgetMs: 60_000, againMs: 8_000 } });
      assert.ok(searches() > 0, "request data was searched for");
      assert.ok(!(r.couldNotRun || []).some((l) => l.startsWith("b.py")), JSON.stringify(r.couldNotRun));
      assert.ok(r.failures.join("\n").includes("b.py:1"));
    })
  );
});

test("several files that semgrep dropped are each scanned again", () => {
  const files = Object.fromEntries(["a.py", "b.py", "c.py", "d.py"].map((n) => [n, "INJECTED\n# MANY_FIRST\n"]));
  within(files, (d) =>
    withFakeSemgrep({}, () => {
      const r = sastFailures(d);
      assert.equal(r.couldNotRun, undefined);
      for (const n of Object.keys(files)) assert.ok(r.failures.join("\n").includes(`${n}:1`), n);
    })
  );
});

test("without time to scan a file again what semgrep dropped is could-not-run", () => {
  within({ "a.py": "INJECTED\n# MANY_FIRST\n" }, (d) =>
    withFakeSemgrep({}, (calls) => {
      const r = sastFailures(d, { limits: { batch: 400, minBatch: 25, timeoutMs: 300_000, retryBudgetMs: 60_000, againMs: 0 } });
      assert.deepEqual(calls(), [1]);
      assert.match(r.couldNotRun[0], /^a\.py was not fully checked .*, and the 0 minutes for scanning such files again, all of them together, ran out before this was done\. /);
    })
  );
  // Nor for a second look at a function it stopped early in.
  within({ "lib.py": DEFINES, "a.py": "helper(request.args['c'])\n# CALL_HOP SLOW_HOP\n" }, (d) =>
    withFakeSemgrep({}, () => {
      const r = sastFailures(d, { limits: { batch: 400, minBatch: 25, timeoutMs: 300_000, retryBudgetMs: 60_000, againMs: 60_000, earlyMs: 0 } });
      assert.equal(r.couldNotRun.length, 1);
      assert.match(r.couldNotRun[0], /^calls to project helpers in a\.py were not all checked\. Reason: semgrep stopped reading 1 function\(s\) in it early \(at line 1\), and the 0 minutes for scanning such files again, all of them together, ran out before this was done\. /);
    })
  );
});

// 104 calls of 110 sources each are over the 10,000 matches semgrep keeps for one file.
test("real semgrep: a long handler does not hide the injections through helpers in its file", () => {
  const sources = Array.from({ length: 110 }, (_, i) => `req.query.a${i}`).join(" + ");
  const calls = Array.from({ length: 104 }, (_, i) => `  run${i % 8}(v);\n`).join("");
  const helpers = Array.from({ length: 8 }, (_, i) => `function run${i}(x) { exec("ls " + x); }\n`).join("");
  const app = `const { exec } = require("child_process");\n${helpers}app.get("/a", (req, res) => {\n  const v = ${sources};\n${calls}});\napp.get("/b", (req, res) => { run0(req.query.dir); });\n`;
  within({ "app.js": app }, (d) => {
    const r = sastScan(d);
    assert.equal(r.couldNotRun, undefined);
    assert.equal(r.findings.filter((f) => f.blocking && f.via).length, 105);
    const lines = r.findings.filter((f) => f.via).map((f) => Number(f.at.split(":")[1]));
    assert.deepEqual(lines, [...lines].sort((a, b) => a - b), "in the order one scan gives them");
  });
});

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
          `nor injection through the helpers they define: stalled.py. ${WARNING}`,
        `semgrep did not finish within 1.5s on 1 file(s), even in a batch of 1 or fewer, so request data they pass to a project helper was not checked: calls.py. ${WARNING}`,
      ]);
    })
  );
});

test("a helper pass scans only files in a language the helper can be called from", () => {
  const files = {
    "lib.py": "import os\ndef helper(cmd):\n    os.system(cmd)\n",
    "calls.py": "from lib import helper\nhelper(x)\n",
    "page.js": "helper(x);\n",
    "page.rb": "helper(x)\n",
  };
  within(files, (dir) =>
    withFakeSemgrep({}, (calls) => {
      assert.equal(sastFailures(dir).couldNotRun, undefined);
      assert.deepEqual(calls(), [4, "hop 2"]);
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

test("a rule semgrep refused is could-not-run, whatever its exit status, and not a rule that found nothing", () => {
  const refusals = [
    { level: "error", type: "Rule parse error", message: "Rule parse error in rule x" },
    { level: "error", type: ["PatternParseError", ["x"]], message: "Pattern parse error in rule x" },
    { level: "info", type: ["IncompatibleRule", {}], message: "Incompatible rule x" },
    { level: "error", type: "Some error of no file", message: "Not known here" },
  ];
  const helper = "import os\ndef helper(cmd):\n    os.system(cmd)\n";
  for (const refused of refusals) {
    withFakeSemgrep({ FAKE_SEMGREP_REFUSED: JSON.stringify(refused) }, () => {
      within({ "a.py": "x = 1\n# REFUSE_FIRST\n" }, (dir) =>
        assert.deepEqual(sastFailures(dir).couldNotRun, [`semgrep failed: ${refused.message}; nothing was checked for injection.`])
      );
      within({ "lib.py": helper, "b.py": "INJECTED\nhelper(x)\n# REFUSE_HOP\n" }, (dir) => {
        const r = sastFailures(dir);
        assert.deepEqual(r.couldNotRun, [`semgrep failed: ${refused.message}; injection through project helpers was not checked.`]);
        assert.match(r.failures.join("\n"), /b\.py:1/, "what the first pass found");
      });
    });
  }
  // An error about a file is that file's, and says that its results were lost.
  within({ "a.py": "x = 1\n# REFUSE_FIRST\n", "b.py": "x = 1\n" }, (dir) => {
    const own = { level: "error", type: "Fatal error", path: path.join(dir, "a.py"), message: "one file" };
    withFakeSemgrep({ FAKE_SEMGREP_REFUSED: JSON.stringify(own) }, () => {
      const { couldNotRun } = sastFailures(dir);
      assert.equal(couldNotRun.length, 1);
      assert.match(couldNotRun[0], /^a\.py was not fully checked for injection\. Reason: semgrep failed with "Fatal error", /);
      writeFileSync(path.join(dir, "a.py"), "x = 1\n# REFUSE_FIRST EXIT_2\n");
      assert.deepEqual(sastFailures(dir).couldNotRun, ["semgrep failed: one file; nothing was checked for injection."]);
    });
  });
});

test("no scan is left running by a call that was stopped, in the first pass, a helper pass or a retry", () => {
  const files = {
    "lib.py": "import os\ndef helper(cmd):\n    os.system(cmd)\n",
    "a.py": "helper(a)\n",
    "slow.py": "STALL_FIRST\n",
    "slow_hop.py": "helper(b)\n# STALL_HOP\n",
    "crash.py": "KILLED_FIRST\n",
  };
  within(files, (dir) =>
    withFakeSemgrep({}, (calls, workers) => {
      const r = sastFailures(dir, { limits: { batch: 8, minBatch: 1, timeoutMs: 1500, retryBudgetMs: 60_000 } });
      const lines = r.couldNotRun.join("\n");
      assert.match(lines, /did not finish within 1\.5s on 1 file\(s\).*: slow\.py\./);
      assert.match(lines, /was stopped by SIGKILL on 1 file\(s\).*: crash\.py\./);
      assert.match(lines, /did not finish within 1\.5s on 1 file\(s\).*: slow_hop\.py\./);
      assert.ok(calls().filter((c) => /^hop/.test(c)).length > 1, "the helper pass was not retried");
      // A killed process is there until it is next run, and in a container may stay as a zombie.
      const running = (pid) => {
        try {
          process.kill(pid, 0);
          return !/^State:\s+Z/m.test(existsSync(`/proc/${pid}/status`) ? readFileSync(`/proc/${pid}/status`, "utf8") : "");
        } catch {
          return false;
        }
      };
      for (let i = 0; i < 50 && workers().some(running); i++) Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 100);
      const left = workers().filter(running);
      assert.deepEqual(left, [], `of ${workers().length} started`);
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
          `nor injection through the helpers they define: stalled.py. ${WARNING}`,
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
