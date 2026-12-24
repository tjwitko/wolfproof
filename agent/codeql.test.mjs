import test from "node:test";
import assert from "node:assert/strict";
import fsModule, { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync, readdirSync } from "fs";
import { syncBuiltinESMExports } from "module";
import { tmpdir } from "os";
import path from "path";

import { codeqlEnv, copyProject, createFailure, judgeCodeqlRuns, scanSource } from "./codeql.mjs";
import { classifyAdvisory, COULD_NOT_RUN, FINDING, INFO, NOT_CHECKED } from "../lib/advisory-classes.mjs";
import { machineClassOf } from "../lib/could-not-run-classes.mjs";

// Real SARIF from CodeQL 2.27.3's code-scanning suites, trimmed to the fields the check reads
// (agent/fixtures/codeql/). The project: an Express app running request data through exec and into
// a response, one with `// codeql[js/command-line-injection]` above it, a Flask query built with %,
// a workflow echoing an issue comment, one unparseable .js and .py file, and a Go module that does
// not compile.
const sarif = (name) => JSON.parse(readFileSync(new URL(`./fixtures/codeql/${name}.sarif.json`, import.meta.url), "utf8"));
const runs = (...names) => names.map((n) => ({ language: n.startsWith("go") ? "go" : n, sarif: sarif(n) }));

test("error-level results block, one line per rule; the rest are advisories", () => {
  const r = judgeCodeqlRuns({ runs: runs("javascript", "python", "actions") });
  assert.deepEqual(r.couldNotRun, []);
  assert.deepEqual(r.failures, [
    "codeql (javascript): js/command-line-injection — Uncontrolled command line: src/app.js:5, src/app.js:9. See CodeQL's help for js/command-line-injection.",
    "codeql (javascript): js/reflected-xss — Reflected cross-site scripting: src/app.js:11. See CodeQL's help for js/reflected-xss.",
    "codeql (javascript): js/unnecessary-use-of-cat — Unnecessary use of `cat` process: src/app.js:9. See CodeQL's help for js/unnecessary-use-of-cat.",
    "codeql (python): py/sql-injection — SQL query built from user-controlled sources: src/a.py:7. See CodeQL's help for py/sql-injection.",
    "codeql (actions): actions/code-injection/critical — Code injection: .github/workflows/ci.yml:6. See CodeQL's help for actions/code-injection/critical.",
  ]);
  assert.ok(r.advisories.includes("codeql (javascript): Missing rate limiting (js/missing-rate-limiting, warning, not blocking): src/app.js:4, src/app.js:7."));
  assert.equal(r.blockingIds.length, 6);
  assert.equal(r.ids.length, 9);
  // Nothing says "nothing at error level" beside six blocking results.
  assert.ok(!r.advisories.some((a) => /nothing at error level/.test(a)));
});

// The comment sits above line 9 and line 9 still blocks: the CLI does not apply it, and if a result
// ever carries a suppression it is counted anyway.
test("a suppression comment in the code does not clear a result", () => {
  const r = judgeCodeqlRuns({ runs: runs("javascript") });
  assert.ok(r.failures[0].includes("src/app.js:9"));
  const s = sarif("javascript");
  s.runs[0].results.find((x) => x.ruleId === "js/reflected-xss").suppressions = [{ kind: "inSource" }];
  const r2 = judgeCodeqlRuns({ runs: [{ language: "javascript", sarif: s }] });
  assert.ok(r2.failures.some((f) => /js\/reflected-xss/.test(f)), "still blocks");
  assert.ok(r2.advisories.includes("codeql: 1 result(s) carry a suppression from the code itself and were counted anyway; a review (wolfproof review) is how a finding is accepted."));
});

test("files CodeQL could not extract are named, by location or, for Go, from the message", () => {
  const r = judgeCodeqlRuns({ runs: runs("javascript", "python", "go-unbuildable") });
  assert.ok(r.advisories.includes("codeql (javascript): 1 file(s) could not be fully extracted, so parts of them were not analysed — src/broken.js."));
  assert.ok(r.advisories.includes("codeql (python): 1 file(s) could not be fully extracted, so parts of them were not analysed — src/broken.py."));
  assert.ok(r.advisories.includes("codeql (go): 1 file(s) could not be fully extracted, so parts of them were not analysed — main.go."));
  // Each language's file count is its own, though every SARIF repeats the others' baselines.
  assert.deepEqual(r.files, { javascript: 3, python: 3, go: 2 });
});

test("with nothing at error level, the run says what was analysed", () => {
  const r = judgeCodeqlRuns({ runs: runs("go-unbuildable") });
  assert.deepEqual(r.failures, []);
  assert.ok(r.advisories.includes("codeql: CodeQL 2.27.3 analysed Go (2 files) with the code-scanning suite; nothing at error level."));
});

test("a review takes one result out of the verdict and lists it; IDs follow the line, not its number", () => {
  const lines = { "src/app.js": ["", "", "", "", '  exec("ls " + req.query.dir, (e, out) => res.send(out));'] };
  const lineOf = (f, n) => lines[f]?.[n - 1] ?? "";
  const first = judgeCodeqlRuns({ runs: runs("javascript"), lineOf });
  const id = first.blockingIds.find((i) => i.startsWith("codeql:js/command-line-injection:src/app.js:"));
  assert.match(id, /^codeql:js\/command-line-injection:src\/app\.js:[0-9a-f]{8}$/);
  const r = judgeCodeqlRuns({ runs: runs("javascript"), lineOf, reviews: [{ id, reason: "dir is an enum", source: "test" }] });
  assert.equal(r.reviewed.length, 1);
  assert.equal(r.reviewed[0].where, "src/app.js:5");
  assert.ok(r.failures[0].endsWith("src/app.js:9. See CodeQL's help for js/command-line-injection."), r.failures[0]);
  assert.ok(!r.blockingIds.includes(id));
});

test("SARIF without a results list is could-not-run for that language only", () => {
  const r = judgeCodeqlRuns({ runs: [{ language: "ruby", sarif: { runs: [{}] } }, ...runs("python")] });
  assert.deepEqual(r.couldNotRun, ["codeql (ruby): the SARIF has no results list, so Ruby was not checked."]);
  assert.equal(r.failures.length, 1);
});

test("CODEQL_, LGTM_ and SEMMLE_ variables are not passed on", () => {
  const { env, dropped } = codeqlEnv({ PATH: "/bin", CODEQL_EXTRACTOR_PYTHON_EXTRACT_STDLIB: "1", LGTM_INDEX_FILTERS: "exclude:**", SEMMLE_X: "1", GOFLAGS: "-mod=mod" });
  assert.deepEqual(env, { PATH: "/bin", GOFLAGS: "-mod=mod" });
  assert.deepEqual(dropped, ["CODEQL_EXTRACTOR_PYTHON_EXTRACT_STDLIB", "LGTM_INDEX_FILTERS", "SEMMLE_X"]);
});

test("the copy is the gate's walk: no skipped directories, no declared fixtures, no symbolic links", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "wolfproof-codeql-copy-"));
  const dest = path.join(dir, "out");
  try {
    const p = path.join(dir, "p");
    for (const d of ["src", "node_modules/x", "fix", ".github/workflows", "app"]) mkdirSync(path.join(p, d), { recursive: true });
    writeFileSync(path.join(p, "src/a.ts"), "export {}\n");
    writeFileSync(path.join(p, "node_modules/x/i.js"), "x\n");
    writeFileSync(path.join(p, "fix/.tfguard-fixture"), "deliberately vulnerable\n");
    writeFileSync(path.join(p, "fix/bad.py"), "x\n");
    writeFileSync(path.join(p, ".github/workflows/ci.yml"), "on: push\n");
    writeFileSync(path.join(p, "app/Main.kt"), "fun main() {}\n");
    writeFileSync(path.join(p, "app/Lib.java"), "class Lib {}\n");
    writeFileSync(path.join(p, "index.php"), "<?php\n");
    symlinkSync("/etc", path.join(p, "src/etc"));
    const r = copyProject(p, dest);
    assert.deepEqual(r.languages, { javascript: "none", java: "autobuild", actions: "none" });
    assert.deepEqual(r.unsupported, ["PHP"]);
    assert.ok(existsSync(path.join(dest, "src/a.ts")));
    assert.ok(existsSync(path.join(dest, "index.php")), "every file is copied, for a build");
    assert.ok(!existsSync(path.join(dest, "node_modules")));
    assert.ok(!existsSync(path.join(dest, "fix/bad.py")));
    assert.ok(!existsSync(path.join(dest, "src/etc")));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("Java alone is extracted without a build", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "wolfproof-codeql-copy-"));
  try {
    mkdirSync(path.join(dir, "p"));
    writeFileSync(path.join(dir, "p/A.java"), "class A {}\n");
    writeFileSync(path.join(dir, "p/m.go"), "package m\n");
    assert.deepEqual(copyProject(path.join(dir, "p"), path.join(dir, "out")).languages, { java: "none", go: "autobuild" });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// The runner, against stand-ins for codeql: what reaches the verdict when CodeQL cannot run.
function fakeCodeql(dir, body) {
  const bin = path.join(dir, "codeql");
  writeFileSync(bin, `#!/bin/sh\n${body}\n`);
  chmodSync(bin, 0o755);
  return bin;
}

function project(dir) {
  const p = path.join(dir, "p");
  mkdirSync(p);
  writeFileSync(path.join(p, "a.py"), "print(1)\n");
  return p;
}

test("codeql that is not there makes the run incomplete", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "wolfproof-codeql-"));
  try {
    const r = scanSource(project(dir), { env: { PATH: process.env.PATH, WOLFPROOF_CODEQL: path.join(dir, "nope") } });
    assert.deepEqual(r.couldNotRun, [`codeql: ${path.join(dir, "nope")} does not exist, so the source was not analysed.`]);
    assert.deepEqual(r.ran, []);
    assert.equal(r.ids, null);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a CLI without the bundle's query suites is could-not-run, not clean", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "wolfproof-codeql-"));
  try {
    // A directory with spaces and parentheses in its name, as an install's can have.
    const dist = path.join(dir, "code ql (2.27)");
    mkdirSync(dist);
    const bin = fakeCodeql(dir, `echo '{"version":"2.27.3","unpackedLocation":"${dist}"}'`);
    const r = scanSource(project(dir), { env: { PATH: process.env.PATH, WOLFPROOF_CODEQL: bin } });
    assert.equal(r.couldNotRun.length, 1);
    assert.equal(r.couldNotRun[0], `codeql (python): the code-scanning suite for python is not in ${dist}, so Python was not analysed. Install the CodeQL bundle, not the CLI alone.`);
    assert.equal(machineClassOf(r.couldNotRun[0]), "codeql-suite-absent");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("an extraction that fails is could-not-run for that language, with CodeQL's reason", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "wolfproof-codeql-"));
  try {
    const dist = path.join(dir, "dist");
    mkdirSync(path.join(dist, "qlpacks/codeql/python-queries/1.0.0/codeql-suites"), { recursive: true });
    writeFileSync(path.join(dist, "qlpacks/codeql/python-queries/1.0.0/codeql-suites/python-code-scanning.qls"), "");
    const bin = fakeCodeql(
      dir,
      `case "$1" in version) echo '{"version":"2.27.3","unpackedLocation":"${dist}"}' ;; database) echo "A fatal error occurred: no python" >&2; exit 32 ;; esac`
    );
    const r = scanSource(project(dir), { env: { PATH: process.env.PATH, WOLFPROOF_CODEQL: bin, CODEQL_RAM: "1" } });
    assert.deepEqual(r.couldNotRun, ["codeql (python): CodeQL could not extract the Python source, so it was not analysed — A fatal error occurred: no python"]);
    assert.ok(r.advisories.includes("codeql: CODEQL_RAM is set and not passed to CodeQL, because it can change what is extracted."));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// What CodeQL 2.27.3 printed for a Kotlin file with no build around it.
test("a failed build is reported by the build's own error, not by the exit status", () => {
  const text = [
    "[2026-11-03 10:00:35] [build-stderr] ERROR: Could not detect a suitable build command for the source checkout.",
    "[2026-11-03 10:00:35] [ERROR] Spawned process exited abnormally (code 1; tried to run: [/c/tools/osx64/preload_tracer, /c/java/tools/autobuild.sh])",
    "A fatal error occurred: Exit status 1 from command: [/c/java/tools/autobuild.sh]",
  ].join("\n");
  assert.equal(createFailure(text), "ERROR: Could not detect a suitable build command for the source checkout.");
  assert.equal(createFailure("A fatal error occurred: no python"), "A fatal error occurred: no python");
});

// What CodeQL 2.27.3 printed for three builds that failed in the calibration run, trimmed. In each,
// the last line with an error word is a heading or CodeQL's own exit line, not the cause.
test("a failed build is reported by the line that names the cause, not a heading or CodeQL's exit line", () => {
  const swift = [
    "[2026-11-03 17:04:51] [build-stderr] xcode-select: error: tool 'xcodebuild' requires Xcode, but active developer directory '/Library/Developer/CommandLineTools' is a command line tools instance",
    "[2026-11-03 17:04:51] [build-stderr] 2026-11-04 00:04:51.290562000 ERRO [autobuilder/build] [build-command-failed] `autobuild` failed to run the build command:",
    "[2026-11-03 17:04:51] [build-stderr] ```",
    "[2026-11-03 17:04:51] [build-stderr] /usr/bin/xcodebuild build -project /tmp/w/src/iosApp.xcodeproj -target iosApp CODE_SIGNING_REQUIRED=NO",
    "[2026-11-03 17:04:51] [build-stderr] ``` (BuildRunner.cpp:61)",
    "[2026-11-03 17:04:51] [ERROR] Spawned process exited abnormally (code 1; tried to run: [/c/tools/osx64/preload_tracer, /c/swift/tools/autobuild.sh])",
    "A fatal error occurred: Exit status 1 from command: [/c/swift/tools/autobuild.sh]",
  ].join("\n");
  assert.equal(createFailure(swift, "/tmp/w/src"), "xcode-select: error: tool 'xcodebuild' requires Xcode, but active developer directory '/Library/Developer/CommandLineTools' is a command line tools instance");

  const gradle = [
    "[2026-11-03 17:05:20] [build-stdout] [2026-11-03 17:05:20] [autobuild] Downloading https://services.gradle.org/distributions/gradle-4.10-all.zip",
    '[2026-11-03 17:05:20] [build-stdout] [2026-11-03 17:05:20] [autobuild] Exception in thread "main" java.net.SocketException: Operation not permitted (connect failed)',
    "[2026-11-03 17:05:20] [build-stdout] [2026-11-03 17:05:20] [autobuild] \tat org.gradle.wrapper.Download.downloadInternal(Download.java:66)",
    "[2026-11-03 17:05:20] [build-stdout] [2026-11-03 17:05:20] [ERROR] Spawned process exited abnormally (code 1; tried to run: [./gradlew, --no-daemon, clean])",
    "[2026-11-03 17:05:20] [ERROR] Spawned process exited abnormally (code 1; tried to run: [/c/tools/osx64/preload_tracer, /c/java/tools/autobuild.sh])",
  ].join("\n");
  assert.equal(createFailure(gradle), 'Exception in thread "main" java.net.SocketException: Operation not permitted (connect failed)');

  // The scratch copy's path is the project's root, so a file in it is named as the project names it.
  const maven = [
    "[2026-11-03 17:05:28] [build-stdout] [2026-11-03 17:05:28] [autobuild] [ERROR]   The project io.realworld:api:0.0.1-SNAPSHOT (/tmp/w/src/pom.xml) has 1 error",
    "[2026-11-03 17:05:28] [build-stdout] [2026-11-03 17:05:28] [autobuild] [ERROR]     Non-resolvable parent POM for io.realworld:api:0.0.1-SNAPSHOT: The following artifacts could not be resolved: org.springframework.boot:spring-boot-starter-parent:pom:3.0.6 (absent): Operation not permitted -> [Help 2]",
    "[2026-11-03 17:05:28] [build-stdout] [2026-11-03 17:05:28] [autobuild] [ERROR] ",
    "[2026-11-03 17:05:28] [build-stdout] [2026-11-03 17:05:28] [autobuild] [ERROR] To see the full stack trace of the errors, re-run Maven with the -e switch.",
    "[2026-11-03 17:05:28] [build-stdout] [2026-11-03 17:05:28] [autobuild] [ERROR] Re-run Maven using the -X switch to enable full debug logging.",
    "[2026-11-03 17:05:28] [build-stdout] [2026-11-03 17:05:28] [autobuild] [ERROR] For more information about the errors and possible solutions, please read the following articles:",
    "[2026-11-03 17:05:28] [build-stdout] [2026-11-03 17:05:28] [autobuild] [ERROR] [Help 2] http://cwiki.apache.org/confluence/display/MAVEN/UnresolvableModelException",
    "[2026-11-03 17:05:28] [build-stdout] [2026-11-03 17:05:28] [ERROR] Spawned process exited abnormally (code 1; tried to run: [mvn, -N, org.apache.maven.plugins:maven-wrapper-plugin:3.3.0:wrapper, -Dtype=bin])",
  ].join("\n");
  assert.equal(
    createFailure(maven, "/tmp/w/src"),
    "Non-resolvable parent POM for io.realworld:api:0.0.1-SNAPSHOT: The following artifacts could not be resolved: org.springframework.boot:spring-boot-starter-parent:pom:3.0.6 (absent): Operation not permitted"
  );
  assert.match(createFailure(maven.split("\n")[0], "/tmp/w/src"), /\(pom\.xml\) has 1 error$/);
});

test("Swift off macOS is could-not-run", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "wolfproof-codeql-"));
  try {
    const p = path.join(dir, "p");
    mkdirSync(p);
    writeFileSync(path.join(p, "App.swift"), "print(1)\n");
    const bin = fakeCodeql(dir, `echo '{"version":"2.27.3","unpackedLocation":"${dir}"}'`);
    const r = scanSource(p, { env: { PATH: process.env.PATH, WOLFPROOF_CODEQL: bin }, platform: "linux" });
    assert.deepEqual(r.couldNotRun, ["codeql (swift): CodeQL analyses Swift only on macOS, so the Swift source was not analysed."]);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("every advisory the check writes has a class", () => {
  const all = judgeCodeqlRuns({ runs: runs("javascript", "python", "actions", "go-unbuildable") }).advisories;
  const s = sarif("go-unbuildable");
  s.runs[0].invocations[0].toolExecutionNotifications.push({ descriptor: { id: "go/autobuilder/build-command-failed" }, level: "error", message: { text: "The build command failed." } });
  all.push(...judgeCodeqlRuns({ runs: [{ language: "go", sarif: s }] }).advisories);
  all.push(
    "codeql: CODEQL_RAM is set and not passed to CodeQL, because it can change what is extracted.",
    "codeql: PHP source is not analysed — CodeQL does not support it. The sast check still reads it.",
    "codeql: not checked — nothing here is in a language CodeQL analyses.",
    "codeql: 1 result(s) carry a suppression from the code itself and were counted anyway; a review (wolfproof review) is how a finding is accepted."
  );
  const want = {
    "Missing rate limiting": FINDING,
    "could not be fully extracted": NOT_CHECKED,
    "reported a problem and carried on": COULD_NOT_RUN,
    "nothing at error level": INFO,
    "not passed to CodeQL": INFO,
    "does not support": INFO,
    "nothing here is in a language": INFO,
    "carry a suppression": INFO,
  };
  for (const [phrase, cls] of Object.entries(want)) {
    const a = all.find((x) => x.includes(phrase));
    assert.ok(a, `an advisory with "${phrase}"`);
    assert.equal(classifyAdvisory(a, {}).class, cls, a);
  }
  for (const a of all) assert.ok(!classifyAdvisory(a, {}).unclassified, a);
});

// TMPDIR, for the length of fn, a regular file, so that no temporary directory can be made under it;
// or with `full`, a directory of the test's own where fs[full.name] fails with ENOSPC for a path
// through a directory whose name starts with full.prefix: a disk that fills once the directory is made.
function underTmpdir({ full = null } = {}, fn) {
  const own = mkdtempSync(path.join(tmpdir(), "tmpdir-test-"));
  const at = full ? own : path.join(own, "tmp");
  if (!full) writeFileSync(at, "a file, not a directory\n");
  const saved = process.env.TMPDIR;
  const real = full && fsModule[full.name];
  if (full) {
    fsModule[full.name] = (...args) => {
      if (args.some((a) => typeof a === "string" && a.split(path.sep).some((part) => part.startsWith(full.prefix)))) {
        throw Object.assign(new Error("ENOSPC: no space left on device"), { code: "ENOSPC" });
      }
      return real(...args);
    };
    syncBuiltinESMExports();
  }
  process.env.TMPDIR = at;
  const done = () => {
    if (saved === undefined) delete process.env.TMPDIR;
    else process.env.TMPDIR = saved;
    if (full) {
      fsModule[full.name] = real;
      syncBuiltinESMExports();
    }
    rmSync(own, { recursive: true, force: true });
  };
  let r;
  try {
    r = fn(at);
  } catch (e) {
    done();
    throw e;
  }
  if (r && typeof r.then === "function") return r.finally(done);
  done();
  return r;
}

// The source is copied into a temporary directory to be analysed. Without one the source is named as
// not analysed; with a copy that could not be written, the files not copied are. Either way the run is
// could-not-run, and no ID list is returned, so no review or snapshot entry is judged stale.
test("with no temporary directory, or a copy that could not be written, what was not analysed is named", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "wolfproof-codeql-"));
  try {
    const bin = fakeCodeql(dir, `echo '{"version":"2.27.3","unpackedLocation":"${path.join(dir, "dist")}"}'`);
    const p = project(dir);
    const scan = () => scanSource(p, { env: { PATH: process.env.PATH, WOLFPROOF_CODEQL: bin } });
    underTmpdir({}, (file) => {
      const r = scan();
      assert.deepEqual(r.couldNotRun, [`codeql: the source was not analysed — could not make a temporary directory under ${file} (ENOTDIR).`]);
      assert.equal(r.ids, null);
    });
    underTmpdir({ full: { name: "mkdirSync", prefix: "wolfproof-codeql-" } }, (own) => {
      const r = scan();
      assert.deepEqual(r.couldNotRun, [`codeql: the source was not analysed — could not write a file in a temporary directory under ${own} (ENOSPC).`]);
      assert.equal(r.ids, null);
      assert.deepEqual(readdirSync(own), []);
    });
    underTmpdir({ full: { name: "copyFileSync", prefix: "wolfproof-codeql-" } }, (own) => {
      const r = scan();
      assert.deepEqual(r.couldNotRun, [`codeql: 1 path(s) could not be copied to a temporary directory under ${own} (ENOSPC) — a.py — so they were not analysed.`]);
      assert.deepEqual(r.advisories, [], "not \"nothing here is in a language CodeQL analyses\"");
      assert.equal(r.ids, null);
      assert.deepEqual(readdirSync(own), []);
    });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// A copy can fail with no mock at all: the temporary directory's path is longer than the project's, so
// a path that is fine in the project is too long in the copy (ENAMETOOLONG). A file, and a directory
// with what it holds, are each named as not analysed, and the rest is copied.
test("a path too long for the temporary directory is named as not analysed, and the rest is copied", () => {
  const limit = process.platform === "darwin" ? 1024 : 4096;
  const own = mkdtempSync(path.join(tmpdir(), "codeql-long-"));
  try {
    const dest = path.join(own, "t".repeat(220), "wolfproof-codeql-abcdef", "src");
    const p = path.join(own, "p");
    mkdirSync(p);
    writeFileSync(path.join(p, "a.py"), "print(1)\n");
    const seg = "d".repeat(50);
    // A directory whose copy is within 60 to 110 characters of the limit, holding a file whose name
    // takes the copy past it.
    const near = [];
    while (dest.length + 1 + [...near, seg].join("/").length < limit - 60) near.push(seg);
    const file = `${near.join("/")}/${"f".repeat(146)}.py`;
    // A directory whose copy is past the limit, by the first level that is.
    const far = ["e"];
    while (dest.length + 1 + far.join("/").length < limit) far.push(seg);
    for (const rel of [file, `${far.join("/")}/x.py`]) {
      assert.ok(path.join(p, rel).length < limit - 100, "the project's own path is well within the limit");
      mkdirSync(path.dirname(path.join(p, rel)), { recursive: true });
      writeFileSync(path.join(p, rel), "print(2)\n");
    }
    assert.ok(dest.length + 1 + file.length >= limit && dest.length + 1 + path.dirname(file).length < limit);
    const r = copyProject(p, dest);
    assert.deepEqual(
      r.uncopied.sort((a, b) => a.path.localeCompare(b.path)),
      [{ path: `${far.join("/")}/`, why: "ENAMETOOLONG" }, { path: file, why: "ENAMETOOLONG" }].sort((a, b) => a.path.localeCompare(b.path))
    );
    assert.deepEqual(r.unlisted, []);
    assert.deepEqual(r.languages, { python: "none" });
    assert.ok(existsSync(path.join(dest, "a.py")), "the rest is copied");
  } finally {
    rmSync(own, { recursive: true, force: true });
  }
});

// A directory that cannot be listed is named, and so is a copy the temporary directory's side refused
// with ENOENT while the file is still there. Only a file gone from the project is left out unnamed.
test("a directory that cannot be listed, and a file whose copy failed while it is still there, are named", { skip: process.getuid?.() === 0 && "root lists every directory" }, () => {
  const own = mkdtempSync(path.join(tmpdir(), "codeql-unlisted-"));
  try {
    const p = path.join(own, "p");
    mkdirSync(path.join(p, "locked"), { recursive: true });
    writeFileSync(path.join(p, "locked", "b.py"), "print(1)\n");
    writeFileSync(path.join(p, "a.py"), "print(1)\n");
    writeFileSync(path.join(p, "kept.py"), "print(1)\n");
    writeFileSync(path.join(p, "gone.py"), "print(1)\n");
    chmodSync(path.join(p, "locked"), 0o000);
    const real = fsModule.copyFileSync;
    fsModule.copyFileSync = (from, to, ...rest) => {
      const name = path.basename(String(from));
      if (name === "gone.py") rmSync(from);
      if (name === "gone.py" || name === "kept.py") throw Object.assign(new Error(`ENOENT: no such file or directory, copyfile '${from}' -> '${to}'`), { code: "ENOENT" });
      return real(from, to, ...rest);
    };
    syncBuiltinESMExports();
    let r;
    try {
      r = copyProject(p, path.join(own, "out"));
    } finally {
      fsModule.copyFileSync = real;
      syncBuiltinESMExports();
      chmodSync(path.join(p, "locked"), 0o755);
    }
    assert.deepEqual(r.unlisted, [{ path: "locked/", why: "EACCES" }]);
    assert.deepEqual(r.uncopied, [{ path: "kept.py", why: "ENOENT" }]);
    assert.deepEqual(r.languages, { python: "none" });
  } finally {
    rmSync(own, { recursive: true, force: true });
  }
});

// Through the scan: each is a line of its own, and no ID list is returned.
test("what could not be listed or copied is named through the scan, and the run is could-not-run", { skip: process.getuid?.() === 0 && "root lists every directory" }, () => {
  const dir = mkdtempSync(path.join(tmpdir(), "wolfproof-codeql-"));
  try {
    const bin = fakeCodeql(dir, `echo '{"version":"2.27.3","unpackedLocation":"${path.join(dir, "dist")}"}'`);
    const p = project(dir);
    mkdirSync(path.join(p, "locked"));
    chmodSync(path.join(p, "locked"), 0o000);
    let r;
    try {
      r = underTmpdir({ full: { name: "copyFileSync", prefix: "wolfproof-codeql-" } }, (own) => ({ r: scanSource(p, { env: { PATH: process.env.PATH, WOLFPROOF_CODEQL: bin } }), own }));
    } finally {
      chmodSync(path.join(p, "locked"), 0o755);
    }
    assert.deepEqual(r.r.couldNotRun, [
      `codeql: 1 path(s) could not be copied to a temporary directory under ${r.own} (ENOSPC) — a.py — so they were not analysed.`,
      "codeql: 1 director(ies) could not be listed (EACCES) — locked/ — so what they hold was not analysed.",
    ]);
    assert.equal(r.r.ids, null);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// A path is named whole, and the line is in its check's class.
test("a line naming what was not copied names the path whole and is in its check's class", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "wolfproof-codeql-"));
  try {
    const bin = fakeCodeql(dir, `echo '{"version":"2.27.3","unpackedLocation":"${path.join(dir, "dist")}"}'`);
    const p = project(dir);
    const name = "x does not exist, so the source was not analysed";
    writeFileSync(path.join(p, name), "\n");
    const r = underTmpdir({ full: { name: "copyFileSync", prefix: "wolfproof-codeql-" } }, () =>
      scanSource(p, { env: { PATH: process.env.PATH, WOLFPROOF_CODEQL: bin } })
    );
    assert.equal(r.couldNotRun.length, 1);
    assert.ok(r.couldNotRun[0].includes(name), r.couldNotRun[0]);
    assert.equal(machineClassOf(r.couldNotRun[0]), null);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// A directory that could not be listed may hold code CodeQL analyses, so with nothing else to analyse
// the source is not called empty of it.
test("with only a directory that could not be listed, the source is not called empty of code CodeQL analyses", { skip: process.getuid?.() === 0 && "root lists every directory" }, () => {
  const dir = mkdtempSync(path.join(tmpdir(), "wolfproof-codeql-"));
  try {
    const bin = fakeCodeql(dir, `echo '{"version":"2.27.3","unpackedLocation":"${path.join(dir, "dist")}"}'`);
    const p = path.join(dir, "p");
    mkdirSync(path.join(p, "locked"), { recursive: true });
    writeFileSync(path.join(p, "locked", "a.py"), "print(1)\n");
    writeFileSync(path.join(p, "README.md"), "# p\n");
    chmodSync(path.join(p, "locked"), 0o000);
    let r;
    try {
      r = scanSource(p, { env: { PATH: process.env.PATH, WOLFPROOF_CODEQL: bin } });
    } finally {
      chmodSync(path.join(p, "locked"), 0o755);
    }
    assert.deepEqual(r.couldNotRun, ["codeql: 1 director(ies) could not be listed (EACCES) — locked/ — so what they hold was not analysed."]);
    assert.deepEqual(r.advisories, []);
    assert.equal(r.ids, null);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
