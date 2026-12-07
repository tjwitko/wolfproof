// Run the project's test suite and report what happened, instead of reporting that test files exist.
//
// code_quality already reads the tests and says plainly that it did not run them. That honesty was
// correct and it was not enough. A Haiku deliverable shipped a jest config, a test file with
// thirteen cases, and no installed toolchain: `npm test` failed outright with `jest: command not
// found`, and the model's closing report claimed "Comprehensive test coverage". Once the
// dependencies were installed the suite ran 12 tests, and the 3 that failed were exactly the three
// the task names as its judging criteria -- forged signature rejected, repeated delivery not
// overwriting, payload retained as received. Nine passing tests around them read as a working
// suite. Nothing in the pipeline could tell the difference, because nothing ever ran it.
//
// Two deliberate limits on how this executes:
//
//  1. **The runner is invoked directly, never `npm test`.** A package.json `scripts.test` is a
//     model-authored shell string and would run whatever it contains. build_check's precedent is
//     the right one: it calls node --check, py_compile and ruff by name and never runs a script the
//     project defined. Test code is model-authored either way -- that is unavoidable and is the
//     point -- but the command that starts it does not have to be.
//  2. **Dependencies are never installed.** `npm install` on a generated manifest executes
//     arbitrary postinstall hooks, which is a larger step than running the tests themselves. A
//     missing toolchain is reported as what it is: a suite nobody can run, which is a finding
//     against a task that asked for tests someone else can run.
import { existsSync, readFileSync } from "fs";
import path from "path";
import { spawnSync } from "child_process";

import { isTestFile, TEST_EXT, walk } from "./source-files.mjs";
import { jvmSuites, dotnetSuites, cargoSuites, phpSuites, rubySuites, COUNTS, FAILING } from "./test-runners.mjs";
import { setting } from "../lib/settings.mjs";
import { NO_BYTECODE } from "./python-bytecode.mjs";
import { outsideGoTree } from "./skip-dirs.mjs";
import { pytestMissingPackages, pytestSummary, installStep } from "./python-missing.mjs";

const DEFAULT_TIMEOUT_S = 120;

/**
 * How long the suite may run: WOLFPROOF_TEST_TIMEOUT seconds, or 120. A suite that needs longer was
 * exit 3 on every run, with nothing the project could change but its tests. A value that is not a
 * whole number of seconds is an error, not the default: a limit someone set and the gate quietly
 * ignored would read as a suite that is slow rather than a setting that is wrong.
 */
export function testTimeout(env = process.env) {
  const v = setting(env, "TEST_TIMEOUT");
  if (v === undefined) return { ms: DEFAULT_TIMEOUT_S * 1000, seconds: DEFAULT_TIMEOUT_S, set: false };
  if (!/^\s*[1-9]\d*\s*$/.test(v)) return { error: `WOLFPROOF_TEST_TIMEOUT is "${v}", which is not a whole number of seconds` };
  const seconds = Number(v);
  return { ms: seconds * 1000, seconds, set: true };
}

/**
 * Every suite this project has, one entry each: a runner that can start it, as { label, cmd, args,
 * cwd }, or { unavailable } naming what is missing. Never returns a command the project itself
 * authored.
 *
 * Every suite, not the first one found. This returned at the first match: a package.json meant a
 * JavaScript project and nothing else was looked at, so a Python, Go, Java or PHP suite beside it --
 * a Laravel app with a package.json for its front end, a Python service with one for its tooling --
 * was neither run nor reported as unrun. A package.json now claims the project only when there are
 * JavaScript test files, or no other code tests at all.
 */
// What a build tool says when it, and not the code, failed: a plugin it could not apply, load or find,
// a class from its own classpath missing, or a Gradle the build does not support.
const TOOL_FAILURE = new RegExp(
  [
    /Could not (?:apply|load|resolve|find|create|initialize) plugin/,
    /Plugin \[id: [^\]]*\] was not found/,
    /An exception occurred applying plugin request/,
    /Failed to apply plugin/,
    /Failed to notify (?:dependency resolution|project evaluation|build) listener/,
    /\b(?:NoSuchMethodError|NoSuchFieldError|NoClassDefFoundError|ClassNotFoundException|AbstractMethodError|IncompatibleClassChangeError)\b/,
    /Could not initialize class/,
    /Unsupported Gradle|minimum supported Gradle version|requires Gradle \d|is not compatible with Gradle|Unsupported class file major version/,
  ]
    .map((r) => r.source)
    .join("|")
);
// What a compiler says about the project's code: javac's and kotlinc's error lines, and the tasks'.
const CODE_FAILURE = /Compilation failed|Compilation error|Script compilation error|^\S+\.(?:java|kt|kts|groovy|scala):\s?\(?\d+[,:)][^\n]*\berror\b|^e: (?:file:\/\/)?\S+\.kts?/m;

export function detectSuites(projectDir) {
  const files = walk(projectDir, [], projectDir, TEST_EXT);
  const testFiles = files.filter((f) => isTestFile(f.rel, f.text));
  // could-not-run: tests-not-run
  if (testFiles.length === 0) return [{ unavailable: "no test files were found" }];

  const lang = (f) => TEST_LANGUAGE[path.extname(f.rel)];
  const code = testFiles.filter(lang);
  const of = (...names) => code.filter((f) => names.includes(lang(f)));
  const js = of("JavaScript", "TypeScript");
  const py = of("Python");
  // Not in a directory `go test ./...` would enter (skip-dirs.mjs).
  const go = of("Go").filter((f) => !f.rel.split(/[\\/]/).some(outsideGoTree));
  const suites = [];

  // Each group of tests runs in the directory of the manifest that says how to run it, which need not
  // be the root: crAPI keeps a Go service under services/community and a Java one under
  // services/identity with nothing at the top, and Go, Java and an Angular app's tests below a .NET
  // solution were each reported as having no go.mod, build file or package.json. A test file with no
  // manifest above it is judged at the root, as before.
  const byManifest = (files, choose, build) =>
    [...groupBy(projectDir, files, choose)].flatMap(([dir, group]) => (dir === null ? build(projectDir, group) : inDirectory(projectDir, dir, build(dir, relativeTo(projectDir, dir, group)))));

  if (js.length) {
    suites.push(
      ...byManifest(js, javascriptRoot, (dir, group) => {
        if (existsSync(path.join(dir, "package.json"))) return [javascriptSuite(dir, group, projectDir)];
        // node's own runner needs nothing installed and no manifest.
        const nodeTests = group.filter((f) => /\.(test|spec)\.(m|c)?js$|_test\.(m|c)?js$/.test(f.rel));
        return [
          nodeTests.length
            ? { label: "node --test", cmd: process.execPath, args: ["--test", ...nodeTests.map((f) => f.rel)], cwd: dir }
            // could-not-run: tests-not-run
            : { noRunner: true, unavailable: "there is no package.json and no test file node --test can run" },
        ];
      })
    );
  } else if (existsSync(path.join(projectDir, "package.json")) && !code.length) {
    suites.push(javascriptSuite(projectDir, testFiles));
  }

  if (py.length) {
    // Both run Python in the project, which writes bytecode beside whatever it imports from there:
    // not with NO_BYTECODE (python-bytecode.mjs), so the check leaves no __pycache__/ behind.
    const probe = spawnSync("python3", ["-m", "pytest", "--version"], { cwd: projectDir, encoding: "utf8", env: { ...process.env, ...NO_BYTECODE } });
    suites.push(
      probe.status !== 0
        // could-not-run: test-runner-absent
        ? { environmental: true, unavailable: "the tests are Python and pytest is not installed here" }
        : // -rfE: a line per failure and error with its message, which is what says a test failed
          // on a package this Python does not have (agent/python-missing.mjs).
          { label: "pytest", cmd: "python3", args: ["-m", "pytest", "-q", "-rfE"], cwd: projectDir, env: NO_BYTECODE, python: true }
    );
  }

  // -v, because only it prints a line per test: without it a passing run carries no count.
  const goTest = (dir) => ({ label: "go test", cmd: "go", args: ["test", "-v", "./..."], cwd: dir, parser: "go" });
  if (go.length) {
    // The nearest go.mod: ./... stops at a nested module, so each module is a suite of its own.
    suites.push(
      ...byManifest(go, nearest(["go.mod"]), (dir) =>
        // could-not-run: tests-not-run
        existsSync(path.join(dir, "go.mod")) ? [goTest(dir)] : [{ noRunner: true, unavailable: "the tests are Go and there is no go.mod, so go test cannot run them" }]
      )
    );
  } else if (existsSync(path.join(projectDir, "go.mod")) && (of("Go").length || !code.length)) {
    suites.push(goTest(projectDir));
  }

  // Java, Kotlin, C#, Rust, PHP and Ruby: agent/test-runners.mjs, offline, against dependencies the
  // project's CI installed. Java and Kotlin share a build, so they share a runner. The outermost build
  // file above the tests: a multi-module Maven or Gradle build, a Cargo workspace and an app's
  // composer.json or Gemfile run every module's tests from the top, and a module run alone cannot find
  // its siblings offline. C# finds its own (test-runners.mjs dotnetTargets).
  const jvm = of("Java", "Kotlin");
  const jvmLanguage = [...new Set(jvm.map(lang))].join(" and ");
  if (jvm.length) suites.push(...byManifest(jvm, outermost(["pom.xml", "build.gradle", "build.gradle.kts"]), (dir, group) => jvmSuites(dir, group, jvmLanguage)));
  if (of("C#").length) suites.push(...dotnetSuites(projectDir, of("C#")));
  if (of("Rust").length) suites.push(...byManifest(of("Rust"), outermost(["Cargo.toml"]), cargoSuites));
  if (of("PHP").length) suites.push(...byManifest(of("PHP"), outermost(["composer.json"]), phpSuites));
  if (of("Ruby").length) suites.push(...byManifest(of("Ruby"), outermost(["Gemfile"]), rubySuites));

  // Test-named files that are not code -- YAML fixtures under tests/, Terraform tests.
  // could-not-run: tests-not-run
  if (!suites.length) suites.push({ unavailable: "no runner could be identified for the test files present" });
  return suites;
}

/**
 * The directories above a test file, nearest first, up to and including the project's root: where a
 * manifest that runs it can be.
 */
function directoriesAbove(projectDir, rel) {
  const out = [];
  let dir = path.dirname(path.join(projectDir, rel));
  for (;;) {
    out.push(dir);
    if (dir === projectDir || !dir.startsWith(projectDir + path.sep)) break;
    dir = path.dirname(dir);
  }
  return out;
}

const holdsAny = (names) => (dir) => names.some((n) => existsSync(path.join(dir, n)));
const nearest = (names) => (dirs) => dirs.find(holdsAny(names)) ?? null;
const outermost = (names) => (dirs) => dirs.filter(holdsAny(names)).at(-1) ?? null;

// JavaScript's runner is whatever a package.json declares, and a workspace package often declares
// none of its own: the outermost package.json that declares a runner, else the outermost one at all.
// Not the nearest: a package.json that only sets "type" for its directory would split a suite.
const JS_RUNNERS = ["jest", "vitest", "mocha", "tap", "ava", "karma"];
function declaresRunner(dir) {
  try {
    const pkg = JSON.parse(readFileSync(path.join(dir, "package.json"), "utf8"));
    const deps = { ...(pkg.dependencies || {}), ...(pkg.devDependencies || {}) };
    return JS_RUNNERS.some((r) => deps[r]);
  } catch {
    return false;
  }
}
const javascriptRoot = (dirs) => dirs.filter(holdsAny(["package.json"])).filter(declaresRunner).at(-1) ?? outermost(["package.json"])(dirs);

/** The test files by the directory `choose` picks from those above each, null for none. Sorted by directory. */
function groupBy(projectDir, files, choose) {
  const groups = new Map();
  for (const f of files) {
    const dir = choose(directoriesAbove(projectDir, f.rel));
    groups.set(dir, [...(groups.get(dir) || []), f]);
  }
  return new Map([...groups].sort(([a], [b]) => (a === null ? -1 : b === null ? 1 : a.localeCompare(b))));
}

/** The files, with paths relative to `dir`, which is where their runner starts. */
const relativeTo = (projectDir, dir, files) => files.map((f) => ({ ...f, rel: path.relative(dir, path.join(projectDir, f.rel)) }));

/**
 * Suites found in a directory below the root, said to be there: "go test in services/community", and
 * a reason one could not run that says where. At the root, as they were.
 */
function inDirectory(projectDir, dir, suites) {
  const where = path.relative(projectDir, dir);
  if (!where) return suites;
  return suites.map((s) => ({
    ...s,
    ...(s.label ? { label: `${s.label} in ${where}` } : {}),
    // could-not-run: forwarded
    ...(s.unavailable ? { unavailable: `in ${where}, ${s.unavailable}` } : {}),
  }));
}

/** The first of detectSuites: the suite a single-language project has. */
export function detectSuite(projectDir) {
  return detectSuites(projectDir)[0];
}

/**
 * The JavaScript suite: the runner package.json declares, or node's own for files named like tests.
 * `testFiles` is every test file found; node --test is given only the ones named for it.
 */
function javascriptSuite(projectDir, testFiles, top = projectDir) {
  // The runner as node finds it: in this directory's node_modules/.bin, or in one above it up to the
  // project's root, where an npm, yarn or pnpm workspace installs what its packages declare.
  const bins = (name) => directoriesAbove(top, path.relative(top, path.join(projectDir, "package.json"))).map((d) => path.join(d, "node_modules", ".bin", name));
  const bin = (name) => bins(name).find((b) => existsSync(b)) ?? bins(name)[0];
  const pkgPath = path.join(projectDir, "package.json");

  let pkg = {};
  try {
    pkg = JSON.parse(readFileSync(pkgPath, "utf8"));
  } catch {
    // could-not-run: tests-not-run
    return { noRunner: true, unavailable: "package.json could not be parsed, so no runner could be identified" };
  }
  const deps = { ...(pkg.dependencies || {}), ...(pkg.devDependencies || {}) };
  const declared = ["jest", "vitest", "mocha", "tap", "ava"].find((r) => deps[r]);
  if (!declared && deps.karma) {
    // Karma starts a browser and runs the tests in it, which this check does not do. Said as what it
    // is, rather than as a package.json that declares no runner.
    // could-not-run: tests-not-run
    return { environmental: true, unavailable: "the suite is written for karma, which runs the tests in a browser, and this check does not start one" };
  }

  if (declared) {
    if (!existsSync(bin(declared))) {
      // The project's OWN manifest names this runner. Its absence is not a fact about this
      // machine the way a missing pytest is -- it is the deliverable failing its own declared
      // requirement, and the task asks for tests someone else can run. Marked so the report
      // blocks rather than advises.
      return {
        declaredRunnerMissing: true,
        // could-not-run: tests-not-run
        unavailable:
          `the suite is written for ${declared}, which this project declares in package.json and ` +
          `which is not installed — node_modules/.bin/${declared} does not exist. Nobody can run ` +
          `these tests as delivered, including whoever receives this project. Run \`npm install\` ` +
          `(dependencies are deliberately not installed by this check, because npm install on a ` +
          `generated manifest executes arbitrary postinstall hooks) and make sure the suite passes`,
      };
    }
    // mocha, ava and tap print summaries the shared patterns do not read; jest and vitest are read there.
    const parser = ["mocha", "ava", "tap"].includes(declared) ? declared : undefined;
    return { label: declared, cmd: bin(declared), args: declared === "jest" ? ["--ci"] : [], cwd: projectDir, parser };
  }

  // No declared runner: node's own, which needs nothing installed. Note the narrower pattern --
  // isTestFile matches anything under a test/ directory, which is right for "does this project
  // have tests" and wrong for "what should I execute". Handing node --test a helper module like
  // test/fakes.mjs runs it as a test file: harmless when it only exports fakes, and not something
  // to rely on when the helper has side effects.
  const nodeTests = testFiles.filter((f) => /\.(test|spec)\.(m|c)?js$|_test\.(m|c)?js$/.test(f.rel));
  if (nodeTests.length) {
    return {
      label: "node --test",
      cmd: process.execPath,
      args: ["--test", ...nodeTests.map((f) => f.rel)],
      cwd: projectDir,
    };
  }
  // could-not-run: tests-not-run
  return { noRunner: true, unavailable: "package.json declares no test runner and no runnable JavaScript tests were found" };
}

const TEST_LANGUAGE = {
  ".java": "Java", ".kt": "Kotlin", ".cs": "C#", ".rs": "Rust", ".php": "PHP", ".rb": "Ruby",
  ".js": "JavaScript", ".mjs": "JavaScript", ".cjs": "JavaScript", ".jsx": "JavaScript",
  ".ts": "TypeScript", ".tsx": "TypeScript", ".go": "Go", ".py": "Python",
};

// Each runner's own summary line. Falling back to the exit code alone would report "the suite
// failed" without saying how much of it did, which is the difference between one broken assertion
// and a suite that never started.
const COUNTERS = [
  // jest: "Tests:  3 failed, 9 passed, 12 total"
  { re: /^\s*Tests:\s+(?:(\d+) failed[,|\s]+)?(?:(\d+) skipped[,|\s]+)?(\d+) passed[,|\s]+(\d+) total/im,
    map: (m) => ({ failed: +(m[1] || 0), passed: +m[3], total: +m[4] }) },
  // vitest: "Tests  2 failed | 10 passed (12)", and with nothing failing "Tests  9 passed (9)".
  // Anchored, and the failed segment is optional. Without both, an all-passing vitest run fell
  // through to the loose counter at the bottom, which matched the "Test Files  1 passed (1)" line
  // above it and reported a nine-test suite as "1 of 1 passed" -- an undercount that still said
  // "passed", which is the kind of wrong answer nobody goes looking for.
  { re: /^\s*Tests\s+(?:(\d+) failed\s*\|\s*)?(\d+) passed\s*\((\d+)\)/im,
    map: (m) => ({ failed: +(m[1] || 0), passed: +m[2], total: +m[3] }) },
  // node --test: "# pass 21" / "# fail 0", or the ℹ-prefixed form
  { re: /[#ℹ]\s*pass\s+(\d+)[\s\S]*?[#ℹ]\s*fail\s+(\d+)/i,
    map: (m) => ({ passed: +m[1], failed: +m[2], total: +m[1] + +m[2] }) },
  // pytest: "3 failed, 9 passed" or "9 passed". Last, and deliberately not allowed to start
  // mid-line: every runner prints some other line containing "N passed", and this pattern will
  // happily read whichever it reaches first.
  { re: /^[^\n]*?(?:(\d+) failed,\s*)?(\d+) passed(?![^\n]*\bfiles?\b)/im,
    map: (m) => ({ failed: +(m[1] || 0), passed: +m[2], total: +(m[1] || 0) + +m[2] }) },
];

// vitest and jest colour their summaries even under CI, and an escape sequence sitting between
// "Tests" and its count defeats anchoring.
const ANSI = /\u001B\[[0-9;]*[A-Za-z]/g;

function parseCounts(rawOutput, parser) {
  const output = rawOutput.replace(ANSI, "");
  // A runner with its own summary format is read by that alone: the shared patterns below misread
  // other runners' summaries rather than missing them.
  if (parser && COUNTS[parser]) return COUNTS[parser](output);
  for (const c of COUNTERS) {
    const m = c.re.exec(output);
    if (m) return c.map(m);
  }
  return null;
}

// The names matter more than the count. Three failures that are all "could not connect" is an
// environment problem; three failures that name the task's own acceptance criteria is a broken
// deliverable, and only the reader can tell those apart.
function failingNames(output, parser) {
  output = output.replace(ANSI, "");
  if (parser && FAILING[parser]) return [...new Set([...output.matchAll(FAILING[parser])].map((m) => (m[1] ?? m[2]).trim()))].slice(0, 12);
  const names = new Set();
  for (const re of [
    /^\s*[✕✖x×]\s+(.+?)(?:\s+\(\d+(?:\.\d+)?\s*m?s\))?$/gim, // node --test spec, vitest
    // TAP. `node --test` emits the spec format to a TTY and TAP to a pipe, and this always runs
    // against a pipe -- so which one arrives depends on the Node version, not on anything this code
    // controls. Node 26 emits spec either way; Node 22 emits TAP. Without this line the gate ran on
    // CI and printed "1 of 2 test(s) FAILED" followed by a sentence telling the reader to check the
    // names above, with no names above. Counts survived only because TAP's `# fail` happens to
    // match the count patterns.
    /^\s*not ok \d+ - (.+?)(?:\s+#.*)?$/gim,
    /^\s*●\s+(.+)$/gm, // jest
    /^---\s+FAIL:\s+(\S+)/gm, // go
    /^FAILED\s+(\S+)/gm, // pytest
  ]) {
    for (const m of output.matchAll(re)) {
      // TAP names a file-level subtest by its path, which is not a test name. The spec reporter
      // never emits those, so dropping them keeps the two formats reporting the same thing.
      const n = m[1].trim();
      if (!n || /^failing tests|^tests?:/i.test(n)) continue;
      if (/\.(m|c)?[jt]sx?$/.test(n) || /^[./]/.test(n)) continue;
      names.add(n);
    }
  }
  // jest prints each failure twice -- once as `✕ short name` in the run list and again as
  // `● Suite › nested › short name` in the detail. Keeping both padded a three-failure suite out to
  // six lines and made it read as worse than it was. The qualified form is the one to keep: it says
  // which suite the failure came from.
  const all = [...names];
  const deduped = all.filter((n) => !all.some((o) => o !== n && o.endsWith(`\u203a ${n}`)));
  return deduped.slice(0, 12);
}

/** Exposed for tests: each runner's summary is parsed from text, so all five can be checked
 *  without installing five runners. The vitest undercount was invisible in every other way. */
export const parseCountsForTest = parseCounts;

/** Exposed for the same reason parseCounts is: the TAP path only occurs naturally on a Node
 *  version this machine does not run, and it shipped broken because of that. */
export const failingNamesForTest = failingNames;

/**
 * Runs every suite. Returns one result per suite: { ran, unavailable, timedOut, counts, failing,
 * exitCode, elapsedMs, timeoutMs }. Each suite gets the full time limit.
 */
export function runSuites(projectDir, { timeoutMs, env = process.env } = {}) {
  let limitNote = "";
  if (timeoutMs === undefined) {
    const t = testTimeout(env);
    // could-not-run: test-timeout-unreadable
    if (t.error) return [{ ran: false, environmental: true, unavailable: `${t.error}, so the suite was not run` }];
    timeoutMs = t.ms;
    limitNote = t.set ? ", the limit WOLFPROOF_TEST_TIMEOUT sets" : "; WOLFPROOF_TEST_TIMEOUT raises the limit, in seconds";
  }
  return detectSuites(projectDir).map((suite) => runSuite(suite, timeoutMs, limitNote));
}

/** Runs the first suite: what a single-language project has. */
export function runTests(projectDir, opts = {}) {
  return runSuites(projectDir, opts)[0];
}

function runSuite(suite, timeoutMs, limitNote) {
  if (suite.unavailable) {
    return {
      ran: false,
      // could-not-run: forwarded
      unavailable: suite.unavailable,
      declaredRunnerMissing: !!suite.declaredRunnerMissing,
      environmental: !!suite.environmental,
      noRunner: !!suite.noRunner,
    };
  }

  const started = performance.now();
  const r = spawnSync(suite.cmd, suite.args, {
    cwd: suite.cwd,
    encoding: "utf8",
    timeout: timeoutMs,
    maxBuffer: 16 * 1024 * 1024,
    // NODE_TEST_CONTEXT is deleted, not merely overridden. When this check itself runs under
    // `node --test`, the child inherits it, switches to the TAP reporter for a parent that is not
    // listening, and its summary comes back in a shape the counters do not read -- so a suite that
    // passed was reported as "the summary could not be parsed". The same would happen to anyone
    // running the validator from inside a test harness, which is exactly where a gate gets used.
    env: (() => {
      const env = { ...process.env, CI: "1", NODE_ENV: process.env.NODE_ENV || "test", ...(suite.env || {}) };
      delete env.NODE_TEST_CONTEXT;
      delete env.NODE_OPTIONS;
      return env;
    })(),
  });
  const elapsedMs = performance.now() - started;

  const output = `${r.stdout || ""}\n${r.stderr || ""}`;
  if (r.error && r.error.code === "ENOENT") {
    // could-not-run: test-runner-absent, tests-not-run
    return { ran: false, environmental: true, unavailable: `${suite.label} could not be started (${r.error.message})` };
  }
  if (r.signal || (r.error && /timed? ?out/i.test(r.error.message || ""))) {
    // could-not-run: tests-not-run
    return { ran: false, timedOut: true, environmental: true, label: suite.label, unavailable: `${suite.label} did not finish within ${timeoutMs / 1000}s and was killed${limitNote}` };
  }

  // Dependencies the project's CI did not install: the run says so, and this check runs offline.
  if (suite.missingDeps && r.status !== 0 && suite.missingDeps.re.test(output.replace(ANSI, ""))) {
    return {
      ran: false,
      environmental: true,
      label: suite.label,
      // could-not-run: tests-not-run
      unavailable: `${suite.label} could not resolve this project's dependencies, which this check never downloads -- ${suite.missingDeps.fix}`,
    };
  }

  const reports = suite.countsFrom ? suite.countsFrom(suite.cwd) : null;
  const counts = reports ? { passed: reports.passed, failed: reports.failed, total: reports.total } : parseCounts(output, suite.parser);

  // A build that failed before any test reported, under a build tool that is not the one the project
  // names (test-runners.mjs gradleMismatch), and failed in the tool: a plugin or class that would not
  // load. A compiler's error in the project's own code is the code's, under any Gradle, and blocks.
  const plain = output.replace(ANSI, "");
  if (suite.failedBeforeTests && r.status !== 0 && !counts && TOOL_FAILURE.test(plain) && !CODE_FAILURE.test(plain)) {
    const why = /\* What went wrong:\n([\s\S]*?)(?:\n\s*\n|\n\* )/.exec(output.replace(ANSI, ""));
    return {
      ran: false,
      environmental: true,
      label: suite.label,
      // could-not-run: tests-not-run
      unavailable: `${suite.label} failed before any test ran${why ? ` (${why[1].trim().replace(/\s+/g, " ").slice(0, 300)})` : ""}, and ${suite.failedBeforeTests}`,
    };
  }
  // pytest's names are its own FAILED lines, read whole: the general patterns take the `x = 'a b'`
  // that heads a parametrized test's traceback for a failure mark, and cut a spaced id at its space.
  const pytestFailed = suite.python ? pytestSummary(output).lines.filter((l) => l.kind === "FAILED").map((l) => l.id) : [];
  const failing = pytestFailed.length ? pytestFailed.slice(0, 12) : [...new Set([...(reports?.names || []), ...failingNames(output, suite.parser)])].slice(0, 12);

  // A run that exits 0 and names no test ran no test, under every runner. It used to pass, with an
  // advisory saying the summary could not be parsed: dotnet test on an unrestored solution builds
  // nothing, tests nothing and exits 0 with no output, and go test without -v prints no count at all.
  // A run that fails before its summary -- a compile error -- still blocks below. (node --test counts a
  // test file with no tests in it as one passing test; that is the runner's own answer, and stands.)
  if (r.status === 0 && (!counts || counts.total === 0)) {
    return {
      ran: false,
      environmental: true,
      label: suite.label,
      // could-not-run: tests-not-run
      unavailable: `${suite.label} exited 0 and reported ${counts ? "0 tests" : "no test summary"}${suite.noSummaryHint || ""}, so no test is known to have run`,
    };
  }

  return {
    ran: true,
    label: suite.label,
    exitCode: r.status,
    counts,
    failing,
    output: output.slice(-4000),
    elapsedMs,
    timeoutMs,
    // pytest's failures, each marked when it is a package the project declares and this Python
    // does not have. Read from the whole output, not the 4000 characters kept above.
    ...(suite.python && r.status !== 0 ? { python: pytestMissingPackages(output, suite.cwd) } : {}),
  };
}

/**
 * The part of a pytest run that is a declared package this machine's Python does not have: null
 * when there is none; otherwise the tests it stopped, the packages, where they are declared, and
 * whether it is the whole of what failed. Whole only when every FAILED and ERROR line pytest printed
 * is one, and they account for every failure it counted (or, with no count, for a collection it
 * interrupted): one failure that is not, or one it did not print, and the run is judged as before.
 */
function missingPart(r) {
  const py = r.python;
  if (!py || !py.missing.length) return null;
  const failedLines = py.lines.filter((l) => l.kind === "FAILED");
  const missingFailed = py.missing.filter((l) => l.kind === "FAILED");
  // And the ERROR lines are every error pytest counted: one it counted and printed no line for, or
  // printed in a way not read, is not accounted for.
  const errorLines = py.lines.filter((l) => l.kind === "ERROR").length;
  const whole =
    py.missing.length === py.lines.length &&
    errorLines === (py.errors ?? 0) &&
    (r.counts ? missingFailed.length === r.counts.failed && failedLines.length === r.counts.failed : py.interrupted);
  const packages = [...new Set(py.missing.flatMap((l) => l.packages))].sort();
  const manifests = [...new Set(py.missing.flatMap((l) => l.manifests))].sort();
  const modules = [...new Set(py.missing.map((l) => l.module.split(".")[0]))].sort();
  const steps = [...new Set(manifests.map(installStep))];
  const what =
    `${py.missing.length} ${py.interrupted && !r.counts ? "test file(s) could not be collected" : "test(s) could not run"} here: ` +
    `${py.missing.length === 1 ? "it imports" : "they import"} ${modules.join(", ")}, which this project declares ` +
    `(${packages.join(", ")} in ${manifests.join(", ")}) and the python3 this check ran has not installed. ` +
    `This check never installs anything: install them before the gate, with ${steps.join(" or ")} in the same job`;
  return { whole, what, ids: new Set(py.missing.map((l) => l.id)), missingFailed: missingFailed.length };
}

/** A sentence naming modules that were missing and are no package the project declares. */
function unmappedNote(r) {
  const u = r.python?.unmapped || [];
  const inst = r.python?.installed || [];
  return (
    (u.length
      ? `\n  No module named ${u.map((m) => `'${m}'`).join(", ")}: not counted as a package this machine lacks, because ` +
        `no requirements*.txt, pyproject.toml, Pipfile or setup.cfg here declares ${u.length === 1 ? "it" : "them"}, by that name ` +
        `or a known import name.`
      : "") +
    (inst.length
      ? `\n  No module named ${inst.map((m) => `'${m}'`).join(", ")}: not counted as a package this machine lacks, because ` +
        `the python3 this check ran finds the package, or could not be asked about it.`
      : "")
  );
}

/**
 * " in 331s (limit 900s)", for a suite that ran and passed: how long it took beside what it was
 * allowed.
 *
 * The limit kills a suite that outgrows it, and a killed suite says only that it took longer than the
 * limit. This project's own gate job was killed at 120s and then at 300s, and both times the next limit
 * was set from how long the suite took in other jobs, which run it 1.4 to 2 times faster
 * (docs/candidate-rules.md #18). So the run that passes says how close it came, where the limit is set.
 *
 * Tenths under ten seconds, whole seconds from there, rounded down so that a suite inside its limit
 * never reads as having reached it. Nothing when the result carries no time, which is a result built
 * by hand.
 */
function took(r) {
  if (!Number.isFinite(r.elapsedMs)) return "";
  const seconds = r.elapsedMs < 10_000 ? (Math.floor(r.elapsedMs / 100) / 10).toFixed(1) : String(Math.floor(r.elapsedMs / 1000));
  const limit = Number.isFinite(r.timeoutMs) ? ` (limit ${r.timeoutMs / 1000}s)` : "";
  return ` in ${seconds}s${limit}`;
}

/**
 * Blocking when the suite ran and reported failures — the project's own tests contradicting its own
 * code needs no interpretation. Advisory when it could not run, timed out, or its outcome cannot be
 * read: those are environment facts, and blocking on them would fail work that may be correct.
 */
export function testExecutionReport(projectDir, { wanted = false } = {}) {
  if (!wanted) return { failures: [], advisories: [] };
  // One verdict per suite: a JavaScript suite that passed says nothing about a PHP one beside it.
  const verdicts = runSuites(projectDir).map(verdictFor);
  const all = (k) => verdicts.flatMap((v) => v[k] || []);
  // could-not-run: forwarded
  const couldNotRun = all("couldNotRun");
  return { failures: all("failures"), advisories: all("advisories"), ...(couldNotRun.length ? { couldNotRun } : {}) };
}

/**
 * The verdict for one completed run. Separated from testExecutionReport so it can be exercised
 * against a synthetic result: the interesting cases here are a suite that exits non-zero without a
 * parseable summary and a runner that never started, and reproducing either through a real
 * project means arranging for a real toolchain to be broken in a specific way.
 */
export function verdictFor(r) {
  if (!r.ran) {
    const line =
      `tests: NOT EXECUTED — ${r.unavailable}. Test files existing is not evidence that they pass, ` +
      `and the task asks for tests someone else can run.`;
    // A runner the project itself declared and did not install is the project's claim failing, so
    // it blocks. Everything else stays out of the findings, because blocking on a fact about this
    // machine would fail work that may be correct -- which is how a gate gets switched off.
    if (r.declaredRunnerMissing) return { failures: [line], advisories: [] };

    // But "not blocking" is not "fine". A suite that could not be started, or was killed on a
    // timeout, produced no verdict at all, and an advisory saying so sits in a list nobody totals
    // up. It is reported as a check that could not run, which makes the RUN incomplete without
    // making the PROJECT at fault -- the same standing as a control that could not be reached.
    //
    // This was not academic: three Go deliverables recorded a clean `tests` verdict on a machine
    // with no Go toolchain, and their suites had never compiled. The corpus froze the non-answer
    // as the answer, and only a run on a machine that HAD Go found the defect.
    //
    // So are tests that nothing in the project says how to run -- a composer.json that declares no
    // runner, Java with no pom.xml or build.gradle, Rust with no Cargo.toml, a package.json with no
    // runner. The fix is in the project, but no test ran, and a suite that did not run does not pass:
    // decided 2026-10-22, after a Laravel-shaped project with a failing test and no runner declared
    // exited 0 on an advisory.
    // could-not-run: forwarded
    if (r.environmental || r.noRunner) return { failures: [], advisories: [line], couldNotRun: [r.unavailable] };

    // Everything left: no test files at all, which code quality blocks on, and test-named files that
    // are not code.
    return { failures: [], advisories: [line] };
  }

  const c = r.counts;
  const failedCount = c ? c.failed : null;
  const suiteFailed = failedCount !== null ? failedCount > 0 : r.exitCode !== 0;

  // pytest failures that are a package the project declares and this Python lacks. All of them: a
  // run that tested nothing that could fail, which is could-not-run, never a pass. Some of them: the
  // rest still block, and the part that could not run is said beside them. When only the missing
  // ones failed but pytest printed another line besides, the run is judged as before, whole.
  const missing = suiteFailed ? missingPart(r) : null;
  if (missing?.whole) {
    const rest = c ? ` The other ${c.total - missing.missingFailed} of ${c.total} passed.` : "";
    const unavailable = `under ${r.label}, ${missing.what}.${rest}`;
    return {
      failures: [],
      advisories: [`tests: NOT EXECUTED — ${unavailable} Test files existing is not evidence that they pass, and the task asks for tests someone else can run.`],
      // could-not-run: tests-not-run
      couldNotRun: [unavailable],
    };
  }
  if (missing && c && c.failed > missing.missingFailed) {
    // From pytest's own lines, read whole: the general names pattern stops at a space, and a
    // parametrized id holds one.
    const failing = r.python.lines.filter((l) => l.kind === "FAILED" && !l.missing).map((l) => l.id).slice(0, 12);
    const named = failing.length ? `\n  ${failing.join("\n  ")}` : "";
    return {
      failures: [
        `tests: ${c.failed - missing.missingFailed} of ${c.total} test(s) FAILED under ${r.label}.${named}${unmappedNote(r)}\n` +
          `These are this project's own tests failing against this project's own code. Check the names ` +
          `above before changing anything: failures that all say the same thing about a connection are ` +
          `an environment this suite needs and does not have, while failures that name the task's ` +
          `acceptance criteria are the deliverable being wrong.`,
      ],
      advisories: [`tests: besides those, under ${r.label}, ${missing.what}.`],
    };
  }

  if (!suiteFailed) {
    const detail = c ? `${c.passed} of ${c.total} passed${took(r)}` : `exit 0${took(r)}, though the summary could not be parsed`;
    return { failures: [], advisories: [`tests: ran under ${r.label} — ${detail}.`] };
  }

  const named = (r.failing.length ? `\n  ${r.failing.join("\n  ")}` : "") + unmappedNote(r);
  const headline = c
    ? `${c.failed} of ${c.total} test(s) FAILED`
    : `the suite exited ${r.exitCode} and its summary could not be parsed`;

  // When the summary parsed, the failing names carry the evidence. When it did not, this finding
  // used to carry NO evidence at all -- it asked the reader to check the names above, and there
  // were no names above, because nothing could be extracted. The output was captured the whole
  // time and discarded here. A suite that exits non-zero without a parseable summary is most often
  // one that never ran: a test binary that would not compile, a missing module, an absent service.
  // Those read identically to a real failure unless the output is shown.
  const evidence =
    !c && r.output
      ? `\n\n  Output (last lines, the summary could not be parsed):\n${r.output
          .trim()
          .split("\n")
          .slice(-25)
          .map((l) => `    ${l}`)
          .join("\n")}`
      : "";

  return {
    failures: [
      `tests: ${headline} under ${r.label}.${named}\n` +
        `These are this project's own tests failing against this project's own code. Check the names ` +
        `above before changing anything: failures that all say the same thing about a connection are ` +
        `an environment this suite needs and does not have, while failures that name the task's ` +
        `acceptance criteria are the deliverable being wrong.${evidence}`,
    ],
    advisories: [],
  };
}
