import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, mkdirSync, rmSync } from "fs";
import { tmpdir } from "os";
import path from "path";

import { pytestSummary, pytestMissingPackages, declaredPythonPackages, installStep, topLevelFound } from "./python-missing.mjs";
import { verdictFor } from "./test-execution.mjs";
import { classifyAdvisory } from "../lib/advisory-classes.mjs";

function inDir(files, fn) {
  const dir = mkdtempSync(path.join(tmpdir(), "py-missing-"));
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    writeFileSync(path.join(dir, rel), text);
  }
  try {
    return fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

// pytest 9.1.1's -q -rfE output for a project whose requirements.txt lists boto3, run on a python3
// without it: a module that imports boto3 inside a constructor, two tests that construct it, and one
// that does not.
const FAILED_RUN = [
  "..FF",
  "=================================== FAILURES ===================================",
  "______________________________ test_store_bucket _______________________________",
  "E   ModuleNotFoundError: No module named 'boto3'",
  "app/store.py:3: ModuleNotFoundError",
  "=========================== short test summary info ============================",
  "FAILED tests/test_store.py::test_store_bucket - ModuleNotFoundError: No module named 'boto3'",
  "FAILED tests/test_store.py::test_store_client - ModuleNotFoundError: No module named 'boto3'",
  "2 failed, 1 passed in 0.06s",
].join("\n");

// The same with the import at the top of the module: the test file is not collected.
const COLLECTION_RUN = [
  "==================================== ERRORS ====================================",
  "_____________________ ERROR collecting tests/test_store.py _____________________",
  "ImportError while importing test module '/tmp/p/tests/test_store.py'.",
  "app/store.py:1: in <module>",
  "    import boto3",
  "E   ModuleNotFoundError: No module named 'boto3'",
  "=========================== short test summary info ============================",
  "ERROR tests/test_store.py",
  "!!!!!!!!!!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!!",
  "1 error in 0.17s",
].join("\n");

const STORE = { "requirements.txt": "boto3\n", "app/__init__.py": "", "app/store.py": "x = 1\n", "tests/test_store.py": "def test_x():\n    pass\n" };

/** A run as runSuite returns one, with pytest's output and the counts it printed. */
// The machine these outputs came from has none of the packages; the real lookup is asked on its own below.
const NONE = { isFound: () => false };
const ran = (dir, output, counts) => ({
  ran: true,
  label: "pytest",
  exitCode: counts ? 1 : 2,
  counts,
  failing: [...output.matchAll(/^FAILED\s+(\S+)/gm)].map((m) => m[1]),
  output,
  python: pytestMissingPackages(output, dir, NONE),
});

test("pytest's summary: each failure and error, with the module it could not import", () => {
  assert.deepEqual(pytestSummary(FAILED_RUN).lines, [
    { kind: "FAILED", id: "tests/test_store.py::test_store_bucket", module: "boto3" },
    { kind: "FAILED", id: "tests/test_store.py::test_store_client", module: "boto3" },
  ]);
  // A collection error's line carries no message: its section does.
  assert.deepEqual(pytestSummary(COLLECTION_RUN), { lines: [{ kind: "ERROR", id: "tests/test_store.py", module: "boto3" }], errors: 1, interrupted: true });
  // Another error is no module.
  const other = FAILED_RUN.replace("FAILED tests/test_store.py::test_store_client - ModuleNotFoundError: No module named 'boto3'", "FAILED tests/test_store.py::test_store_client - AssertionError: assert None is not None");
  assert.equal(pytestSummary(other).lines[1].module, null);
});

test("the packages a project declares, from requirements*.txt, pyproject.toml, Pipfile and setup.cfg", () => {
  const files = {
    "requirements.txt": "boto3>=1.34\n-r requirements-dev.txt\n",
    "requirements-dev.txt": "PyYAML==6.0.1\n",
    "svc/pyproject.toml": '[project]\nname = "svc"\nversion = "1"\ndependencies = ["requests>=2"]\n\n[project.optional-dependencies]\ntest = ["python-dateutil"]\n',
    Pipfile: '[packages]\nflask = "*"\n\n[dev-packages]\nBeautifulSoup4 = "*"\n',
    "lib/setup.cfg": "[metadata]\nname = lib\n\n[options]\ninstall_requires =\n    attrs>=23\n    PyJWT\ntests_require = pytest-mock\n\n[options.extras_require]\nimg = Pillow\n",
    "app/__init__.py": "",
    "helpers.py": "",
  };
  const { declared, own } = inDir(files, declaredPythonPackages);
  assert.deepEqual([...declared.keys()].sort(), ["attrs", "beautifulsoup4", "boto3", "flask", "pillow", "pyjwt", "pytest-mock", "python-dateutil", "pyyaml", "requests"]);
  assert.deepEqual([...declared.get("pyyaml")], ["requirements-dev.txt"]);
  assert.ok(own.has("app") && own.has("helpers"));
});

test("a missing module counts as this machine's only when the project declares it and does not provide it", () => {
  const out = (mod) => FAILED_RUN.replaceAll("'boto3'", `'${mod}'`);
  const files = { ...STORE, "requirements.txt": "boto3\nPyYAML\nopencv-python-headless\n" };
  inDir(files, (dir) => {
    // By its own name, and through an import name that differs (yaml is PyYAML, cv2 is OpenCV).
    for (const [mod, pkg] of [["boto3", "boto3"], ["yaml", "pyyaml"], ["cv2", "opencv-python-headless"]]) {
      const r = pytestMissingPackages(out(mod), dir, NONE);
      assert.equal(r.missing.length, 2, mod);
      assert.deepEqual(r.missing[0].packages, [pkg], mod);
    }
    // Not declared: named as not mapped, not counted.
    const undeclared = pytestMissingPackages(out("botocore"), dir, NONE);
    assert.deepEqual([undeclared.missing.length, undeclared.unmapped], [0, ["botocore"]]);
    // The project's own package: never this machine's.
    const own = pytestMissingPackages(out("app.store"), dir, NONE);
    assert.deepEqual([own.missing.length, own.unmapped, own.lines[0].ownModule], [0, [], true]);
  });
  // A module the project provides is its own even when a package of that name is declared.
  inDir({ ...STORE, "boto3/__init__.py": "" }, (dir) => assert.equal(pytestMissingPackages(FAILED_RUN, dir, NONE).missing.length, 0));
});

test("every failure a declared package this Python lacks: could not run, never a pass", () => {
  inDir(STORE, (dir) => {
    for (const [output, counts, said] of [
      [FAILED_RUN, { failed: 2, passed: 1, total: 3 }, /under pytest, 2 test\(s\) could not run here: they import boto3, which this project declares \(boto3 in requirements\.txt\).*`python3 -m pip install -r requirements\.txt`.*The other 1 of 3 passed\./],
      [COLLECTION_RUN, null, /under pytest, 1 test file\(s\) could not be collected here: it imports boto3/],
    ]) {
      const v = verdictFor(ran(dir, output, counts));
      assert.deepEqual(v.failures, []);
      assert.equal(v.couldNotRun.length, 1);
      assert.match(v.couldNotRun[0], said);
      assert.match(v.advisories[0], /^tests: NOT EXECUTED — /);
      assert.equal(classifyAdvisory(v.advisories[0], { couldNotRun: v.couldNotRun.map((c) => `tests: ${c}`) }).class, "could-not-run");
    }
  });
});

test("any other failure in the same run still blocks, with the part that could not run said beside it", () => {
  inDir(STORE, (dir) => {
    const mixed = FAILED_RUN.replace("FAILED tests/test_store.py::test_store_client - ModuleNotFoundError: No module named 'boto3'", "FAILED tests/test_store.py::test_store_client - AssertionError: assert None is not None");
    const v = verdictFor(ran(dir, mixed, { failed: 2, passed: 1, total: 3 }));
    assert.equal(v.failures.length, 1);
    assert.match(v.failures[0], /^tests: 1 of 3 test\(s\) FAILED under pytest\.\n {2}tests\/test_store\.py::test_store_client\n/);
    assert.doesNotMatch(v.failures[0], /test_store_bucket/);
    assert.equal(v.couldNotRun, undefined);
    assert.match(v.advisories[0], /^tests: besides those, under pytest, 1 test\(s\) could not run here: it imports boto3/);
    assert.equal(classifyAdvisory(v.advisories[0]).id, "tests-missing-package");
    // A line pytest printed that is not a missing package, and no failure besides the missing
    // ones: the run is judged as before.
    const withError = FAILED_RUN.replace("FAILED tests/test_store.py::test_store_client - ModuleNotFoundError: No module named 'boto3'", "FAILED tests/test_store.py::test_store_client - ModuleNotFoundError: No module named 'boto3'\nERROR tests/test_store.py::test_key_for - RuntimeError: fixture broke");
    const judged = verdictFor(ran(dir, withError, { failed: 2, passed: 1, total: 3 }));
    assert.match(judged.failures[0], /^tests: .* FAILED under pytest\./);
    assert.deepEqual([judged.advisories, judged.couldNotRun], [[], undefined]);
    // A failure the summary did not print: not accounted for, so not the whole run.
    const short = verdictFor(ran(dir, FAILED_RUN, { failed: 3, passed: 0, total: 3 }));
    assert.equal(short.couldNotRun, undefined);
    assert.equal(short.failures.length, 1);
    // A collection interrupted by a module that is not a declared package blocks as before, and says why.
    const own = verdictFor(ran(dir, COLLECTION_RUN.replaceAll("'boto3'", "'botocore'"), null));
    assert.equal(own.failures.length, 1);
    assert.match(own.failures[0], /No module named 'botocore': not counted as a package this machine lacks, because no requirements\*\.txt, pyproject\.toml, Pipfile or setup\.cfg here declares it/);
  });
});

test("the install step for each kind of manifest", () => {
  assert.equal(installStep("requirements.txt"), "`python3 -m pip install -r requirements.txt`");
  assert.equal(installStep("svc/requirements-dev.txt"), "`python3 -m pip install -r svc/requirements-dev.txt`");
  assert.match(installStep("pyproject.toml"), /^`python3 -m pip install -e \.`/);
  assert.match(installStep("svc/setup.cfg"), /^`python3 -m pip install -e svc`/);
  assert.equal(installStep("Pipfile"), "`pipenv install --dev`");
});

// From the review of the change. A missing module is named by the project's own pytest output, so
// it cannot be allowed to reach an Object.prototype member through the import-name table.
test("a missing module named like an object's own property does not crash the check", () => {
  inDir(STORE, (dir) => {
    for (const mod of ["constructor", "toString", "hasOwnProperty", "__proto__"]) {
      const r = pytestMissingPackages(FAILED_RUN.replaceAll("'boto3'", `'${mod}'`), dir, NONE);
      assert.deepEqual([r.missing.length, r.unmapped], [0, [mod]], mod);
    }
  });
});

// A parametrized test id holds spaces (`test_x[a b]`). Read up to the first space, its FAILED or
// ERROR line was dropped, so an error on such an id was not one of "every line pytest printed", and a
// run with a real error could be called could-not-run.
test("a test id with a space is read whole, and an error on it keeps the run blocking", () => {
  inDir(STORE, (dir) => {
    const spaced = FAILED_RUN
      .replace("FAILED tests/test_store.py::test_store_bucket - ", "FAILED tests/test_store.py::test_store_bucket[a b] - ")
      .replace("FAILED tests/test_store.py::test_store_client - ModuleNotFoundError: No module named 'boto3'", "FAILED tests/test_store.py::test_store_client[c d] - ModuleNotFoundError: No module named 'boto3'\nERROR tests/test_store.py::test_key_for[e f] - RuntimeError: fixture broke")
      .replace("2 failed, 1 passed", "2 failed, 1 passed, 1 error");
    assert.deepEqual(pytestSummary(spaced).lines.map((l) => l.id), ["tests/test_store.py::test_store_bucket[a b]", "tests/test_store.py::test_store_client[c d]", "tests/test_store.py::test_key_for[e f]"]);
    const v = verdictFor(ran(dir, spaced, { failed: 2, passed: 1, total: 3 }));
    assert.equal(v.couldNotRun, undefined);
    assert.equal(v.failures.length, 1);
    // An error pytest counted and did not print a line for is not accounted for either.
    const unprinted = FAILED_RUN.replace("2 failed, 1 passed", "2 failed, 1 passed, 1 error");
    assert.equal(verdictFor(ran(dir, unprinted, { failed: 2, passed: 1, total: 3 })).couldNotRun, undefined);
  });
});

// From the review of the second commit: the failing names came from a pattern that stops at a space,
// so a spaced id that could not run was still listed among the tests that failed.
test("the tests listed as failed are the ones that failed, with spaced ids", () => {
  inDir(STORE, (dir) => {
    const mixed = FAILED_RUN
      .replace("FAILED tests/test_store.py::test_store_bucket - ", "FAILED tests/test_store.py::test_store_bucket[a b] - ")
      .replace("FAILED tests/test_store.py::test_store_client - ModuleNotFoundError: No module named 'boto3'", "FAILED tests/test_store.py::test_store_client[c d] - AssertionError: assert None is not None");
    const r = ran(dir, mixed, { failed: 2, passed: 1, total: 3 });
    r.failing = [...mixed.matchAll(/^FAILED\s+(\S+)/gm)].map((m) => m[1]);
    const v = verdictFor(r);
    assert.match(v.failures[0], /^tests: 1 of 3 test\(s\) FAILED under pytest\.\n {2}tests\/test_store\.py::test_store_client\[c d\]\n/);
    assert.doesNotMatch(v.failures[0], /test_store_bucket/);
  });
});

// From the review of the third commit: a dotted name means its parent package was found, so
// `numpy.nonexistent` is the project's own wrong import, not a package this machine lacks.
test("a missing submodule of an installed package is not a missing package", () => {
  // `json` is always importable: a requirement of that name stands in for any installed package's.
  inDir({ ...STORE, "requirements.txt": "boto3\njson\n" }, (dir) => {
    const own = pytestMissingPackages(FAILED_RUN.replaceAll("'boto3'", "'json.nonexistent'"), dir);
    assert.deepEqual([own.missing.length, own.unmapped, own.installed], [0, [], ["json.nonexistent"]]);
    const v = verdictFor({ ...ran(dir, FAILED_RUN, { failed: 2, passed: 1, total: 3 }), python: own });
    assert.match(v.failures[0], /No module named 'json\.nonexistent': not counted as a package this machine lacks, because the python3 this check ran finds the package/);
    assert.doesNotMatch(v.failures[0], /declares it/);
  });
  // A package that is not installed, dotted or not, still counts. A dotted name is asked of this
  // machine's python3, so the package is one no machine has: CI's python3 finds a boto3.
  inDir({ ...STORE, "requirements.txt": "wolfproof-absent-zq7\n" }, (dir) => {
    for (const mod of ["wolfproof_absent_zq7", "wolfproof_absent_zq7.session"]) assert.equal(pytestMissingPackages(FAILED_RUN.replaceAll("'boto3'", `'${mod}'`), dir).missing.length, 2, mod);
  });
  // A lookup that fails is no answer, and is not "not found".
  assert.deepEqual([topLevelFound("json"), topLevelFound("wolfproof_absent_zq7"), topLevelFound("__main__")], [true, false, null]);
  inDir({ ...STORE, "requirements.txt": "boto3\n" }, (dir) => {
    assert.equal(pytestMissingPackages(FAILED_RUN, dir, NONE).missing.length, 2);
  });
});

// From the fourth review: an assertion's message can hold the words of an import error, and so can a
// parametrized id. Only an error that is one counts, and only for a package this python3 does not find.
test("a failure whose message or id mentions a missing module is not a missing package", () => {
  const MISSING = "ModuleNotFoundError: No module named 'boto3'";
  inDir(STORE, (dir) => {
    for (const [line, id] of [
      [`tests/t.py::test_a - AssertionError: ${MISSING}`, "tests/t.py::test_a"],
      [`tests/t.py::test_a - Failed: ${MISSING}`, "tests/t.py::test_a"],
      [`tests/t.py::test_a - ${MISSING} (while loading the plugin)`, "tests/t.py::test_a"],
      [`tests/t.py::test_a - mine.${MISSING}`, "tests/t.py::test_a"],
      [`tests/t.py::test_a[a - ${MISSING}] - AssertionError: assert 1 == 2`, `tests/t.py::test_a[a - ${MISSING}]`],
      [`tests/t.py::test_a[x] - ${MISSING}] - AssertionError: assert 1 == 2`, "tests/t.py::test_a[x]"],
      // A bracketed id cut short has no end to find.
      [`tests/t.py::test_a[a - ${MISSING}`, `tests/t.py::test_a[a - ${MISSING}`],
    ]) {
      const [l] = pytestSummary(`= short test summary info =\nFAILED ${line}\n1 failed in 0.1s\n`).lines;
      assert.deepEqual([l.id, l.module], [id, null], line);
    }
    // These are: a plain id, one with spaces, one with a " - " and a "[" in its brackets.
    for (const id of ["tests/t.py::test_a", "tests/t.py::test_a[a b]", "tests/t.py::test_a[a - b [c]", "tests/a - b/t.py::test_a"]) {
      const [l] = pytestSummary(`= short test summary info =\nFAILED ${id} - ${MISSING}\n1 failed in 0.1s\n`).lines;
      assert.deepEqual([l.id, l.module], [id, "boto3"], id);
    }
    const dotted = pytestSummary("= short test summary info =\nFAILED t.py::a - ModuleNotFoundError: No module named 'zq.b'; 'zq' is not a package\n");
    assert.equal(dotted.lines[0].module, "zq.b");
    // A collection error with a message of its own, and one whose section only mentions the words.
    const [c] = pytestSummary(`= short test summary info =\nERROR t.py - ValueError: a::b - ${MISSING}\n`).lines;
    assert.deepEqual([c.id, c.module], ["t.py", null]);
    for (const section of [
      `t.py:1: in <module>\nE   AssertionError: one\nE   ${MISSING}\n`,
      `t.py:1: in <module>\nE   ${MISSING}\n\nDuring handling of the above exception, another exception occurred:\nt.py:3: in <module>\nE   RuntimeError: no client\n`,
      `t.py:1: in <module>\nE   RuntimeError: no client\n------- Captured stdout -------\nE   ${MISSING}\n`,
    ]) {
      const out = `____ ERROR collecting t.py ____\n${section}=== short test summary info ===\nERROR t.py\n!!! Interrupted: 1 error during collection !!!\n`;
      assert.equal(pytestSummary(out).lines[0].module, null, section);
    }
  });
});

test("an undotted name counts only when this python3 does not find it", () => {
  inDir({ ...STORE, "requirements.txt": "json\nwolfproof-absent-zq7\n" }, (dir) => {
    const at = (mod, opts) => pytestMissingPackages(FAILED_RUN.replaceAll("'boto3'", `'${mod}'`), dir, opts);
    assert.deepEqual([at("json").missing.length, at("json").installed], [0, ["json"]]);
    assert.equal(at("wolfproof_absent_zq7").missing.length, 2);
    // Not asked, not counted.
    assert.equal(at("wolfproof_absent_zq7", { isFound: () => null }).missing.length, 0);
  });
});

// From the reviewer's comment on 60bfbf4: a comma is part of a requirement, and each was cut at one.
test("setup.cfg's lists are read as setuptools reads them", () => {
  const cfg = `[metadata]
name = mine

[options]
install_requires =
    # runtime
    requests[security,socks]>=2
    attrs>=1,<2
    urllib3 (>=1.21,<2)
    zope.interface!=5.0,>=4 ; python_version < "3.9"
    six  # compat
tests_require = pytest>=7,<9; coverage[toml,extra]
python_requires = >=3.8, <4

[options.extras_require]
dev = black; flake8>=3,<5
all =
    isort
files = file: requirements-extra.txt

[flake8]
ignore = E501, W503
`;
  inDir({ "setup.cfg": cfg }, (dir) =>
    assert.deepEqual([...declaredPythonPackages(dir).declared.keys()].sort(), ["attrs", "black", "coverage", "flake8", "isort", "pytest", "requests", "six", "urllib3", "zope-interface"])
  );
  inDir({ "setup.cfg": "[options]\ninstall_requires =\n    boto3[crt,sso]>=1.34,<2\n", "tests/test_store.py": "x = 1\n" }, (dir) => {
    assert.equal(pytestMissingPackages(FAILED_RUN, dir, NONE).missing.length, 2);
    // What a requirement's extras name is not a package it declares.
    assert.equal(pytestMissingPackages(FAILED_RUN.replaceAll("'boto3'", "'sso'"), dir, NONE).missing.length, 0);
  });
});
