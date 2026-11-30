// Through the CLI: a pytest run whose failures are a package the project declares and this machine's
// Python does not have. pytest is not installed in CI, so `python3 -m pytest` is answered by a shim
// that prints what pytest 9.1.1 printed for the same project on a python3 without boto3; everything
// else goes to the real python3, the lookup of a package included, so the package is one no machine
// has: CI's python3 finds a boto3. The test needs no pytest and no network.
//
// Exit codes are not asserted: CI has no ruff, so any project with a .py file is exit 3 there for
// that alone. What is asserted is what the tests check said.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, mkdirSync, rmSync, chmodSync, realpathSync } from "fs";
import { tmpdir } from "os";
import path from "path";
import { spawnSync } from "child_process";
import { fileURLToPath } from "url";

const CLI = fileURLToPath(new URL("./validate.mjs", import.meta.url));
const REAL_PYTHON = spawnSync("sh", ["-c", "command -v python3"], { encoding: "utf8" }).stdout.trim();

const PROJECT = {
  "requirements.txt": "wolfproof-absent-zq7\n",
  "app/__init__.py": "",
  "app/store.py": 'class Store:\n    def __init__(self, bucket):\n        import wolfproof_absent_zq7\n\n        self.client = wolfproof_absent_zq7.client("s3")\n        self.bucket = bucket\n\n\ndef key_for(order_id):\n    return f"orders/{order_id}.json"\n',
  "tests/test_store.py": 'from app.store import Store, key_for\n\n\ndef test_key_for():\n    assert key_for(7) == "orders/7.json"\n\n\ndef test_store_bucket():\n    assert Store("b").bucket == "b"\n\n\ndef test_store_client():\n    assert Store("b").client is not None\n',
  "task.txt": "Write an order store with tests.\n",
};

const summary = (second) =>
  [
    ".FF",
    "=========================== short test summary info ============================",
    "FAILED tests/test_store.py::test_store_bucket - ModuleNotFoundError: No module named 'wolfproof_absent_zq7'",
    `FAILED tests/test_store.py::test_store_client - ${second}`,
    "2 failed, 1 passed in 0.06s",
    "",
  ].join("\n");

function gate(files, pytestOutput) {
  const dir = realpathSync(mkdtempSync(path.join(tmpdir(), "pytest-missing-")));
  const proj = path.join(dir, "proj");
  const bin = path.join(dir, "bin");
  const git = (...a) => spawnSync("git", ["-C", proj, "-c", "user.email=t@example.invalid", "-c", "user.name=t", "-c", "commit.gpgsign=false", ...a], { encoding: "utf8" });
  try {
    for (const [rel, text] of Object.entries(files)) {
      mkdirSync(path.dirname(path.join(proj, rel)), { recursive: true });
      writeFileSync(path.join(proj, rel), text);
    }
    git("init", "-q", "-b", "main");
    git("add", "-A");
    git("commit", "-qm", "x");
    mkdirSync(bin);
    writeFileSync(path.join(bin, "pytest.out"), pytestOutput);
    const shim = path.join(bin, "python3");
    writeFileSync(
      shim,
      `#!/bin/sh\nif [ "$1" = "-m" ] && [ "$2" = "pytest" ]; then\n  if [ "$3" = "--version" ]; then echo "pytest 9.1.1"; exit 0; fi\n  cat "${path.join(bin, "pytest.out")}"; exit 1\nfi\nexec "${REAL_PYTHON || "/usr/bin/false"}" "$@"\n`
    );
    chmodSync(shim, 0o755);
    const r = spawnSync(process.execPath, [CLI, proj, path.join(proj, "task.txt"), "--json"], {
      encoding: "utf8",
      timeout: 300_000,
      maxBuffer: 1 << 26,
      env: { ...process.env, PATH: `${bin}${path.delimiter}${process.env.PATH}` },
    });
    let doc = null;
    try {
      doc = JSON.parse(r.stdout);
    } catch {
      /* the assertions say what came instead */
    }
    const tests = (xs) => (xs || []).map((x) => (typeof x === "string" ? x : x.message)).filter((m) => m.startsWith("tests:"));
    return { code: r.status, out: `${r.stdout}${r.stderr}`.slice(0, 600), findings: tests(doc?.findings), couldNotRun: tests(doc?.couldNotRun), advisories: tests(doc?.advisories) };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

test("a pytest run whose only failures are a declared package this Python lacks could not run, through the CLI", () => {
  const r = gate(PROJECT, summary("ModuleNotFoundError: No module named 'wolfproof_absent_zq7'"));
  assert.deepEqual(r.findings, [], r.out);
  assert.equal(r.couldNotRun.length, 1, r.out);
  assert.match(r.couldNotRun[0], /^tests: under pytest, 2 test\(s\) could not run here: they import wolfproof_absent_zq7, which this project declares \(wolfproof-absent-zq7 in requirements\.txt\).*`python3 -m pip install -r requirements\.txt`.*The other 1 of 3 passed\.$/);
});

test("the same run with one failure of another kind blocks on that failure, through the CLI", () => {
  const r = gate(PROJECT, summary("AssertionError: assert None is not None"));
  assert.equal(r.findings.length, 1, r.out);
  assert.match(r.findings[0], /^tests: 1 of 3 test\(s\) FAILED under pytest\.\n {2}tests\/test_store\.py::test_store_client\n/);
  assert.deepEqual(r.couldNotRun, []);
  assert.match(r.advisories.join("\n"), /^tests: besides those, under pytest, 1 test\(s\) could not run here: it imports wolfproof_absent_zq7/m);
});

test("a module the project provides, or one it does not declare, still blocks, through the CLI", () => {
  const own = gate(PROJECT, summary("ModuleNotFoundError: No module named 'wolfproof_absent_zq7'").replaceAll("'wolfproof_absent_zq7'", "'app.storage'"));
  assert.match(own.findings.join("\n"), /^tests: 2 of 3 test\(s\) FAILED under pytest\./, own.out);
  const undeclared = gate({ ...PROJECT, "requirements.txt": "requests\n" }, summary("ModuleNotFoundError: No module named 'wolfproof_absent_zq7'"));
  assert.match(undeclared.findings.join("\n"), /^tests: 2 of 3 test\(s\) FAILED under pytest\.[\s\S]*No module named 'wolfproof_absent_zq7': not counted as a package this machine lacks/, undeclared.out);
  assert.deepEqual([own.couldNotRun, undeclared.couldNotRun], [[], []]);
});

// pytest prints a parametrized test's arguments at the head of its traceback (`x = 'a b'`), which
// the general names pattern took for a failure mark, and a spaced id was cut at its space. The tests
// named under a pytest failure are its FAILED lines, read whole, and only those that block.
test("the tests named under a pytest failure are the ones that block, by their full ids, through the CLI", () => {
  const out = [
    ".FFF",
    "=================================== FAILURES ===================================",
    "____________________________ test_client[a b] _____________________________",
    "",
    "x = 'a b'",
    "",
    "    def test_client(x):",
    "E   ModuleNotFoundError: No module named 'wolfproof_absent_zq7'",
    "____________________________ test_client[c d] _____________________________",
    "",
    "x = 'c d'",
    "E   ModuleNotFoundError: No module named 'wolfproof_absent_zq7'",
    "____________________________ test_wrong[e f] _____________________________",
    "",
    "x = 'e f'",
    "E   AssertionError: assert 1 == 2",
    "=========================== short test summary info ============================",
    "FAILED tests/test_store.py::test_client[a b] - ModuleNotFoundError: No module named 'wolfproof_absent_zq7'",
    "FAILED tests/test_store.py::test_client[c d] - ModuleNotFoundError: No module named 'wolfproof_absent_zq7'",
    "FAILED tests/test_store.py::test_wrong[e f] - AssertionError: assert 1 == 2",
    "3 failed, 1 passed in 0.08s",
    "",
  ].join("\n");
  const r = gate(PROJECT, out);
  assert.equal(r.findings.length, 1, r.out);
  assert.match(r.findings[0], /^tests: 1 of 4 test\(s\) FAILED under pytest\.\n {2}tests\/test_store\.py::test_wrong\[e f\]\nThese are/);
  assert.match(r.advisories.join("\n"), /^tests: besides those, under pytest, 2 test\(s\) could not run here: they import wolfproof_absent_zq7/m);
  // Only wolfproof_absent_zq7's failures: no name list at all, since nothing blocks.
  const only = gate(PROJECT, out.replace("FAILED tests/test_store.py::test_wrong[e f] - AssertionError: assert 1 == 2\n", "").replace("3 failed, 1 passed", "2 failed, 2 passed"));
  assert.deepEqual(only.findings, [], only.out);
  // A failure that is not a missing package, with spaced ids, is named whole too.
  const plain = gate(PROJECT, out.replaceAll("ModuleNotFoundError: No module named 'wolfproof_absent_zq7'", "AssertionError: assert 0"));
  assert.match(plain.findings[0], /^tests: 3 of 4 test\(s\) FAILED under pytest\.\n {2}tests\/test_store\.py::test_client\[a b\]\n {2}tests\/test_store\.py::test_client\[c d\]\n {2}tests\/test_store\.py::test_wrong\[e f\]\nThese are/);
});

// From the fourth review, with pytest 9.1.1's lines for each.
test("a failing test whose message or id mentions a missing module blocks, through the CLI", () => {
  const MISSING = "ModuleNotFoundError: No module named 'wolfproof_absent_zq7'";
  const one = (line) => gate(PROJECT, ["F.", "=== short test summary info ===", `FAILED tests/test_store.py::${line}`, "1 failed, 1 passed in 0.06s", ""].join("\n"));
  for (const line of [
    `test_a - AssertionError: ${MISSING}`,
    `test_a[x - ${MISSING}] - AssertionError: assert 1 == 2`,
  ]) {
    const r = one(line);
    assert.match(r.findings.join("\n"), /^tests: 1 of 2 test\(s\) FAILED under pytest\./, `${line}\n${r.out}`);
    assert.deepEqual(r.couldNotRun, [], line);
  }
});

test("a declared package this python3 finds is not missing, whatever the failure says, through the CLI", () => {
  const r = gate({ ...PROJECT, "requirements.txt": "json\n" }, summary("ModuleNotFoundError: No module named 'json'").replaceAll("'wolfproof_absent_zq7'", "'json'"));
  assert.match(r.findings.join("\n"), /^tests: 2 of 3 test\(s\) FAILED under pytest\.[\s\S]*No module named 'json': not counted as a package this machine lacks, because the python3 this check ran finds the package/, r.out);
  assert.deepEqual(r.couldNotRun, []);
});
