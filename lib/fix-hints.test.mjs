import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync, realpathSync } from "fs";
import { tmpdir } from "os";
import path from "path";

import { validateProject } from "./gate-core.mjs";
import { dependencyFixLine, secretFixLines } from "./fix-hints.mjs";

const REMEDY = "Move the value out of the file and reference it indirectly.";

test("the dependency fix line names each package's fixed versions, and the ones with none", () => {
  const line = dependencyFixLine([
    { ecosystem: "npm", package: "lodash", version: "4.17.4", id: "A", fixedVersion: "4.17.12" },
    { ecosystem: "npm", package: "lodash", version: "4.17.4", id: "B", fixedVersion: "4.17.21" },
    { ecosystem: "npm", package: "lodash", version: "4.17.4", id: "C", fixedVersion: "4.17.21" },
    { ecosystem: "npm", package: "left-pad", version: "1.0.0", id: "D" },
    { ecosystem: "PyPI", package: "jinja2", version: "2.10", id: "E", fixedVersion: "2.10.1" },
    { ecosystem: "PyPI", package: "jinja2", version: "2.10", id: "F" },
  ]);
  assert.equal(
    line,
    "To fix, raise each to the fixed version or later — lodash@4.17.4: fixed in 4.17.12, 4.17.21; " +
      "left-pad@1.0.0: no fixed version published; jinja2@2.10: fixed in 2.10.1 (one advisory has no fix published)."
  );
  assert.equal(dependencyFixLine([]), "");
  const many = Array.from({ length: 17 }, (_, i) => ({ ecosystem: "npm", package: `p${i}`, version: "1.0.0", id: `X${i}`, fixedVersion: "1.0.1" }));
  assert.match(dependencyFixLine(many), /p14@1\.0\.0: fixed in 1\.0\.1; \+2 more\.$/);
});

test("the secret fix lines say where and what to do, unless the part shown already says it", () => {
  const dir = "/srv/proj";
  const parsed = { findings: [{ rule: "generic-api-key", file: "/srv/proj/conf.py", startLine: 3 }, { rule: "aws-key", file: "a\nb.py", startLine: 1 }], remediation: REMEDY };
  assert.equal(secretFixLines(parsed, "{ cut", dir), `Found at: conf.py:3 (generic-api-key), a?b.py:1 (aws-key).\n${REMEDY}`);
  assert.equal(secretFixLines(parsed, `{ ... ${REMEDY} }`, dir), "", "nothing added when the remedy was shown");
  // An older control with no remedy of its own: where, at least.
  assert.equal(secretFixLines({ findings: [{ rule: "r", file: "/srv/proj/x.env", startLine: 2 }] }, "{", dir), "Found at: x.env:2 (r).");
});

test("a control character or line break in any name or version comes out as ? and the line stays one line", () => {
  // A newline, an escape, a C1 next-line and a Unicode line separator, in each field on its own.
  const BREAKS = ["\n", "\r", "\x1b", "\x85", "\u2028", "\u2029", "\x7f", "\0"];
  const oneLine = (s) => !/[\x00-\x1f\x7f-\x9f\u2028\u2029]/.test(s);
  const dep = { ecosystem: "npm", package: "lodash", version: "4.17.4", fixedVersion: "4.17.21" };
  for (const b of BREAKS) {
    for (const field of ["package", "version", "fixedVersion"]) {
      const line = dependencyFixLine([{ ...dep, [field]: `${dep[field]}${b}x` }]);
      assert.ok(oneLine(line), `${field} with ${JSON.stringify(b)}: ${JSON.stringify(line)}`);
      assert.ok(line.includes(`${dep[field]}?x`), `${field} with ${JSON.stringify(b)}: ${JSON.stringify(line)}`);
    }
    const f = { rule: "generic-api-key", file: "/srv/proj/conf.py", startLine: 3 };
    for (const field of ["file", "rule", "startLine"]) {
      const lines = secretFixLines({ findings: [{ ...f, [field]: `${f[field]}${b}x` }] }, "{", "/srv/proj");
      assert.ok(oneLine(lines), `${field} with ${JSON.stringify(b)}: ${JSON.stringify(lines)}`);
      assert.ok(lines.includes(`?x`), `${field} with ${JSON.stringify(b)}: ${JSON.stringify(lines)}`);
    }
  }
});

// Through the whole check run, with the dependency and secret controls answering as they would with
// more findings than 1,200 characters of their answer can show.
const tool = (out) => ({ server: { call: async () => JSON.stringify(out, null, 2) } });

test("a blocking dependency or secret finding cut to fit still ends with the fixed versions and the remedy", async () => {
  const dir = realpathSync(mkdtempSync(path.join(tmpdir(), "fix-hints-")));
  try {
    mkdirSync(path.join(dir, "src"));
    writeFileSync(path.join(dir, "package.json"), '{"dependencies": {"lodash": "4.17.4"}}\n');
    writeFileSync(path.join(dir, "package-lock.json"), '{"lockfileVersion": 3, "packages": {}}\n');
    const vulns = Array.from({ length: 12 }, (_, i) => ({
      package: `pkg${i}`, version: "1.0.0", ecosystem: "npm", id: `GHSA-0000-0000-00${String(i).padStart(2, "0")}`,
      summary: "A long enough summary that a dozen of them do not fit in what the gate shows of the answer", cvssScore: 9.1, fixedVersion: `1.0.${i + 1}`,
    }));
    const secrets = Array.from({ length: 20 }, (_, i) => ({ rule: "generic-api-key", file: path.join(dir, "src", `conf${i}.py`), startLine: i + 1, description: "Detected a Generic API Key" }));
    const controls = new Map([
      ["check_dependencies", tool({ directory: dir, findings: vulns })],
      ["check_auth_posture", tool({ root: dir, findings: [] })],
      ["scan_path", tool({ target: dir, clean: false, summary: { total: 20 }, findings: secrets, remediation: REMEDY })],
    ]);
    const r = await validateProject(dir, controls, "");
    const dep = r.failures.find((f) => f.startsWith("check_dependencies:"));
    const sec = r.failures.find((f) => f.startsWith("scan_path:"));
    assert.ok(dep && sec, r.failures.join("\n---\n"));
    assert.ok(!dep.split("\n").slice(1, -1).join("\n").includes("pkg11"), "the control's answer was cut before the last package");
    assert.match(dep.split("\n").at(-1), /^To fix, raise each to the fixed version or later — pkg0@1\.0\.0: fixed in 1\.0\.1; .*pkg11@1\.0\.0: fixed in 1\.0\.12\.$/);
    assert.match(sec, /\nFound at: src\/conf0\.py:1 \(generic-api-key\), .*src\/conf14\.py:15 \(generic-api-key\), \+5 more\.\n/);
    assert.ok(sec.endsWith(`\n${REMEDY}`), sec.slice(-300));
    // Text only: one failure each, as before.
    assert.equal(r.failures.filter((f) => f.startsWith("check_dependencies:")).length, 1);
    assert.equal(r.failures.filter((f) => f.startsWith("scan_path:")).length, 1);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
