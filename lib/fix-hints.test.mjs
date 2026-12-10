import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync, realpathSync } from "fs";
import { tmpdir } from "os";
import path from "path";

import { validateProject } from "./gate-core.mjs";
import { dependencyFixLine, secretFindings } from "./fix-hints.mjs";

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

test("the secret scan's findings: one line per file, every credential named in line order, and a record for each", () => {
  const dir = "/srv/proj";
  const parsed = {
    summary: { total: 4 },
    remediation: REMEDY,
    findings: [
      { rule: "aws-access-token", file: "/srv/proj/src/b.js", startLine: 9 },
      { rule: "generic-api-key", file: "/srv/proj/src/b.js", startLine: 2, heuristic: true },
      { rule: "aws-access-token", file: "/srv/proj/a.env", startLine: 1 },
      { rule: "private-key", file: "/srv/proj/src/b.js", startLine: 30 },
    ],
  };
  const { failures, records } = secretFindings(parsed, dir);
  assert.deepEqual(failures, [
    `scan_path: a.env: 1 hardcoded credential(s) — line 1 (aws-access-token).\n` +
      `4 hardcoded credential(s) in 2 file(s), one line per file; 1 matched only a heuristic rule (a credential-like value, not a known key format).\n${REMEDY}`,
    "scan_path: src/b.js: 3 hardcoded credential(s) — line 2 (generic-api-key, heuristic), line 9 (aws-access-token), line 30 (private-key).",
  ]);
  assert.deepEqual(records, [
    { id: "secret:aws-access-token:a.env:1", check: "scan_path", file: "a.env", line: 1, blocking: true },
    { id: "secret:generic-api-key:src/b.js:2", check: "scan_path", file: "src/b.js", line: 2, blocking: true },
    { id: "secret:aws-access-token:src/b.js:9", check: "scan_path", file: "src/b.js", line: 9, blocking: true },
    { id: "secret:private-key:src/b.js:30", check: "scan_path", file: "src/b.js", line: 30, blocking: true },
  ]);
  // A summary that counts more than it lists says so; a scan that lists nothing still blocks.
  assert.match(secretFindings({ summary: { total: 5 }, findings: parsed.findings.slice(0, 1) }, dir).failures[0], /; secret-guard's summary counts 5\.$/);
  assert.deepEqual(secretFindings({ summary: { total: 2 } }, dir), { failures: ["scan_path: 2 hardcoded credential(s), and secret-guard did not say where."], records: [] });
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
    for (const field of ["file", "rule"]) {
      const { failures, records } = secretFindings({ findings: [{ ...f, [field]: `${f[field]}${b}x` }] }, "/srv/proj");
      const first = failures[0].split("\n")[0];
      assert.ok(oneLine(first) && failures.length === 1, `${field} with ${JSON.stringify(b)}: ${JSON.stringify(failures)}`);
      assert.ok(first.includes(`?x`), `${field} with ${JSON.stringify(b)}: ${JSON.stringify(first)}`);
      assert.ok(oneLine(records[0].id), JSON.stringify(records[0]));
    }
    // A line number that is not one is not printed as given.
    assert.ok(oneLine(secretFindings({ findings: [{ ...f, startLine: `3${b}x` }] }, "/srv/proj").failures[0].split("\n")[0]));
  }
});

// Through the whole check run, with the dependency and secret controls answering as they would with
// more findings than 1,200 characters of their answer can show.
const tool = (out) => ({ server: { call: async () => JSON.stringify(out, null, 2) } });

test("a dependency finding cut to fit still ends with the fixed versions, and every secret finding is named", async () => {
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
    // Every credential is named, each file on its own line, none cut: twenty files, twenty lines.
    const lines = r.failures.filter((f) => f.startsWith("scan_path:"));
    assert.equal(lines.length, 20, lines.join("\n"));
    for (let i = 0; i < 20; i++) assert.ok(lines.some((l) => l.startsWith(`scan_path: src/conf${i}.py: 1 hardcoded credential(s) — line ${i + 1} (generic-api-key).`)), `conf${i}`);
    assert.ok(sec.endsWith(`\n20 hardcoded credential(s) in 20 file(s), one line per file.\n${REMEDY}`), sec);
    assert.equal(r.records.filter((x) => x.check === "scan_path").length, 20);
    assert.equal(r.failures.filter((f) => f.startsWith("check_dependencies:")).length, 1);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
