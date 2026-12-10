import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync, realpathSync } from "fs";
import { tmpdir } from "os";
import path from "path";

import { validateProject } from "./gate-core.mjs";
import { dependencyLines, distinctFindings, secretFindings } from "./fix-hints.mjs";

const REMEDY = "Move the value out of the file and reference it indirectly.";

test("the dependency lines: one per package, every advisory named with its score and summary, and the versions that fix it", () => {
  const lines = dependencyLines(
    [
      { ecosystem: "npm", package: "lodash", version: "4.17.4", id: "A", cvssScore: "9.1", summary: "Prototype pollution", fixedVersion: "4.17.12", direct: true },
      { ecosystem: "npm", package: "lodash", version: "4.17.4", id: "B", fixedVersion: "4.17.21" },
      { ecosystem: "npm", package: "left-pad", version: "1.0.0", id: "D", unscored: true },
      { ecosystem: "PyPI", package: "jinja2", version: "2.10", id: "E", fixedVersion: "2.10.1", in: "requirements.txt" },
      { ecosystem: "PyPI", package: "jinja2", version: "2.10", id: "F", summary: "x".repeat(130), in: "requirements.txt" },
    ],
    { total: "5 finding(s)", after: "Advice." }
  );
  assert.deepEqual(lines, [
    "check_dependencies: PyPI/jinja2@2.10 in requirements.txt: 2 advisories — E; F: " + "x".repeat(120) + "…. Fixed in 2.10.1 (one advisory has no fix published); raise it to that version or later.\n" +
      "5 finding(s), in 3 package(s), one line per package. Advice.",
    "check_dependencies: npm/left-pad@1.0.0: 1 advisory — D (no severity score). No fixed version published.",
    "check_dependencies: npm/lodash@4.17.4, declared by this project: 2 advisories — A (CVSS 9.1): Prototype pollution; B. Fixed in 4.17.12, 4.17.21; raise it to the latest of these or later.",
  ]);
  assert.deepEqual(dependencyLines([]), []);
  // No cap: forty packages, forty lines.
  const many = Array.from({ length: 40 }, (_, i) => ({ ecosystem: "npm", package: `p${String(i).padStart(2, "0")}`, version: "1.0.0", id: `X${i}`, fixedVersion: "1.0.1" }));
  const all = dependencyLines(many);
  assert.equal(all.length, 40);
  assert.match(all.at(-1), /^check_dependencies: npm\/p39@1\.0\.0: 1 advisory — X39\. Fixed in 1\.0\.1/);
});

test("a package is one line whatever files it is in, and an advisory found twice is listed and counted once", () => {
  // osv-scanner reports a package once for each lockfile that holds it: the same advisory arrived twice.
  const twice = [
    { ecosystem: "npm", package: "proxy-addr", version: "2.0.7", advisory: "GHSA-jqcg-44mw-7w3h", cvssScore: "9.1", fixedVersion: "2.0.8" },
    { ecosystem: "npm", package: "proxy-addr", version: "2.0.7", advisory: "GHSA-jqcg-44mw-7w3h", cvssScore: "9.1", fixedVersion: "2.0.8" },
  ];
  const [one, ...rest] = dependencyLines(twice);
  assert.equal(rest.length, 0);
  assert.match(one, /^check_dependencies: npm\/proxy-addr@2\.0\.7: 1 advisory — GHSA-jqcg-44mw-7w3h \(CVSS 9\.1\)\. Fixed in 2\.0\.8;/);
  assert.match(one, /\n1 finding\(s\), in 1 package\(s\)/);
  assert.equal(distinctFindings(twice).length, 1);
  // NuGet names the project files each advisory was found through, and they can differ by advisory.
  const nuget = [
    { ecosystem: "NuGet", package: "Newtonsoft.Json", version: "12.0.3", advisory: "GHSA-a", fixedVersion: "13.0.1", in: ["Api.csproj"] },
    { ecosystem: "NuGet", package: "Newtonsoft.Json", version: "12.0.3", advisory: "GHSA-b", fixedVersion: "13.0.1", in: ["Api.csproj", "Web.csproj"] },
  ];
  const lines = dependencyLines(nuget);
  assert.equal(lines.length, 1, lines.join("\n"));
  assert.match(lines[0], /^check_dependencies: NuGet\/Newtonsoft\.Json@12\.0\.3 in Api\.csproj, Web\.csproj: 2 advisories — GHSA-a; GHSA-b\./);
  assert.match(lines[0], /\n2 finding\(s\), in 1 package\(s\)/);
  // The same package in two package.json files with no lockfile: one line, both files, one suffix.
  const lockless = ["a/package.json", "b/package.json"].map((m) => ({ ecosystem: "npm", package: "lodash", version: "4.17.20", advisory: "GHSA-c", in: m }));
  const [both] = dependencyLines(lockless, { inSuffix: ", no lockfile" });
  assert.match(both, /^check_dependencies: npm\/lodash@4\.17\.20 in a\/package\.json, b\/package\.json, no lockfile: 1 advisory — GHSA-c\. No fixed version published\./);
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
  const dep = { ecosystem: "npm", package: "lodash", version: "4.17.4", id: "GHSA-1", summary: "s", fixedVersion: "4.17.21", in: "a.json" };
  for (const b of BREAKS) {
    for (const field of ["ecosystem", "package", "version", "id", "summary", "fixedVersion", "in"]) {
      const lines = dependencyLines([{ ...dep, [field]: `${dep[field]}${b}x` }]);
      const line = lines[0].split("\n")[0];
      assert.ok(oneLine(line) && lines.length === 1, `${field} with ${JSON.stringify(b)}: ${JSON.stringify(lines)}`);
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

test("every dependency finding and every secret finding is named, one line per package and per file", async () => {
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
    const deps = r.failures.filter((f) => f.startsWith("check_dependencies:"));
    const sec = r.failures.find((f) => f.startsWith("scan_path:"));
    assert.ok(deps.length && sec, r.failures.join("\n---\n"));
    // Every package on its own line, with its advisory and fixed version: twelve packages, twelve lines.
    assert.equal(deps.length, 12, deps.join("\n"));
    for (let i = 0; i < 12; i++) {
      const id = `GHSA-0000-0000-00${String(i).padStart(2, "0")}`;
      assert.ok(deps.some((l) => l.startsWith(`check_dependencies: npm/pkg${i}@1.0.0: 1 advisory — ${id} (CVSS 9.1): A long enough summary`) && l.split("\n")[0].endsWith(`Fixed in 1.0.${i + 1}; raise it to that version or later.`)), `pkg${i}`);
    }
    assert.match(deps[0], /\n12 finding\(s\) at or above high severity, in 12 package\(s\), one line per package\./);
    // Every credential is named, each file on its own line, none cut: twenty files, twenty lines.
    const lines = r.failures.filter((f) => f.startsWith("scan_path:"));
    assert.equal(lines.length, 20, lines.join("\n"));
    for (let i = 0; i < 20; i++) assert.ok(lines.some((l) => l.startsWith(`scan_path: src/conf${i}.py: 1 hardcoded credential(s) — line ${i + 1} (generic-api-key).`)), `conf${i}`);
    assert.ok(sec.endsWith(`\n20 hardcoded credential(s) in 20 file(s), one line per file.\n${REMEDY}`), sec);
    assert.equal(r.records.filter((x) => x.check === "scan_path").length, 20);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
