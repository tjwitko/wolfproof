// Through the CLI, with the controls as pinned: the directories of downloaded module sources that
// dep-audit and identity-guard leave out by name where git does not say which files are the project's own.
// They report it as skippedByName, and nothing here read it. osv-scanner is a stub, so the test needs no
// network. Exit codes are not asserted: a machine without one of the tools is exit 3 for that alone.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, mkdirSync, rmSync, realpathSync } from "fs";
import { tmpdir } from "os";
import path from "path";
import { spawnSync } from "child_process";
import { fileURLToPath } from "url";

import { skippedByNameAdvisory } from "../lib/gate-core.mjs";

const CLI = fileURLToPath(new URL("./validate.mjs", import.meta.url));

// osv-scanner 2's part: a package with a high finding in each package-lock.json it is given or finds, less
// the directories it is told to leave out.
const STUB = `#!/usr/bin/env node
const fs = require("fs"), path = require("path");
const args = process.argv.slice(2);
if (args[0] === "--version") { console.log("osv-scanner version: 2.4.0"); process.exit(0); }
const out = args.filter((a) => a.startsWith("--experimental-exclude")).map((a) => a.split("=")[1]).concat(args.filter((a, i) => args[i - 1] === "--experimental-exclude")).filter(Boolean).map((a) => a.replace(/^.*[:\\/]/, ""));
const locks = args.filter((a, i) => args[i - 1] === "-L" || args[i - 1] === "--lockfile");
const left = (n) => out.some((o) => o.includes(n) || (n.startsWith(".") && o.includes(n.slice(1))));
const walk = (d) => fs.readdirSync(d, { withFileTypes: true }).flatMap((e) => e.name === ".git" || left(e.name) ? [] : e.isDirectory() ? walk(path.join(d, e.name)) : e.name === "package-lock.json" ? [path.join(d, e.name)] : []);
const roots = args.filter((a) => !a.startsWith("-") && fs.existsSync(a) && fs.statSync(a).isDirectory());
const files = locks.length ? locks : roots.flatMap(walk);
if (!files.length) process.exit(128);
console.log(JSON.stringify({ results: files.map((f) => ({ source: { path: f, type: "lockfile" }, packages: Object.entries(JSON.parse(fs.readFileSync(f, "utf8")).packages).filter(([k]) => k).map(([k, p]) => ({ package: { name: k.replace("node_modules/", ""), version: p.version, ecosystem: "npm" }, vulnerabilities: k.endsWith("lodash") ? [{ id: "STUB-lodash", affected: [] }] : [], groups: k.endsWith("lodash") ? [{ ids: ["STUB-lodash"], max_severity: "8.0" }] : [] })) })) }));
process.exit(1);
`;
const bin = realpathSync(mkdtempSync(path.join(tmpdir(), "skipped-stub-")));
writeFileSync(path.join(bin, "osv-scanner"), STUB, { mode: 0o755 });
test.after(() => rmSync(bin, { recursive: true, force: true }));

const lock = (name, version) => `${JSON.stringify({ name: "a", version: "1.0.0", lockfileVersion: 3, packages: { "": { name: "a", version: "1.0.0", dependencies: { [name]: version } }, [`node_modules/${name}`]: { version, resolved: `https://registry.npmjs.org/${name}/-/${name}-${version}.tgz`, integrity: "sha512-x" } } }, null, 2)}\n`;
const DEPLOYMENT = "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: inflate\nspec:\n  selector:\n    matchLabels: { app: inflate }\n  template:\n    metadata:\n      labels: { app: inflate }\n    spec:\n      containers:\n        - name: c\n          image: example.com/c:1.0.0\n";
const OWN = { "package.json": '{"name":"a","version":"1.0.0","dependencies":{"left-pad":"1.3.0"}}\n', "package-lock.json": lock("left-pad", "1.3.0"), "index.js": 'module.exports = require("left-pad");\n' };
const M = "terraform/.external_modules/github.com/acme/mod/0123abc";
const MODULE = { [`${M}/examples/package-lock.json`]: lock("lodash", "4.17.4"), [`${M}/examples/inflate.yaml`]: DEPLOYMENT };

/** The run's findings and advisories of the two checks: `tracked` committed in a repository (or no repository for null), then `files` written. */
function gate(tracked, files) {
  const dir = realpathSync(mkdtempSync(path.join(tmpdir(), "skipped-cli-")));
  const write = (o) => {
    for (const [rel, text] of Object.entries(o)) {
      mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
      writeFileSync(path.join(dir, rel), text);
    }
  };
  try {
    if (tracked) {
      write(tracked);
      for (const a of [["init", "-q", "-b", "main"], ["add", "-A", "-f"], ["commit", "-qm", "x"]]) {
        const r = spawnSync("git", ["-C", dir, "-c", "user.email=t@example.invalid", "-c", "user.name=t", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", ...a], { encoding: "utf8" });
        assert.equal(r.status, 0, r.stderr);
      }
    }
    write(files);
    const env = { ...process.env, PATH: `${bin}${path.delimiter}${process.env.PATH}` };
    for (const k of ["DEP_AUDIT_SERVER", "IDENTITY_GUARD_SERVER", "GIT_DIR", "GIT_WORK_TREE"]) delete env[k];
    const r = spawnSync(process.execPath, [CLI, dir, "--json"], { encoding: "utf8", timeout: 300_000, maxBuffer: 1 << 26, env });
    let doc = null;
    try {
      doc = JSON.parse(r.stdout);
    } catch {
      /* the assertion says what came instead */
    }
    assert.ok(doc?.validatorsRun?.includes("check_dependencies") && doc.validatorsRun.includes("check_auth_posture"), `${r.stdout}${r.stderr}`.slice(0, 900));
    const of = (xs) => (xs || []).map((x) => (typeof x === "string" ? x : x.message)).filter((m) => /^(?:check_dependencies|workload identity)/.test(m)).join("\n");
    return { findings: of(doc.findings), advisories: of(doc.advisories) };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

const DEPS = /^check_dependencies: 1 directory of downloaded module sources left out by name and nothing in them scanned, since git did not say which files there are the project's own — terraform\/\.external_modules\. /m;
const IDENTITY = /^workload identity: 1 directory of downloaded module sources left out by name and nothing in them checked, since git did not say which files there are the project's own — terraform\/\.external_modules\. /m;

test("with no repository, the directories left out by name are named by both checks, through the CLI", () => {
  const r = gate(null, { ...OWN, ...MODULE });
  assert.match(r.advisories, DEPS);
  assert.match(r.advisories, IDENTITY);
  assert.equal(r.findings, "");
  // A directory that is not one of them is read, and nothing is said.
  const none = gate(null, { ...OWN, "k8s/inflate.yaml": DEPLOYMENT, "svc/package-lock.json": lock("lodash", "4.17.4"), "svc/package.json": '{"name":"a","version":"1.0.0","dependencies":{"lodash":"4.17.4"}}\n' });
  assert.doesNotMatch(none.advisories, /left out by name/);
  assert.match(none.findings, /STUB-lodash/);
  assert.match(none.findings, /^workload identity: k8s\/inflate\.yaml/m);
});

test("in a repository, what a tool downloaded is not the project's, what git tracks there is, and nothing is said, through the CLI", () => {
  const downloaded = gate(OWN, MODULE);
  assert.deepEqual([downloaded.findings, /left out by name/.test(downloaded.advisories)], ["", false]);
  const committed = gate({ ...OWN, ...MODULE }, {});
  assert.doesNotMatch(committed.advisories, /left out by name/);
  assert.match(committed.findings, /STUB-lodash/);
  assert.match(committed.findings, /^workload identity: terraform\/\.external_modules\/github\.com\/acme\/mod\/0123abc\/examples\/inflate\.yaml/m);
});

test("skippedByName of any shape is said, and none is not", () => {
  const line = (s) => skippedByNameAdvisory("check_dependencies", "nothing in them scanned", s === undefined ? {} : { skippedByName: s });
  for (const s of [undefined, null, { directories: [] }]) assert.equal(line(s), null, JSON.stringify(s));
  assert.equal(skippedByNameAdvisory("x", "y", null), null);
  assert.match(line({ directories: ["a/.terraform", ".external_modules"], why: "x" }), /^check_dependencies: 2 directories of .* — a\/\.terraform, \.external_modules\. /);
  assert.match(line({ directories: Array.from({ length: 11 }, (_, i) => `d${i}`) }), /^check_dependencies: 11 directories .* — d0, .*d7, \+3 more\. /);
  for (const s of [true, "x", {}, [], ["a"], { directories: "a" }]) assert.match(line(s), /^check_dependencies: some directories of downloaded module sources left out by name/, JSON.stringify(s));
  assert.match(line({ directories: [1] }), /^check_dependencies: 1 directory of /);
  // A name is never a line of the report's.
  assert.doesNotMatch(line({ directories: ["a\nBLOCKING : none/.external_modules"] }), /\n/);
});
