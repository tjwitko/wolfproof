// Through the CLI: an advisory with no severity score. The Go vulnerability database scores nothing, so
// a Go finding often has none, and dep-audit before v1.2.0 dropped it at every threshold. dep-audit now
// returns it, marked unscored, and the gate judges it where it would judge a high finding: it blocks
// where that would block, stays an advisory where that would, a snapshot can hold it, and it is never
// called high.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, mkdirSync, rmSync, realpathSync } from "fs";
import { tmpdir } from "os";
import path from "path";
import { spawnSync } from "child_process";
import { fileURLToPath } from "url";

import { classifyAdvisory } from "../lib/advisory-classes.mjs";

const CLI = fileURLToPath(new URL("./validate.mjs", import.meta.url));

// osv-scanner's part, with no network: every go.mod's requires. A module whose path holds "noscore" has
// an advisory with no score, as the Go database's are (an empty max_severity); one whose path holds
// "vuln" has a high one.
const STUB = `#!/usr/bin/env node
const fs = require("fs"), path = require("path");
const args = process.argv.slice(2);
if (args[0] === "--version") { console.log("osv-scanner version: 2.4.0"); process.exit(0); }
const locks = args.filter((a, i) => args[i - 1] === "-L");
const walk = (d) => fs.readdirSync(d, { withFileTypes: true }).flatMap((e) => e.name === ".git" ? [] : e.isDirectory() ? walk(path.join(d, e.name)) : e.isFile() && e.name === "go.mod" ? [path.join(d, e.name)] : []);
const files = (locks.length ? locks : walk(args[args.indexOf("-r") + 1])).filter((f) => f.endsWith("go.mod"));
if (!files.length) process.exit(128);
const of = (name, version) => {
  const score = name.includes("noscore") ? "" : name.includes("vuln") ? "8.0" : null;
  const id = "STUB-" + name.replace(/\\W/g, "-");
  return { package: { name, version, ecosystem: "Go" }, vulnerabilities: score === null ? [] : [{ id, affected: [] }], groups: score === null ? [] : [{ ids: [id], max_severity: score }] };
};
const results = files.map((f) => {
  const t = fs.readFileSync(f, "utf8").replace(/\\/\\/.*$/gm, "");
  const pkgs = [...t.matchAll(/^\\s*(?:require\\s+)?([a-z0-9.]+\\/[\\w./-]+)\\s+(v[\\w.+-]+)\\s*$/gm)].map((m) => of(m[1], m[2].replace(/^v/, "")));
  return { source: { path: f, type: "lockfile" }, packages: pkgs };
}).filter((x) => x.packages.length);
console.log(JSON.stringify({ results }));
process.exit(results.some((x) => x.packages.some((p) => p.groups.length)) ? 1 : 0);
`;
const bin = realpathSync(mkdtempSync(path.join(tmpdir(), "unscored-stub-")));
writeFileSync(path.join(bin, "osv-scanner"), STUB, { mode: 0o755 });
test.after(() => rmSync(bin, { recursive: true, force: true }));
const env = { ...process.env, PATH: `${bin}${path.delimiter}${process.env.PATH}` };

// No .go file in any of them: a .go file would start a real Go build.
function project(files) {
  const dir = realpathSync(mkdtempSync(path.join(tmpdir(), "unscored-")));
  const git = (...a) => spawnSync("git", ["-C", dir, "-c", "user.email=t@example.invalid", "-c", "user.name=t", "-c", "commit.gpgsign=false", ...a], { encoding: "utf8" });
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    writeFileSync(path.join(dir, rel), text);
  }
  git("init", "-q", "-b", "main");
  git("add", "-A");
  git("commit", "-qm", "x");
  const gate = () => {
    const r = spawnSync(process.execPath, [CLI, dir, "--json"], { encoding: "utf8", timeout: 300_000, maxBuffer: 1 << 26, env });
    let doc = null;
    try {
      doc = JSON.parse(r.stdout);
    } catch {
      /* the assertions say what came instead */
    }
    assert.ok(doc, `no verdict: ${r.stdout}${r.stderr}`.slice(0, 800));
    const deps = (xs) => (xs || []).map((x) => (typeof x === "string" ? x : x.message)).filter((m) => m.startsWith("check_dependencies"));
    return { code: r.status, out: `${r.stdout}${r.stderr}`.slice(0, 900), findings: deps(doc.findings).join("\n"), advisories: deps(doc.advisories).join("\n") };
  };
  // The snapshot, committed, as the command says to.
  const known = () => {
    const r = spawnSync(process.execPath, [CLI, "known", dir], { encoding: "utf8", timeout: 300_000, env });
    git("add", "-A");
    git("commit", "-qm", "snapshot");
    return r;
  };
  // A change after the snapshot, committed.
  const write = (rel, text) => {
    writeFileSync(path.join(dir, rel), text);
    git("add", "-A");
    git("commit", "-qm", "change");
  };
  return { gate, known, write, done: () => rmSync(dir, { recursive: true, force: true }) };
}

const gomod = (goLine, body) => `module example.com/app\n\ngo ${goLine}\n\n${body}`;

test("a finding with no severity score blocks where a high one would, and is not called high, through the CLI", () => {
  // A go.mod of go 1.17 or later fixes what builds; a go.sum makes the scan authoritative outright.
  for (const [label, files] of [
    ["go.mod 1.22", { "go.mod": gomod("1.22", "require example.com/noscore v1.0.0\n") }],
    ["go.sum", { "go.mod": gomod("1.16", "require example.com/noscore v1.0.0\n"), "go.sum": "example.com/noscore v1.0.0/go.mod h1:x\n" }],
  ]) {
    const p = project(files);
    try {
      const r = p.gate();
      assert.equal(r.code, 1, `${label}: ${r.out}`);
      assert.match(r.findings, /^1 finding\(s\) with no severity score \(treated as blocking\)[^\n]*, in 1 package\(s\), one line per package\./m, label);
      // Never "high": none of them has a score.
      assert.doesNotMatch(r.findings, /at or above high/, label);
      assert.match(r.findings, /STUB-example-com-noscore/, label);
    } finally {
      p.done();
    }
  }
});

test("beside a scored finding, the count says how many have no score, through the CLI", () => {
  const p = project({ "go.mod": gomod("1.22", "require (\n\texample.com/noscore v1.0.0\n\texample.com/vuln v1.0.0\n)\n") });
  try {
    const r = p.gate();
    assert.equal(r.code, 1, r.out);
    assert.match(r.findings, /^2 finding\(s\)[^(\n]* \(1 at or above high severity, 1 with no severity score; treated as blocking\), in 2 package\(s\), one line per package\./m);
  } finally {
    p.done();
  }
  // A scored finding alone says nothing about scores: the control did not regress the high case.
  const q = project({ "go.mod": gomod("1.22", "require example.com/vuln v1.0.0\n") });
  try {
    const r = q.gate();
    assert.equal(r.code, 1, r.out);
    assert.match(r.findings, /^1 finding\(s\) at or above high severity[^(\n]*, in 1 package\(s\), one line per package\./m);
    assert.doesNotMatch(r.findings, /no severity score/);
  } finally {
    q.done();
  }
});

test("where a high finding is an advisory, one with no score is too, and says so, through the CLI", () => {
  // go 1.16 and no go.sum: go.mod is not the build list, so nothing it requires blocks.
  const p = project({ "go.mod": gomod("1.16", "require example.com/noscore v1.0.0\n") });
  try {
    const r = p.gate();
    assert.equal(r.code, 0, r.out);
    assert.doesNotMatch(r.findings, /noscore/);
    assert.match(r.advisories, /^check_dependencies: 1 finding\(s\) with no severity score — NOT BLOCKING: .* 1 of them has no severity score, and would block where a high finding does\./m);
    assert.doesNotMatch(r.advisories, /at or above high/);
  } finally {
    p.done();
  }
});

test("a snapshot holds a finding with no severity score, through the CLI", () => {
  const p = project({ "go.mod": gomod("1.22", "require example.com/noscore v1.0.0\n") });
  try {
    assert.equal(p.gate().code, 1);
    const made = p.known();
    assert.ok([0, 3].includes(made.status), `${made.stdout}${made.stderr}`.slice(0, 600));
    const r = p.gate();
    assert.equal(r.code, 0, r.out);
    assert.doesNotMatch(r.findings, /noscore/);
  } finally {
    p.done();
  }
});

test("each form of an unscored count is an advisory the factory still classifies", () => {
  for (const [text, id] of [
    ["check_dependencies: 3 finding(s) at or above high severity — NOT BLOCKING: no lockfile", "deps-unlocked"],
    ["check_dependencies: 17 finding(s) with no severity score — NOT BLOCKING: no lockfile", "deps-unlocked"],
    ["check_dependencies: 2 finding(s) (1 at or above high severity, 1 with no severity score) — NOT BLOCKING: no lockfile", "deps-unlocked"],
    ["check_dependencies: 2 finding(s) with no severity score in requirements a requirements file does not pin, checked at the lowest version each range allows — x", "deps-requirements-lowest"],
    ["check_dependencies: 2 finding(s) in requirements a requirements file does not pin, checked at the lowest version each range allows (1 at or above high severity, 1 with no severity score) — x", "deps-requirements-lowest"],
  ]) {
    assert.deepEqual(classifyAdvisory(text), { id, class: "finding" }, text);
  }
});

test("a mixed count beside findings a snapshot set aside names both kinds and the set-aside ones, through the CLI", () => {
  // The snapshot holds the first high finding; the change then adds one with no score and another high one.
  const p = project({ "go.mod": gomod("1.22", "require example.com/vuln v1.0.0\n") });
  try {
    const made = p.known();
    assert.ok([0, 3].includes(made.status), `${made.stdout}${made.stderr}`.slice(0, 600));
    p.write("go.mod", gomod("1.22", "require (\n\texample.com/vuln v1.0.0\n\texample.com/noscore v1.0.0\n\texample.com/vulntwo v1.0.0\n)\n"));
    const r = p.gate();
    assert.equal(r.code, 1, r.out);
    assert.match(
      r.findings,
      /^2 finding\(s\)[^(\n]* \(1 at or above high severity, 1 with no severity score; treated as blocking\) \(1 more set aside, listed separately\), in 2 package\(s\), one line per package\./m
    );
    assert.doesNotMatch(r.findings, /STUB-example-com-vuln\b(?!two)/);
  } finally {
    p.done();
  }
});
