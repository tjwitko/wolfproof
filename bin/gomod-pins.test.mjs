// Through the CLI: a module a go.mod requires, with no go.sum. From `go 1.17` on, go.mod lists the
// whole build list at the versions that build, so a high finding at one of them blocks as a go.sum's
// would. Below 1.17 it does not, and the finding stays an advisory.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, mkdirSync, rmSync, realpathSync } from "fs";
import { tmpdir } from "os";
import path from "path";
import { spawnSync } from "child_process";
import { fileURLToPath } from "url";

import { parseGoMod, prunedGoLine, goModPins, goModPinned } from "../agent/gomod-pins.mjs";

const CLI = fileURLToPath(new URL("./validate.mjs", import.meta.url));

// osv-scanner's part, with no network: every go.mod's requires and replacements, as osv-scanner reads
// them (a module replaced by a version is reported at the replacement, one replaced by a directory not at
// all, as osv-scanner 2.4 does), and the standard library at the go line's version. A high finding in any module whose path holds "vuln", and in the standard library.
const STUB = `#!/usr/bin/env node
const fs = require("fs"), path = require("path");
const args = process.argv.slice(2);
if (args[0] === "--version") { console.log("osv-scanner version: 2.4.0"); process.exit(0); }
const locks = args.filter((a, i) => args[i - 1] === "-L");
const walk = (d) => fs.readdirSync(d, { withFileTypes: true }).flatMap((e) => e.name === ".git" ? [] : e.isDirectory() ? walk(path.join(d, e.name)) : e.isFile() && e.name === "go.mod" ? [path.join(d, e.name)] : []);
const files = locks.length ? locks : walk(args[args.indexOf("-r") + 1]);
if (!files.length) process.exit(128);
const of = (name, version) => { const bad = name === "stdlib" || name.includes("vuln"); return { package: { name, version, ecosystem: "Go" }, vulnerabilities: bad ? [{ id: "STUB-" + name.replace(/\\W/g, "-"), affected: [] }] : [], groups: bad ? [{ ids: ["STUB-" + name.replace(/\\W/g, "-")], max_severity: "8.0" }] : [] }; };
const results = files.map((f) => {
  const t = fs.readFileSync(f, "utf8").replace(/\\/\\/.*$/gm, "");
  const req = new Map();
  for (const m of t.matchAll(/^\\s*(?:require\\s+)?([a-z0-9.]+\\/[\\w./-]+)\\s+(v[\\w.+-]+)\\s*$/gm)) req.set(m[1], m[2]);
  for (const m of t.matchAll(/^\\s*(?:replace\\s+)?([a-z0-9.]+\\/[\\w./-]+)(?:\\s+v\\S+)?\\s+=>\\s+([a-z0-9.]+\\/[\\w./-]+)\\s+(v[\\w.+-]+)\\s*$/gm)) { req.delete(m[1]); req.set(m[2], m[3]); }
  for (const m of t.matchAll(/^\\s*(?:replace\\s+)?([a-z0-9.]+\\/[\\w./-]+)(?:\\s+v\\S+)?\\s+=>\\s+\\.{1,2}\\/\\S*\\s*$/gm)) req.delete(m[1]);
  const go = /^go\\s+(\\S+)/m.exec(t);
  const pkgs = [...req].map(([n, v]) => of(n, v.replace(/^v/, "")));
  if (go) pkgs.push(of("stdlib", go[1]));
  return { source: { path: f, type: "lockfile" }, packages: pkgs };
}).filter((x) => x.packages.length);
console.log(JSON.stringify({ results }));
process.exit(results.some((x) => x.packages.some((p) => p.groups.length)) ? 1 : 0);
`;
const bin = realpathSync(mkdtempSync(path.join(tmpdir(), "gomod-stub-")));
writeFileSync(path.join(bin, "osv-scanner"), STUB, { mode: 0o755 });
test.after(() => rmSync(bin, { recursive: true, force: true }));

// No .go file in any of them: the rule is about go.mod, and a .go file would start a real Go build.
function gate(files) {
  const dir = realpathSync(mkdtempSync(path.join(tmpdir(), "gomod-pins-")));
  const git = (...a) => spawnSync("git", ["-C", dir, "-c", "user.email=t@example.invalid", "-c", "user.name=t", "-c", "commit.gpgsign=false", ...a], { encoding: "utf8" });
  try {
    for (const [rel, text] of Object.entries(files)) {
      mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
      writeFileSync(path.join(dir, rel), text);
    }
    git("init", "-q", "-b", "main");
    git("add", "-A");
    git("commit", "-qm", "x");
    const r = spawnSync(process.execPath, [CLI, dir, "--json"], { encoding: "utf8", timeout: 300_000, maxBuffer: 1 << 26, env: { ...process.env, PATH: `${bin}${path.delimiter}${process.env.PATH}` } });
    let doc = null;
    try {
      doc = JSON.parse(r.stdout);
    } catch {
      /* the assertions say what came instead */
    }
    assert.ok(doc, `no verdict: ${r.stdout}${r.stderr}`.slice(0, 800));
    const deps = (xs) => (xs || []).map((x) => (typeof x === "string" ? x : x.message)).filter((m) => m.startsWith("check_dependencies"));
    return { code: r.status, out: `${r.stdout}${r.stderr}`, findings: deps(doc.findings).join("\n"), advisories: deps(doc.advisories).join("\n") };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

const gomod = (goLine, body) => `module example.com/app\n\n${goLine ? `go ${goLine}\n\n` : ""}${body}`;

test("a finding in a module a go 1.17-or-later go.mod requires blocks with no go.sum, through the CLI", () => {
  for (const goLine of ["1.17", "1.22", "1.27.1"]) {
    const r = gate({ "go.mod": gomod(goLine, "require example.com/vuln v1.2.3\n") });
    assert.equal(r.code, 1, `${goLine}: ${r.out.slice(0, 900)}`);
    assert.match(r.findings, /STUB-example-com-vuln/, goLine);
    // The standard library's version is the go line's lowest, not what builds: it stays an advisory.
    assert.doesNotMatch(r.findings, /STUB-stdlib/, goLine);
    assert.match(r.advisories, /NOT BLOCKING: no lockfile, [\s\S]*none pins at that version: Go\/stdlib@/, goLine);
  }
});

test("an indirect require, one in a block, and a replacement's version block, through the CLI", () => {
  const indirect = gate({ "go.mod": gomod("1.22", "require (\n\texample.com/ok v1.0.0\n\texample.com/vuln v1.2.3 // indirect\n)\n") });
  assert.equal(indirect.code, 1, indirect.out.slice(0, 900));
  assert.match(indirect.findings, /STUB-example-com-vuln/);
  const replaced = gate({ "go.mod": gomod("1.22", "require example.com/lib v1.0.0\n\nreplace example.com/lib => example.com/vulnfork v0.9.0\n") });
  assert.equal(replaced.code, 1, replaced.out.slice(0, 900));
  assert.match(replaced.findings, /STUB-example-com-vulnfork/);
});

test("a module a replace takes out of the build does not make another go.mod's finding block, through the CLI", () => {
  // osv-scanner reports a replaced module at its replacement or not at all, so a finding at the replaced
  // version comes from another go.mod: here one below 1.17, which is an advisory.
  for (const replace of ["replace example.com/vuln => ./local", "replace example.com/vuln v1.0.0 => ./local", "replace example.com/vuln => example.com/ok v1.0.1"]) {
    const r = gate({
      "go.mod": gomod("1.16", "require example.com/vuln v1.0.0\n"),
      "svc/go.mod": `module example.com/svc\n\ngo 1.22\n\nrequire example.com/vuln v1.0.0\n\n${replace}\n`,
      "svc/local/go.mod": "module example.com/vuln\n\ngo 1.22\n",
    });
    assert.equal(r.code, 0, `${replace}: ${r.out.slice(0, 900)}`);
    assert.equal(r.findings, "", replace);
    assert.match(r.advisories, /^check_dependencies: \d+ finding\(s\) at or above high severity — NOT BLOCKING: no lockfile/m, replace);
  }
  // What a replace builds instead still counts: the same module at the same vulnerable version, with or
  // without the version it replaces, and another module at a vulnerable one.
  for (const replace of ["replace example.com/vuln => example.com/vuln v1.0.0", "replace example.com/vuln v1.0.0 => example.com/vuln v1.0.0", "replace example.com/vuln => example.com/vulnfork v1.0.0"]) {
    const r = gate({ "go.mod": gomod("1.22", `require example.com/vuln v1.0.0\n\n${replace}\n`) });
    assert.equal(r.code, 1, `${replace}: ${r.out.slice(0, 900)}`);
    assert.match(r.findings, /STUB-example-com-vuln/, replace);
  }
  // A replace of another version leaves the required one in the build.
  const other = gate({
    "go.mod": gomod("1.16", "require example.com/vuln v1.0.0\n"),
    "svc/go.mod": "module example.com/svc\n\ngo 1.22\n\nrequire example.com/vuln v1.0.0\n\nreplace example.com/vuln v0.9.0 => ./local\n",
  });
  assert.equal(other.code, 1, other.out.slice(0, 900));
});

test("a go.mod below go 1.17, or with no go line, stays an advisory, through the CLI", () => {
  for (const goLine of ["1.16", "1.12", null]) {
    const r = gate({ "go.mod": gomod(goLine, "require example.com/vuln v1.2.3\n") });
    assert.equal(r.code, 0, `${goLine}: ${r.out.slice(0, 900)}`);
    assert.equal(r.findings, "", String(goLine));
    assert.match(r.advisories, /^check_dependencies: \d+ finding\(s\) at or above high severity — NOT BLOCKING: no lockfile/m, String(goLine));
  }
});

test("each go.mod is judged on its own go line and for its own requires, through the CLI", () => {
  const r = gate({
    "go.mod": gomod("1.16", "require example.com/vulnold v1.0.0\n"),
    "svc/go.mod": "module example.com/svc\n\ngo 1.22\n\nrequire example.com/vulnnew v2.0.0\n",
  });
  assert.equal(r.code, 1, r.out.slice(0, 900));
  assert.match(r.findings, /STUB-example-com-vulnnew/);
  assert.doesNotMatch(r.findings, /STUB-example-com-vulnold/);
  assert.match(r.advisories, /Go\/example\.com\/vulnold@1\.0\.0: STUB-example-com-vulnold/);
});

test("with a go.sum the verdict is as it was, and a clean go.mod passes, through the CLI", () => {
  const summed = gate({ "go.mod": gomod("1.16", "require example.com/vuln v1.2.3\n"), "go.sum": "" });
  assert.equal(summed.code, 1, summed.out.slice(0, 900));
  assert.doesNotMatch(summed.advisories, /NOT BLOCKING/);
  const clean = gate({ "go.mod": "module example.com/app\n\nrequire example.com/ok v1.0.0\n" });
  assert.equal(clean.code, 0, clean.out.slice(0, 900));
});

test("go.mod is read the way the go command writes it", () => {
  const m = parseGoMod(
    "module example.com/app // c\n\ngo 1.22.0\n\ntoolchain go1.27.1\n\nrequire (\n\texample.com/a v1.0.0\n\t\"example.com/b\" v0.1.0 // indirect\n)\n\nrequire example.com/c v2.0.0+incompatible\n\n" +
      "replace example.com/a v1.0.0 => example.com/a2 v1.0.1\nreplace example.com/d => ./local\n/* replace example.com/x => example.com/y v9.9.9 */\n"
  );
  assert.equal(m.go, "1.22.0");
  assert.deepEqual(m.requires.map((r) => `${r.module}@${r.version}`), ["example.com/a@v1.0.0", "example.com/b@v0.1.0", "example.com/c@v2.0.0+incompatible"]);
  assert.deepEqual(m.replaces.map((r) => `${r.module}@${r.version}`), ["example.com/a2@v1.0.1"]);
  assert.deepEqual(m.replaced.map((r) => `${r.module}@${r.version}`), ["example.com/a@v1.0.0", "example.com/d@null"]);
  assert.deepEqual(["1.17", "1.17.3", "1.22", "2.0"].map(prunedGoLine), [true, true, true, true]);
  assert.deepEqual(["1.16", "1.9", null, "", "x"].map(prunedGoLine), [false, false, false, false, false]);
  const pins = [{ manifest: "go.mod", versions: m.requires }];
  assert.equal(goModPinned(pins, { ecosystem: "Go", package: "example.com/c", version: "2.0.0" }), true);
  assert.equal(goModPinned(pins, { ecosystem: "Go", package: "example.com/a", version: "1.0.1" }), false);
  assert.equal(goModPinned(pins, { ecosystem: "PyPI", package: "example.com/a", version: "1.0.0" }), false);
  const dir = realpathSync(mkdtempSync(path.join(tmpdir(), "gomod-walk-")));
  try {
    for (const [rel, t] of Object.entries({ "go.mod": "module a\n\ngo 1.16\n", "x/go.mod": "module b\n\ngo 1.21\n\nrequire example.com/z v1.0.0\n", "node_modules/m/go.mod": "module c\n\ngo 1.22\n\nrequire example.com/q v1.0.0\n", "x/testdata/mod/go.mod": "module d\n\ngo 1.22\n\nrequire example.com/vuln v1.0.0\n" })) {
      mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
      writeFileSync(path.join(dir, rel), t);
    }
    assert.deepEqual(goModPins(dir), [{ manifest: "x/go.mod", versions: [{ module: "example.com/z", version: "v1.0.0" }] }]);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
