// Through the CLI: a requirement pinned with `==` in a requirements file, with no lockfile. pip installs
// exactly that version, so a high finding in it blocks as a lockfile's would. What the pinned packages
// require is not pinned by the file, and stays an advisory.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, mkdirSync, rmSync, realpathSync } from "fs";
import { tmpdir } from "os";
import path from "path";
import { spawnSync } from "child_process";
import { fileURLToPath } from "url";

const CLI = fileURLToPath(new URL("./validate.mjs", import.meta.url));

// osv-scanner's part, as requirements-lowest-version.test.mjs has it: a high finding in jinja2, flask,
// torch and sphinx at any version, and sphinx resolving jinja2 2.9.6, as osv-scanner resolves what a
// pin requires at the oldest version that satisfies it. It reads a pin's extras, as osv-scanner does.
const STUB = `#!/usr/bin/env node
const fs = require("fs"), path = require("path");
const args = process.argv.slice(2);
if (args[0] === "--version") { console.log("osv-scanner version: 2.4.0"); process.exit(0); }
const locks = args.filter((a, i) => args[i - 1] === "-L");
const walk = (d) => fs.readdirSync(d, { withFileTypes: true }).flatMap((e) => e.name === ".git" ? [] : e.isDirectory() ? walk(path.join(d, e.name)) : e.isFile() && /requirements.*\\.txt$/.test(e.name) ? [path.join(d, e.name)] : []);
const files = locks.length ? locks : walk(args[args.indexOf("-r") + 1]);
if (!files.length) process.exit(128);
const high = { jinja2: 1, flask: 1, torch: 1, sphinx: 1 };
const of = (name, version) => ({ package: { name, version, ecosystem: "PyPI" }, vulnerabilities: high[name] ? [{ id: "STUB-" + name, affected: [] }] : [], groups: high[name] ? [{ ids: ["STUB-" + name], max_severity: "8.0" }] : [] });
const results = files.map((f) => ({ source: { path: f, type: "lockfile" }, packages: [...new Set(fs.readFileSync(f, "utf8").split("\\n").flatMap((l) => { const m = /^([\\w.-]+)(?:\\[[^\\]]*\\])?\\s*===?\\s*([^\\s,;]+)/.exec(l); return m ? [m[1].toLowerCase() + " " + m[2]] : []; }))].map((x) => x.split(" ")).flatMap(([n, v]) => [of(n, v), ...(n === "sphinx" ? [of("jinja2", "2.9.6")] : [])]) })).filter((x) => x.packages.length);
console.log(JSON.stringify({ results }));
process.exit(results.some((x) => x.packages.some((p) => p.groups.length)) ? 1 : 0);
`;
const bin = realpathSync(mkdtempSync(path.join(tmpdir(), "req-stub-")));
writeFileSync(path.join(bin, "osv-scanner"), STUB, { mode: 0o755 });
test.after(() => rmSync(bin, { recursive: true, force: true }));

function gate(files) {
  const dir = realpathSync(mkdtempSync(path.join(tmpdir(), "req-exact-")));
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
    return { code: r.status, out: `${r.stdout}${r.stderr}`, findings: deps(doc.findings), advisories: deps(doc.advisories), couldNotRun: deps(doc.couldNotRun) };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

// No .py file: the rule reads requirements files, and a .py file starts ruff, which CI does not have.
const APP = {};

test("a finding in a requirement pinned with == blocks with no lockfile, through the CLI", () => {
  for (const line of ["jinja2==2.4.1", "Jinja2[i18n]==2.4.1; python_version >= \"3.0\"", "jinja2 == 2.4.1  # pinned", "jinja2===2.4.1", "jinja2==2.4.1.0"]) {
    const r = gate({ "requirements.txt": `${line}\n`, ...APP });
    assert.equal(r.code, 1, `${line}: ${r.out.slice(0, 900)}`);
    assert.equal(r.findings.length, 1, line);
    assert.match(r.findings[0], /^check_dependencies: PyPI\/[Jj]inja2@2\.4\.1(\.0)?(, declared by this project)?: 1 advisory — STUB-jinja2[^\n]*\n1 finding\(s\) at or above high severity, in 1 package\(s\)/, line);
    assert.doesNotMatch(r.advisories.join("\n"), /NOT BLOCKING/, line);
  }
  // Under another directory, and in a requirements file by another name.
  for (const at of ["svc/requirements.txt", "requirements-prod.txt", "requirements/base.txt"]) {
    const r = gate({ [at]: "jinja2==2.4.1\n", ...APP });
    assert.equal(r.code, 1, at);
    assert.match(r.findings.join("\n"), /STUB-jinja2/, at);
  }
});

test("what a pin requires is not pinned by it, and stays an advisory, through the CLI", () => {
  const r = gate({ "requirements.txt": "sphinx==4.0.0\n", ...APP });
  assert.equal(r.code, 1, r.out.slice(0, 900));
  assert.match(r.findings.join("\n"), /^check_dependencies: PyPI\/sphinx@4\.0\.0[^\n]*: 1 advisory — STUB-sphinx[^\n]*\n1 finding\(s\) at or above high severity in packages a requirements file pins with ==, or a go\.mod of go 1\.17 or later requires, in 1 package\(s\)/m);
  assert.doesNotMatch(r.findings.join("\n"), /STUB-jinja2/);
  assert.match(r.advisories.join("\n"), /^check_dependencies: 1 finding\(s\) at or above high severity — NOT BLOCKING: no lockfile, [\s\S]*these are in packages none pins at that version: PyPI\/jinja2@2\.9\.6: STUB-jinja2\./m);
  // The transitive one is not pinned by another file's pin at another version either.
  const other = gate({ "requirements.txt": "sphinx==4.0.0\n", "requirements-dev.txt": "jinja2==3.1.0\n", ...APP });
  assert.match(other.advisories.join("\n"), /none pins at that version: PyPI\/jinja2@2\.9\.6/);
  // And a pin of it at that version makes it one.
  const same = gate({ "requirements.txt": "sphinx==4.0.0\njinja2==2.9.6\n", ...APP });
  assert.equal(same.findings.length, 2, same.findings.join("\n"));
  assert.match(same.findings.join("\n"), /^check_dependencies: PyPI\/jinja2@2\.9\.6[^\n]*STUB-jinja2/m);
  assert.match(same.findings.join("\n"), /^check_dependencies: PyPI\/sphinx@4\.0\.0[^\n]*STUB-sphinx/m);
  assert.doesNotMatch(same.advisories.join("\n"), /NOT BLOCKING/);
});

test("a range, a wildcard and a version from the environment are not pins, through the CLI", () => {
  for (const line of ["jinja2==2.4.*", "jinja2>=2.4.1,<2.5"]) {
    const r = gate({ "requirements.txt": `${line}\n`, ...APP });
    // That file does not pin, and blocks for it (requirements-unpinned.test.mjs); its CVE does not.
    assert.ok(r.findings.every((f) => /do not pin every requirement/.test(f)), `${line}: ${r.out.slice(0, 900)}`);
    assert.match(r.advisories.join("\n"), /jinja2@2\.4(\.1)? in requirements\.txt: STUB-jinja2/, line);
  }
  const env = gate({ "requirements.txt": "jinja2==${JINJA_VERSION}\n", ...APP });
  assert.doesNotMatch(env.findings.join("\n"), /STUB-jinja2/, env.out.slice(0, 900));
});

test("with a lockfile, and with no finding, the verdict is as it was, through the CLI", () => {
  const locked = gate({ "requirements.txt": "sphinx==4.0.0\n", "pylock.toml": "lock-version = \"1.0\"\n", ...APP });
  assert.equal(locked.code, 1);
  assert.doesNotMatch(locked.findings.join("\n"), /pins with ==/);
  assert.doesNotMatch(locked.advisories.join("\n"), /NOT BLOCKING/);
  const clean = gate({ "requirements.txt": "six==1.16.0\n", ...APP });
  assert.equal(clean.code, 0, clean.out.slice(0, 900));
  assert.deepEqual(clean.findings, []);
});
