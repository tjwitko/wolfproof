// Through the CLI: a requirements.txt's ranged and unversioned requirements. osv-scanner matches only
// what a requirements file pins, so `flask>=0.1` and `jinja2` were checked against nothing, and the
// run said nothing about either.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, mkdirSync, rmSync, realpathSync, symlinkSync } from "fs";
import { tmpdir } from "os";
import path from "path";
import { spawnSync } from "child_process";
import { fileURLToPath } from "url";

const CLI = fileURLToPath(new URL("./validate.mjs", import.meta.url));
const MARK = "zq7madeup0123456789abcdef";

// osv-scanner's part, with no network and no database that moves: a requirements file's pins, by the names
// it reads, following no link; a high finding in each of these; and what sphinx requires, which osv-scanner
// resolves to the oldest versions that satisfy it.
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
const results = files.map((f) => ({ source: { path: f, type: "lockfile" }, packages: [...new Set(fs.readFileSync(f, "utf8").split("\\n").flatMap((l) => { const m = /^([\\w.-]+)\\s*===?\\s*([^\\s,;]+)/.exec(l); return m ? [m[1].toLowerCase() + " " + m[2]] : []; }))].map((x) => x.split(" ")).flatMap(([n, v]) => [of(n, v), ...(n === "sphinx" ? [of("jinja2", "2.9.6")] : [])]) })).filter((x) => x.packages.length);
console.log(JSON.stringify({ results }));
process.exit(results.some((x) => x.packages.some((p) => p.groups.length)) ? 1 : 0);
`;
const bin = realpathSync(mkdtempSync(path.join(tmpdir(), "req-stub-")));
writeFileSync(path.join(bin, "osv-scanner"), STUB, { mode: 0o755 });
test.after(() => rmSync(bin, { recursive: true, force: true }));

function gate(files, { links = {}, factory = false } = {}) {
  const dir = realpathSync(mkdtempSync(path.join(tmpdir(), "req-lowest-")));
  const git = (...a) => spawnSync("git", ["-C", dir, "-c", "user.email=t@example.invalid", "-c", "user.name=t", "-c", "commit.gpgsign=false", ...a], { encoding: "utf8" });
  try {
    for (const [rel, text] of Object.entries(files)) {
      mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
      writeFileSync(path.join(dir, rel), text);
    }
    git("init", "-q", "-b", "main");
    for (const [from, to] of Object.entries(links)) symlinkSync(to, path.join(dir, from));
    git("commit", "-qm", "base", "--allow-empty");
    git("add", "-A");
    git("commit", "-qm", "x");
    const r = spawnSync(process.execPath, [CLI, dir, "--json", ...(factory ? ["--factory", "--base=HEAD~1"] : [])], { encoding: "utf8", timeout: 300_000, maxBuffer: 1 << 26, env: { ...process.env, PATH: `${bin}${path.delimiter}${process.env.PATH}` } });
    let doc = null;
    try {
      doc = JSON.parse(r.stdout);
    } catch {
      /* the assertions say what came instead */
    }
    const deps = (xs) => (xs || []).map((x) => (typeof x === "string" ? x : x.message)).filter((m) => m.startsWith("check_dependencies"));
    assert.ok(doc, `no verdict: ${r.stdout}${r.stderr}`.slice(0, 800));
    return { notApplicable: (doc.notApplicable || []).map((n) => n.tool), out: `${r.stdout}${r.stderr}`, findings: deps(doc?.findings), advisories: deps(doc?.advisories) };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

test("a requirements.txt's range is checked at its lowest version, and a name with none is named, through the CLI", () => {
  for (const at of ["", "svc/"]) {
    const r = gate({ [`${at}requirements.txt`]: "flask>=0.1\njinja2\n", "app.py": "print(1)\n" });
    // What blocks is that the file does not pin (requirements-unpinned.test.mjs), and nothing else.
    assert.ok(r.findings.every((f) => /do not pin every requirement/.test(f)), r.out.slice(0, 600));
    assert.match(r.advisories.join("\n"), new RegExp(`^check_dependencies: \\d+ finding\\(s\\) at or above high severity in requirements a requirements file does not pin, checked at the lowest version each range allows — flask@0\\.1 in ${at}requirements\\.txt: `, "m"), at || "root");
    assert.match(r.advisories.join("\n"), new RegExp(`^check_dependencies: 1 requirement\\(s\\) in requirements files have no lowest version, so they were not checked for vulnerabilities — ${at}requirements\\.txt: jinja2\\.`, "m"), at || "root");
  }
});

test("a requirement with no lower bound, and a VCS reference, are named, without the reference's credentials, through the CLI", () => {
  const r = gate({ "requirements.txt": `idna<2\nlib @ git+https://${["u", MARK].join(":")}@github.com/corp/lib.git@v1.0.0\n`, "app.py": "print(1)\n" });
  assert.match(r.advisories.join("\n"), /^check_dependencies: 2 requirement\(s\) in requirements files have no lowest version, so they were not checked for vulnerabilities — requirements\.txt: idna<2, lib @ git\+https:\/\/github\.com\/corp\/lib\.git@v1\.0\.0\./m, r.out.slice(0, 600));
  assert.ok(!r.out.includes(MARK), "the token is printed");
});

test("a file read with a constraint and without it is reported at both versions, each labelled for what it is, and a URL include without its credentials, through the CLI", () => {
  const r = gate({
    "requirements.txt": "jinja2>=2.4.1\n",
    "requirements-dev.txt": `-r requirements.txt\n-c constraints.txt\n-r https://${["u", MARK].join(":")}@host.example/more.txt\n`,
    "constraints.txt": "jinja2==2.10\n",
    "app.py": "print(1)\n",
  });
  const cves = r.advisories.find((a) => /checked at the lowest version each range allows/.test(a)) ?? "";
  assert.match(cves, /jinja2@2\.4\.1 in requirements\.txt: /, r.out.slice(0, 600));
  assert.doesNotMatch(cves, /jinja2@2\.4\.1 in requirements\.txt \(its -c pin\)/);
  assert.match(cves, /jinja2@2\.10(?:\.0)? in requirements\.txt \(its -c pin\): /);
  assert.doesNotMatch(cves, /jinja2@2\.10(?:\.0)? in requirements\.txt: /);
  assert.match(r.advisories.join("\n"), /https:\/\/host\.example\/more\.txt: named by requirements-dev\.txt with -r, and a URL, which is not read/);
  assert.ok(!r.out.includes(MARK), "the token is printed");
});

test("a link to a file that is not one of requirements is not printed, through the CLI", () => {
  for (const [files, links] of [
    [{ "requirements.txt": "-r l.txt\nflask>=0.1\n" }, { "l.txt": ".env" }],
    [{ "requirements-dev.txt": "flask>=0.1\n", "requirements/x.txt": "flask>=0.1\n" }, { "requirements.txt": ".env" }],
    [{ "requirements.txt": `password=${MARK}\nflask>=0.1\n` }, {}],
  ]) {
    // `.env` is git's to ignore, so that only the requirements reader could print it.
    const r = gate({ ...files, ".gitignore": ".env\n", ...(Object.keys(links).length ? { ".env": `VALUE=${MARK}\nOTHER=${MARK}\n` } : {}) }, { links });
    const deps = [...r.findings, ...r.advisories].join("\n");
    assert.ok(!deps.includes(MARK), deps);
    assert.match(deps, /flask@0\.1 in /);
  }
});

test("a pin, the project's own directory and what a requirement requires are not named as unchecked or reported, in either mode, through the CLI", () => {
  for (const factory of [false, true]) {
    const r = gate({ "requirements.txt": "torch==2.1.0+cu118\n-e .\n./lib\nsphinx>=4\n", "lib/setup.py": "x = 1\n", "app.py": "print(1)\n" }, { factory });
    const deps = [...r.findings, ...r.advisories].join("\n");
    assert.doesNotMatch(deps, /have no lowest version/, r.out.slice(0, 900));
    assert.match(deps, /sphinx@4 in requirements\.txt: STUB-sphinx/);
    assert.doesNotMatch(deps, /jinja2/);
  }
  // A URL, a VCS reference and a path out of the project are.
  const r = gate({ "requirements.txt": "-e ../x\ngit+https://host.example/y.git\n", "app.py": "print(1)\n" });
  assert.match(r.advisories.join("\n"), /2 requirement\(s\) in requirements files have no lowest version.* — requirements\.txt: -e \.\.\/x, git\+https:\/\/host\.example\/y\.git/);
});

test("a line that is not read is named beside what the others require, through the CLI", () => {
  for (const line of ["this is prose", "--frobnicate 1"]) {
    const r = gate({ "requirements.txt": `flask>=0.1\n${line}\njinja2\n`, "app.py": "print(1)\n" });
    assert.match(r.advisories.join("\n"), /flask@0\.1 in requirements\.txt/, r.out.slice(0, 900));
    assert.match(r.advisories.join("\n"), /requirements\.txt: jinja2\./);
    assert.match(r.advisories.join("\n"), /^check_dependencies: 1 requirements file\(s\) were not read, or not all of their lines, so what those declare was not checked for vulnerabilities — requirements\.txt: line 2: /m);
  }
  const inc = gate({ "requirements.txt": "flask>=0.1\n-rbase.txt\n", "base.txt": "sphinx>=4\n", "app.py": "print(1)\n" });
  assert.match(inc.advisories.join("\n"), /sphinx@4 in base\.txt/);
  assert.doesNotMatch(inc.advisories.join("\n"), /were not read/);
});

test("a requirements.txt that is a link, and a pin in a file osv-scanner does not read, are checked, through the CLI", () => {
  const link = gate({ "real/deps.txt": "jinja2==2.4.1\n", "app.py": "print(1)\n" }, { links: { "requirements.txt": "real/deps.txt" } });
  // A pin is what pip installs, so its findings block (requirements-exact-pins.test.mjs).
  assert.match(link.findings.join("\n"), /^check_dependencies: PyPI\/jinja2@2\.4\.1 in requirements\.txt: 1 advisory — STUB-jinja2[^\n]*\n1 finding\(s\) at or above high severity in requirements files osv-scanner does not read, which pin them with ==, in 1 package\(s\)/m, link.out.slice(0, 900));
  const dir = gate({ "requirements.txt": "six==1.16.0\n", "requirements/dev.txt": "jinja2==2.4.1\n", "app.py": "print(1)\n" });
  assert.match(dir.findings.join("\n"), /STUB-jinja2/);
  // One its scan reported is not reported twice.
  const both = gate({ "requirements.txt": "jinja2==2.4.1\n-r base.txt\n", "base.txt": "jinja2==2.4.1\n", "app.py": "print(1)\n" });
  assert.doesNotMatch(both.out, /osv-scanner does not read/);
  assert.equal(both.findings.filter((f) => /STUB-jinja2/.test(f)).length, 1, both.out.slice(0, 900));
  const out = gate({ "app.py": "print(1)\n" }, { links: { "requirements.txt": tmpdir() } });
  assert.match(out.advisories.join("\n"), /requirements\.txt: a link out of the project, which is not read/);
});

test("a requirements file by another name is a dependency manifest, through the CLI", () => {
  for (const at of ["requirements-dev.txt", "svc/requirements_prod.txt", "my-requirements.txt", "requirements/dev.txt", "svc/requirements/base.txt"]) {
    const r = gate({ [at]: "jinja2==2.4.1\nflask>=0.1\nidna\n", "app.py": "print(1)\n" });
    assert.ok(!r.notApplicable.includes("check_dependencies"), `${at}: ${r.out.slice(0, 900)}`);
    const lines = r.advisories.join("\n");
    assert.match(lines, new RegExp(`flask@0\\.1 in ${at.replace(/[.]/g, "\\.")}: STUB-flask`), at);
    // The pin's finding blocks (requirements-exact-pins.test.mjs).
    assert.match(r.findings.join("\n"), /STUB-jinja2/, at);
    assert.match(lines, new RegExp(`no lowest version, .* — ${at.replace(/[.]/g, "\\.")}: idna\\.`), at);
    assert.match(r.findings.join("\n"), new RegExp(`do not pin every requirement and have no lockfile[^\n]*\n {2}- ${at.replace(/[.]/g, "\\.")}: flask>=0\\.1, idna\n`), at);
  }
  for (const factory of [false, true]) {
    const alone = gate({ "requirements-dev.txt": "flask>=3\n", "app.py": "print(1)\n" }, { factory });
    assert.match(alone.findings.join("\n"), /do not pin every requirement and have no lockfile[^\n]*\n {2}- requirements-dev\.txt: flask>=3\n/, alone.out.slice(0, 900));
    // A pin of a package with no finding, so nothing else blocks.
    const pinned = gate({ "requirements-dev.txt": "six==1.16.0\n", "app.py": "print(1)\n" }, { factory });
    assert.deepEqual([pinned.findings, pinned.notApplicable.includes("check_dependencies")], [[], false], pinned.out.slice(0, 900));
  }
  // Its name says what it is, though nothing of it is read.
  assert.match(gate({ "requirements-dev.txt": "this is prose\n", "app.py": "print(1)\n" }).advisories.join("\n"), /requirements-dev\.txt: line 1: /);
  const link = gate({ "real/deps.txt": "flask>=0.1\n", "app.py": "print(1)\n" }, { links: { "requirements-dev.txt": "real/deps.txt" } });
  assert.match(link.advisories.join("\n"), /flask@0\.1 in requirements-dev\.txt/);
});

test("some other text is not one, through the CLI", () => {
  for (const files of [
    { "requirements/overview.txt": "These are the requirements.\nThe service must be fast.\n" },
    { "requirements.md": "flask>=0.1\n" },
    { "docs/notes.txt": "flask>=0.1\n" },
    { "app.txt": "flask>=0.1\n" },
  ]) assert.ok(gate({ ...files, "app.py": "print(1)\n" }).notApplicable.includes("check_dependencies"), JSON.stringify(files));
});
