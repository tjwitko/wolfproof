// Through the CLI: a requirements file that does not pin every requirement is a manifest with no
// lockfile. pip installs the highest version a range allows, so it installs different code from one
// week to the next, as a package.json with no lockfile does, and that blocks.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, mkdirSync, rmSync, realpathSync } from "fs";
import { tmpdir } from "os";
import path from "path";
import { spawnSync } from "child_process";
import { fileURLToPath } from "url";

const CLI = fileURLToPath(new URL("./validate.mjs", import.meta.url));

function project(files) {
  const dir = realpathSync(mkdtempSync(path.join(tmpdir(), "req-unpinned-")));
  const git = (...a) => spawnSync("git", ["-C", dir, "-c", "user.email=t@example.invalid", "-c", "user.name=t", "-c", "commit.gpgsign=false", ...a], { encoding: "utf8" });
  for (const [rel, text] of Object.entries({ "app.py": "print(1)\n", ...files })) {
    mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    writeFileSync(path.join(dir, rel), text);
  }
  git("init", "-q", "-b", "main");
  git("add", "-A");
  git("commit", "-qm", "x");
  const gate = () => {
    const r = spawnSync(process.execPath, [CLI, dir, "--json"], { encoding: "utf8", timeout: 300_000, maxBuffer: 1 << 26 });
    let doc = null;
    try {
      doc = JSON.parse(r.stdout);
    } catch {
      /* the assertions say what came instead */
    }
    const deps = (xs) => (xs || []).map((x) => (typeof x === "string" ? x : x.message)).filter((m) => m.startsWith("check_dependencies"));
    // A run with no verdict has no findings either.
    assert.ok(Array.isArray(doc?.findings), `${r.stdout}${r.stderr}`.slice(0, 800));
    return { out: `${r.stdout}${r.stderr}`.slice(0, 800), findings: deps(doc?.findings), advisories: deps(doc?.advisories) };
  };
  return { dir, gate, known: () => spawnSync(process.execPath, [CLI, "known", dir], { encoding: "utf8", timeout: 300_000 }), done: () => rmSync(dir, { recursive: true, force: true }) };
}

// What poetry.lock, uv.lock and pdm.lock count beside.
const PYPROJECT = '[project]\nname = "app"\nversion = "0.1.0"\n';
const LOCK = '[[package]]\nname = "flask"\nversion = "3.0.0"\n\n[[package]]\nname = "jinja2"\nversion = "3.1.4"\n';
const UNPINNED = /^check_dependencies: 1 requirements file\(s\) do not pin every requirement and have no lockfile that holds the rest, so what they install changes as new versions are published, and what is checked is not what installs:\n {2}- requirements\.txt: flask>=0\.1, jinja2\n/m;

test("a requirements.txt that does not pin every requirement blocks, through the CLI", () => {
  const p = project({ "requirements.txt": "flask>=0.1\njinja2\nidna==3.7\n" });
  try {
    const r = p.gate();
    // Not the exit code: CI has no ruff, and a project with a .py file is exit 3 there for that alone.
    assert.match(r.findings.join("\n"), UNPINNED);
    assert.match(r.findings.join("\n"), /pip-compile/);
  } finally {
    p.done();
  }
});

test("pinned, constrained, or beside a lockfile, it does not; a snapshot holds it, through the CLI", () => {
  for (const files of [
    { "requirements.txt": "flask==3.0.0\njinja2===3.1.4\n" },
    { "requirements.txt": "-c constraints.txt\nflask>=0.1\n", "constraints.txt": "flask==3.0.0\n" },
    { "requirements.txt": "flask>=0.1\njinja2\n", "poetry.lock": '[[package]]\nname = "flask"\nversion = "3.0.0"\n\n[[package]]\nname = "jinja2"\nversion = "3.1.4"\n\n[metadata]\nlock-version = "2.0"\n', "pyproject.toml": PYPROJECT },
  ]) {
    const p = project(files);
    try {
      const r = p.gate();
      assert.ok(!r.findings.some((f) => /do not pin every requirement/.test(f)), `${Object.keys(files).join(", ")}: ${r.findings.join("\n")}`);
    } finally {
      p.done();
    }
  }
  const p = project({ "requirements.txt": "flask>=0.1\njinja2\n" });
  try {
    const made = p.known();
    assert.ok([0, 3].includes(made.status), `${made.stdout}${made.stderr}`.slice(0, 600));
    const r = p.gate();
    assert.ok(!r.findings.some((f) => /do not pin every requirement/.test(f)), r.findings.join("\n"));
    assert.match(r.advisories.join("\n"), /^check_dependencies: 1 requirements file\(s\) that do not pin every requirement are known from the snapshot — requirements\.txt: flask>=0\.1, jinja2\./m);
  } finally {
    p.done();
  }
});

test("an empty lockfile does not cover it, and a line that is not read does not take it out, through the CLI", () => {
  for (const files of [
    { "requirements.txt": "flask>=0.1\njinja2\n", "uv.lock": "", "pyproject.toml": PYPROJECT },
    { "requirements.txt": "flask>=0.1\njinja2\n", "uv.lock": LOCK, Dockerfile: "FROM python:3.13\nCOPY . .\nRUN pip install -r requirements.txt\nUSER app\n" },
    { "requirements.txt": "flask>=0.1\njinja2\nthis is prose\n" },
    { "requirements.txt": "flask>=0.1\njinja2\n-rbase.txt\n", "base.txt": "six==1.16.0\n" },
  ]) {
    const p = project(files);
    try {
      assert.match(p.gate().findings.join("\n"), UNPINNED, JSON.stringify(files));
    } finally {
      p.done();
    }
  }
  const p = project({ "requirements.txt": "torch==2.1.0+cu118\n-e .\n./lib\n-rbase.txt\n", "base.txt": "six==1.16.0\n", "lib/setup.py": "x = 1\n" });
  try {
    assert.ok(!p.gate().findings.some((f) => /do not pin every requirement/.test(f)));
  } finally {
    p.done();
  }
});

test("a lockfile that does not hold one of its names leaves that name blocking, through the CLI", () => {
  const p = project({ "requirements.txt": "flask>=0.1\njinja2\n", "poetry.lock": '[[package]]\nname = "flask"\nversion = "3.0.0"\n\n[metadata]\nlock-version = "2.0"\n', "pyproject.toml": PYPROJECT });
  try {
    assert.match(p.gate().findings.join("\n"), /do not pin every requirement and have no lockfile that holds the rest, .*:\n {2}- requirements\.txt: jinja2\n/);
  } finally {
    p.done();
  }
});

test("a requirements.txt of prose does not block, and its lines are named as not read, through the CLI", () => {
  const prose = project({ "requirements.txt": "The system shall respond in 2 s.\nUsers must log in.\nlogging\n" });
  try {
    const r = prose.gate();
    assert.deepEqual(r.findings, []);
    assert.doesNotMatch(r.advisories.join("\n"), /have no lowest version/);
    assert.match(r.advisories.join("\n"), /were not read, or not all of their lines, .* — requirements\.txt: line 1: /);
  } finally {
    prose.done();
  }
});

test("a requirements.txt with lines that are paths is judged by the rest, through the CLI", () => {
  const p = project({ "requirements.txt": "flask\njinja2\nlibs/a.whl\nvendor/b-1.0.tar.gz\n" });
  try {
    assert.match(p.gate().findings.join("\n"), /do not pin every requirement and have no lockfile.*requirements\.txt: flask, jinja2/s);
  } finally {
    p.done();
  }
});
