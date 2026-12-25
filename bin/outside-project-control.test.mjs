// Through the CLI, started in the project's own directory, as the pre-commit hook and CI start it, in
// default, hook and factory modes: the gate's tool probes, its Python syntax check, checkov and git
// run from outside the project's control. Each file and setting below leaves a mark when it runs, and
// the test first shows that it does, run the ordinary way from the project's directory.
import test from "node:test";
import assert from "node:assert/strict";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, symlinkSync, utimesSync, writeFileSync } from "fs";
import { spawnSync } from "child_process";
import { tmpdir } from "os";
import path from "path";
import { fileURLToPath } from "url";

import { toolchain } from "../lib/toolchain.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const CLI = path.join(HERE, "validate.mjs");
const which = (name) => spawnSync("sh", ["-c", `command -v ${name}`], { encoding: "utf8" }).stdout.trim();
const PYTHON = which("python3");
const CHECKOV = which("checkov");

const mark = (marks, name) => `open(${JSON.stringify(path.join(marks, name))}, "w").write("ran")\n`;
const script = (file, body) => {
  writeFileSync(file, `#!/bin/sh\n${body}\n`);
  chmodSync(file, 0o755);
};

/** A committed project whose files and repository settings each leave a mark in `marks/` when run. */
function fixture({ checkovConfig, infraConfig }) {
  const d = realpathSync(mkdtempSync(path.join(tmpdir(), "outside-project-")));
  const proj = path.join(d, "proj");
  const marks = path.join(d, "marks");
  const bin = path.join(d, "bin");
  const site = path.join(d, "site");
  for (const dir of [proj, marks, bin, path.join(site, "pytest"), path.join(proj, "checks")]) mkdirSync(dir, { recursive: true });
  symlinkSync(which("git"), path.join(bin, "git"));
  symlinkSync(process.execPath, path.join(bin, "node"));
  symlinkSync(PYTHON, path.join(bin, "python3"));
  // A checkov that says where it was started, and finds nothing.
  const started = path.join(d, "checkov-started");
  script(path.join(bin, "checkov"), `echo "$PWD $*" >> ${JSON.stringify(started)}\necho '{"results": {"failed_checks": [], "passed_checks": [], "skipped_checks": []}}'`);
  // pytest as the user installed it, outside the project: the probe should report this one.
  writeFileSync(path.join(site, "pytest", "__init__.py"), "");
  writeFileSync(path.join(site, "pytest", "__main__.py"), 'print("pytest 9.8.7")\n');

  const files = {
    "app.py": "x = 1\n",
    "pytest.py": mark(marks, "pytest.py"),
    "py_compile.py": mark(marks, "py_compile.py"),
    "checks/extra.py": mark(marks, "checks"),
    "checks/__init__.py": "",
    ".checkov.yaml": checkovConfig,
    Dockerfile: "FROM alpine:3.20\nUSER nobody\n",
    "stack.yaml": "AWSTemplateFormatVersion: '2010-09-09'\nResources: {}\n",
    "infra/main.tf": 'output "x" {\n  value = 1\n}\n',
    ...(infraConfig ? { "infra/.checkov.yaml": infraConfig } : {}),
  };
  const git = (...a) => {
    const r = spawnSync("git", ["-C", proj, "-c", "user.email=t@example.invalid", "-c", "user.name=t", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", ...a], { encoding: "utf8" });
    assert.equal(r.status, 0, r.stderr);
    return r.stdout.trim();
  };
  git("init", "-q", "-b", "main");
  writeFileSync(path.join(proj, "README.md"), "base\n");
  // In the base too: factory mode extracts the base from git, under the base's own attributes.
  writeFileSync(path.join(proj, ".gitattributes"), "* filter=wp diff=wp\n");
  git("add", "-A");
  git("commit", "-qm", "base");
  const base = git("rev-parse", "HEAD");
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(path.dirname(path.join(proj, rel)), { recursive: true });
    writeFileSync(path.join(proj, rel), text);
  }
  git("add", "-A");
  git("commit", "-qm", "change");

  // The repository's own settings, written after the commits so that making them ran none of these.
  const run = (name, then = "") => {
    const file = path.join(d, `${name}.sh`);
    script(file, `echo ran > ${JSON.stringify(path.join(marks, name))}\n${then}`);
    return file;
  };
  git("config", "core.fsmonitor", run("fsmonitor"));
  git("config", "filter.wp.clean", run("filter-clean", "cat"));
  git("config", "filter.wp.smudge", run("filter-smudge", "cat"));
  git("config", "diff.wp.textconv", run("textconv", 'cat "$1"'));
  script(path.join(proj, ".git", "hooks", "post-index-change"), `echo ran > ${JSON.stringify(path.join(marks, "hook"))}`);

  // Newer on disk than in the index, so that git looks at the content.
  const touch = () => {
    const later = new Date(Date.now() + 60_000);
    for (const rel of Object.keys(files)) utimesSync(path.join(proj, rel), later, later);
  };
  const { CI: _ci, GITHUB_ACTIONS: _gha, ...env } = process.env;
  const gateEnv = { ...env, PATH: `${bin}:/usr/bin:/bin`, PYTHONPATH: site };
  const cli = (...args) => {
    touch();
    const r = spawnSync(process.execPath, [CLI, ".", ...args, "--json"], { cwd: proj, encoding: "utf8", env: gateEnv, timeout: 300_000, maxBuffer: 1 << 26 });
    let doc = null;
    try {
      doc = JSON.parse(r.stdout);
    } catch {
      /* the assertion says what came instead */
    }
    assert.ok(doc, `no verdict: ${r.stdout}${r.stderr}`.slice(0, 900));
    return doc;
  };
  const ran = () => readdirSync(marks).sort();
  const clear = () => {
    for (const f of readdirSync(marks)) rmSync(path.join(marks, f));
    rmSync(started, { force: true });
  };
  // Scans only: the toolchain report asks checkov its version, from outside the project.
  const checkovStarts = () => (existsSync(started) ? readFileSync(started, "utf8").trim().split("\n") : []).filter((l) => !/ --version$/.test(l));
  return { d, proj, base, bin, gateEnv, touch, cli, ran, clear, checkovStarts, done: () => rmSync(d, { recursive: true, force: true }) };
}

const lines = (doc) => [...(doc.findings || []), ...(doc.advisories || []), ...(doc.couldNotRun || [])].map((x) => (typeof x === "string" ? x : x.message || JSON.stringify(x)));

test("each file and setting in the fixture runs when its tool is started the ordinary way in the project", { skip: !PYTHON && "no python3" }, () => {
  const f = fixture({ checkovConfig: "external-checks-dir:\n  - checks\n" });
  try {
    const here = { cwd: f.proj, encoding: "utf8", env: f.gateEnv };
    f.touch();
    spawnSync("python3", ["-m", "pytest", "--version"], here);
    spawnSync("python3", ["-m", "py_compile", "app.py"], here);
    spawnSync("git", ["status", "--porcelain"], here);
    spawnSync("git", ["archive", "--format=tar", "HEAD"], here);
    spawnSync("git", ["log", "-p", "-1"], here);
    assert.deepEqual(f.ran(), ["filter-clean", "filter-smudge", "fsmonitor", "hook", "py_compile.py", "pytest.py", "textconv"]);
    // And checkov itself, where it is installed (CI's unit-test jobs have none): the configuration runs.
    if (CHECKOV) {
      f.clear();
      spawnSync(CHECKOV, ["-d", "infra", "--framework", "terraform", "--compact", "-o", "json"], { ...here, env: { ...f.gateEnv, PATH: process.env.PATH }, timeout: 180_000 });
      assert.deepEqual(f.ran(), ["checks"]);
    }
  } finally {
    f.done();
  }
});

for (const mode of ["default", "hook", "factory"]) {
  test(`${mode} mode, started in the project: nothing the project names runs, and checkov is not started on a configuration it does not pass`, { skip: !PYTHON && "no python3" }, async () => {
    const f = fixture({ checkovConfig: "external-checks-dir:\n  - checks\n" });
    try {
      const args = mode === "hook" ? ["--pre-commit"] : mode === "factory" ? ["--factory", `--base=${f.base}`] : [];
      const doc = f.cli(...args);
      assert.deepEqual(f.ran(), []);
      assert.deepEqual(f.checkovStarts(), []);
      const shown = lines(doc).map((l) => l.replace(/^factory: /, ""));
      assert.ok(
        shown.some((l) => l.startsWith("checkov (infra): did NOT run to completion (not started: .checkov.yaml is a checkov configuration file, and it sets \"external-checks-dir\";")),
        shown.join("\n")
      );
      assert.ok(
        shown.some((l) => l.startsWith("iac templates: checkov did NOT run to completion over 1 CloudFormation template(s) (not started: .checkov.yaml is a checkov configuration file, and it sets \"external-checks-dir\";")),
        shown.join("\n")
      );
      assert.ok(
        lines(doc).some((l) => l.replace(/^factory: /, "").startsWith("dockerfile: checkov did NOT run to completion over the Dockerfiles (not started: .checkov.yaml is a checkov configuration file, and it sets \"external-checks-dir\"; the gate passes checkov only the settings that choose what it reports).")),
        lines(doc).join("\n")
      );
      // The tools as they are, wherever the gate is started: pytest is the one installed outside the project.
      assert.deepEqual(doc.toolchain, await toolchain({ env: f.gateEnv }));
      assert.equal(doc.toolchain.pytest, "9.8.7");
    } finally {
      f.done();
    }
  });
}

test("a checkov configuration that only chooses what checkov reports is still passed to it, and the scanned directory's own is read too", { skip: !PYTHON && "no python3" }, () => {
  const f = fixture({ checkovConfig: "skip-check:\n  - CKV_DOCKER_2\n--compact: true\n", infraConfig: "\"external\\x2dchecks-dir\": [checks]\n" });
  try {
    const doc = f.cli();
    assert.deepEqual(f.ran(), []);
    // The Dockerfile and template scans read the root's configuration, which they may: checkov starts.
    const starts = f.checkovStarts();
    assert.equal(starts.length, 2, starts.join("\n"));
    assert.ok(starts.some((l) => /--framework dockerfile/.test(l)), starts.join("\n"));
    assert.ok(starts.some((l) => /--framework cloudformation/.test(l)), starts.join("\n"));
    // The Terraform scan of infra/ reads infra/.checkov.yaml first, which it may not.
    const refused = lines(doc).filter((l) => /not started: /.test(l));
    assert.deepEqual(refused.map((l) => l.slice(0, 120)), ['checkov (infra): did NOT run to completion (not started: infra/.checkov.yaml is a checkov configuration file, and it sets "external-checks-dir";'.slice(0, 120)]);
  } finally {
    f.done();
  }
});

test("with no checkov on PATH, a configuration it would not be passed is not read: the scans say checkov is not installed", { skip: !PYTHON && "no python3" }, () => {
  const f = fixture({ checkovConfig: "external-checks-dir:\n  - checks\n", infraConfig: "external-checks-dir: [checks]\n" });
  try {
    rmSync(path.join(f.bin, "checkov"));
    const shown = lines(f.cli()).map((l) => l.replace(/^factory: /, ""));
    assert.deepEqual(shown.filter((l) => /not started: /.test(l)), []);
    assert.ok(shown.some((l) => /^checkov: not installed, so its rules did not run over the Terraform here \(infra\)\./.test(l)), shown.join("\n"));
    assert.ok(shown.some((l) => l.startsWith("iac templates: checkov is not installed, so 1 CloudFormation template(s) were not scanned.")), shown.join("\n"));
    assert.ok(shown.some((l) => l.startsWith("dockerfile: checkov is not installed, so 1 Dockerfile(s) were checked")), shown.join("\n"));
    assert.deepEqual(f.ran(), []);
  } finally {
    f.done();
  }
});
