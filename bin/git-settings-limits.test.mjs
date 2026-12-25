// Where the gate cannot keep the project's own git settings from git, it says so (lib/git-guard.mjs):
// a filter the project marks required, whose command the gate sets to nothing, and a git too old to
// read the settings the gate passes. Both are could-not-run: a note in the default mode, exit 3 in
// factory mode. Neither is the uncommitted-work failure that git's own failure would look like.
import test from "node:test";
import assert from "node:assert/strict";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readdirSync, realpathSync, rmSync, utimesSync, writeFileSync } from "fs";
import { spawnSync } from "child_process";
import { tmpdir } from "os";
import path from "path";
import { fileURLToPath } from "url";

const CLI = path.join(path.dirname(fileURLToPath(import.meta.url)), "validate.mjs");
const GIT = spawnSync("sh", ["-c", "command -v git"], { encoding: "utf8" }).stdout.trim();

function fixture() {
  const d = realpathSync(mkdtempSync(path.join(tmpdir(), "git-settings-limits-")));
  const proj = path.join(d, "proj");
  const marks = path.join(d, "marks");
  const bin = path.join(d, "bin");
  const home = path.join(d, "home");
  for (const dir of [proj, marks, bin, home]) mkdirSync(dir);
  const git = (...a) => {
    const r = spawnSync("git", ["-C", proj, "-c", "user.email=t@example.invalid", "-c", "user.name=t", "-c", "commit.gpgsign=false", ...a], { encoding: "utf8" });
    assert.equal(r.status, 0, r.stderr);
    return r.stdout.trim();
  };
  git("init", "-q", "-b", "main");
  writeFileSync(path.join(proj, "README.md"), "a project\n");
  writeFileSync(path.join(proj, ".gitattributes"), "*.txt filter=crypt\n");
  writeFileSync(path.join(proj, "notes.txt"), "notes\n");
  git("add", ".");
  git("-c", "filter.crypt.clean=cat", "commit", "-q", "-m", "base");
  const base = git("rev-parse", "HEAD");
  // A working filter, as an unlocked repository has, that git is told it needs.
  const cmd = (name) => {
    const file = path.join(d, `${name}.sh`);
    writeFileSync(file, `#!/bin/sh\necho ran > ${JSON.stringify(path.join(marks, name))}\ncat\n`);
    chmodSync(file, 0o755);
    return file;
  };
  git("config", "filter.crypt.clean", cmd("crypt-clean"));
  git("config", "filter.crypt.smudge", cmd("crypt-smudge"));
  git("config", "filter.crypt.required", "true");
  git("config", "core.fsmonitor", cmd("fsmonitor"));

  const env = { ...process.env, HOME: home, GIT_CONFIG_NOSYSTEM: "1", PATH: `${bin}:${process.env.PATH}` };
  for (const k of ["GIT_CONFIG_COUNT", "GIT_CONFIG_GLOBAL", "XDG_CONFIG_HOME", "GIT_DIR", "GIT_WORK_TREE", "CI", "GITHUB_ACTIONS"]) delete env[k];
  const clear = () => {
    rmSync(marks, { recursive: true, force: true });
    mkdirSync(marks);
  };
  const touch = () => {
    const later = new Date(Date.now() + 86_400_000);
    utimesSync(path.join(proj, "notes.txt"), later, later);
    clear();
  };
  const cli = (...args) => {
    if (args[0] === "--untouched") {
      args.shift();
      clear();
    } else touch();
    const r = spawnSync(process.execPath, [CLI, ".", ...args, "--json"], { cwd: proj, encoding: "utf8", env, timeout: 300_000, maxBuffer: 1 << 26 });
    let doc = null;
    try {
      doc = JSON.parse(r.stdout);
    } catch {
      /* said below */
    }
    assert.ok(doc, `no verdict: ${r.stdout}${r.stderr}`.slice(0, 900));
    return doc;
  };
  // git as Ubuntu 20.04 ships it: 2.25 has no --show-scope and does not read GIT_CONFIG_COUNT.
  const oldGit = () =>
    writeFileSync(
      path.join(bin, "git"),
      `#!/bin/sh\n[ "$1" = "--version" ] && { echo "git version 2.25.1"; exit 0; }\n` +
        `for a in "$@"; do [ "$a" = "--show-scope" ] && { echo "error: unknown option \\\`show-scope'" >&2; exit 129; }; done\n` +
        `unset GIT_CONFIG_COUNT\nexec ${JSON.stringify(GIT)} "$@"\n`,
      { mode: 0o755 }
    );
  return {
    proj, base, env, touch, cli, oldGit,
    ran: () => (existsSync(marks) ? readdirSync(marks).sort() : []),
    done: () => rmSync(d, { recursive: true, force: true }),
  };
}

const lines = (doc) => [...(doc.findings || []), ...(doc.advisories || []), ...(doc.couldNotRun || [])].map((x) => (typeof x === "string" ? x : x.message || JSON.stringify(x)));
const classified = (doc) => Object.fromEntries((doc.factory?.advisories?.classified || []).map((c) => [c.id, c.class]));

test("the fixture is live: git status runs the required filter, and stops without it", () => {
  const f = fixture();
  try {
    f.touch();
    assert.equal(spawnSync("git", ["status", "--porcelain"], { cwd: f.proj, env: f.env }).status, 0);
    assert.deepEqual(f.ran(), ["crypt-clean", "fsmonitor"]);
    f.touch();
    const r = spawnSync("git", ["-c", "filter.crypt.clean=", "status", "--porcelain"], { cwd: f.proj, env: f.env, encoding: "utf8" });
    assert.notEqual(r.status, 0);
    assert.match(r.stderr, /clean filter 'crypt' failed/);
  } finally {
    f.done();
  }
});

test("a required filter the gate does not run: uncommitted work could not be checked, exit 3 in both modes", () => {
  const f = fixture();
  try {
    for (const args of [[], ["--factory", `--base=${f.base}`]]) {
      const doc = f.cli(...args);
      assert.deepEqual(f.ran(), [], args.join(" "));
      assert.ok(!lines(doc).some((l) => /uncommitted work: could not determine/.test(l)), lines(doc).join("\n"));
      const line = (doc.couldNotRun || []).find((l) => l.startsWith('uncommitted work: not checked, because git needs the filter "crypt" (filter.crypt.required)'));
      assert.ok(line, JSON.stringify(doc.couldNotRun));
      assert.match(line, /A filter\.crypt command in your own \(global\) git configuration is the one the gate uses\.$/);
      assert.equal(doc.exitCode, 3, args.join(" "));
      // The base's tree is written out through the same filter, and that says why it stopped as well.
      if (args.length) assert.ok(lines(doc).some((l) => /git archive of [0-9a-f]+ failed: .*smudge filter crypt failed — git needs the filter "crypt"/.test(l)), lines(doc).join("\n"));
    }
  } finally {
    f.done();
  }
});

test("work that is not committed, beside a required filter, is never a pass: a project's own configuration cannot turn the block into exit 0", () => {
  const f = fixture();
  try {
    writeFileSync(path.join(f.proj, "README.md"), "changed and not committed\n");
    writeFileSync(path.join(f.proj, "new.md"), "new and not committed\n");
    const doc = f.cli();
    assert.deepEqual(f.ran(), []);
    assert.notEqual(doc.exitCode, 0);
    assert.equal(doc.exitCode, 3);
  } finally {
    f.done();
  }
});

test("a required filter on files nobody touched since the checkout: git does not ask for it, and the check runs", () => {
  const f = fixture();
  try {
    // Older than the index, which git status writes after reading the files once through the filter.
    const before = new Date(Date.now() - 86_400_000);
    utimesSync(path.join(f.proj, "notes.txt"), before, before);
    spawnSync("git", ["status", "--porcelain"], { cwd: f.proj, env: f.env });
    const clean = f.cli("--untouched");
    assert.deepEqual(f.ran(), []);
    assert.ok(!lines(clean).some((l) => l.startsWith("uncommitted work:")), lines(clean).join("\n"));
    assert.ok(!(clean.couldNotRun || []).length, JSON.stringify(clean.couldNotRun));
    // And work that is not committed is the block it always was.
    writeFileSync(path.join(f.proj, "README.md"), "changed and not committed\n");
    const dirty = f.cli("--untouched");
    assert.ok(lines(dirty).some((l) => /^uncommitted work: 1 file\(s\) are not committed — README\.md\./.test(l)), lines(dirty).join("\n"));
    assert.equal(dirty.exitCode, 1);
  } finally {
    f.done();
  }
});

test("a git older than 2.31: the run says the project's settings were not kept from git, could-not-run in factory mode", () => {
  const f = fixture();
  try {
    spawnSync("git", ["-C", f.proj, "config", "--unset", "filter.crypt.required"]);
    f.oldGit();
    const plain = f.cli();
    const said = lines(plain);
    assert.ok(said.some((l) => l.startsWith("git: the project's own git settings were not kept from git — git 2.25.1 is older than 2.31")), said.join("\n"));
    assert.ok(said.some((l) => /^git: .* — the configuration of .* \(git config exited 129: error: unknown option .*\) could not be read, so the settings in it that name a command for git to run were not turned off\.$/.test(l)), said.join("\n"));
    assert.notEqual(plain.exitCode, 3);
    const factory = f.cli("--factory", `--base=${f.base}`);
    assert.equal(classified(factory)["git-settings-not-kept"], "could-not-run");
    assert.equal(factory.exitCode, 3);
  } finally {
    f.done();
  }
});
