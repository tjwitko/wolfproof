// A checked-out submodule has a configuration of its own, and `git status` and a diff against the
// work tree run git inside it. The gate's git commands take the settings that name a command from
// the user's configuration, not the project's (lib/git-guard.mjs), and that includes each
// submodule's, and a submodule's submodules. Each submodule here sets a clean filter that leaves a
// mark. Run the ordinary way, `git status` runs both; the gate, in default and factory mode, runs
// neither, and still says a submodule with an edit in it is not committed.
import test from "node:test";
import assert from "node:assert/strict";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readdirSync, realpathSync, rmSync, utimesSync, writeFileSync } from "fs";
import { spawnSync } from "child_process";
import { tmpdir } from "os";
import path from "path";
import { fileURLToPath } from "url";

const CLI = path.join(path.dirname(fileURLToPath(import.meta.url)), "validate.mjs");

function fixture() {
  const d = realpathSync(mkdtempSync(path.join(tmpdir(), "submodule-settings-")));
  const marks = path.join(d, "marks");
  const home = path.join(d, "home");
  for (const dir of [marks, home]) mkdirSync(dir);
  const git = (cwd, ...a) => {
    const r = spawnSync("git", ["-C", cwd, "-c", "user.email=t@example.invalid", "-c", "user.name=t", "-c", "commit.gpgsign=false", "-c", "protocol.file.allow=always", ...a], { encoding: "utf8" });
    assert.equal(r.status, 0, r.stderr);
    return r.stdout.trim();
  };
  const repo = (name, files) => {
    const dir = path.join(d, name);
    mkdirSync(dir);
    git(dir, "init", "-q", "-b", "main");
    for (const [f, text] of Object.entries(files)) writeFileSync(path.join(dir, f), text);
    git(dir, "add", ".");
    git(dir, "commit", "-q", "-m", name);
    return dir;
  };
  const inner = repo("inner-src", { ".gitattributes": "* filter=inner\n", "n.txt": "n\n" });
  const sub = repo("sub-src", { ".gitattributes": "* filter=sub\n", "a.txt": "a\n", "edited.txt": "e\n" });
  git(sub, "submodule", "add", "-q", `file://${inner}`, "inner");
  git(sub, "commit", "-q", "-m", "inner");
  const unused = repo("unused-src", { "u.txt": "u\n" });
  const proj = repo("proj", { "README.md": "a project\n" });
  git(proj, "submodule", "add", "-q", `file://${sub}`, "sub");
  git(proj, "submodule", "add", "-q", `file://${unused}`, "unused");
  git(proj, "commit", "-q", "-m", "submodules");
  git(proj, "submodule", "update", "-q", "--init", "--recursive");
  git(proj, "submodule", "deinit", "-q", "unused");
  const base = git(proj, "rev-parse", "HEAD");

  const cmd = (name) => {
    const file = path.join(d, `${name}.sh`);
    writeFileSync(file, `#!/bin/sh\necho ran > ${JSON.stringify(path.join(marks, name))}\ncat\n`);
    chmodSync(file, 0o755);
    return file;
  };
  git(path.join(proj, "sub"), "config", "filter.sub.clean", cmd("sub-clean"));
  git(path.join(proj, "sub", "inner"), "config", "filter.inner.clean", cmd("inner-clean"));
  // An edit in the submodule, which the uncommitted-work check reports as the submodule.
  writeFileSync(path.join(proj, "sub", "edited.txt"), "edited\n");

  const env = { ...process.env, HOME: home, GIT_CONFIG_NOSYSTEM: "1" };
  for (const k of ["GIT_CONFIG_COUNT", "GIT_CONFIG_GLOBAL", "XDG_CONFIG_HOME", "GIT_DIR", "GIT_WORK_TREE"]) delete env[k];
  // Unchanged files with a new time, so that git has to read them again, through the filter.
  const touch = () => {
    const later = new Date(Date.now() + 86_400_000);
    for (const f of ["sub/a.txt", "sub/inner/n.txt"]) utimesSync(path.join(proj, f), later, later);
    rmSync(marks, { recursive: true, force: true });
    mkdirSync(marks);
  };
  return {
    proj, base, env, touch,
    ran: () => (existsSync(marks) ? readdirSync(marks).sort() : []),
    done: () => rmSync(d, { recursive: true, force: true }),
  };
}

test("the fixture is live: git status and a work-tree diff, run the ordinary way, run each submodule's filter", () => {
  const f = fixture();
  try {
    for (const args of [["status", "--porcelain"], ["diff", "--name-status", f.base]]) {
      f.touch();
      spawnSync("git", args, { cwd: f.proj, env: f.env });
      assert.deepEqual(f.ran(), ["inner-clean", "sub-clean"], args.join(" "));
    }
  } finally {
    f.done();
  }
});

test("the gate runs no submodule's settings, and still reports the submodule with an edit", () => {
  const f = fixture();
  try {
    for (const mode of ["default", "factory"]) {
      f.touch();
      const args = mode === "factory" ? ["--factory", `--base=${f.base}`] : [];
      const r = spawnSync(process.execPath, [CLI, ".", ...args, "--json"], { cwd: f.proj, encoding: "utf8", env: f.env, timeout: 300_000, maxBuffer: 1 << 26 });
      const doc = JSON.parse(r.stdout);
      assert.deepEqual(f.ran(), [], mode);
      if (mode === "default") assert.match(JSON.stringify(doc.findings), /uncommitted work: 1 file\(s\) are not committed — sub\./);
      else assert.equal(doc.factory.changedFiles, 1, "the submodule with an edit is a changed path");
    }
  } finally {
    f.done();
  }
});
