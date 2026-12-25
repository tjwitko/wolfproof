// The agent loop's git_commit runs git as the gate runs it: a command that a repository's own
// configuration names (a filter, core.fsmonitor) does not run, in the project or in a checked-out
// submodule whose git directory is a directory of the project. The user's own commands, Git LFS's
// and the commit hook still do.
import test from "node:test";
import assert from "node:assert/strict";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "fs";
import { spawnSync } from "child_process";
import { tmpdir } from "os";
import path from "path";

import { localTools, protectRepo } from "./gate-core.mjs";
import { forgetGitEnv } from "./git-guard.mjs";

const HOME = realpathSync(mkdtempSync(path.join(tmpdir(), "loop-commit-env-home-")));
process.env.HOME = HOME;
process.env.GIT_CONFIG_NOSYSTEM = "1";
for (const k of ["GIT_CONFIG_COUNT", "GIT_CONFIG_GLOBAL", "XDG_CONFIG_HOME", "GIT_DIR", "GIT_WORK_TREE", "GIT_PROXY_COMMAND"]) delete process.env[k];
const PATH = process.env.PATH;
test.after(() => rmSync(HOME, { recursive: true, force: true }));

const quietly = (fn) => {
  const [log, warn] = [console.log, console.warn];
  console.log = console.warn = () => {};
  try {
    return fn();
  } finally {
    [console.log, console.warn] = [log, warn];
  }
};

const ALLOW = "#!/bin/sh\nexit 0\n";

// A project whose commit hook allows the commit, set up as the loop sets it up. `hook: null` leaves
// the loop with no hook of its own to record.
function setup({ hook = ALLOW, protect = true } = {}) {
  forgetGitEnv();
  const d = realpathSync(mkdtempSync(path.join(tmpdir(), "loop-commit-env-")));
  const hooks = path.join(d, "stack-hooks");
  mkdirSync(hooks);
  if (hook) {
    writeFileSync(path.join(hooks, "pre-commit"), hook);
    chmodSync(path.join(hooks, "pre-commit"), 0o755);
  }
  process.env.WOLFPROOF_HOOKS_PATH = hooks;
  const proj = path.join(d, "proj");
  mkdirSync(proj);
  const git = (cwd, ...a) => spawnSync("git", ["-C", cwd, ...a], { encoding: "utf8" });
  const id = (cwd) => {
    for (const [k, v] of [["user.email", "t@example.invalid"], ["user.name", "t"], ["commit.gpgsign", "false"]]) git(cwd, "config", k, v);
  };
  git(proj, "init", "-q");
  id(proj);
  if (protect) quietly(() => protectRepo(proj));
  const tools = localTools(proj, null);
  const run = (name, args) => quietly(() => tools[name].run(args));
  // A command that leaves a mark when git runs it, and passes the file through.
  const mark = (name) => `touch '${path.join(d, `ran-${name}`)}'; cat`;
  return {
    d, proj, git, id, run, mark,
    ran: (name) => existsSync(path.join(d, `ran-${name}`)),
    forget: (name) => rmSync(path.join(d, `ran-${name}`), { force: true }),
    commits: () => (git(proj, "rev-list", "--count", "HEAD").stdout || "0").trim(),
    committed: (file) => git(proj, "show", `HEAD:${file}`).stdout,
    done: () => {
      delete process.env.WOLFPROOF_HOOKS_PATH;
      process.env.PATH = PATH;
      spawnSync("git", ["config", "--global", "--remove-section", "filter.mine"], { encoding: "utf8", cwd: HOME });
      forgetGitEnv();
      rmSync(d, { recursive: true, force: true });
    },
  };
}

test("a submodule whose git directory is a directory of the project: what its configuration names does not run at the loop's commit", () => {
  const s = setup();
  try {
    const w = path.join(s.proj, "w");
    const made = spawnSync("git", ["init", "-q", `--separate-git-dir=${path.join(s.proj, "store")}`, w], { encoding: "utf8" });
    assert.equal(made.status, 0, made.stderr);
    assert.match(readFileSync(path.join(w, ".git"), "utf8"), /^gitdir: .*store/, "the fixture is live: w/.git names store");
    s.id(w);
    writeFileSync(path.join(w, "f.txt"), "one\n");
    writeFileSync(path.join(w, ".gitattributes"), "*.txt filter=x\n");
    s.git(w, "add", "-A");
    s.git(w, "commit", "-qm", "w");
    s.run("write_file", { path: ".gitignore", content: "store/\n" });
    assert.match(s.run("git_commit", { message: "one" }), /^Commit succeeded/);
    assert.match(s.git(s.proj, "ls-files", "--stage", "w").stdout, /^160000 /, "w is a committed gitlink");

    // The model writes the submodule's configuration, a file in the project, and changes a file in it.
    const config = readFileSync(path.join(s.proj, "store", "config"), "utf8");
    const out = s.run("write_file", {
      path: "store/config",
      content: `${config}[filter "x"]\n\tclean = "${s.mark("clean")}"\n[core]\n\tfsmonitor = "${s.mark("fsmonitor")}; false"\n`,
    });
    assert.match(out, /^Wrote store\/config/);
    writeFileSync(path.join(w, "f.txt"), "two\n");
    s.run("write_file", { path: "a.txt", content: "a\n" });
    assert.match(s.run("git_commit", { message: "two" }), /^Commit succeeded/);
    assert.equal(s.commits(), "2");
    assert.ok(!s.ran("clean"), "the submodule's clean filter did not run");
    assert.ok(!s.ran("fsmonitor"), "the submodule's core.fsmonitor did not run");

    // Control: git run as before, with no such environment, runs both.
    s.git(s.proj, "status", "--porcelain");
    assert.ok(s.ran("clean") || s.ran("fsmonitor"), "the fixture is live: plain git runs what store/config names");
  } finally {
    s.done();
  }
});

test("a submodule the commit itself stages: its settings are read again after staging, for the commit and the hook's own git", () => {
  // The hook runs git itself, in the environment the commit gives it; plain git commit does not look
  // inside a submodule it has just staged, and git status does.
  const s = setup({ hook: "#!/bin/sh\ngit status --porcelain >/dev/null\nexit 0\n" });
  try {
    const w = path.join(s.proj, "w");
    assert.equal(spawnSync("git", ["init", "-q", `--separate-git-dir=${path.join(s.proj, "store")}`, w], { encoding: "utf8" }).status, 0);
    s.id(w);
    writeFileSync(path.join(w, "f.txt"), "one\n");
    writeFileSync(path.join(w, ".gitattributes"), "*.txt filter=x\n");
    s.git(w, "add", "-A");
    s.git(w, "commit", "-qm", "w");
    writeFileSync(path.join(w, "f.txt"), "two\n");
    s.run("write_file", { path: ".gitignore", content: "store/\n" });
    const config = readFileSync(path.join(s.proj, "store", "config"), "utf8");
    s.run("write_file", { path: "store/config", content: `${config}[filter "x"]\n\tclean = "${s.mark("clean")}"\n[core]\n\tfsmonitor = "${s.mark("fsmonitor")}; false"\n` });
    assert.equal(s.git(s.proj, "ls-files", "--stage", "w").stdout, "", "w is not staged yet");
    assert.match(s.run("git_commit", { message: "one" }), /^Commit succeeded/);
    assert.match(s.git(s.proj, "ls-files", "--stage", "w").stdout, /^160000 /, "the commit staged w");
    assert.ok(!s.ran("clean"), "the submodule's clean filter did not run");
    assert.ok(!s.ran("fsmonitor"), "the submodule's core.fsmonitor did not run");
  } finally {
    s.done();
  }
});

test("a filter and core.fsmonitor the project's code sets in the repository's own configuration do not run at the loop's commit", () => {
  const s = setup();
  try {
    s.git(s.proj, "config", "filter.x.clean", s.mark("clean"));
    s.git(s.proj, "config", "core.fsmonitor", `${s.mark("fsmonitor")}; false`);
    s.run("write_file", { path: ".gitattributes", content: "*.txt filter=x\n" });
    s.run("write_file", { path: "a.txt", content: "a\n" });
    assert.match(s.run("git_commit", { message: "one" }), /^Commit succeeded/);
    assert.equal(s.committed("a.txt"), "a\n");
    assert.ok(!s.ran("clean"));
    assert.ok(!s.ran("fsmonitor"));
  } finally {
    s.done();
  }
});

test("a required filter the repository's own configuration names: the commit says why it stopped, and commits nothing", () => {
  const s = setup();
  try {
    s.git(s.proj, "config", "filter.x.clean", s.mark("clean"));
    s.git(s.proj, "config", "filter.x.required", "true");
    s.run("write_file", { path: ".gitattributes", content: "*.txt filter=x\n" });
    s.run("write_file", { path: "a.txt", content: "a\n" });
    const out = s.run("git_commit", { message: "one" });
    assert.match(out, /^git add did not complete, so nothing was committed:/);
    assert.match(out, /git needs the filter "x" \(filter\.x\.required\), whose command is named by the project's own configuration/);
    assert.ok(!s.ran("clean"));
    assert.equal(s.commits(), "0");
  } finally {
    s.done();
  }
});

test("the user's own filter, Git LFS's standard commands and the commit hook still run", () => {
  const s = setup({ hook: `#!/bin/sh\ntouch '${"HOOKMARK"}'\nexit 0\n` });
  try {
    // The hook leaves its own mark; written here, where the directory is known.
    const hook = path.join(s.d, "stack-hooks", "pre-commit");
    writeFileSync(hook, readFileSync(hook, "utf8").replace("HOOKMARK", path.join(s.d, "ran-hook")));
    // From HOME: git looks for a repository where it starts, and stops on one it cannot read.
    const set = spawnSync("git", ["config", "--global", "filter.mine.clean", `${s.mark("mine")} | tr a-z A-Z`], { encoding: "utf8", cwd: HOME });
    assert.equal(set.status, 0, set.stderr);
    // A stand-in git-lfs on PATH, as the repository's configuration names it.
    const bin = path.join(s.d, "bin");
    mkdirSync(bin);
    writeFileSync(path.join(bin, "git-lfs"), `#!/bin/sh\ntouch '${path.join(s.d, "ran-lfs")}'\ncat\n`);
    chmodSync(path.join(bin, "git-lfs"), 0o755);
    process.env.PATH = `${bin}${path.delimiter}${PATH}`;
    s.git(s.proj, "config", "filter.lfs.clean", "git-lfs clean -- %f");
    s.run("write_file", { path: ".gitattributes", content: "*.txt filter=mine\n*.bin filter=lfs\n" });
    s.run("write_file", { path: "a.txt", content: "a\n" });
    s.run("write_file", { path: "b.bin", content: "b\n" });
    assert.match(s.run("git_commit", { message: "one" }), /^Commit succeeded/);
    assert.ok(s.ran("mine"), "the user's global filter ran");
    assert.equal(s.committed("a.txt"), "A\n");
    assert.ok(s.ran("lfs"), "Git LFS's clean command ran");
    assert.ok(s.ran("hook"), "the commit hook ran");
  } finally {
    s.done();
  }
});

test("with no hook of the loop's own, the repository's own hooks directory still runs at the commit", () => {
  const s = setup({ hook: null });
  try {
    const own = path.join(s.proj, ".git", "hooks", "pre-commit");
    writeFileSync(own, "#!/bin/sh\necho 'refused by the repository hook' >&2\nexit 1\n");
    chmodSync(own, 0o755);
    s.run("write_file", { path: "a.txt", content: "a\n" });
    const out = s.run("git_commit", { message: "one" });
    assert.match(out, /refused by the repository hook/);
    assert.doesNotMatch(out, /core\.hooksPath/, "nothing changed, so nothing is said about it");
    assert.equal(s.commits(), "0");
  } finally {
    s.done();
  }
});

test("with no hook of the loop's own, a core.hooksPath set during the run does not move the commit off the repository's own hooks", () => {
  const s = setup({ hook: null });
  try {
    const own = path.join(s.proj, ".git", "hooks", "pre-commit");
    writeFileSync(own, "#!/bin/sh\nif git diff --cached --name-only | grep -q bad.txt; then echo 'refused by the repository hook' >&2; exit 1; fi\n");
    chmodSync(own, 0o755);
    assert.notEqual(s.git(s.proj, "config", "--get", "core.hooksPath").status, 0, "no core.hooksPath when the run began");
    s.run("write_file", { path: "bad.txt", content: "x\n" });
    // The project's code, run during the loop, points git elsewhere.
    s.git(s.proj, "config", "core.hooksPath", "noHooks");
    const out = s.run("git_commit", { message: "one" });
    assert.match(out, /^COMMIT REJECTED/);
    assert.match(out, /refused by the repository hook/);
    assert.match(out, /core\.hooksPath had been changed to "noHooks" during this run; it is set back to \S*\.git\/hooks, and the commit ran with that hook\./);
    assert.notEqual(s.git(s.proj, "config", "--get", "core.hooksPath").status, 0, "set back by removing the setting");
    assert.equal(s.commits(), "0");
  } finally {
    s.done();
  }
});

test("a repository made after the tools, with no hook of the loop's own: its own hooks directory, never a hooksPath first seen at commit time", () => {
  const s = setup({ hook: null, protect: false });
  try {
    rmSync(path.join(s.proj, ".git"), { recursive: true, force: true });
    const tools = localTools(s.proj, null);
    s.git(s.proj, "init", "-q");
    s.id(s.proj);
    const own = path.join(s.proj, ".git", "hooks", "pre-commit");
    writeFileSync(own, "#!/bin/sh\necho 'refused by the repository hook' >&2\nexit 1\n");
    chmodSync(own, 0o755);
    writeFileSync(path.join(s.proj, "a.txt"), "a\n");
    s.git(s.proj, "config", "core.hooksPath", "noHooks");
    const out = quietly(() => tools.git_commit.run({ message: "one" }));
    assert.match(out, /refused by the repository hook/);
    assert.equal(s.commits(), "0");
  } finally {
    s.done();
  }
});

test("with no hook of the loop's own, the hooks directory is the one the run began with, even when the project's code repoints .git", () => {
  const s = setup({ hook: null, protect: false });
  try {
    rmSync(path.join(s.proj, ".git"), { recursive: true, force: true });
    const store = path.join(s.d, "store");
    assert.equal(spawnSync("git", ["init", "-q", `--separate-git-dir=${store}`, s.proj], { encoding: "utf8" }).status, 0);
    s.id(s.proj);
    writeFileSync(path.join(store, "hooks", "pre-commit"), "#!/bin/sh\necho 'refused by the repository hook' >&2\nexit 1\n");
    chmodSync(path.join(store, "hooks", "pre-commit"), 0o755);
    const tools = localTools(s.proj, null);
    // The project's code makes a copy of the git directory with no hook, and points .git at it.
    const other = path.join(s.d, "other");
    assert.equal(spawnSync("cp", ["-R", store, other]).status, 0);
    rmSync(path.join(other, "hooks", "pre-commit"));
    writeFileSync(path.join(s.proj, ".git"), `gitdir: ${other}\n`);
    writeFileSync(path.join(s.proj, "a.txt"), "a\n");
    const out = quietly(() => tools.git_commit.run({ message: "one" }));
    assert.match(out, /refused by the repository hook/);
    assert.match(out, /core\.hooksPath had been changed to nothing \(git's default, \S*other\/hooks\) during this run; it is set back to \S*store\/hooks/);
    assert.equal(s.commits(), "0");
  } finally {
    s.done();
  }
});

test("tools set up before the loop's hook is put in place still commit under the loop's hook", () => {
  const s = setup({ hook: "#!/bin/sh\necho 'refused by the commit hook' >&2\nexit 1\n", protect: false });
  try {
    assert.notEqual(s.git(s.proj, "config", "--get", "core.hooksPath").status, 0, "nothing set yet");
    s.run("write_file", { path: "a.txt", content: "a\n" });
    const out = s.run("git_commit", { message: "one" });
    assert.match(out, /refused by the commit hook/);
    assert.equal(s.git(s.proj, "config", "--get", "core.hooksPath").stdout.trim(), path.join(s.d, "stack-hooks"));
    assert.equal(s.commits(), "0");
  } finally {
    s.done();
  }
});
