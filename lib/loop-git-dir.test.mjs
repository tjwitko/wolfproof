// The agent loop's file tools and git's own directory, through the real tools: the repository's
// configuration and history are not the work, and a commit runs under the hook the run began with.
import test from "node:test";
import assert from "node:assert/strict";
import { chmodSync, existsSync, linkSync, lstatSync, mkdirSync, readdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, statSync, symlinkSync, writeFileSync } from "fs";
import { spawnSync } from "child_process";
import { tmpdir } from "os";
import path from "path";

import { localTools, protectRepo } from "./gate-core.mjs";

// The user's own configuration stays out of it.
const HOME = realpathSync(mkdtempSync(path.join(tmpdir(), "loop-git-dir-home-")));
process.env.HOME = HOME;
process.env.GIT_CONFIG_NOSYSTEM = "1";
for (const k of ["GIT_CONFIG_COUNT", "GIT_CONFIG_GLOBAL", "XDG_CONFIG_HOME", "GIT_DIR", "GIT_WORK_TREE"]) delete process.env[k];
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

// A project with a stand-in commit hook that refuses everything, set up as the loop sets it up.
function setup({ repo = true, userHooks = null } = {}) {
  const d = realpathSync(mkdtempSync(path.join(tmpdir(), "loop-git-dir-")));
  const hooks = path.join(d, "stack-hooks");
  mkdirSync(hooks);
  writeFileSync(path.join(hooks, "pre-commit"), "#!/bin/sh\necho 'refused by the commit hook' >&2\nexit 1\n");
  chmodSync(path.join(hooks, "pre-commit"), 0o755);
  process.env.WOLFPROOF_HOOKS_PATH = hooks;
  const proj = path.join(d, "proj");
  mkdirSync(proj);
  const git = (...a) => spawnSync("git", ["-C", proj, ...a], { encoding: "utf8" });
  const init = () => {
    git("init", "-q");
    for (const [k, v] of [["user.email", "t@example.invalid"], ["user.name", "t"], ["commit.gpgsign", "false"]]) git("config", k, v);
  };
  if (repo) init();
  if (userHooks) {
    mkdirSync(path.join(proj, userHooks.dir), { recursive: true });
    writeFileSync(path.join(proj, userHooks.dir, "pre-commit"), userHooks.script);
    chmodSync(path.join(proj, userHooks.dir, "pre-commit"), 0o755);
    git("config", "core.hooksPath", userHooks.dir);
  }
  quietly(() => protectRepo(proj));
  const tools = localTools(proj, null);
  const run = (name, args) => quietly(() => tools[name].run(args));
  return {
    d, proj, hooks, git, init, run,
    config: () => readFileSync(path.join(proj, ".git", "config"), "utf8"),
    commits: () => (git("rev-list", "--count", "HEAD").stdout || "0").trim(),
    done: () => {
      delete process.env.WOLFPROOF_HOOKS_PATH;
      rmSync(d, { recursive: true, force: true });
    },
  };
}

const BYPASS = "[core]\n\trepositoryformatversion = 0\n\tbare = false\n\thooksPath = noHooks\n";

test("write_file refuses git's own directory, however the path names it, and the commit stays under its hook", () => {
  const s = setup();
  try {
    const before = s.config();
    for (const rel of [".git/config", ".GIT/config", ".Git/hooks/pre-commit", "./.git/config", "src/../.git/config", ".git/info/attributes"]) {
      const out = s.run("write_file", { path: rel, content: BYPASS });
      assert.match(out, /^REFUSED: .* was NOT written: it is inside a \.git directory/, rel);
    }
    assert.equal(s.config(), before);
    s.run("write_file", { path: "a.txt", content: "a\n" });
    assert.match(s.run("git_commit", { message: "one" }), /^COMMIT REJECTED/);
    assert.equal(s.commits(), "0");
  } finally {
    s.done();
  }
});

test("a .git segment in a name with trailing dots or spaces, and a nested repository's .git, are refused too", () => {
  const s = setup();
  try {
    for (const rel of [".git./config", ".git /config", "vendor/lib/.git/config", "vendor/lib/.GIT/HEAD"]) {
      assert.match(s.run("write_file", { path: rel, content: "x" }), /was NOT written: it is inside a \.git directory/, rel);
      assert.ok(!existsSync(path.join(s.proj, rel)), rel);
    }
  } finally {
    s.done();
  }
});

test("git's directory reached through a symbolic link, or where a .git file points, is refused", () => {
  const s = setup();
  try {
    symlinkSync(".git", path.join(s.proj, "meta"));
    // Where the link leads has a .git segment; the git-directory check below is for a .git file's target.
    assert.match(s.run("write_file", { path: "meta/config", content: BYPASS }), /was NOT written: it is inside a \.git directory/);
    assert.doesNotMatch(s.config(), /noHooks/);
  } finally {
    s.done();
  }
  // A .git file naming a git directory elsewhere in the project, as a worktree or a moved repository has.
  const t = setup({ repo: false });
  try {
    mkdirSync(path.join(t.proj, "store"));
    const made = spawnSync("git", ["init", "-q", `--separate-git-dir=${path.join(t.proj, "store", "repo")}`, t.proj], { encoding: "utf8" });
    assert.equal(made.status, 0, made.stderr);
    assert.match(readFileSync(path.join(t.proj, ".git"), "utf8"), /^gitdir: .*store\/repo/, "the fixture is live: .git is a file naming store/repo");
    const tools = localTools(t.proj, null);
    const out = quietly(() => tools.write_file.run({ path: "store/repo/config", content: BYPASS }));
    assert.match(out, /was NOT written: it is inside the repository's git directory/);
    assert.doesNotMatch(readFileSync(path.join(t.proj, "store", "repo", "config"), "utf8"), /noHooks/);
    assert.match(quietly(() => tools.write_file.run({ path: "store/notes.txt", content: "x" })), /^Wrote /, "beside it is fine");
  } finally {
    t.done();
  }
});

test("a symbolic link into a nested repository's .git: neither written nor deleted through it", () => {
  const s = setup();
  try {
    const lib = path.join(s.proj, "vendor", "lib");
    mkdirSync(lib, { recursive: true });
    assert.equal(spawnSync("git", ["init", "-q", lib], { encoding: "utf8" }).status, 0);
    mkdirSync(path.join(lib, "src"));
    const config = path.join(lib, ".git", "config");
    const before = readFileSync(config, "utf8");
    symlinkSync("vendor/lib/.git", path.join(s.proj, "m"));
    symlinkSync(path.join(lib, ".git", "hooks"), path.join(s.proj, "h"));
    symlinkSync("vendor/lib/src", path.join(s.proj, "s"));
    for (const rel of ["m/config", "m/hooks/pre-commit", "h/pre-commit", "m"]) {
      assert.match(s.run("write_file", { path: rel, content: BYPASS }), /was NOT written: it is inside a \.git directory/, rel);
      assert.match(s.run("delete_file", { path: rel }), /was NOT deleted: it is inside a \.git directory/, rel);
    }
    assert.equal(readFileSync(config, "utf8"), before);
    assert.ok(!existsSync(path.join(lib, ".git", "hooks", "pre-commit")));
    assert.ok(lstatSync(path.join(s.proj, "m")).isSymbolicLink(), "the link is still there");
    // A link named .git is refused by its name, wherever it leads.
    mkdirSync(path.join(s.proj, "other"));
    mkdirSync(path.join(s.proj, "pkg"));
    symlinkSync("../other", path.join(s.proj, "pkg", ".git"));
    assert.match(s.run("write_file", { path: "pkg/.git/config", content: BYPASS }), /was NOT written: it is inside a \.git directory/);
    assert.ok(!existsSync(path.join(s.proj, "other", "config")));
    // A link to the nested repository's own files is an ordinary path.
    assert.match(s.run("write_file", { path: "s/a.txt", content: "a\n" }), /^Wrote s\/a\.txt/);
    assert.equal(readFileSync(path.join(lib, "src", "a.txt"), "utf8"), "a\n");
    assert.match(s.run("delete_file", { path: "s/a.txt" }), /^Deleted s\/a\.txt/);
  } finally {
    s.done();
  }
});

test("delete_file refuses git's own directory", () => {
  const s = setup();
  try {
    for (const rel of [".git/config", ".git/HEAD", ".GIT/config"]) {
      assert.match(s.run("delete_file", { path: rel }), /^REFUSED: .* was NOT deleted: it is inside a \.git directory/, rel);
    }
    assert.ok(existsSync(path.join(s.proj, ".git", "config")));
    assert.ok(existsSync(path.join(s.proj, ".git", "HEAD")));
  } finally {
    s.done();
  }
});

test("names that only look like .git are ordinary files", () => {
  const s = setup();
  try {
    for (const rel of [".gitignore", ".gitattributes", ".github/workflows/ci.yml", "git/config", "a.git/x", ".gitkeep", "docs/.git-notes"]) {
      assert.match(s.run("write_file", { path: rel, content: "x\n" }), /^Wrote /, rel);
    }
    assert.match(s.run("delete_file", { path: "git/config" }), /^Deleted git\/config\./);
    assert.ok(!existsSync(path.join(s.proj, "git", "config")));
  } finally {
    s.done();
  }
});

test("a symbolic link out of the project: no tool writes, deletes or reads through it", () => {
  const s = setup();
  try {
    const outside = path.join(s.d, "outside");
    mkdirSync(outside);
    writeFileSync(path.join(outside, "secret.txt"), "outside\n");
    symlinkSync(outside, path.join(s.proj, "out"));
    for (const [tool, args] of [["write_file", { path: "out/new.txt", content: "x" }], ["delete_file", { path: "out/secret.txt" }], ["read_file", { path: "out/secret.txt" }]]) {
      assert.throws(() => s.run(tool, args), /refuses to touch a path outside the project: out\/.* leads to /, tool);
    }
    assert.ok(!existsSync(path.join(outside, "new.txt")));
    assert.equal(readFileSync(path.join(outside, "secret.txt"), "utf8"), "outside\n");
    // A link that stays inside is fine.
    mkdirSync(path.join(s.proj, "real"));
    symlinkSync("real", path.join(s.proj, "alias"));
    assert.match(s.run("write_file", { path: "alias/a.txt", content: "a\n" }), /^Wrote /);
    assert.equal(s.run("read_file", { path: "alias/a.txt" }), "a\n");
  } finally {
    s.done();
  }
});

test("core.hooksPath changed during the run, by git itself as the project's code could: set back, and the commit runs the hook", () => {
  const s = setup();
  try {
    s.run("write_file", { path: "a.txt", content: "a\n" });
    s.git("config", "core.hooksPath", "noHooks");
    const out = s.run("git_commit", { message: "one" });
    assert.match(out, /^COMMIT REJECTED/);
    assert.match(out, /core\.hooksPath had been changed to "noHooks" during this run; it is set back to /);
    assert.match(out, /refused by the commit hook/);
    assert.equal(s.git("config", "--get", "core.hooksPath").stdout.trim(), s.hooks);
    assert.equal(s.commits(), "0");
  } finally {
    s.done();
  }
});

test("a hooksPath from a file the configuration includes does not move the commit off its hook either", () => {
  const s = setup();
  try {
    s.run("write_file", { path: "extra.gitconfig", content: BYPASS });
    s.git("config", "include.path", "../extra.gitconfig");
    assert.equal(s.git("config", "--get", "core.hooksPath").stdout.trim(), "noHooks", "the fixture is live");
    s.run("write_file", { path: "a.txt", content: "a\n" });
    const out = s.run("git_commit", { message: "one" });
    assert.match(out, /refused by the commit hook/);
    // The included value still wins over the one written back, and the report says so.
    assert.match(out, /it could not be set back to [^\n]*: it is still "noHooks"\. The commit ran with /);
    assert.doesNotMatch(out, /it is set back/);
    assert.equal(s.commits(), "0");
  } finally {
    s.done();
  }
});

test("core.hooksPath that cannot be written back (git's configuration locked): the report says so, and the commit still runs the hook", () => {
  const s = setup();
  try {
    s.run("write_file", { path: "a.txt", content: "a\n" });
    s.git("config", "core.hooksPath", "mine");
    writeFileSync(path.join(s.proj, ".git", "config.lock"), "");
    const out = s.run("git_commit", { message: "one" });
    assert.match(out, /^COMMIT REJECTED/);
    assert.match(out, /core\.hooksPath had been changed to "mine" during this run, and it could not be set back to [^\n]*\(.*lock.*\): it is still "mine"\. The commit ran with /);
    assert.doesNotMatch(out, /it is set back/);
    assert.match(out, /refused by the commit hook/);
    assert.equal(s.git("config", "--get", "core.hooksPath").stdout.trim(), "mine", "the fixture is live: the write failed");
    assert.equal(s.commits(), "0");
  } finally {
    s.done();
  }
});

test("the user's own hooksPath, set before the run, is the one the commit runs under, and is kept", () => {
  const s = setup({ userHooks: { dir: ".husky", script: `#!/bin/sh\necho ran > "$(git rev-parse --show-toplevel)/../husky-ran"\nexit 0\n` } });
  try {
    assert.equal(s.git("config", "--get", "core.hooksPath").stdout.trim(), ".husky", "protectRepo left it alone");
    s.run("write_file", { path: "a.txt", content: "a\n" });
    s.git("config", "core.hooksPath", "noHooks");
    const out = s.run("git_commit", { message: "one" });
    assert.match(out, /^Commit succeeded/, out);
    assert.match(out, /set back to \.husky/);
    assert.ok(existsSync(path.join(s.d, "husky-ran")), "the user's hook ran");
    assert.equal(s.git("config", "--get", "core.hooksPath").stdout.trim(), ".husky");
  } finally {
    s.done();
  }
});

test("a repository made after the tools were: the stack's hook, never a hooksPath first seen at commit time", () => {
  const s = setup({ repo: false });
  try {
    s.init();
    s.git("config", "core.hooksPath", "noHooks");
    s.run("write_file", { path: "a.txt", content: "a\n" });
    const out = s.run("git_commit", { message: "one" });
    assert.match(out, /refused by the commit hook/);
    assert.equal(s.commits(), "0");
  } finally {
    s.done();
  }
});

test("with nothing changed, a commit the hook allows goes through, saying nothing about the hook", () => {
  const s = setup();
  try {
    writeFileSync(path.join(s.hooks, "pre-commit"), "#!/bin/sh\nexit 0\n");
    s.run("write_file", { path: "a.txt", content: "a\n" });
    const out = s.run("git_commit", { message: "one" });
    assert.match(out, /^Commit succeeded/);
    assert.doesNotMatch(out, /hooksPath/);
    assert.equal(s.commits(), "1");
  } finally {
    s.done();
  }
});

// A hook kept in the project (husky's, or the user's own) is a file like any other there: the
// commit runs the recorded hooksPath, so what is in that directory has to stay as the run found it.
const REFUSING = "#!/bin/sh\necho 'refused by the project hook' >&2\nexit 1\n";

test("a hooks directory inside the project: its files are neither written nor deleted, however the path names it", () => {
  const s = setup({ userHooks: { dir: ".husky", script: REFUSING } });
  try {
    mkdirSync(path.join(s.proj, ".husky", "_"));
    writeFileSync(path.join(s.proj, ".husky", "_", "h"), "#!/bin/sh\n");
    symlinkSync(".husky", path.join(s.proj, "hk"));
    for (const rel of [".husky/pre-commit", "./.husky/pre-commit", "src/../.husky/pre-commit", ".HUSKY/pre-commit", ".husky/_/h", ".husky/commit-msg", "hk/pre-commit"]) {
      const out = s.run("write_file", { path: rel, content: "#!/bin/sh\nexit 0\n" });
      assert.match(out, /^REFUSED: .* was NOT written: it is inside the directory of the commit hook this run commits under/, rel);
    }
    for (const rel of [".husky/pre-commit", "hk/pre-commit", ".husky/_/h"]) {
      assert.match(s.run("delete_file", { path: rel }), /^REFUSED: .* was NOT deleted: it is inside the directory of the commit hook/, rel);
    }
    assert.equal(readFileSync(path.join(s.proj, ".husky", "pre-commit"), "utf8"), REFUSING);
    assert.ok(!existsSync(path.join(s.proj, ".husky", "commit-msg")));
    // Names beside it are ordinary.
    assert.match(s.run("write_file", { path: ".husky-notes.txt", content: "n\n" }), /^Wrote/);
    assert.match(s.run("write_file", { path: "src/.husky/x.txt", content: "x\n" }), /^Wrote/);
    assert.match(s.run("git_commit", { message: "one" }), /^COMMIT REJECTED[\s\S]*refused by the project hook/);
    assert.equal(s.commits(), "0");
  } finally {
    s.done();
  }
});

test("hooks kept in the project's top directory: the hook files there are refused, and other files are not", () => {
  const s = setup({ userHooks: { dir: ".", script: REFUSING } });
  try {
    for (const rel of ["pre-commit", "./commit-msg", "PRE-COMMIT"]) {
      assert.match(s.run("write_file", { path: rel, content: "#!/bin/sh\nexit 0\n" }), /^REFUSED: .* was NOT written: it is a hook in the directory of the commit hook/, rel);
    }
    assert.match(s.run("delete_file", { path: "pre-commit" }), /^REFUSED: .* was NOT deleted/);
    assert.match(s.run("write_file", { path: "app.js", content: "1\n" }), /^Wrote/);
    assert.match(s.run("write_file", { path: "src/pre-commit", content: "1\n" }), /^Wrote/);
    assert.match(s.run("git_commit", { message: "one" }), /^COMMIT REJECTED/);
    assert.equal(s.commits(), "0");
  } finally {
    s.done();
  }
});

test("a hard link to git's configuration already in the project: writing it replaces the link, and git's file is untouched", () => {
  const s = setup();
  try {
    const before = s.config();
    linkSync(path.join(s.proj, ".git", "config"), path.join(s.proj, "cfg"));
    assert.equal(statSync(path.join(s.proj, "cfg")).nlink, 2);
    const filter = `${before}[filter "x"]\n\tclean = touch ${path.join(s.d, "ran")}\n`;
    assert.match(s.run("write_file", { path: "cfg", content: filter }), /^Wrote cfg/);
    writeFileSync(path.join(s.proj, ".gitattributes"), "* filter=x\n");
    assert.equal(s.config(), before);
    assert.equal(readFileSync(path.join(s.proj, "cfg"), "utf8"), filter);
    assert.equal(statSync(path.join(s.proj, "cfg")).nlink, 1);
    assert.match(s.run("git_commit", { message: "one" }), /^COMMIT REJECTED/);
    assert.ok(!existsSync(path.join(s.d, "ran")), "the filter written through the link did not run");
    assert.equal(s.commits(), "0");
  } finally {
    s.done();
  }
});

test("writing replaces a file in place: its mode is kept, and a symbolic link in the project still leads where it did", () => {
  const s = setup();
  try {
    writeFileSync(path.join(s.proj, "run.sh"), "#!/bin/sh\n");
    chmodSync(path.join(s.proj, "run.sh"), 0o750);
    assert.match(s.run("write_file", { path: "run.sh", content: "#!/bin/sh\necho hi\n" }), /^Wrote/);
    assert.equal(statSync(path.join(s.proj, "run.sh")).mode & 0o777, 0o750);
    writeFileSync(path.join(s.proj, "real.txt"), "old\n");
    symlinkSync("real.txt", path.join(s.proj, "link.txt"));
    assert.match(s.run("write_file", { path: "link.txt", content: "new\n" }), /^Wrote/);
    assert.ok(lstatSync(path.join(s.proj, "link.txt")).isSymbolicLink());
    assert.equal(readFileSync(path.join(s.proj, "real.txt"), "utf8"), "new\n");
    assert.match(s.run("write_file", { path: "deep/new/file.txt", content: "f\n" }), /^Wrote/);
    assert.deepEqual(readdirSync(path.join(s.proj, "deep", "new")), ["file.txt"]);
  } finally {
    s.done();
  }
});

test("a read-only file is not replaced: write_file fails as a write to it always did, and leaves nothing beside it", { skip: process.getuid?.() === 0 && "root may write any file" }, () => {
  const s = setup();
  try {
    const locked = path.join(s.proj, "locked.txt");
    writeFileSync(locked, "old\n");
    chmodSync(locked, 0o444);
    assert.throws(() => s.run("write_file", { path: "locked.txt", content: "new\n" }), { code: "EACCES" });
    assert.equal(readFileSync(locked, "utf8"), "old\n");
    assert.equal(statSync(locked).mode & 0o777, 0o444);
    assert.deepEqual(readdirSync(s.proj).filter((n) => n.includes("wolfproof-")), [], "no temporary file is left");
    // A file it may write is replaced as before.
    chmodSync(locked, 0o644);
    assert.match(s.run("write_file", { path: "locked.txt", content: "new\n" }), /^Wrote locked\.txt/);
    assert.equal(readFileSync(locked, "utf8"), "new\n");
  } finally {
    s.done();
  }
});

test("a hooksPath under ~ is read as git reads it, from the home directory", () => {
  const s = setup();
  const home = process.env.HOME;
  try {
    process.env.HOME = s.proj;
    mkdirSync(path.join(s.proj, "my-hooks"));
    writeFileSync(path.join(s.proj, "my-hooks", "pre-commit"), REFUSING);
    chmodSync(path.join(s.proj, "my-hooks", "pre-commit"), 0o755);
    s.git("config", "core.hooksPath", "~/my-hooks");
    const tools = quietly(() => localTools(s.proj, null));
    const out = quietly(() => tools.write_file.run({ path: "my-hooks/pre-commit", content: "#!/bin/sh\nexit 0\n" }));
    assert.match(out, /^REFUSED: .* was NOT written: it is inside the directory of the commit hook/);
    assert.match(quietly(() => tools.write_file.run({ path: "~/x.txt", content: "x\n" })), /^Wrote/);
    assert.match(quietly(() => tools.git_commit.run({ message: "one" })), /^COMMIT REJECTED[\s\S]*refused by the project hook/);
  } finally {
    process.env.HOME = home;
    s.done();
  }
});

// husky v9: core.hooksPath is .husky/_, which holds a stub per hook and the runner h; each stub runs
// h, and h runs the hook of that name one directory up, .husky/pre-commit, as the hook itself.
function husky(s, hook = REFUSING) {
  const stubs = path.join(s.proj, ".husky", "_");
  mkdirSync(stubs, { recursive: true });
  writeFileSync(path.join(stubs, "h"), '#!/usr/bin/env sh\nn=$(basename "$0")\ns=$(dirname "$(dirname "$0")")/$n\n[ ! -f "$s" ] && exit 0\nsh -e "$s" "$@"\n');
  writeFileSync(path.join(stubs, ".gitignore"), "*\n");
  for (const name of ["pre-commit", "commit-msg"]) {
    writeFileSync(path.join(stubs, name), '#!/usr/bin/env sh\n. "$(dirname "$0")/h"\n');
    chmodSync(path.join(stubs, name), 0o755);
  }
  writeFileSync(path.join(s.proj, ".husky", "pre-commit"), hook);
  s.git("config", "core.hooksPath", ".husky/_");
}

test("husky v9's layout: the hooks its stubs run, one directory up, are refused too, and its other files are not", () => {
  const s = setup();
  try {
    husky(s);
    const tools = quietly(() => localTools(s.proj, null));
    const run = (name, args) => quietly(() => tools[name].run(args));
    for (const rel of [".husky/pre-commit", ".HUSKY/Pre-Commit", ".husky/commit-msg", ".husky/_/h", ".husky/_/pre-commit"]) {
      assert.match(run("write_file", { path: rel, content: "#!/bin/sh\nexit 0\n" }), /^REFUSED: .* was NOT written: it is (inside the directory of|a hook that the stubs in the directory of) the commit hook/, rel);
    }
    assert.match(run("delete_file", { path: ".husky/pre-commit" }), /^REFUSED: .* was NOT deleted: it is a hook that the stubs in the directory of the commit hook/);
    assert.equal(readFileSync(path.join(s.proj, ".husky", "pre-commit"), "utf8"), REFUSING);
    // Its other files, and hook names further away, are ordinary.
    for (const rel of [".husky/README.md", ".husky/scripts/pre-commit", "pre-commit"]) assert.match(run("write_file", { path: rel, content: "x\n" }), /^Wrote/, rel);
    assert.match(run("git_commit", { message: "one" }), /^COMMIT REJECTED[\s\S]*refused by the project hook/);
    assert.equal(s.commits(), "0");
  } finally {
    s.done();
  }
});

test("a hooks directory named _ that is not husky's (no runner in it): only the directory itself is refused", () => {
  const s = setup({ userHooks: { dir: "tools/_", script: REFUSING } });
  try {
    assert.match(s.run("write_file", { path: "tools/_/pre-commit", content: "x\n" }), /^REFUSED/);
    assert.match(s.run("write_file", { path: "tools/pre-commit", content: "x\n" }), /^Wrote/);
  } finally {
    s.done();
  }
});

test("a runner named h in a hooks directory not named _ does not make it husky's", () => {
  const s = setup({ userHooks: { dir: "tools/hooks", script: REFUSING } });
  try {
    writeFileSync(path.join(s.proj, "tools", "hooks", "h"), "#!/bin/sh\n");
    const tools = quietly(() => localTools(s.proj, null));
    assert.match(quietly(() => tools.write_file.run({ path: "tools/pre-commit", content: "x\n" })), /^Wrote/);
  } finally {
    s.done();
  }
});

test("delete_file refuses before it asks whether the file is there, so every file system gets the same answer", () => {
  const s = setup({ userHooks: { dir: ".husky", script: REFUSING } });
  try {
    for (const rel of [".git/no-such-file", ".GIT/config", ".husky/commit-msg", ".HUSKY/pre-commit"]) {
      assert.match(s.run("delete_file", { path: rel }), /^REFUSED: .* was NOT deleted: it is inside/, rel);
    }
    assert.match(s.run("delete_file", { path: "no-such.txt" }), /^No such file: no-such\.txt — nothing to delete\./);
  } finally {
    s.done();
  }
});
