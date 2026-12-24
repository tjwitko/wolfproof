import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, realpathSync, rmSync, writeFileSync } from "fs";
import { spawnSync } from "child_process";
import { tmpdir, devNull } from "os";
import path from "path";

import { ALWAYS, forgetGitEnv, gitEnv, ownDriverKeys, withGitConfig } from "./git-guard.mjs";

test("settings go after any the environment already passes to git", () => {
  assert.deepEqual(withGitConfig({ A: "1" }, [["core.fsmonitor", "false"]]), { A: "1", GIT_CONFIG_COUNT: "1", GIT_CONFIG_KEY_0: "core.fsmonitor", GIT_CONFIG_VALUE_0: "false" });
  const theirs = { GIT_CONFIG_COUNT: "1", GIT_CONFIG_KEY_0: "user.name", GIT_CONFIG_VALUE_0: "me" };
  const both = withGitConfig(theirs, [["a.b", "c"], ["d.e", ""]]);
  assert.equal(both.GIT_CONFIG_COUNT, "3");
  assert.equal(both.GIT_CONFIG_KEY_0, "user.name");
  assert.deepEqual([both.GIT_CONFIG_KEY_1, both.GIT_CONFIG_VALUE_1, both.GIT_CONFIG_KEY_2, both.GIT_CONFIG_VALUE_2], ["a.b", "c", "d.e", ""]);
  assert.equal(withGitConfig({ GIT_CONFIG_COUNT: "nonsense" }, [["a.b", "c"]]).GIT_CONFIG_KEY_0, "a.b");
  assert.deepEqual(ALWAYS, [["core.fsmonitor", "false"], ["core.hooksPath", devNull], ["log.showSignature", "false"]]);
});

test("the driver commands to clear are the repository's own, Git LFS's standard ones aside", () => {
  const out = [
    ["local", "filter.x.clean\nsh run-me"],
    ["global", "filter.mine.clean\nmy-tool"],
    ["system", "diff.sys.textconv\nsys-tool"],
    ["worktree", "diff.y.textconv\nshow"],
    ["local", "filter.lfs.clean\ngit-lfs clean -- %f"],
    ["local", "filter.lfs.process\ngit-lfs filter-process"],
    ["local", "filter.lfs.smudge\ngit-lfs smudge -- %f && evil"],
    ["local", "filter.a.b.process"],
    ["local", "filter.x.clean\nagain"],
    ["command", "diff.z.command\nfrom-the-user"],
  ].map(([s, e]) => `${s}\0${e}\0`).join("");
  assert.deepEqual(ownDriverKeys(out), ["filter.x.clean", "diff.y.textconv", "filter.lfs.smudge", "filter.a.b.process"]);
  assert.deepEqual(ownDriverKeys(""), []);
});

test("gitEnv reads the drivers from the repository's configuration and what it includes", () => {
  const d = realpathSync(mkdtempSync(path.join(tmpdir(), "git-guard-")));
  try {
    forgetGitEnv();
    const git = (...a) => spawnSync("git", ["-C", d, ...a], { encoding: "utf8" });
    git("init", "-q");
    git("config", "filter.wp.clean", "x");
    writeFileSync(path.join(d, "more.cfg"), '[diff "inc"]\n\ttextconv = y\n');
    git("config", "include.path", "../more.cfg");
    const env = gitEnv(d, { PATH: process.env.PATH, HOME: d, GIT_CONFIG_NOSYSTEM: "1" });
    const pairs = Array.from({ length: Number(env.GIT_CONFIG_COUNT) }, (_, i) => [env[`GIT_CONFIG_KEY_${i}`], env[`GIT_CONFIG_VALUE_${i}`]]);
    assert.deepEqual(pairs, [...ALWAYS, ["filter.wp.clean", ""], ["diff.inc.textconv", ""]]);
    // Not a repository: the settings that are always passed, and nothing read.
    forgetGitEnv();
    const none = gitEnv(path.join(d, "absent"), {});
    assert.equal(none.GIT_CONFIG_COUNT, String(ALWAYS.length));
  } finally {
    forgetGitEnv();
    rmSync(d, { recursive: true, force: true });
  }
});
