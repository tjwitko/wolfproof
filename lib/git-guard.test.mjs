import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, writeFileSync } from "fs";
import { spawnSync } from "child_process";
import { tmpdir, devNull } from "os";
import path from "path";
import { fileURLToPath } from "url";

import { ALWAYS, forgetGitEnv, gitEnv, ownCommandSettings, withGitConfig } from "./git-guard.mjs";

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const out = (rows) => rows.map(([s, e]) => `${s}\0${e}\0`).join("");

test("settings go after any the environment already passes to git", () => {
  assert.deepEqual(withGitConfig({ A: "1" }, [["core.fsmonitor", "false"]]), { A: "1", GIT_CONFIG_COUNT: "1", GIT_CONFIG_KEY_0: "core.fsmonitor", GIT_CONFIG_VALUE_0: "false" });
  const theirs = { GIT_CONFIG_COUNT: "1", GIT_CONFIG_KEY_0: "user.name", GIT_CONFIG_VALUE_0: "me" };
  const both = withGitConfig(theirs, [["a.b", "c"], ["d.e", ""]]);
  assert.equal(both.GIT_CONFIG_COUNT, "3");
  assert.equal(both.GIT_CONFIG_KEY_0, "user.name");
  assert.deepEqual([both.GIT_CONFIG_KEY_1, both.GIT_CONFIG_VALUE_1, both.GIT_CONFIG_KEY_2, both.GIT_CONFIG_VALUE_2], ["a.b", "c", "d.e", ""]);
  assert.equal(withGitConfig({ GIT_CONFIG_COUNT: "nonsense" }, [["a.b", "c"]]).GIT_CONFIG_KEY_0, "a.b");
  assert.deepEqual(ALWAYS, [["core.fsmonitor", "false"], ["core.hooksPath", devNull], ["log.showSignature", "false"], ["protocol.ext.allow", "never"]]);
});

test("each setting the repository's own configuration sets is emptied, then the user's own values for it come back", () => {
  const { pairs, noProxy } = ownCommandSettings(out([
    ["global", "filter.mine.clean\nmy-tool"],
    ["system", "diff.sys.textconv\nsys-tool"],
    ["global", "filter.x.clean\nusers-own-x"],
    ["local", "filter.x.clean\nsh run-me"],
    ["worktree", "diff.y.textconv\nshow"],
    ["local", "filter.lfs.clean\ngit-lfs clean -- %f"],
    ["local", "filter.lfs.process\ngit-lfs filter-process"],
    ["local", "filter.lfs.smudge\ngit-lfs smudge -- %f && more"],
    ["local", "filter.a.b.process"],
    ["local", "filter.x.clean\nagain"],
    ["command", "diff.z.command\nfrom-the-user"],
    ["local", "core.sshcommand\nrepo-ssh"],
    ["local", "core.askpass\nrepo-askpass"],
  ]));
  assert.deepEqual(pairs, [
    ["filter.x.clean", ""], ["filter.x.clean", "users-own-x"],
    ["diff.y.textconv", ""],
    ["filter.lfs.smudge", ""],
    ["filter.a.b.process", ""],
    ["core.sshcommand", ""], ["core.sshcommand", "ssh"],
    ["core.askpass", ""],
  ]);
  assert.equal(noProxy, false);
  assert.deepEqual(ownCommandSettings(""), { pairs: [], noProxy: false });
});

test("one reset empties every credential helper list, and the user's helpers come back in order", () => {
  const { pairs } = ownCommandSettings(out([
    ["system", "credential.helper\nosxkeychain"],
    ["global", "credential.https://github.com.helper\n!gh auth git-credential"],
    ["local", "credential.https://example.invalid.helper\nrepo-helper"],
    ["global", "core.sshcommand\nssh -i key"],
    ["local", "core.sshcommand\nrepo-ssh"],
  ]));
  assert.deepEqual(pairs, [
    ["credential.helper", ""], ["credential.helper", "osxkeychain"], ["credential.https://github.com.helper", "!gh auth git-credential"],
    ["core.sshcommand", ""], ["core.sshcommand", "ssh -i key"],
  ]);
  assert.deepEqual(ownCommandSettings(out([["global", "credential.helper\nstore"]])).pairs, [], "nothing of the repository's, nothing to do");
});

test("a repository's core.gitProxy means no proxy, unless the user's environment names one", () => {
  assert.deepEqual(ownCommandSettings(out([["local", "core.gitproxy\nrepo-proxy"]])), { pairs: [], noProxy: true });
  assert.equal(ownCommandSettings(out([["global", "core.gitproxy\nmine"]])).noProxy, false);
});

test("gitEnv reads the settings from the repository's configuration and what it includes", () => {
  const d = realpathSync(mkdtempSync(path.join(tmpdir(), "git-guard-")));
  try {
    forgetGitEnv();
    const git = (...a) => spawnSync("git", ["-C", d, ...a], { encoding: "utf8" });
    git("init", "-q");
    git("config", "filter.wp.clean", "x");
    git("config", "core.gitProxy", "y");
    writeFileSync(path.join(d, "more.cfg"), '[diff "inc"]\n\ttextconv = y\n');
    git("config", "include.path", "../more.cfg");
    const env = gitEnv(d, { PATH: process.env.PATH, HOME: d, GIT_CONFIG_NOSYSTEM: "1" });
    const pairs = Array.from({ length: Number(env.GIT_CONFIG_COUNT) }, (_, i) => [env[`GIT_CONFIG_KEY_${i}`], env[`GIT_CONFIG_VALUE_${i}`]]);
    assert.deepEqual(pairs, [...ALWAYS, ["filter.wp.clean", ""], ["diff.inc.textconv", ""]]);
    assert.equal(env.GIT_PROXY_COMMAND, "");
    assert.equal(gitEnv(d, { PATH: process.env.PATH, HOME: d, GIT_CONFIG_NOSYSTEM: "1", GIT_PROXY_COMMAND: "theirs" }).GIT_PROXY_COMMAND, "theirs");
    // Not a repository: the settings that are always passed, and nothing read.
    forgetGitEnv();
    const none = gitEnv(path.join(d, "absent"), {});
    assert.equal(none.GIT_CONFIG_COUNT, String(ALWAYS.length));
    assert.equal(none.GIT_PROXY_COMMAND, undefined);
  } finally {
    forgetGitEnv();
    rmSync(d, { recursive: true, force: true });
  }
});

// diff.external is not one of the settings above: an empty value makes git fail rather than not run
// it. It runs only for a diff that prints a patch, and the gate's diffs print names and object ids.
// This holds that: every diff, diff-tree or show the gate's own code gives git is one of those, and
// it runs no log, format-patch or whatchanged.
test("the gate's git diffs print names and object ids, never a patch", () => {
  const files = ["lib", "agent", "bin"].flatMap((d) =>
    readdirSync(path.join(ROOT, d)).filter((f) => f.endsWith(".mjs") && !f.endsWith(".test.mjs")).map((f) => path.join(d, f))
  );
  const calls = [];
  for (const rel of files) {
    const text = readFileSync(path.join(ROOT, rel), "utf8");
    if (!/spawnSync\(\s*"git"|spawn\(\s*"git"/.test(text)) continue;
    const re = /(?:\[\s*|\bgit\(\s*(?:[\w.]+,\s*\[\s*)?)"(diff|diff-tree|show|log|format-patch|whatchanged|range-diff|blame|grep)"([^\]\n]*)/g;
    for (const m of text.matchAll(re)) calls.push({ rel, sub: m[1], rest: m[2] });
  }
  assert.ok(calls.length >= 6, `found ${calls.length}: the pattern no longer finds the gate's git calls`);
  for (const { rel, sub, rest } of calls) {
    const where = `${rel}: git ${sub}${rest}`;
    if (sub === "diff" || sub === "diff-tree") assert.match(rest, /"--(?:name-status|raw|name-only)"/, where);
    else if (sub === "show") assert.match(rest, /^,\s*`[^`]*:/, where);
    else assert.fail(`${where}: prints a patch, so diff.external or a textconv could run (lib/git-guard.mjs)`);
  }
});

test("a submodule's settings count, and the user's own are added back once", () => {
  const top = out([["global", "credential.helper\nosxkeychain"]]);
  const sub = out([["global", "credential.helper\nosxkeychain"], ["local", "credential.helper\nsub-helper"], ["local", "filter.s.clean\nsub-tool"]]);
  const inner = out([["local", "core.gitproxy\ninner-proxy"], ["global", "filter.s.clean\nnot-counted"]]);
  assert.deepEqual(ownCommandSettings(top, [sub, inner]), {
    pairs: [["credential.helper", ""], ["credential.helper", "osxkeychain"], ["filter.s.clean", ""]],
    noProxy: true,
  });
});
