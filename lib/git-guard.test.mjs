import test from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, writeFileSync } from "fs";
import { spawnSync } from "child_process";
import { tmpdir, devNull } from "os";
import path from "path";
import { fileURLToPath } from "url";

import { ALWAYS, clearedFilter, clearedFilterReason, forgetGitEnv, gitEnv, gitGuardProblems, gitVersion, ownCommandSettings, withGitConfig } from "./git-guard.mjs";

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

test("the git version is read from git --version, and below 2.31 the run is told", () => {
  const d = realpathSync(mkdtempSync(path.join(tmpdir(), "git-guard-version-")));
  try {
    const stub = (text) => writeFileSync(path.join(d, "git"), `#!/bin/sh\necho "${text}"\n`, { mode: 0o755 });
    const env = { PATH: `${d}:/usr/bin:/bin` };
    stub("git version 2.25.1");
    assert.deepEqual(gitVersion(env), { major: 2, minor: 25, text: "2.25.1" });
    forgetGitEnv();
    assert.match(gitGuardProblems(env)[0], /^git: the project's own git settings were not kept from git — git 2\.25\.1 is older than 2\.31/);
    for (const [text, problems] of [["git version 2.31.0", 0], ["git version 2.50.1 (Apple Git-155)", 0], ["git version 2.30.9", 1], ["git version 1.9.5", 1], ["not git", 0]]) {
      stub(text);
      forgetGitEnv();
      assert.equal(gitGuardProblems(env).length, problems, text);
    }
  } finally {
    forgetGitEnv();
    rmSync(d, { recursive: true, force: true });
  }
});

test("a configuration git cannot read is reported, not taken as one that sets nothing", () => {
  const d = realpathSync(mkdtempSync(path.join(tmpdir(), "git-guard-unread-")));
  try {
    forgetGitEnv();
    spawnSync("git", ["-C", d, "init", "-q"]);
    const cfg = path.join(d, ".git", "config");
    writeFileSync(cfg, readFileSync(cfg, "utf8") + "[filter \"x\"\n\tclean = run-me\n");
    gitEnv(d, { PATH: process.env.PATH, HOME: d, GIT_CONFIG_NOSYSTEM: "1" });
    const problems = gitGuardProblems().filter((l) => l.includes(d));
    assert.equal(problems.length, 1);
    assert.match(problems[0], /— the configuration of .* \(git config exited 128: fatal: bad config line \d+ in file \.git\/config\) could not be read, so the settings in it that name a command for git to run were not turned off\.$/);
    // Not a directory: the caller's command fails the same way, and says so.
    forgetGitEnv();
    gitEnv(path.join(d, "absent"), {});
    assert.deepEqual(gitGuardProblems().filter((l) => l.includes(d)), []);
  } finally {
    forgetGitEnv();
    rmSync(d, { recursive: true, force: true });
  }
});

test("git's failure on a filter is told apart only when the filter is one this emptied", () => {
  const d = realpathSync(mkdtempSync(path.join(tmpdir(), "git-guard-filter-")));
  try {
    forgetGitEnv();
    spawnSync("git", ["-C", d, "init", "-q"]);
    spawnSync("git", ["-C", d, "config", "filter.crypt.clean", "x"]);
    spawnSync("git", ["-C", d, "config", "filter.a.b.smudge", "y"]);
    spawnSync("git", ["-C", d, "config", "filter.cXd.smudge", "z"]);
    gitEnv(d, { PATH: process.env.PATH, HOME: d, GIT_CONFIG_NOSYSTEM: "1" });
    assert.equal(clearedFilter("fatal: notes.txt: clean filter 'crypt' failed\n", d), "crypt");
    assert.equal(clearedFilter("fatal: notes.txt: smudge filter a.b failed", d), "a.b");
    assert.equal(clearedFilter("fatal: x: clean filter 'other' failed", d), null, "not one emptied here");
    assert.equal(clearedFilter("fatal: x: smudge filter c.d failed", d), null, "a dot in the name is a dot, not cXd");
    assert.equal(clearedFilter("fatal: not a git repository", d), null);
    assert.equal(clearedFilter("fatal: x: clean filter 'crypt' failed", path.join(d, "elsewhere")), null, "nothing read there");
    assert.match(clearedFilterReason("crypt"), /^git needs the filter "crypt" \(filter\.crypt\.required\)/);
  } finally {
    forgetGitEnv();
    rmSync(d, { recursive: true, force: true });
  }
});

test("core.alternateRefsCommand: a plain fetch runs the repository's, a fetch with these settings does not, and still fetches", () => {
  const d = realpathSync(mkdtempSync(path.join(tmpdir(), "git-guard-alternates-")));
  try {
    forgetGitEnv();
    const env = { PATH: process.env.PATH, HOME: d, GIT_CONFIG_NOSYSTEM: "1" };
    const git = (cwd, ...a) => spawnSync("git", ["-C", cwd, "-c", "user.email=t@example.invalid", "-c", "user.name=t", ...a], { encoding: "utf8", env });
    for (const r of ["up", "alt", "c"]) git(d, "init", "-q", "-b", "main", r);
    git(path.join(d, "up"), "commit", "-q", "--allow-empty", "-m", "up");
    git(path.join(d, "alt"), "commit", "-q", "--allow-empty", "-m", "alt");
    const c = path.join(d, "c");
    git(c, "remote", "add", "origin", path.join(d, "up"));
    writeFileSync(path.join(c, ".git", "objects", "info", "alternates"), `${path.join(d, "alt", ".git", "objects")}\n`);
    const mark = path.join(d, "mark");
    writeFileSync(path.join(d, "refs.sh"), `#!/bin/sh\necho ran > ${JSON.stringify(mark)}\ngit --git-dir="$1" for-each-ref --format="%(objectname)"\n`, { mode: 0o755 });
    git(c, "config", "core.alternateRefsCommand", path.join(d, "refs.sh"));
    const fetch = (e) => {
      rmSync(mark, { force: true });
      spawnSync("git", ["-C", c, "update-ref", "-d", "refs/remotes/origin/main"], { env });
      const r = spawnSync("git", ["-C", c, "fetch", "-q", "--depth=1", "origin"], { encoding: "utf8", env: e });
      return { ran: existsSync(mark), fetched: r.status === 0 && git(c, "rev-parse", "-q", "--verify", "refs/remotes/origin/main").status === 0 };
    };
    assert.deepEqual(fetch(env), { ran: true, fetched: true });
    assert.deepEqual(fetch(gitEnv(c, env)), { ran: false, fetched: true });
  } finally {
    forgetGitEnv();
    rmSync(d, { recursive: true, force: true });
  }
});
