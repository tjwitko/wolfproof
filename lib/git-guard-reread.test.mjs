// The settings gitEnv reads are kept for the process, and the agent loop runs the gate several times
// in one, with a write_file that can reach .git/config between runs. Each run reads them again
// (rereadGitSettings): here a repo-local setting is added after a first read, in the same process,
// and validateProject, factory mode's judgeChange and the fetch each still keep it from git.
import test from "node:test";
import assert from "node:assert/strict";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, realpathSync, rmSync, utimesSync, writeFileSync } from "fs";
import { spawnSync } from "child_process";
import { tmpdir } from "os";
import path from "path";

import { forgetGitEnv, gitEnv } from "./git-guard.mjs";
import { validateProject } from "./gate-core.mjs";
import { judgeChange } from "./factory.mjs";
import { fetchForFactory } from "../bin/factory-fetch.mjs";

// The user's own configuration stays out of it.
const HOME = realpathSync(mkdtempSync(path.join(tmpdir(), "git-guard-reread-home-")));
process.env.HOME = HOME;
process.env.GIT_CONFIG_NOSYSTEM = "1";
for (const k of ["GIT_CONFIG_COUNT", "GIT_CONFIG_GLOBAL", "XDG_CONFIG_HOME", "GIT_DIR", "GIT_WORK_TREE"]) delete process.env[k];
test.after(() => rmSync(HOME, { recursive: true, force: true }));

function fixture() {
  const d = realpathSync(mkdtempSync(path.join(tmpdir(), "git-guard-reread-")));
  const proj = path.join(d, "proj");
  mkdirSync(proj);
  const git = (...a) => {
    const r = spawnSync("git", ["-C", proj, "-c", "user.email=t@example.invalid", "-c", "user.name=t", "-c", "commit.gpgsign=false", ...a], { encoding: "utf8" });
    assert.equal(r.status, 0, r.stderr);
    return r.stdout.trim();
  };
  git("init", "-q", "-b", "main");
  writeFileSync(path.join(proj, "README.md"), "a project\n");
  writeFileSync(path.join(proj, ".gitattributes"), "*.txt filter=late\n");
  writeFileSync(path.join(proj, "notes.txt"), "notes\n");
  git("add", ".");
  git("commit", "-q", "-m", "base");
  const mark = path.join(d, "mark");
  const cmd = path.join(d, "late.sh");
  writeFileSync(cmd, `#!/bin/sh\necho ran > ${JSON.stringify(mark)}\ncat\n`);
  chmodSync(cmd, 0o755);
  return {
    d, proj, git, mark, cmd,
    base: git("rev-parse", "HEAD"),
    touch: () => {
      const later = new Date(Date.now() + 86_400_000);
      utimesSync(path.join(proj, "notes.txt"), later, later);
      rmSync(mark, { force: true });
    },
    ran: () => existsSync(mark),
    done: () => rmSync(d, { recursive: true, force: true }),
  };
}

const registry = (proj) => new Map([["scan_path", { kind: "mcp", server: { call: async () => JSON.stringify({ clean: true, target: proj, summary: { total: 0 } }) } }]]);

test("a filter written into .git/config after a first read: the earlier read would run it, validateProject does not", async () => {
  const f = fixture();
  try {
    forgetGitEnv();
    gitEnv(f.proj);
    f.git("config", "filter.late.clean", f.cmd);
    // What the earlier read gives: the filter runs.
    f.touch();
    spawnSync("git", ["status", "--porcelain"], { cwd: f.proj, env: gitEnv(f.proj) });
    assert.ok(f.ran(), "the fixture is live: a read from before the filter was written lets it run");
    f.touch();
    await validateProject(f.proj, registry(f.proj), "");
    assert.ok(!f.ran());
  } finally {
    forgetGitEnv();
    f.done();
  }
});

test("the same for factory mode's reading of the change", () => {
  const f = fixture();
  try {
    forgetGitEnv();
    gitEnv(f.proj);
    f.git("config", "filter.late.clean", f.cmd);
    f.touch();
    const baseDir = path.join(f.d, "base");
    mkdirSync(baseDir);
    judgeChange(f.proj, { sha: f.base, baseDir });
    assert.ok(!f.ran());
  } finally {
    forgetGitEnv();
    f.done();
  }
});

test("the same for the fetch of the base", () => {
  const f = fixture();
  try {
    forgetGitEnv();
    gitEnv(f.proj);
    f.git("remote", "add", "origin", "ssh://wolfproof.invalid/repo.git");
    const ssh = path.join(f.d, "ssh.sh");
    writeFileSync(ssh, `#!/bin/sh\necho ran > ${JSON.stringify(f.mark)}\nexit 1\n`, { mode: 0o755 });
    f.git("config", "core.sshCommand", ssh);
    rmSync(f.mark, { force: true });
    const r = fetchForFactory(f.proj, "0".repeat(40), { timeout: 30_000 });
    assert.equal(r.complete, false);
    assert.ok(!f.ran());
  } finally {
    forgetGitEnv();
    f.done();
  }
});
