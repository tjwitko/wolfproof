// The environment for git commands the gate runs in a project it judges. The gate uses git to read
// the project, and runs git from outside the project's control: settings that name a command for git
// to run come from the user's own (global or system) configuration, not the repository's. They are
// passed in the environment (GIT_CONFIG_COUNT, from git 2.31), which takes precedence over every file:
//
// - core.fsmonitor=false, core.hooksPath to a path that holds no hooks, log.showSignature=false;
// - each filter or diff driver command the repository's own configuration (local or worktree scope,
//   and what it includes) sets, set to nothing, so git treats that driver as having none. Git LFS's
//   standard commands are kept wherever they are set: they run git-lfs from PATH.
//
// Finding those drivers is a `git config` read.

import { spawnSync } from "node:child_process";
import os from "node:os";

const DRIVER_KEYS = "^(filter|diff)\\..+\\.(clean|smudge|process|textconv|command)$";
const OWN_SCOPES = new Set(["local", "worktree"]);
const GIT_LFS = new Set(["git-lfs clean -- %f", "git-lfs smudge -- %f", "git-lfs smudge --skip -- %f", "git-lfs filter-process", "git-lfs filter-process --skip"]);

export const ALWAYS = [
  ["core.fsmonitor", "false"],
  ["core.hooksPath", os.devNull],
  ["log.showSignature", "false"],
];

/** `key=value` pairs to add to `env` as GIT_CONFIG_KEY_n / GIT_CONFIG_VALUE_n, after any it has. */
export function withGitConfig(env, pairs) {
  const out = { ...env };
  let n = Number.parseInt(env.GIT_CONFIG_COUNT ?? "0", 10);
  if (!Number.isInteger(n) || n < 0) n = 0;
  for (const [key, value] of pairs) {
    out[`GIT_CONFIG_KEY_${n}`] = key;
    out[`GIT_CONFIG_VALUE_${n}`] = value;
    n += 1;
  }
  out.GIT_CONFIG_COUNT = String(n);
  return out;
}

/** The driver commands the repository's own configuration sets, from `git config --null --show-scope`. */
export function ownDriverKeys(output) {
  const parts = String(output || "").split("\0");
  const keys = [];
  for (let i = 0; i + 1 < parts.length; i += 2) {
    const scope = parts[i];
    const entry = parts[i + 1];
    const nl = entry.indexOf("\n");
    const key = nl < 0 ? entry : entry.slice(0, nl);
    const value = nl < 0 ? "" : entry.slice(nl + 1);
    if (OWN_SCOPES.has(scope) && !GIT_LFS.has(value.trim()) && !keys.includes(key)) keys.push(key);
  }
  return keys;
}

const cache = new Map();

/** The environment to run git with in `where`: a directory, or the options that come before git's
 * subcommand (["--git-dir", d, "--work-tree", w]). `env` plus the settings above. */
export function gitEnv(where, env = process.env) {
  const at = Array.isArray(where) ? where : ["-C", where];
  const key = JSON.stringify(at);
  if (!cache.has(key)) {
    const base = withGitConfig(env, ALWAYS);
    const r = spawnSync("git", [...at, "config", "--includes", "--show-scope", "--null", "--get-regexp", DRIVER_KEYS], {
      encoding: "utf8",
      env: base,
      stdio: ["ignore", "pipe", "ignore"],
    });
    // Exit 1 is no such key. Anything else (no repository, a configuration git cannot read) leaves
    // nothing to turn off here; the command the caller runs next fails the same way and says so.
    cache.set(key, r.status === 0 ? ownDriverKeys(r.stdout) : []);
  }
  return withGitConfig(env, [...ALWAYS, ...cache.get(key).map((k) => [k, ""])]);
}

/** For tests: forget what was read. */
export function forgetGitEnv() {
  cache.clear();
}
