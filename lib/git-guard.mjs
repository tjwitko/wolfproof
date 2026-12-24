// The environment for git commands the gate runs in a project it judges. The gate uses git to read
// the project, and runs git from outside the project's control: settings that name a command for git
// to run come from the user's own configuration (system, global, and what the environment passes),
// not the repository's. They are passed in the environment (GIT_CONFIG_COUNT, from git 2.31), which
// git reads after every file:
//
// - always: core.fsmonitor=false, core.hooksPath to a path that holds no hooks,
//   log.showSignature=false, protocol.ext.allow=never;
// - for each setting below that the repository's own configuration (local or worktree scope, and
//   what it includes) sets: the setting set to nothing, then the user's own values for it again, so
//   that theirs is what git uses. Filter and diff driver commands; core.sshCommand (set to "ssh",
//   git's own default, where the user has none); core.askPass; and credential helpers, where an
//   empty value empties the list before the user's are added back. Git LFS's standard commands are
//   kept wherever they are set: they run git-lfs from PATH.
// - core.gitProxy can be given more than once, and git takes the first that applies, so a value
//   passed here would come after the repository's: GIT_PROXY_COMMAND, which git reads before any
//   configuration, is set to nothing instead, which is no proxy.
//
// remote.<name>.uploadpack is the same, and is the fetch's own: bin/factory-fetch.mjs passes
// --upload-pack. Finding all this is a `git config` read, which runs nothing.
//
// A checked-out submodule has a configuration of its own, and `git status` and a diff against the
// work tree run git inside it to see whether its files changed. The settings above are read from
// each one too, and from the submodules inside it, found as the commits the index records
// (mode 160000) whose directory holds a .git. What the environment passes reaches git in a
// submodule as well.

import { spawnSync } from "node:child_process";
import { existsSync, realpathSync } from "node:fs";
import os from "node:os";
import path from "node:path";

const COMMAND_KEYS =
  "^((filter|diff)\\..+\\.(clean|smudge|process|textconv|command)|core\\.(sshcommand|askpass|gitproxy)|credential(\\..+)?\\.helper)$";
const OWN_SCOPES = new Set(["local", "worktree"]);
const GIT_LFS = new Set(["git-lfs clean -- %f", "git-lfs smudge -- %f", "git-lfs smudge --skip -- %f", "git-lfs filter-process", "git-lfs filter-process --skip"]);
const isHelper = (key) => /^credential(\..+)?\.helper$/.test(key);

export const ALWAYS = [
  ["core.fsmonitor", "false"],
  ["core.hooksPath", os.devNull],
  ["log.showSignature", "false"],
  ["protocol.ext.allow", "never"],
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

const parse = (output) => {
  const parts = String(output || "").split("\0");
  const entries = [];
  for (let i = 0; i + 1 < parts.length; i += 2) {
    const entry = parts[i + 1];
    const nl = entry.indexOf("\n");
    entries.push({ scope: parts[i], key: nl < 0 ? entry : entry.slice(0, nl), value: nl < 0 ? "" : entry.slice(nl + 1) });
  }
  return entries;
};

/**
 * From `git config --show-scope --null --get-regexp` over the keys above: { pairs, noProxy }. pairs
 * set each key the repository's own configuration sets to nothing, then to the user's values again;
 * noProxy is whether the repository sets core.gitProxy. `submodules` is the same read in each
 * checked-out submodule, of which only the submodule's own settings count: the user's are the same.
 */
export function ownCommandSettings(output, submodules = []) {
  const entries = parse(output);
  const own = [...entries, ...submodules.flatMap(parse)].filter((e) => OWN_SCOPES.has(e.scope) && !GIT_LFS.has(e.value.trim()));
  const theirs = (match) => entries.filter((e) => !OWN_SCOPES.has(e.scope) && match(e.key)).map((e) => [e.key, e.value]);
  const pairs = [];
  // One reset empties every helper list, for every URL; the user's are then added back in order.
  if (own.some((e) => isHelper(e.key))) pairs.push(["credential.helper", ""], ...theirs(isHelper));
  const keys = [...new Set(own.map((e) => e.key).filter((k) => !isHelper(k) && k !== "core.gitproxy"))];
  for (const key of keys) {
    const mine = theirs((k) => k === key);
    pairs.push([key, ""], ...(mine.length ? mine : key === "core.sshcommand" ? [[key, "ssh"]] : []));
  }
  return { pairs, noProxy: own.some((e) => e.key === "core.gitproxy") };
}

const cache = new Map();

const readSettings = (at, env) => {
  const r = spawnSync("git", [...at, "config", "--includes", "--show-scope", "--null", "--get-regexp", COMMAND_KEYS], {
    encoding: "utf8",
    env,
    stdio: ["ignore", "pipe", "ignore"],
  });
  // Exit 1 is no such key. Anything else (no repository, a configuration git cannot read) leaves
  // nothing to turn off here; the command the caller runs next fails the same way and says so.
  return r.status === 0 ? r.stdout : "";
};

/** The checked-out submodules of the repository `at` names, as directories, and theirs in turn. */
function submoduleDirs(at, env, seen = new Set()) {
  const run = (...args) => spawnSync("git", [...at, ...args], { encoding: "utf8", env, stdio: ["ignore", "pipe", "ignore"], maxBuffer: 512 * 1024 * 1024 });
  const top = run("rev-parse", "--show-toplevel");
  if (top.status !== 0 || !top.stdout.trim()) return [];
  const dirs = [];
  for (const entry of run("ls-files", "--stage", "-z").stdout.split("\0")) {
    if (!entry.startsWith("160000 ")) continue;
    const dir = path.join(top.stdout.trim(), entry.slice(entry.indexOf("\t") + 1));
    if (!existsSync(path.join(dir, ".git"))) continue;
    let real;
    try {
      real = realpathSync(dir);
    } catch {
      continue;
    }
    if (seen.has(real)) continue;
    seen.add(real);
    dirs.push(dir, ...submoduleDirs(["-C", dir], env, seen));
  }
  return dirs;
}

/** The environment to run git with in `where`: a directory, or the options that come before git's
 * subcommand (["--git-dir", d, "--work-tree", w]). `env` plus the settings above. */
export function gitEnv(where, env = process.env) {
  const at = Array.isArray(where) ? where : ["-C", where];
  const key = JSON.stringify(at);
  if (!cache.has(key)) {
    const base = withGitConfig(env, ALWAYS);
    const submodules = submoduleDirs(at, base).map((dir) => readSettings(["-C", dir], base));
    cache.set(key, ownCommandSettings(readSettings(at, base), submodules));
  }
  const { pairs, noProxy } = cache.get(key);
  const out = withGitConfig(env, [...ALWAYS, ...pairs]);
  // One the user set is theirs, and git already reads it before any configuration.
  if (noProxy && env.GIT_PROXY_COMMAND === undefined) out.GIT_PROXY_COMMAND = "";
  return out;
}

/** For tests: forget what was read. */
export function forgetGitEnv() {
  cache.clear();
}
