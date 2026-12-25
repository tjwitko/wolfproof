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
//   git's own default, where the user has none); core.askPass; core.alternateRefsCommand, which a
//   fetch runs where the repository has alternates, and empty is git's default; and credential helpers, where an
//   empty value empties the list before the user's are added back. Git LFS's standard commands are
//   kept wherever they are set: they run git-lfs from PATH.
// - core.gitProxy can be given more than once, and git takes the first that applies, so a value
//   passed here would come after the repository's: GIT_PROXY_COMMAND, which git reads before any
//   configuration, is set to nothing instead, which is no proxy.
//
// remote.<name>.uploadpack is the same, and is the fetch's own: bin/factory-fetch.mjs passes
// --upload-pack. Finding all this is a `git config` read, which runs nothing.
//
// Two things keep this from working, and gitGuardProblems() says which, for the run to report:
// a git older than 2.31, which does not read GIT_CONFIG_COUNT (nor, before 2.26, --show-scope), and
// a configuration this cannot read, where git config exits other than 0 (found) or 1 (none).
//
// A filter git is told is required (filter.<name>.required) makes git stop when its command is set
// to nothing. clearedFilter() tells such a failure from any other, so that the caller can say the
// check did not run, and why, and not report what git's failure looks like.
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
  "^((filter|diff)\\..+\\.(clean|smudge|process|textconv|command)|core\\.(sshcommand|askpass|gitproxy|alternaterefscommand)|credential(\\..+)?\\.helper)$";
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

const unread = new Map();

const readSettings = (at, env) => {
  const r = spawnSync("git", [...at, "config", "--includes", "--show-scope", "--null", "--get-regexp", COMMAND_KEYS], {
    encoding: "utf8",
    env,
    stdio: ["ignore", "pipe", "pipe"],
  });
  if (r.status === 0) return r.stdout;
  // Exit 1 is no such key. A directory that is not there is the caller's to report: the command it
  // runs next fails the same way. Anything else is a configuration that was not read.
  const missing = at[0] === "-C" && !existsSync(at[1]);
  if (r.status !== 1 && !missing) {
    const why = String(r.stderr || r.error?.message || "").trim().split("\n")[0];
    unread.set(at.join(" "), `${at[0] === "-C" ? at[1] : at.join(" ")} (git config exited ${r.status ?? r.signal}${why ? `: ${why}` : ""})`);
  }
  return "";
};

/** [major, minor] of the git on PATH, or null when it does not start or say. */
export function gitVersion(env = process.env) {
  const r = spawnSync("git", ["--version"], { encoding: "utf8", env, stdio: ["ignore", "pipe", "ignore"] });
  const m = r.status === 0 && /^git version (\d+)\.(\d+)(?:\.(\d+))?/.exec(r.stdout);
  return m ? { major: Number(m[1]), minor: Number(m[2]), text: `${m[1]}.${m[2]}${m[3] ? `.${m[3]}` : ""}` } : null;
}

let versionChecked = null;
const NOT_KEPT = "git: the project's own git settings were not kept from git — ";

/** What kept the settings above from being passed, as lines for the run's report: none, mostly. */
export function gitGuardProblems(env = process.env) {
  versionChecked ??= { v: gitVersion(env) };
  const { v } = versionChecked;
  const lines = [];
  if (v && (v.major < 2 || (v.major === 2 && v.minor < 31))) {
    lines.push(
      `${NOT_KEPT}git ${v.text} is older than 2.31, the first that reads the settings the gate passes it (GIT_CONFIG_COUNT). ` +
        "Its git commands ran with the project's configuration, and so with any command that configuration names for git to run. Use git 2.31 or later."
    );
  }
  for (const what of unread.values()) {
    lines.push(`${NOT_KEPT}the configuration of ${what} could not be read, so the settings in it that name a command for git to run were not turned off.`);
  }
  return lines;
}

/** For git's failure in `where`: the filter it stopped on, when that is one whose command this set to nothing. */
export function clearedFilter(stderr, where) {
  const m = /\b(?:clean|smudge) filter '?([^'\s]+?)'? failed/.exec(String(stderr || ""));
  if (!m) return null;
  const at = Array.isArray(where) ? where : ["-C", where];
  const settings = cache.get(JSON.stringify(at));
  const cleared = settings?.pairs.some(([k, v]) => v === "" && new RegExp(`^filter\\.${m[1].replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\.(?:clean|smudge|process)$`).test(k));
  return cleared ? m[1] : null;
}

/** Why git stopped on such a filter, for the caller's line. */
export function clearedFilterReason(name) {
  return (
    `git needs the filter "${name}" (filter.${name}.required), whose command is named by the project's own configuration, which the gate does not run. ` +
    `A filter.${name} command in your own (global) git configuration is the one the gate uses`
  );
}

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
 * subcommand (["--git-dir", d, "--work-tree", w]). `env` plus the settings above. `always` is the
 * list that is passed whatever the repository sets: the agent loop's commit, which runs its hook, leaves
 * core.hooksPath out of it. */
export function gitEnv(where, env = process.env, always = ALWAYS) {
  const at = Array.isArray(where) ? where : ["-C", where];
  const key = JSON.stringify(at);
  if (!cache.has(key)) {
    const base = withGitConfig(env, ALWAYS);
    const submodules = submoduleDirs(at, base).map((dir) => readSettings(["-C", dir], base));
    cache.set(key, ownCommandSettings(readSettings(at, base), submodules));
  }
  const { pairs, noProxy } = cache.get(key);
  const out = withGitConfig(env, [...always, ...pairs]);
  // One the user set is theirs, and git already reads it before any configuration.
  if (noProxy && env.GIT_PROXY_COMMAND === undefined) out.GIT_PROXY_COMMAND = "";
  return out;
}

/**
 * Read the settings again from here on. Called where a run starts (validateProject, factory mode's
 * judgeChange, the fetch), since the agent loop runs several in one process and can write
 * .git/config between them. What was not read, and the git version, are kept for the report.
 */
export function rereadGitSettings() {
  cache.clear();
}

/** For tests: forget what was read. */
export function forgetGitEnv() {
  cache.clear();
  unread.clear();
  versionChecked = null;
}
