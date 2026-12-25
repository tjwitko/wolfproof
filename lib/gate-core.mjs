// The gate: everything `wolfproof` runs, and nothing that talks to a model.
//
// This was the back half of agent/agent-loop.mjs, a 2336-line module that held both the validators
// and the loop that drives a model through them. bin/validate.mjs imported three symbols from it
// and got the whole thing, which is why a security package listed @anthropic-ai/sdk as a runtime
// dependency: not because the gate needs Anthropic, but because `validateProject` shared a file
// with something that does. `validateProject` itself contains no reference to either model client.
//
// The split is by what the code talks to, not by what it does. Nothing here opens a socket to a
// model, and nothing here imports the tracing module, so the gate's dependency list is now a
// statement about the gate. agent-loop.mjs imports what it needs from here and re-exports the
// names it used to own, so every existing importer keeps working.
//
// Note on `__dirname`: the resolvers below default `fromDir` to it and then walk `../..` to reach
// the sibling checkouts. lib/ and agent/ are both one level under the repository root, so that
// still lands in the same place -- checked before moving, because "worked only where it was
// written" is the defect this estate keeps finding.

import { dependencyLines, distinctFindings, secretFindings } from "./fix-hints.mjs";
import { spawn, spawnSync } from "child_process";
import { ALWAYS, clearedFilter, clearedFilterReason, gitEnv, rereadGitSettings } from "./git-guard.mjs";
import { OUTSIDE_PROJECT } from "./outside-project.mjs";
import { unreadOfArg } from "./secret-guard-unread.mjs";
import { createHash, randomBytes } from "crypto";
import { createRequire } from "module";
import { readFileSync, writeFileSync, mkdirSync, mkdtempSync, existsSync, readdirSync, rmSync, statSync, unlinkSync, realpathSync, renameSync, chmodSync, accessSync, constants as fsConstants } from "fs";
import { homedir, tmpdir } from "os";
import path from "path";
import { fileURLToPath, pathToFileURL } from "url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

import { immutabilityFailures, taskRequiresImmutability } from "../agent/immutability.mjs";
import { retentionFailures, taskRetentionRequirement } from "../agent/retention.mjs";
import { testExecutionReport } from "../agent/test-execution.mjs";
import { authenticationFailures } from "../agent/authentication.mjs";
import { manifestContractFailures } from "../agent/manifest-contract.mjs";
import { k8sManifestFailures } from "../agent/k8s-manifest.mjs";
import { secretRotationFailures } from "../agent/secret-rotation.mjs";
import { iamContractFailures } from "../agent/iam-contract.mjs";
import { artifactPresenceFailures, artifactInventory, artifactRegressions } from "../agent/artifact-presence.mjs";
import { codeQualityFailures, taskWantsTests } from "../agent/code-quality.mjs";
import { SKIP_DIRS, outsideGoTree } from "../agent/skip-dirs.mjs";
import { findsLockfile, NOT_AUTHORITATIVE_NOTE } from "../agent/lockfiles.mjs";
import { unscannedManifests, coveringLockfile, NEEDS_LOCKFILE } from "../agent/unscanned-manifests.mjs";
import { scanWithoutLockfile, scanLockfiles, childSummarizer, declaredNames, workspaceManifests } from "../agent/lockless-npm.mjs";
import { scanNuget, nugetFiles, hasNugetManifest, packageKey } from "../agent/nuget.mjs";
import { scanUnpinnedRequirements, unpinnedRequirementsFiles, requirementsToCheck, sameVersion, exactlyPinned } from "../agent/lockless-pip.mjs";
import { dockerfileFailures } from "../agent/dockerfile.mjs";
import { compareGo, goBuildImage } from "../agent/go-image.mjs";
import { goModPins, goModPinned } from "../agent/gomod-pins.mjs";
import { sastFailures } from "../agent/sast.mjs";
import { sourceCoverage, skippedCodeLine, unreadDirsLine, ignoredByGit } from "../agent/coverage.mjs";
import { iacTemplateAdvisories } from "../agent/iac-templates.mjs";
import { declaredFixtures, isDeclaredFixture } from "../agent/fixture-markers.mjs";
import { downloadedPaths, downloadedLine, ruffExcludes } from "../agent/downloaded-modules.mjs";
import { bytecodeOutsideProject } from "../agent/python-bytecode.mjs";
import { ensureGitignore, isArtifact, ensureRepo } from "../agent/commit-gate.mjs";
import { setting } from "./settings.mjs";
import { REVIEW_FILE, loadProjectReviews, activeReviews, reviewedRecord, staleReviewsLine, applyReviews, withIds, lineFingerprint } from "./reviewed.mjs";
import { KNOWN_FILE, EVERY_FINDING, familyOf, loadProjectKnown, knownRecord, staleKnownLine, locate } from "./known.mjs";
import { readConfig, resolveControls, CONFIG_FILE, LEGACY_CONFIG_FILE } from "./resolve-controls.mjs";
import { entryOnPath, presentNotStarted } from "./tool-on-path.mjs";
import { checkovConfigReason, checkovConfigRefusal } from "../agent/checkov-config.mjs";
import { CHECKOV_ABSENT_RE } from "./advisory-classes.mjs";
import { withoutCredentials } from "./factory-deps.mjs";

export class McpClient {
  constructor(name, command, args, env, cwd) {
    this.name = name;
    // cwd matters: each control server resolves its scan root from an env var *or its startup cwd*,
    // and tools are called with relative targets. Left undefined it inherits ours, which is only
    // correct by accident.
    this.proc = spawn(command, args, { env: { ...process.env, ...env }, cwd, stdio: ["pipe", "pipe", "pipe"] });
    this.buffer = "";
    this.pending = new Map();
    this.nextId = 1;

    // A control that cannot start, or that dies, must be reported -- never left as an unhandled
    // `error` event, which crashed the whole gate with Node's exit 1 (this gate's "blocked"), and
    // never left with requests waiting ten minutes on a process that is already gone. Pointed at a
    // project directory that did not exist, spawn failed and the gate exited 1 with a stack trace
    // blaming `node`; pointed at a control that threw on load, it waited out the timeout and then
    // registered the control with no tools at all.
    //
    // Pending requests are resolved with an error rather than rejected, because that is how a
    // timeout already reports, and call() already turns it into "ERROR: ...".
    this.dead = null;
    const fail = (why) => {
      if (this.dead) return;
      this.dead = why;
      for (const { resolve } of this.pending.values()) resolve({ error: { message: why } });
      this.pending.clear();
    };
    this.proc.on("error", (err) =>
      fail(
        err.code === "ENOENT"
          ? `${name} could not be started: \`${command}\` was not found, or its working directory ${cwd} does not exist`
          : `${name} could not be started: ${err.message}`
      )
    );
    this.proc.on("exit", (code, signal) =>
      fail(`${name} exited ${signal ? `on ${signal}` : `with code ${code}`} before answering`)
    );
    // EPIPE when writing to a child that has gone. The exit or error handler above says why.
    this.proc.stdin.on("error", () => {});
    this.proc.stdout.on("data", (d) => this.onData(d));
    this.proc.stderr.on("data", (d) => process.stderr.write(`[${this.name}] ${d}`));
  }

  onData(chunk) {
    this.buffer += chunk.toString();
    let idx;
    while ((idx = this.buffer.indexOf("\n")) !== -1) {
      const line = this.buffer.slice(0, idx).trim();
      this.buffer = this.buffer.slice(idx + 1);
      if (!line) continue;
      let msg;
      try {
        msg = JSON.parse(line);
      } catch {
        continue;
      }
      if (msg.id && this.pending.has(msg.id)) {
        const { resolve } = this.pending.get(msg.id);
        this.pending.delete(msg.id);
        resolve(msg);
      }
    }
  }

  send(method, params) {
    if (this.dead) return Promise.resolve({ error: { message: this.dead } });
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.proc.stdin.write(JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n");
      setTimeout(() => {
        if (this.pending.has(id)) {
          this.pending.delete(id);
          resolve({ error: { message: `${this.name}.${method} timed out` } });
        }
      }, 600000);
    });
  }

  notify(method, params) {
    this.proc.stdin.write(JSON.stringify({ jsonrpc: "2.0", method, params }) + "\n");
  }

  async init() {
    const hello = await this.send("initialize", {
      protocolVersion: "2024-11-05",
      capabilities: {},
      clientInfo: { name: "agent-loop", version: "1" },
    });
    // Unchecked before: a failed initialize fell through to tools/list, which returned nothing, and
    // the control was registered with no tools -- present in the list, contributing nothing. Thrown
    // instead, so the caller records the control as one that could not run, with the reason.
    if (hello.error) throw new Error(hello.error.message);
    this.notify("notifications/initialized");
    const res = await this.send("tools/list", {});
    this.tools = res.result?.tools || [];
    return this.tools;
  }

  async call(toolName, args) {
    return (await this.callBlocks(toolName, args)).text;
  }

  /**
   * `call`, with the text of the reply's other blocks beside it as `more`. The first block is the
   * reply as every caller reads it; secret-guard puts what a scan left unread in a second
   * (incompleteScan), and `call` dropped it.
   */
  async callBlocks(toolName, args) {
    // A tool error comes back as text with a marker in front, which controlProblem() reads.
    const res = await this.send("tools/call", { name: toolName, arguments: args });
    if (res.error) return { text: `ERROR: ${res.error.message}`, more: [] };
    const blocks = Array.isArray(res.result?.content) ? res.result.content : [];
    const text = blocks[0]?.text || "(no output)";
    const more = blocks.slice(1).map((b) => b?.text).filter((t) => typeof t === "string");
    return { text: res.result?.isError ? `TOOL REPORTED A PROBLEM:\n${text}` : text, more };
  }

  kill() {
    this.proc.kill();
  }
}

// ---------------------------------------------------------------------------
// Local filesystem tools. The model needs these to actually produce a project;
// MCP servers alone only inspect. Every path is contained to the project dir.
// ---------------------------------------------------------------------------
function containedPath(projectDir, rel) {
  const resolved = path.resolve(projectDir, rel);
  if (resolved !== projectDir && !resolved.startsWith(projectDir + path.sep)) {
    throw new Error(`refuses to touch a path outside the project: ${rel}`);
  }
  // And where it really is: a symbolic link inside the project can lead out of it.
  const real = realOf(resolved);
  const root = realOf(projectDir);
  if (real !== root && !real.startsWith(root + path.sep)) {
    throw new Error(`refuses to touch a path outside the project: ${rel} leads to ${real}`);
  }
  return resolved;
}

/** The real path of `p`, through every symbolic link in it, for a path that need not exist yet. */
function realOf(p) {
  const tail = [];
  let head = path.resolve(p);
  for (;;) {
    try {
      return path.join(realpathSync(head), ...tail);
    } catch {
      const up = path.dirname(head);
      if (up === head) return path.join(head, ...tail);
      tail.unshift(path.basename(head));
      head = up;
    }
  }
}

// A path segment as the file system may read it: case folded, since macOS's default file system
// folds case, so that ".GIT" is the .git directory too. Trailing dots and spaces are dropped as well,
// which on Linux and macOS refuses a little more than it needs to.
const asStored = (segment) => segment.toLowerCase().replace(/[. ]+$/, "");

/**
 * Why the file tools may not write or delete `target`, or null. The repository's own directory
 * holds git's configuration, hooks and history: the work is committed through git_commit, never by
 * editing what git reads. Refused by name (a .git segment anywhere, nested repositories included)
 * and by where git keeps it (a .git file can point elsewhere in the project).
 */
function gitDirectoryCode(projectDir, target) {
  const real = realOf(target);
  // The path as given and where it leads: a link in the project can lead into a nested repository's .git.
  const inGit = (root, p) => path.relative(root, p).split(path.sep).some((seg) => asStored(seg) === ".git");
  if (inGit(projectDir, target) || inGit(realOf(projectDir), real)) {
    return "it is inside a .git directory, which holds git's own configuration and history";
  }
  for (const flag of ["--absolute-git-dir", "--git-common-dir"]) {
    // --git-common-dir answers relative to where git ran; resolved here, since --path-format is git 2.31.
    const r = spawnSync("git", ["rev-parse", flag], { cwd: projectDir, encoding: "utf8" });
    const dir = r.status === 0 ? (r.stdout || "").trim() : "";
    if (!dir) continue;
    const at = realOf(path.resolve(projectDir, dir));
    if (real === at || real.startsWith(at + path.sep)) {
      return "it is inside the repository's git directory, which holds git's own configuration and history";
    }
  }
  return null;
}

// A path with each segment as asStored reads it, for comparing paths the file system may name two ways.
const folded = (p) => p.split(path.sep).map(asStored).join(path.sep);

// The hooks git runs (githooks(5)). In a project that keeps them in its top directory, these names there.
const GIT_HOOK_NAMES = new Set([
  "applypatch-msg", "pre-applypatch", "post-applypatch", "pre-commit", "pre-merge-commit", "prepare-commit-msg",
  "commit-msg", "post-commit", "pre-rebase", "post-checkout", "post-merge", "pre-push", "pre-receive", "update",
  "proc-receive", "post-receive", "post-update", "reference-transaction", "push-to-checkout", "pre-auto-gc",
  "post-rewrite", "sendemail-validate", "fsmonitor-watchman", "p4-changelist", "p4-prepare-changelist",
  "p4-post-changelist", "p4-pre-submit", "post-index-change",
]);

/**
 * Why the file tools may not write or delete `target`, or null, given `hooks`, the core.hooksPath
 * every commit of this run passes. A hooks directory in the project (husky's, or the user's own)
 * holds ordinary files: the commit would run whatever was written there. One outside the project the
 * tools cannot reach. A relative value is git's: from the top of the working tree.
 */
function hooksDirectoryCode(projectDir, target, hooks) {
  if (!hooks) return null;
  const top = spawnSync("git", ["rev-parse", "--show-toplevel"], { cwd: projectDir, encoding: "utf8" });
  const base = top.status === 0 && top.stdout.trim() ? top.stdout.trim() : projectDir;
  const value = hooks === "~" || hooks.startsWith("~/") ? path.join(homedir(), hooks.slice(1)) : hooks;
  const root = folded(realOf(projectDir));
  const at = realOf(path.resolve(base, value));
  const dir = folded(at);
  const real = folded(realOf(target));
  if (dir === root) {
    // Every file of the project is in it: only the hooks themselves.
    return path.dirname(real) === root && GIT_HOOK_NAMES.has(path.basename(real))
      ? "it is a hook in the directory of the commit hook this run commits under"
      : null;
  }
  if (!dir.startsWith(root + path.sep)) return null;
  if (real === dir || real.startsWith(dir + path.sep)) return "it is inside the directory of the commit hook this run commits under";
  // husky v9: core.hooksPath is .husky/_, stubs and the runner h, which runs the hook of the same name
  // in the directory above (.husky/pre-commit) as the hook itself.
  if (path.basename(dir) === "_" && existsSync(path.join(at, "h")) && path.dirname(real) === path.dirname(dir) && GIT_HOOK_NAMES.has(path.basename(real))) {
    return "it is a hook that the stubs in the directory of the commit hook this run commits under run as the hook itself";
  }
  return null;
}

/**
 * Writes `content` to `real` by a new file renamed over it, never into the file that is there: a
 * hard link (a project delivered with one to .git/config, say) shares that file with another name,
 * which realpath cannot see, and writing into it would rewrite the other. The mode is kept.
 */
function replaceFile(real, content) {
  mkdirSync(path.dirname(real), { recursive: true });
  let mode;
  try {
    mode = statSync(real).mode & 0o7777;
  } catch {}
  // A file that may not be written is not replaced either: the rename needs only the directory's
  // permission, and the old write failed here (EACCES), as this does.
  if (mode !== undefined) accessSync(real, fsConstants.W_OK);
  const tmp = path.join(path.dirname(real), `.${path.basename(real)}.wolfproof-${process.pid}-${randomBytes(4).toString("hex")}`);
  try {
    writeFileSync(tmp, content, { flag: "wx" });
    if (mode !== undefined) chmodSync(tmp, mode);
    renameSync(tmp, real);
  } catch (err) {
    try {
      unlinkSync(tmp);
    } catch {}
    throw err;
  }
}

/** The hooks directory git uses where core.hooksPath is not set (hooks in the repository's common
 * git directory), as an absolute path, or "" outside a repository. Not read from core.hooksPath. */
function defaultHooksDir(projectDir) {
  const r = spawnSync("git", ["rev-parse", "--git-common-dir"], { cwd: projectDir, encoding: "utf8" });
  const dir = r.status === 0 ? (r.stdout || "").trim() : "";
  return dir ? path.join(realOf(path.resolve(projectDir, dir)), "hooks") : "";
}

/** The core.hooksPath in effect for `projectDir`, or "" when none is set. */
function hooksPathOf(projectDir) {
  const r = spawnSync("git", ["config", "--get", "core.hooksPath"], { cwd: projectDir, encoding: "utf8" });
  return r.status === 0 ? (r.stdout || "").trim() : "";
}

// Points a project's repository at local-copilot-stack's pre-commit hook when nothing else has
// claimed core.hooksPath. The hook is the only enforcement boundary that survives outside this
// loop — but it only runs where someone remembered to configure it, and nobody configures a repo
// created five minutes ago by an agent. A control that depends on being remembered is the weakest
// link in the chain rather than a layer of it, so the loop sets it up itself.
//
// Never overwrites a value the repository had before the run: that would silently disable husky,
// lefthook, or the pre-commit framework in a repo that already had its own hooks. What a commit runs
// under is decided in git_commit, which passes the value read when the tools were set up.
// Paths that are build output, not work. The gate below ignores them when deciding whether the
// tree is dirty, and the baseline .gitignore keeps them out of commits.
//
/**
 * The directory holding the pre-commit hook, or null. Exported so the not-found branch is testable
 * without deleting a checkout other work depends on -- that branch is the one that was wrong.
 */
export function resolveHooksDir(fromDir = __dirname, { env = process.env } = {}) {
  const dir =
    setting(env, "HOOKS_PATH") ||
    path.join(path.resolve(fromDir, "..", ".."), "local-copilot-stack", "githooks");
  return existsSync(path.join(dir, "pre-commit")) ? dir : null;
}

/**
 * Where secret-guard's scanner library is, or null. Installed package first, then SECRETGUARD_LIB,
 * then a sibling checkout. Exported for the same reason as resolveHooksDir.
 */
export function resolveSecretScannerEntry(fromDir = __dirname, { resolver, env = process.env } = {}) {
  if (env.SECRETGUARD_LIB) return existsSync(env.SECRETGUARD_LIB) ? env.SECRETGUARD_LIB : null;
  const require = resolver || createRequire(import.meta.url);
  for (const spec of ["@tjwitko/secret-guard-mcp/lib/gitleaks.mjs", "secret-guard-mcp/lib/gitleaks.mjs"]) {
    try {
      return require.resolve(spec);
    } catch {
      /* not installed under that specifier */
    }
  }
  const sibling = path.join(path.resolve(fromDir, "..", ".."), "secret-guard-mcp", "lib", "gitleaks.mjs");
  return existsSync(sibling) ? sibling : null;
}

// Exported for agent-loop.mjs: a run must not be able to write outside the project it was given.
export function protectRepo(projectDir) {
  const inRepo = spawnSync("git", ["rev-parse", "--is-inside-work-tree"], { cwd: projectDir, encoding: "utf8" });
  if (inRepo.status !== 0) return null;

  // The hook belongs to local-copilot-stack, which is not a dependency of this package and cannot
  // be, so a sibling checkout is a legitimate way to find it -- unlike the census and the lockfile
  // list, which had installable homes. What was not legitimate was returning null in silence: the
  // hook is the only enforcement boundary that survives outside this loop, the loop's own gate is
  // a SUBSET of what it runs, and on any machine without that checkout commits were landing
  // unvalidated with nothing anywhere saying so. WOLFPROOF_HOOKS_PATH names it elsewhere.
  const hooksDir = resolveHooksDir();
  if (!hooksDir) {
    console.warn(
      `[loop] NO COMMIT HOOK: no pre-commit hook at ${hooksDir}, so commits in this project are ` +
        `NOT validated by the full check set. This loop's own gate is a subset of it — the ` +
        `workload-identity scan and terraform-guard's source scan run only at commit time. Set ` +
        `WOLFPROOF_HOOKS_PATH to a directory holding a pre-commit hook, or check out ` +
        `local-copilot-stack beside this repository.`
    );
    return null;
  }

  const existing = spawnSync("git", ["config", "--get", "core.hooksPath"], { cwd: projectDir, encoding: "utf8" });
  const current = (existing.stdout || "").trim();
  if (current && current !== hooksDir) {
    console.warn(`[loop] core.hooksPath already set to ${current} — leaving it alone`);
    return current;
  }
  if (current === hooksDir) return current;

  const set = spawnSync("git", ["config", "core.hooksPath", hooksDir], { cwd: projectDir, encoding: "utf8" });
  if (set.status !== 0) return null;
  console.log(`[loop] commit validation enabled for this repo (core.hooksPath -> ${hooksDir})`);
  return hooksDir;
}

// Loads secret-guard's scanner as a library rather than calling its MCP tool. The reason is
// timing, not convenience: this has to run *inside* write_file's handler, which is synchronous,
// and the point of the check is that the bytes never reach disk. Returns null — and writes stay
// unguarded, with a warning — if the sibling repo or the gitleaks binary is absent, because a
// missing optional scanner should not take a run down.
// Exported for agent-loop.mjs, which needs the same scanner instance the gate's write path uses.
export async function loadSecretScanner() {
  // secret-guard is a declared dependency now, so the installed package is the normal answer and
  // the sibling checkout is the development one. It used to be the sibling alone: absent, this
  // returned null and every write went unscanned, on every machine but one.
  const entry = resolveSecretScannerEntry();
  if (!entry) {
    // Not fatal: the gate still runs scan_path across the whole tree afterwards, so this is the
    // inner of two layers. It is said out loud anyway, because the layer that is missing is the
    // one that stops a credential reaching disk at all -- and a secret caught only by the later
    // scan is already in the working tree and may already be committed.
    console.warn(
      "[loop] WRITES UNGUARDED: secret-guard's scanner could not be resolved from node_modules, " +
        "SECRETGUARD_LIB or a sibling checkout, so file writes are NOT scanned for credentials " +
        "before they reach disk. The whole-tree scan still runs at validation time."
    );
    return null;
  }
  try {
    const mod = await import(pathToFileURL(entry).href);
    if (!mod.checkGitleaksInstalled()) {
      console.warn("[loop] secret-guard found but gitleaks is not installed — writes unguarded");
      return null;
    }
    return mod;
  } catch (error) {
    console.warn(`[loop] secret-guard could not be loaded (${error.message}) — writes unguarded`);
    return null;
  }
}

// Files whose contents turn a security check off: gitleaks' allowlist and config, and the
// marker that excuses a Terraform directory from the security scan. Kept as basenames because
// they are meaningful at any depth in a project.
// .identity-exception was missing from this list for one release and a run found the gap: blocked
// from committing, the model wrote one and the commit went through. It is the same shape as
// .tfguard-fixture -- identity-guard's own scan.mjs says so in a comment -- and the two must be
// added and renamed together. identity-guard/test/scan.test.mjs pins the basename for that reason.
//
// The gate's own config is on it for the same reason. .wolfproof.json can point any control at a
// file the agent wrote -- measured: a two-line script that runs the real secret-guard against an
// empty directory turned a project with hardcoded AWS keys from blocking to clean. .agent-gate.json,
// its name before v1.2.0, cannot loosen a check any more (alone it is a config error, beside
// .wolfproof.json it is ignored), but writing it turns blocking findings, exit 1, into a config
// error, exit 3 -- "fix the environment" instead of "fix the code", the wrong owner. Both refused.
// .wolfproof-reviewed.json clears a named finding; a model writing one is clearing its own. The
// snapshot, .wolfproof-known.json, clears many at once.
const GUARD_CONFIG_FILES = [
  REVIEW_FILE,
  KNOWN_FILE,
  ".gitleaksignore",
  ".gitleaks.toml",
  ".tfguard-fixture",
  ".identity-exception",
  CONFIG_FILE,
  LEGACY_CONFIG_FILE,
];
// Their names as asStored reads them: on a file system that folds case, .GITLEAKSIGNORE is the file.
const GUARD_CONFIG_NAMES = new Set(GUARD_CONFIG_FILES.map(asStored));
/** Whether any of `paths` (the name given, where it really is) is a guard's suppression file. */
const isGuardConfig = (...paths) => paths.some((p) => GUARD_CONFIG_NAMES.has(asStored(path.basename(p))));

/**
 * Why a path is a control's code, which the loop may not write or delete -- or null.
 *
 * Refusing the config file stops an agent creating a redirect, but two routes to the same bypass
 * remain without this. A redirect a human already committed points at a file the agent can edit:
 * replacing tools/secret-guard.mjs after .wolfproof.json names it is replacing the control. And with
 * wolfproof installed in the project, node_modules holds the pinned controls themselves. Writing a
 * file that no config names is ordinary work, so the target is protected only once it is named.
 */
function controlCode(projectDir, target) {
  // By the path given and by where it really is: a symbolic link in the project can lead into either.
  const real = realOf(target);
  for (const [root, p] of [[projectDir, target], [realOf(projectDir), real]]) {
    if (asStored(path.relative(root, p).split(path.sep)[0]) === "node_modules") {
      return "it is inside node_modules, where the gate's controls are installed — a dependency changes through the manifest, not by editing installed code";
    }
  }
  const mine = new Set([target, real].map(folded));
  const { config, file } = readConfig(projectDir);
  for (const c of resolveControls(projectDir, { config, configFile: file })) {
    if (c.entry && c.source.startsWith(`${file} `) && [path.resolve(c.entry), realOf(path.resolve(c.entry))].some((e) => mine.has(folded(e)))) {
      return `it is the ${c.name} control, as ${file} names it`;
    }
  }
  return null;
}

// The marker build_check uses to say a checker did not run, and the only thing that reads it.
// Emitter and detector share this constant rather than agreeing on a spelling, because the whole
// class of defect it exists to fix was a check whose outcome was inferred from the wording of a
// message. "Could not run" is neither a finding nor a pass: a blocking gate that fabricates
// defects from a missing binary destroys correct work, and one that reads an unavailable
// toolchain as success is the silent pass this control set exists to remove. Both were live here
// at the same time -- an absent `ruff` produced blocking "STATIC ERRORS" against code it never
// read, while an absent Go toolchain produced a sentence matching no blocking pattern, so it
// passed. It routes to the same exit-3 path as an unreachable MCP control.
export const UNAVAILABLE = "COULD NOT RUN";

// Every docker call is bounded. It was not, and a local corpus run sat thirteen minutes on
// `docker pull golang:1.22` at 0% CPU, blocked on Docker Desktop's credential helper. `wolfproof init`
// installs a pre-commit hook that runs build_check, so on a machine in that state a Go project would
// hang every commit, indefinitely, saying nothing. Bounded, it ends as COULD NOT RUN -- exit 3 --
// which is what a check that cannot run must say.
//
// Generous, because the first pull of a Go image on a slow link legitimately takes minutes, and a
// bound that fires on an honest pull would report a working toolchain as broken. Overridable, for a
// slower link and for tests.
//
// SIGKILL, not the default SIGTERM -- and v1.1.5 shipped with the default, which did not work. On a
// timeout spawnSync sends its kill signal and then WAITS for the child to exit. A docker CLI blocked
// on Docker Desktop's credential helper ignores SIGTERM, so spawnSync went on waiting forever and the
// timeout bounded nothing. The test that "proved" it used a fake docker that died on SIGTERM, which
// the real failure does not; it was found when the real wedge recurred during a corpus run and the
// pull outlived its five minutes. SIGKILL cannot be caught or ignored. The credential helper the CLI
// was waiting on is orphaned rather than killed -- it is Docker Desktop's process, stuck on Docker
// Desktop's problem -- but the gate returns, which is what the bound is for.
const dockerTimeoutMs = () => Number(setting(process.env, "DOCKER_TIMEOUT_MS")) || 300_000;
// The Go build's container exits with this, after this line, when the project could not be copied
// into it (build_check).
const COPY_FAILED = 97;
const COPY_FAILED_LINE = "wolfproof: copying the project into the container failed";

// What a docker call that went wrong actually means. A timed-out spawnSync returns an error and a
// null status, which is exactly what a missing binary returns -- so the obvious fix, a timeout alone,
// would have reported a hung Docker as an absent one and sent someone to install software they have.
function dockerFailure(r, doing, ms) {
  const code = r.error && r.error.code;
  if (code === "ENOENT") return "docker is not installed or not on PATH";
  if (code === "ETIMEDOUT") {
    return (
      `docker did not answer within ${Math.round(ms / 1000)}s while ${doing}. A daemon or credential ` +
      `helper that has stopped responding looks exactly like this; restart Docker, or raise ` +
      `WOLFPROOF_DOCKER_TIMEOUT_MS if the link is simply slow`
    );
  }
  return `docker could not be run while ${doing} (${r.error ? r.error.message : `ended by signal ${r.signal || "unknown"}`})`;
}

// A path the shell reads as one word: quoted only when it has to be, so the container's script, with
// its plain /src and /work, is the same as it was.
const shellQuote = (p) => (/^[\w./-]+$/.test(String(p)) ? String(p) : `'${String(p).split("'").join("'\\''")}'`);

// The start of the Go build's script: the project copied into `to`, leaving out .git and
// node_modules, and the build run there. Every step has to succeed, or the script exits COPY_FAILED.
function goCopyStep(from, to, tar = "/tmp/project.tar") {
  const [src, dst, t] = [from, to, tar].map(shellQuote);
  return `{ mkdir ${dst} && tar -C ${src} --exclude=.git --exclude=node_modules -cf ${t} . && ` +
    `tar -C ${dst} -xf ${t} && rm -f ${t} && cd ${dst}; } || `;
}

// A module go could not download, the whole line as go prints it: where the import is, or `go:`, or a
// tab under a module that requires it; the module; and the request that failed for want of a network.
// The words alone are not enough: a compile error quotes the project's own text, which can hold them.
// Nor is a request to a module's own host ("https fetch: Get …"): go makes one only once the proxy has
// answered that it does not know the module, so that is an error in the build, as it is outside.
const GO_FETCH_FAILED = /^(?:go: |\t|[^:]*\.go:\d+:\d+: )(?:module )?[^\s:]+: (?:verifying (?:module|go\.mod): )?Get "https?:\/\/[^"\s]+": .*(?:\bdial (?:tcp|udp)\b|network is unreachable|connection refused|i\/o timeout|TLS handshake timeout)/;

/**
 * What a failed Go build in the sandbox says: { errors, fetch }, the errors to report and the
 * downloads that failed. Module by module, under the "in <directory>:" lines the script prints for
 * `modules`. go compiles nothing of a module it could not download the imports of, so what it says
 * beside that is progress, or an error at a place in the source: only the second is reported. So too
 * the other way: once go says what it is compiling ("# <package>"), every download has succeeded, and
 * a line that reads like one that failed is the project's text, such as a string over several lines.
 */
export function readGoErrors(stderr, modules) {
  const heads = new Map(modules.map((d) => [`in ${d}:`, d]));
  const parts = [{ dir: null, lines: [] }];
  for (const line of stderr.split("\n")) {
    if (heads.has(line)) parts.push({ dir: heads.get(line), head: line, lines: [] });
    else parts.at(-1).lines.push(line);
  }
  const errors = [];
  const fetch = [];
  for (const { dir, head, lines } of parts) {
    const failed = lines.some((l) => l.startsWith("# ")) ? [] : lines.filter((l) => GO_FETCH_FAILED.test(l));
    if (failed.length) fetch.push({ dir, line: failed[0].trim() });
    const rest = failed.length ? lines.filter((l) => !failed.includes(l) && /^.*\.go:\d+:\d+: /.test(l)) : lines;
    if (rest.some((l) => l.trim())) errors.push([...(head ? [head] : []), ...rest].join("\n"));
  }
  return { errors: errors.join("\n").trim(), fetch };
}

/**
 * A file sandbox/Dockerfile puts in the image, where only root can write. WOLFPROOF_SANDBOX=1 alone
 * does not make this the sandbox: a variable can reach a shell or a CI job from anywhere, and it would
 * take the Go build out of its container and onto that machine.
 */
export const SANDBOX_MARKER = "/etc/wolfproof-sandbox-image";

/**
 * The Go build in the sandbox image (sandbox/Dockerfile, SANDBOX_MARKER), which has no Docker
 * and one Go. The same script as the container's runs here, on a copy, with GOTOOLCHAIN=local so
 * that go never downloads a toolchain a go.mod names. A go.mod asking for a newer Go than the
 * image's, and modules that could not be downloaded, are a build that did not run, not build errors.
 * Where one module has build errors and another could not be downloaded, both are said.
 */
function sandboxGoBuild(projectDir, required, steps, ms, readGoBuild, modules) {
  const env = { ...process.env, GOTOOLCHAIN: "local" };
  const version = spawnSync("go", ["env", "GOVERSION"], { cwd: OUTSIDE_PROJECT, encoding: "utf8", env, timeout: 60_000, killSignal: "SIGKILL" });
  const have = version.status === 0 ? (version.stdout || "").trim().replace(/^go/, "") : null;
  if (have !== null && !/^\d+\.\d+(\.\d+)?$/.test(have)) {
    // could-not-run: build-incomplete
    return `${UNAVAILABLE}: the sandbox image's go names its version ${JSON.stringify(have.slice(0, 60))}, which is not a Go release number a go.mod can be compared with, so the Go build did not run.`;
  }
  if (!have) {
    const why = version.error ? version.error.code || version.error.message : (version.stderr || version.stdout || "no output").trim().slice(0, 200);
    // could-not-run: build-incomplete
    return `${UNAVAILABLE}: the sandbox image's Go could not be started (${why}), so the Go build did not run.`;
  }
  if (required && compareGo(required, have) > 0) {
    // could-not-run: build-incomplete
    return `${UNAVAILABLE}: the project asks for Go ${required}, and the sandbox image has Go ${have}, so the Go build did not run. Build the image again from a sandbox/Dockerfile with a newer Go.`;
  }
  const tmp = mkdtempSync(path.join(tmpdir(), "wolfproof-go-"));
  try {
    const go = spawnSync("sh", ["-c", goCopyStep(projectDir, path.join(tmp, "work"), path.join(tmp, "project.tar")) + steps(tmp)], {
      encoding: "utf8", env, timeout: ms, killSignal: "SIGKILL", stdio: ["ignore", "pipe", "pipe"],
    });
    if (go.error || !go.status || go.status === COPY_FAILED) return readGoBuild(go, ms);
    const { errors, fetch } = readGoErrors(go.stderr || "", modules);
    if (!fetch.length) return readGoBuild(go, ms);
    // Which modules, when others were built.
    const what = modules.length > fetch.length ? fetch.map((f) => f.dir).join(", ") : "the project";
    // could-not-run: build-incomplete
    const line = `${UNAVAILABLE}: Go modules could not be downloaded, so whether ${what} compiles is unknown — ${fetch[0].line.slice(0, 300)}`;
    return errors ? `${readGoBuild({ ...go, stderr: errors }, ms)}\n\n${line}` : line;
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
}


// A statement tag of Jinja or Django: `{% if x %}`, `{%- endfor -%}`, `{% autoescape true %}`. Only
// statement tags: `{{ x }}` parses as JavaScript, so a template using only those is checked as before.
const TEMPLATE_TAG =
  /\{%-?\s*(?:if|elif|else|endif|for|endfor|block|endblock|extends|include|import|from|set|endset|macro|endmacro|call|endcall|filter|endfilter|raw|endraw|autoescape|endautoescape|with|endwith|trans|endtrans|blocktrans|endblocktrans|load|url|static|csrf_token|comment|endcomment|spaceless|endspaceless|verbatim|endverbatim)\b[^\n]*?-?%\}/;

// Only when the tag is what node --check failed on: its report names the line, prints it, and puts a
// caret under the column. A tag elsewhere in the file, in a comment or a string, sets nothing aside: a
// syntax error after `// {% if debug %}` is a syntax error.
function isJsTemplate(projectDir, full, stderr) {
  if (!path.relative(projectDir, full).split(path.sep).slice(0, -1).includes("templates")) return false;
  const lines = String(stderr || "").split("\n");
  const at = lines.findIndex((l) => /:\d+\s*$/.test(l));
  if (at < 0 || at + 2 >= lines.length) return false;
  const source = lines[at + 1];
  const column = lines[at + 2].indexOf("^");
  if (column < 0) return false;
  const tags = new RegExp(TEMPLATE_TAG.source, "g");
  for (const m of source.matchAll(tags)) if (column >= m.index && column < m.index + m[0].length) return true;
  return false;
}

// The build_check line naming them, which the gate reports as an advisory and never as a syntax error.
export const JS_TEMPLATES_PREFIX = "build check: ";
const JS_TEMPLATES_RE = /^build check: \d+ file\(s\) named \.js under a templates\/ directory hold template tags/;
function jsTemplatesLine(files) {
  return (
    `${JS_TEMPLATES_PREFIX}${files.length} file(s) named .js under a templates/ directory hold template tags ({% … %}), so they were not ` +
    `syntax-checked as JavaScript: ${files.slice(0, 5).join(", ")}${files.length > 5 ? `, +${files.length - 5} more` : ""}.`
  );
}

/** The `COULD NOT RUN` lines in a build_check result, if any. */
export function unavailableCheckers(buildCheckOutput) {
  return String(buildCheckOutput)
    .split("\n")
    .filter((line) => line.startsWith(`${UNAVAILABLE}:`))
    .map((line) => line.slice(`${UNAVAILABLE}:`.length).trim());
}

// `protect` names files the loop may not write or delete by path rather than by basename: the task
// file, when it sits inside the project. The loop reads the task once at startup, so editing it
// mid-run would not change what this run validates -- but it would change what the pre-commit hook
// and CI read afterwards, and the requirement is not the model's to rewrite either way.
export function localTools(projectDir, secretScanner, { protect = [], sandboxMarker = SANDBOX_MARKER } = {}) {
  const resolveReal = (p) => {
    try {
      return realpathSync(p);
    } catch {
      return path.resolve(p);
    }
  };
  const protectedPaths = new Set(protect.filter(Boolean).map(resolveReal));
  const isProtected = (abs) => protectedPaths.has(resolveReal(abs));
  // A rejected commit returns the hook's full report, which is what makes it actionable the first
  // time and a context sink every time after. One run burned its entire window on 13 consecutive
  // rejections of the same failure: the uncommitted-work gate says commit, the hook refuses
  // because validation fails, and the model retries rather than fixing the cause. Repeating a
  // report the model has already read three times adds no information — it just costs the context
  // needed to act on it.
  //
  // Deliberately not a hard refusal: a genuinely fixed commit must always be able to go through,
  // or the uncommitted-work gate becomes unsatisfiable. Only the repetition is suppressed.
  let commitRejectionStreak = 0;
  let lastRejectionOutput = null;
  // The commit hook this run commits under, read now, before the model has written anything: the
  // value protectRepo set, or one the repository already had (husky's, or the user's own), or,
  // with neither and no loop hook to set, the repository's own hooks directory.
  // Every git_commit passes it on the command line, which no configuration file or include can
  // override, so nothing written into the repository during the run moves the commit off its hook.
  const commitHooks = hooksPathOf(projectDir) || (resolveHooksDir() ? "" : defaultHooksDir(projectDir));
  return {
    write_file: {
      schema: {
        type: "function",
        function: {
          name: "write_file",
          description:
            "Create or overwrite a file in the project. Use this for every source file, config, manifest, and Terraform file you produce.",
          parameters: {
            type: "object",
            properties: {
              path: { type: "string", description: "Path relative to the project root, e.g. src/app.js" },
              content: { type: "string", description: "The complete file content" },
            },
            required: ["path", "content"],
          },
        },
      },
      run: ({ path: rel, content }) => {
        const dest = containedPath(projectDir, rel);

        // A guard the model can edit is not a guard. Blocked from committing a credential in a
        // Kubernetes Secret, a real run wrote the finding's fingerprint into .gitleaksignore and
        // the commit went through -- the gate was switched off by the thing it was gating.
        // Deciding a finding is a false positive is a human judgement, so the model does not get
        // to make it. Same reasoning as advisory findings never being allowed to clear a
        // refusal: a layer that can say "allow" undermines the layer that says "deny".
        if (isProtected(dest)) {
          return (
            `REFUSED: ${rel} was NOT written. It is the task file — the requirements this work is ` +
            `checked against. If a requirement is wrong or cannot be met, say so in your final ` +
            `message and leave the change to a human.`
          );
        }
        const control = controlCode(projectDir, dest);
        if (control) {
          return `REFUSED: ${rel} was NOT written: ${control}. A control the work could rewrite would check nothing.`;
        }
        const gitDir = gitDirectoryCode(projectDir, dest);
        if (gitDir) {
          return `REFUSED: ${rel} was NOT written: ${gitDir}. Commit your work with git_commit; git's settings are not part of it.`;
        }
        const hookDir = hooksDirectoryCode(projectDir, dest, commitHooks);
        if (hookDir) {
          return `REFUSED: ${rel} was NOT written: ${hookDir}. The commit runs that hook as the run found it; if it refuses the work, fix the work.`;
        }
        if (isGuardConfig(rel, realOf(dest))) {
          return (
            `REFUSED: ${rel} was NOT written. That file suppresses a security check, and ` +
            `silencing a finding is not fixing it. If the finding is real, fix the code. If you ` +
            `believe it is a false positive, say so in your final message and leave it to a ` +
            `human — you cannot allowlist it yourself.`
          );
        }

        // Refuse before the bytes land. Scanning after the write would still find the secret,
        // but by then it is on disk and one `git add -A` from being in history, where deleting
        // the line no longer fixes anything. This is the earliest point the loop controls.
        if (secretScanner) {
          const scan = secretScanner.scanContent(content ?? "", { pathLabel: rel });
          if (scan.ok && scan.findings.length) {
            const items = scan.findings
              .map((f) => `  - line ${f.startLine}: ${f.rule} (${f.description})`)
              .join("\n");
            return (
              `REFUSED: ${rel} was NOT written — it contains hardcoded credentials:\n${items}\n\n` +
              `${secretScanner.REMEDIATION}\n\n` +
              `Rewrite the file reading these values from environment variables and call ` +
              `write_file again.`
            );
          }
          // An error is not a pass: this used to write the file. Refused for any error, because nothing
          // has read what would be written.
          if (!scan.ok) {
            const why = String(scan.error || "it gave no reason").replace(/\s+/g, " ").trim().slice(0, 300);
            return (
              `REFUSED: ${rel} was NOT written: the credential scan could not read it (${why}). ` +
              `Nothing has checked this content, so it does not reach disk. If the reason is how the ` +
              `content begins, change its first line and call write_file again. If the scanner ` +
              `failed, say so in your final message.`
            );
          }
        }

        // Where it really is: a symbolic link in the project still leads to the file it named.
        replaceFile(realOf(dest), content ?? "");
        return `Wrote ${rel} (${(content ?? "").split("\n").length} lines).`;
      },
    },
    read_file: {
      schema: {
        type: "function",
        function: {
          name: "read_file",
          description: "Read back a file you previously wrote, to review or correct it.",
          parameters: {
            type: "object",
            properties: { path: { type: "string" } },
            required: ["path"],
          },
        },
      },
      run: ({ path: rel }) => {
        const target = containedPath(projectDir, rel);
        if (!existsSync(target)) return `No such file: ${rel}`;
        return readFileSync(target, "utf8").slice(0, 6000);
      },
    },
    // Added because its absence was causing real damage. The tool set could create and overwrite
    // files but never remove one, so a model that needed a file gone had exactly one move:
    // overwrite it with something inert. Two runs did precisely that — one wrote all five of its
    // Kubernetes manifests back as empty files, which silenced three checks at once and looked
    // like progress; another left `removed_provider.tf` containing nothing but a comment saying
    // the content had moved. Both were read at the time as the model mishandling its work. It was
    // the tool set offering no way to do the thing it needed.
    //
    // The artifact-presence check then told it to "delete the file rather than leaving an empty
    // one behind" — advice it could not act on. A remediation that asks for an impossible action
    // is the same defect as one that names a setting without naming its block, and it cost a run
    // when that happened.
    //
    // Safe to add now, and not before: the artifact census added alongside it compares files this
    // run produced against what they hold now, so a deletion that loses work is caught and blocks.
    // The capability arrives with the guardrail rather than ahead of it.
    delete_file: {
      schema: {
        type: "function",
        function: {
          name: "delete_file",
          description:
            "Remove a file from the project. Use this when a file should no longer exist — do NOT " +
            "overwrite it with empty or placeholder content, which leaves a broken artifact behind " +
            "and hides the fact that it is gone.",
          parameters: {
            type: "object",
            properties: { path: { type: "string", description: "Path relative to the project root" } },
            required: ["path"],
          },
        },
      },
      run: ({ path: rel }) => {
        const target = containedPath(projectDir, rel);
        // Every refusal comes before asking whether the file is there, so the answer is the same on a
        // file system that folds case as on one that does not (.GIT/config exists on one only).
        // A guard the model can remove is not a guard, for the same reason it may not write one.
        if (isProtected(target)) {
          return `REFUSED: ${rel} was NOT deleted. It is the task file — the requirements this work is checked against.`;
        }
        const control = controlCode(projectDir, target);
        if (control) return `REFUSED: ${rel} was NOT deleted: ${control}.`;
        const gitDir = gitDirectoryCode(projectDir, target);
        if (gitDir) return `REFUSED: ${rel} was NOT deleted: ${gitDir}.`;
        const hookDir = hooksDirectoryCode(projectDir, target, commitHooks);
        if (hookDir) return `REFUSED: ${rel} was NOT deleted: ${hookDir}.`;
        if (isGuardConfig(rel, realOf(target))) {
          return (
            `REFUSED: ${rel} was NOT deleted. That file governs a security check, and removing it ` +
            `is not fixing a finding.`
          );
        }
        // Deleting the repository, its history or its ignore rules is never the fix for anything
        // this loop asks for.
        const first = rel.split(/[\\/]/)[0];
        if (first === ".git" || path.basename(rel) === ".gitignore") {
          return `REFUSED: ${rel} was NOT deleted. That is repository infrastructure, not project work.`;
        }
        if (!existsSync(target)) return `No such file: ${rel} — nothing to delete.`;
        try {
          if (statSync(target).isDirectory()) {
            return `REFUSED: ${rel} is a directory. Delete the files inside it individually.`;
          }
          unlinkSync(target);
          return `Deleted ${rel}.`;
        } catch (err) {
          return `Could not delete ${rel}: ${err.message}`;
        }
      },
    },
    // Added after a run shipped code that did not compile: the tool set covered Terraform,
    // dependencies and web search, but the model chose Go and nothing could build Go. Language is
    // detected from the files actually present rather than configured, because which language the
    // model picks is not under the caller's control — three runs of the same prompt produced
    // Node, Python and Go.
    build_check: {
      schema: {
        type: "function",
        function: {
          name: "build_check",
          description:
            "Compile/syntax-check the code you have written. Detects the language automatically. " +
            "Call this after writing source files and fix anything it reports — it catches errors " +
            "that stop the program from running at all.",
          parameters: { type: "object", properties: {} },
        },
      },
      run: () => {
        const results = [];
        const py = [];
        const js = [];
        let hasGo = false;
        // Where the go.mod files are, and the Go files, for a project with no go.mod at its root.
        const goModDirs = [];
        const goFiles = [];
        // A directory that cannot be listed threw out of the whole gate here ("the gate itself
        // failed", and `wolfproof known` ended with Node's exit 1), and one that could be listed
        // and not entered was skipped by `existsSync` without a word. Each is named instead, and
        // the build check did not run over it. One git ignores and tracks nothing under is the
        // coverage line's, above the verdict (agent/coverage.mjs ignoredByGit).
        const unlisted = [];
        // Module sources a tool downloaded are not this project's code (agent/downloaded-modules.mjs).
        const downloaded = downloadedPaths(projectDir);
        const walk = (dir) => {
          let entries;
          try {
            entries = readdirSync(dir, { withFileTypes: true });
          } catch (e) {
            const rel = path.relative(projectDir, dir) || ".";
            if (e?.code !== "ENOENT" && !ignoredByGit(projectDir, rel)) unlisted.push(`${rel} (${e?.code || e?.message})`);
            return;
          }
          for (const e of entries) {
            if (["node_modules", ".terraform", ".git", ".venv", "__pycache__"].includes(e.name)) continue;
            const full = path.join(dir, e.name);
            if (downloaded.has(full)) continue;
            // A declared fixture is deliberately unrepresentative; see fixture-markers.mjs. A Go
            // sample in one made this run `go build ./...` at a root with no module, and fail.
            if (e.isDirectory()) {
              if (!isDeclaredFixture(full)) walk(full);
            } else if (e.name.endsWith(".py")) py.push(full);
            else if (/\.(m|c)?js$/.test(e.name)) js.push(full);
            else if (e.name.endsWith(".go")) {
              hasGo = true;
              goFiles.push(full);
            } else if (e.name === "go.mod") goModDirs.push(dir);
          }
        };
        walk(projectDir);
        if (unlisted.length) {
          results.push(
            // could-not-run: build-incomplete
            `${UNAVAILABLE}: ${unlisted.length} director${unlisted.length === 1 ? "y" : "ies"} could not be listed, so the files in ${unlisted.length === 1 ? "it were" : "them were"} not syntax-checked: ${unlisted.slice(0, 5).join(", ")}${unlisted.length > 5 ? `, +${unlisted.length - 5} more` : ""}.`
          );
        }

        if (py.length) {
          // Two passes: py_compile catches syntax errors; ruff's F rules catch undefined names and
          // bad imports — the Python analogue of a compile error, which syntax checking alone misses.
          // py_compile writes the bytecode it compiles. Outside the project (python-bytecode.mjs):
          // beside the source it was a __pycache__/ the gate left in the project it judged.
          // Started outside the project, with absolute paths, so that `-m py_compile` is Python's own.
          const compile = bytecodeOutsideProject((extra) => spawnSync("python3", ["-m", "py_compile", ...py.map((f) => path.resolve(f))], { cwd: OUTSIDE_PROJECT, encoding: "utf8", env: { ...process.env, ...extra } }));
          if (compile.error || compile.status === null) {
            // could-not-run: python3-absent
            results.push(`${UNAVAILABLE}: python3 is not installed or not on PATH, so ${py.length} Python file(s) were not syntax-checked.`);
          } else {
            results.push(
              compile.status === 0
                ? `python syntax: OK (${py.length} files)`
                : `python SYNTAX ERRORS:\n${(compile.stderr || "").slice(0, 1500)}`
            );
          }

          // ruff exits 1 for findings and 2 for its own errors, so the two are distinguished by
          // exit status rather than by reading the message. Before this, a machine without ruff
          // produced `status: null`, which is not 0, and the gate reported an empty list of
          // "STATIC ERRORS" as a blocking finding against code it had never looked at.
          // ruff walks the tree itself, so the fixtures and downloaded modules the walk above skipped are
          // excluded by path.
          const fixtureExcludes = declaredFixtures(projectDir).flatMap((f) => ["--extend-exclude", path.join(projectDir, f.path)]);
          const ruff = spawnSync("ruff", ["check", "--select", "F", "--no-cache", ...fixtureExcludes, ...ruffExcludes(downloaded), projectDir], { encoding: "utf8" });
          if (ruff.error || ruff.status === null) {
            // could-not-run: ruff-absent
            results.push(`${UNAVAILABLE}: ruff is not installed or not on PATH, so the Python static check did not run.`);
          } else if (ruff.status > 1) {
            // could-not-run: build-incomplete
            results.push(`${UNAVAILABLE}: ruff exited ${ruff.status} without checking the code — ${(ruff.stderr || "").slice(0, 400).trim() || "no detail"}`);
          } else {
            results.push(
              ruff.status === 0
                ? "python static check (ruff F): OK"
                : `python STATIC ERRORS (undefined names, bad imports):\n${(ruff.stdout || ruff.stderr || "").slice(0, 2000)}`
            );
          }
        }

        if (js.length) {
          const failed = js
            .map((f) => ({ f, r: spawnSync("node", ["--check", f], { encoding: "utf8" }) }))
            .filter((x) => x.r.status !== 0);
          // A Jinja or Django template named .js is not JavaScript, and node --check fails on its tags:
          // pyload's themes keep ten under templates/js/, opening with {% autoescape true %}. Set aside
          // only when all three hold -- it failed, it is under a templates/ directory, and it holds a
          // template statement tag -- and named, so a file set aside is never a file passed in silence.
          const templates = failed.filter((x) => isJsTemplate(projectDir, x.f, x.r.stderr));
          const bad = failed.filter((x) => !templates.includes(x));
          results.push(
            bad.length === 0
              ? `javascript syntax: OK (${js.length - templates.length} files)`
              : `javascript SYNTAX ERRORS:\n${bad.map((x) => `${path.relative(projectDir, x.f)}: ${x.r.stderr}`).join("\n").slice(0, 1500)}`
          );
          if (templates.length) results.push(jsTemplatesLine(templates.map((x) => path.relative(projectDir, x.f)).sort()));
        }

        if (hasGo) {
          // Pulled as its own step, for two reasons. `docker run` streams the pull transcript to
          // stderr, and reporting stderr verbatim on failure buried the real error under a screen
          // of layer-download lines. And it separates "the image could not be obtained" -- no
          // docker binary, no daemon, no network -- from "the code does not build", which the
          // combined command could only express as the latter.
          //
          // The image is the Go the project's go.mod asks for, or the newest release line when it
          // asks for an older one (agent/go-image.mjs). It was golang:1.22 for every project, so a
          // go.mod requiring a newer Go blocked as build errors.
          // No go.mod and no go.work at the root: each module below it is built in its own directory.
          // crAPI keeps its Go service under services/community, and `go build ./...` at the top
          // failed with "directory prefix . does not contain main module". A go.mod in a directory go
          // does not enter (skip-dirs.mjs) is no module of this project's build. Go files in no
          // module are named, unbuilt.
          const inGoTree = (f) => !path.relative(projectDir, f).split(path.sep).some(outsideGoTree);
          const atRoot = existsSync(path.join(projectDir, "go.mod")) || existsSync(path.join(projectDir, "go.work"));
          const modules = atRoot ? [] : goModDirs.filter(inGoTree).map((d) => path.relative(projectDir, d)).sort();
          const outside = modules.length
            ? goFiles.filter((f) => inGoTree(f) && !modules.some((m) => f.startsWith(path.join(projectDir, m) + path.sep))).map((f) => path.relative(projectDir, f)).sort()
            : [];
          if (outside.length) {
            results.push(
              // could-not-run: build-incomplete
              `${UNAVAILABLE}: ${outside.length} Go file(s) are in no module, with no go.mod in their directory or above it, so they were not built: ` +
                `${outside.slice(0, 5).join(", ")}${outside.length > 5 ? `, +${outside.length - 5} more` : ""}. ` +
                `Move each into the module it belongs to, or give its directory a go.mod; if they are not meant to be built, ` +
                `move them under testdata/ or a directory whose name starts with _, which go skips.`
            );
          }
          // Each directory single-quoted into the script, so a name with a space or a quote is one word.
          const quoted = modules.map((m) => `'${m.split("'").join("'\\''")}'`).join(" ");
          // What runs after the copy, in the container or, in the sandbox image, here. `tmp` is a
          // directory of this run's own: the container's /tmp, or the one sandboxGoBuild makes.
          const steps = (tmp) => {
            const [list, said] = ["modules", "errors"].map((f) => shellQuote(path.posix.join(tmp, f)));
            return `{ echo "${COPY_FAILED_LINE}" >&2; exit ${COPY_FAILED}; }; ` +
            // A go.work at the root puts go in workspace mode, which refuses -mod=mod, and where
            // ./... names no module when the root has no go.mod: each module the go.work uses is
            // built by its directory, as go itself lists them, with no tidy (it works on one module)
            // and no -mod flag. The list goes through a file, so go list's own status is kept: a
            // go.work go cannot read fails there, and an empty list fails too, so that nothing is
            // called built that was not. A go.work with no `use` lists one module with no directory
            // (command-line-arguments), which would build `/...`: a module with no directory is left
            // out, so that go.work is the empty list. One directory a line: a name with a space is one
            // argument.
            //
            // Each build writes to -o /dev/null. With no -o, go writes a binary when what it builds is one
            // main package, named after the last element of its import path, and fails when a directory
            // of that name is where it would go: `use ./a` with module example.com/a, or a module
            // example.com/app with an app/ directory, blocked as build errors, before any compile error.
            "if [ -f go.work ]; then " +
            `go list -m -f '{{if .Dir}}{{.Dir}}/...{{end}}' > ${list} || exit 1; [ -s ${list} ] || { echo 'wolfproof: the go.work lists no modules' >&2; exit 1; }; ` +
            `tr '\\n' '\\0' < ${list} | xargs -0 go build -buildvcs=false -o /dev/null; ` +
            // Modules below a root with none: each built in its directory, as one at the root is, and a
            // failure names the directory before its errors. Every module is built, whichever fails.
            // `./` so that a directory named -svc is not an option to cd, and cd writes the errors file
            // afresh, so a module that fails shows its own errors and never the one before it.
            (modules.length
              ? `else export GOFLAGS=-mod=mod; st=0; for d in ${quoted}; do ` +
                `( cd "./$d" 2>${said} && { go mod tidy >/dev/null 2>&1; go build -buildvcs=false -o /dev/null ./... 2>${said}; } ) || ` +
                `{ st=1; echo "in $d:" >&2; cat ${said} >&2; }; done; exit $st; fi`
              : "else export GOFLAGS=-mod=mod; go mod tidy >/dev/null 2>&1; go build -buildvcs=false -o /dev/null ./...; fi");
          };
          const chosen = goBuildImage(projectDir, { modules });
          const image = chosen.image;
          const ms = dockerTimeoutMs();
          // The image is pulled only when this machine does not have it. A pull asks the registry
          // even for an image already here, and on Docker Desktop that goes through the credential
          // helper, which can wait on a dialog nobody sees: every Go build then sat out the timeout
          // and could not run, with the image on the machine. `docker image inspect` reads only the
          // local store. A tag such as golang:1.27 then stays at the patch release first pulled
          // until someone pulls it again; a CI runner starts with no images, so it always pulls.
          // In the sandbox image (sandbox/Dockerfile) there is no Docker: its own Go builds the project.
          // Anywhere else the variable changes nothing, and the build runs in its container.
          const sandboxed = setting(process.env, "SANDBOX") === "1" && existsSync(sandboxMarker);
          const local = chosen.error || sandboxed ? null : spawnSync("docker", ["image", "inspect", "--format", "{{.Id}}", image], { encoding: "utf8", timeout: ms, killSignal: "SIGKILL" });
          const pull = chosen.error || sandboxed || local.error || local.status === null || local.status === 0
            ? null
            : spawnSync("docker", ["pull", "-q", image], { encoding: "utf8", timeout: ms, killSignal: "SIGKILL" });
          // What the build gave, the same from the container and from the sandbox image's Go.
          const readGoBuild = (go, ms) => {
            if (go.error && go.error.code === "ETIMEDOUT") {
              // could-not-run: build-incomplete
              return (`${UNAVAILABLE}: the Go build did not finish within ${Math.round(ms / 1000)}s, so whether it compiles is unknown.`);
            } else if (go.error || go.status === null) {
              // could-not-run: go-toolchain-absent, build-incomplete
              return (`${UNAVAILABLE}: the Go toolchain could not be started (${go.error ? go.error.message : "no exit status"}).`);
            } else if (go.status === COPY_FAILED && (go.stderr || "").includes(COPY_FAILED_LINE)) {
              const why = (go.stderr || "").split(COPY_FAILED_LINE)[0].trim().slice(-400) || "no detail";
              // could-not-run: build-incomplete
              return (`${UNAVAILABLE}: the project could not be copied into the Go container, so the Go build did not run — ${why}`);
            } else {
              return (
                go.status === 0
                  ? "go build: OK"
                  : `go BUILD ERRORS:\n${(go.stderr || go.stdout || "").slice(0, 2000)}`
              );
            }
          };
          if (chosen.error) {
            // could-not-run: build-incomplete
            results.push(`${UNAVAILABLE}: ${chosen.error}, so the Go build did not run.`);
          } else if (sandboxed) {
            results.push(sandboxGoBuild(projectDir, chosen.required, steps, ms, readGoBuild, modules));
          } else if (local.error || local.status === null) {
            // could-not-run: go-toolchain-absent, build-incomplete
            results.push(`${UNAVAILABLE}: ${dockerFailure(local, `looking for ${image} on this machine`, ms)}, so the Go build did not run.`);
          } else if (pull && (pull.error || pull.status === null)) {
            // could-not-run: go-toolchain-absent, build-incomplete
            results.push(`${UNAVAILABLE}: ${dockerFailure(pull, `obtaining ${image}`, ms)}, so the Go build did not run.`);
          } else if (pull && pull.status !== 0) {
            // A daemon that is not running is this machine's, and the most common reason here; docker's
            // own sentence does not say what to do.
            const stderr = (pull.stderr || "").slice(0, 400).trim();
            const daemonDown = /Cannot connect to the Docker daemon|Is the docker daemon running/i.test(stderr);
            results.push(
              // could-not-run: build-incomplete
              `${UNAVAILABLE}: could not obtain ${image}, so the Go build did not run — ${stderr || "no detail"}` +
                (daemonDown ? `${/[.?!]$/.test(stderr) ? "" : "."} Docker is installed and its daemon is not running: start Docker Desktop, or \`colima start\`, and run again.` : "")
            );
          } else {
            // -buildvcs=false because this is a build check, not a release. With stamping on, a
            // bind-mounted repository owned by a different uid than the container user makes git
            // refuse the directory, and `go build` fails with "error obtaining VCS status" before
            // it compiles anything -- reported, until this change, as the project's build errors.
            //
            // The project is mounted read-only and built in a copy inside the container. Mounted
            // read-write, `go mod tidy` wrote the modules it resolved into the project's go.mod and
            // go.sum, and `go build ./...` left the binary of a lone main package in the project:
            // the check changed the tree it was judging. The copy leaves out .git and node_modules,
            // which hold no package of a Go build and can be large.
            //
            // Every step of the copy has to succeed, or nothing is built. A pipe from one tar to the
            // other took its status from the second, so a file the first could not read left a partial
            // copy, and its build passed; and with `;` after the copy, a failed mkdir or cd left the
            // build to run in the image's own directory, which holds no module, and fail as the
            // project's build errors. A failed copy exits COPY_FAILED, with a line that says so.
            const go = spawnSync(
              "docker",
              ["run", "--rm", "-v", `${projectDir}:/src:ro`, image,
               "sh", "-c", goCopyStep("/src", "/work") + steps("/tmp")],
              // SIGTERM reaches the container too: `docker run` proxies signals by default, and --rm
              // then removes it. A build that runs out of time says nothing about whether the code
              // compiles, so it is COULD NOT RUN, never build errors.
              { encoding: "utf8", timeout: ms, killSignal: "SIGKILL" }
            );
            results.push(readGoBuild(go, ms));
          }
        }

        return results.length ? results.join("\n\n") : "No source files found to check yet.";
      },
    },
    // Committing is how work actually lands, and it is the point at which a repository's
    // pre-commit hook gets to refuse. Without this tool the model writes files that no gate ever
    // sees. Contained to the project directory; it stages and commits nothing outside it.
    git_commit: {
      schema: {
        type: "function",
        function: {
          name: "git_commit",
          description:
            "Stage all changes in the project and commit them. The repository may run validation " +
            "hooks that reject the commit — if that happens, fix what they report and commit again.",
          parameters: {
            type: "object",
            properties: { message: { type: "string", description: "Commit message" } },
            required: ["message"],
          },
        },
      },
      run: ({ message }) => {
        const inRepo = spawnSync("git", ["rev-parse", "--git-dir"], { cwd: projectDir, encoding: "utf8" });
        if (inRepo.status !== 0) return "Not a git repository, nothing to commit.";
        // Re-checked here, not only at startup: this is the moment the hook has to be in place,
        // and the repository may not have existed when the run began.
        protectRepo(projectDir);
        ensureGitignore(projectDir);
        // The hook recorded when the run began, or, in a repository made since, the one protectRepo
        // found, or its own hooks directory. Never a value first seen now: the project's code has run
        // since then.
        const own = defaultHooksDir(projectDir);
        const hooks = commitHooks || resolveHooksDir() || own;
        // The repository's own directory is in effect with no core.hooksPath at all, and is set back
        // by removing the setting.
        const isHooks = (value) => value === hooks || (value === "" && hooks === own);
        const shown = (value) => (value ? JSON.stringify(value) : `nothing (git's default, ${own})`);
        let changed = "";
        const now = hooksPathOf(projectDir);
        if (hooks && !isHooks(now)) {
          const set = spawnSync("git", ["config", ...(hooks === own ? ["--unset-all", "core.hooksPath"] : ["core.hooksPath", hooks])], { cwd: projectDir, encoding: "utf8" });
          // Said only when it is so: the write can fail (a held config.lock), and a value from an
          // included file can still win over it.
          const after = set.status === 0 ? hooksPathOf(projectDir) : now;
          const why = set.status !== 0 ? ` (${(set.stderr || "").trim().split("\n")[0] || `git config exited ${set.status}`})` : "";
          changed =
            isHooks(after)
              ? `core.hooksPath had been changed to ${shown(now)} during this run; it is set back to ${hooks}, and the commit ran with that hook.\n`
              : `core.hooksPath had been changed to ${shown(now)} during this run, and it could not be set back to ${hooks}${why}: it is still ${shown(after)}. The commit ran with ${hooks} all the same.\n`;
        }
        // git runs what a repository's own configuration names (a filter, core.fsmonitor), in the
        // project and in each checked-out submodule, whose configuration can be a file in the project.
        // The commit runs git as the gate runs it, with those settings emptied and the user's own kept,
        // read again now and again after staging, which can add a submodule. The hook is the one above.
        const env = () => {
          rereadGitSettings();
          return gitEnv(projectDir, process.env, ALWAYS.filter(([key]) => key !== "core.hooksPath"));
        };
        const add = spawnSync("git", ["add", "-A"], { cwd: projectDir, encoding: "utf8", env: env() });
        if (add.status !== 0) {
          const filter = clearedFilter(add.stderr, projectDir);
          return (
            `${changed}git add did not complete, so nothing was committed:\n${`${add.stdout || ""}${add.stderr || ""}`.slice(0, 2000)}` +
            (filter ? `\n${clearedFilterReason(filter)}.` : "")
          );
        }
        const commit = spawnSync("git", [...(hooks ? ["-c", `core.hooksPath=${hooks}`] : []), "commit", "-m", message || "update"], {
          cwd: projectDir,
          encoding: "utf8",
          env: env(),
        });
        const output = `${changed}${commit.stdout || ""}${commit.stderr || ""}`.slice(0, 2500);
        if (commit.status === 0) {
          commitRejectionStreak = 0;
          lastRejectionOutput = null;
          return `Commit succeeded.\n${output}`;
        }

        commitRejectionStreak++;
        const unchanged = output === lastRejectionOutput;
        lastRejectionOutput = output;

        // Only suppressed when the report is byte-identical: a different failure is new
        // information and always gets shown in full, however many attempts preceded it.
        if (commitRejectionStreak >= 3 && unchanged) {
          return (
            `COMMIT REJECTED — ${commitRejectionStreak} times in a row, with the identical failure ` +
            `each time. The report is unchanged from the one you already have, so it is not repeated ` +
            `here. Retrying cannot help: nothing about the working tree has changed since the last ` +
            `attempt. Fix what the checks reported, then commit.`
          );
        }
        return `COMMIT REJECTED — the repository's checks refused this change. Fix the problems below and commit again.\n${output}`;
      },
    },
    list_files: {
      schema: {
        type: "function",
        function: {
          name: "list_files",
          description: "List every file written to the project so far.",
          parameters: { type: "object", properties: {} },
        },
      },
      run: () => {
        const out = [];
        const walk = (dir, prefix = "") => {
          if (!existsSync(dir)) return;
          for (const e of readdirSync(dir)) {
            if (e === "node_modules" || e === ".terraform" || e === ".git") continue;
            const full = path.join(dir, e);
            const rel = prefix ? `${prefix}/${e}` : e;
            if (statSync(full).isDirectory()) walk(full, rel);
            else out.push(rel);
          }
        };
        walk(projectDir);
        return out.length ? out.join("\n") : "(no files yet)";
      },
    },
  };
}

// ---------------------------------------------------------------------------


// Checkov, advisory only. It earns its place for one reason: it parses HCL directly, so it runs
// on configurations that cannot produce a plan — which was six out of six generated deliverables.
// Every plan-based check (this project's rule engine, and OPA/Conftest equally) had nothing to
// evaluate on any of them.
//
// Three things it does that would mislead an agent if passed through raw:
//
//  1. Without --download-external-modules it silently skips files whose modules it cannot resolve.
//  2. WITH that flag it reports findings inside the downloaded modules — 9 of 11 on one real
//     config. Those are not the caller's to fix, and this project has already watched a model
//     rewrite its own working files ten times chasing errors that lived in vendored code.
//  3. A file that fails to parse is skipped, and unless parsing_errors is read back the result of
//     a broken config is few findings, which reads as a clean one.
//
// So: the flag is on, vendored findings are dropped (and counted, never silently), coverage is
// reported against the .tf files actually present, and parsing errors are named.
const CHECKOV_TIMEOUT_MS = 180_000;
const VENDORED_PATH_RE = /external_modules|\.terraform/;

/**
 * What a run says when no checkov is on PATH and the project has Terraform: one line for all the
 * Terraform roots, since the reason is the same for each. Information, not could-not-run: checkov
 * is optional for Terraform and what it finds there never blocks. lib/advisory-classes.mjs reads
 * the line back by CHECKOV_ABSENT_RE, so the roots come after the words it reads: a directory's
 * name is the project's to choose, and an advisory factory mode cannot classify blocks.
 */
export function checkovAbsentLine(roots) {
  return `checkov: not installed, so its rules did not run over the Terraform here (${roots.join(", ")}). checkov is optional for Terraform, and what it finds there is advisory.`;
}

// --quiet is deliberately NOT passed. It suppresses passed_checks, skipped_checks and
// parsing_errors from the JSON, leaving only failures — which made the coverage figure below
// structurally incapable of exceeding the number of files that had findings. A clean
// configuration reported "evaluated 0 of 13 .tf files", i.e. it read as unscanned when it had in
// fact been scanned completely. Coverage derived from a field the flag removes is not coverage.
export function checkovAdvisory(dir, projectDir) {
  // Counted recursively, because `checkov -d` scans recursively. Counting only this directory's own
  // .tf files while reading checkov's evaluated set -- which includes the child modules it walked
  // into -- produced "covering 5 of 2 .tf file(s)". A ratio above one is nonsense, and it discredits
  // the sentence it appears in.
  const countTf = (d, acc = []) => {
    let entries;
    try {
      entries = readdirSync(d, { withFileTypes: true });
    } catch {
      return acc;
    }
    for (const e of entries) {
      if (SKIP_DIRS.has(e.name) || VENDORED_PATH_RE.test(e.name)) continue;
      const full = path.join(d, e.name);
      if (e.isDirectory()) countTf(full, acc);
      else if (e.name.endsWith(".tf")) acc.push(path.relative(dir, full));
    }
    return acc;
  };
  const present = countTf(dir);
  if (present.length === 0) return null;

  const rel = path.relative(projectDir, dir) || ".";
  // checkov reads its configuration from the directory it scans and the one it is started in.
  // Only where checkov is on PATH: with none, the start below fails
  // and says it is not installed, which is what the reader needs to know first.
  const refused = entryOnPath("checkov") ? checkovConfigRefusal([dir, process.cwd()], projectDir) : null;
  if (refused) {
    return `checkov (${rel}): did NOT run to completion (${checkovConfigReason(refused)}). Nothing here was scanned by checkov — this is unknown, not clean.`;
  }
  const run = spawnSync(
    "checkov",
    ["-d", dir, "--framework", "terraform", "--download-external-modules", "true",
     "--compact", "-o", "json"],
    { encoding: "utf8", timeout: CHECKOV_TIMEOUT_MS, maxBuffer: 32 * 1024 * 1024 }
  );

  // Not installed is found by starting the scan, not by a `checkov --version` first: the probe was a
  // second full Python start-up before every scan (candidate-rules §18). A start that fails with
  // ENOENT is no checkov on PATH, or one the system could not start (a #! line naming a Python that
  // is gone); lib/tool-on-path.mjs tells them apart without starting anything.
  //
  // No checkov: on Terraform it is optional, so this is one line of information and no verdict
  // moves on it in either mode (advisory class checkov-absent). It is said here because nothing
  // else a run prints says it: the toolchain report is only in --json and --version, and its null
  // for checkov also covers a checkov that started and exited non-zero. The gate says it once for
  // all its Terraform roots (checkovAbsentLine).
  //
  // A checkov that is there and cannot run is not absent: it reaches the messages below, which are
  // could-not-run.
  const broken = run.error?.code === "ENOENT" ? presentNotStarted("checkov") : null;
  if (run.error?.code === "ENOENT" && !broken) {
    return checkovAbsentLine([rel]);
  }

  // A tool that could not run must say so. Returning null here would drop checkov out of the run
  // summary entirely, which is indistinguishable from it having been clean.
  if (run.error || run.signal) {
    return `checkov (${rel}): did NOT run to completion (${broken || (run.signal ? `killed by ${run.signal}, likely the ${CHECKOV_TIMEOUT_MS / 1000}s timeout` : run.error.message)}). Nothing here was scanned by checkov — this is unknown, not clean.`;
  }
  if (!run.stdout) {
    return `checkov (${rel}): produced no output (exit ${run.status}). ${(run.stderr || "").trim().slice(0, 300) || "No stderr."} Nothing here was scanned by checkov — this is unknown, not clean.`;
  }

  let report;
  try {
    const parsed = JSON.parse(run.stdout);
    report = Array.isArray(parsed) ? parsed[0] : parsed;
  } catch {
    return `checkov (${rel}): output could not be parsed as JSON, so its findings are unavailable. This is unknown, not clean.`;
  }

  const failed = report?.results?.failed_checks || [];
  const passed = report?.results?.passed_checks || [];
  const skipped = report?.results?.skipped_checks || [];
  const own = failed.filter((c) => !VENDORED_PATH_RE.test(c.file_path || ""));
  const vendored = failed.length - own.length;

  // Which of the caller's own .tf files checkov actually looked at. A file with no resources, or
  // only resource types checkov ships no policy for, legitimately appears in none of the three
  // lists — so this remains a floor. The difference from before is that it is now computed from
  // every list checkov populates rather than from failures alone.
  const evaluated = new Set(
    [...own, ...passed, ...skipped]
      .map((c) => (c.file_path || "").replace(/^\//, ""))
      .filter((p) => p && !VENDORED_PATH_RE.test(p))
  );

  // The direct signal, rather than inferring unscanned files from silence.
  const parseErrors = report?.results?.parsing_errors || [];
  const parseErrorCount = Number(report?.summary?.parsing_errors ?? parseErrors.length) || 0;
  const parseNote = parseErrorCount
    ? ` ${parseErrorCount} file(s) FAILED TO PARSE and were skipped${parseErrors.length ? `: ${parseErrors.slice(0, 5).join(", ")}` : ""} — whatever is in them is unscanned.`
    : " No files failed to parse.";

  const checksRun = passed.length + failed.length;
  const resources = report?.summary?.resource_count ?? "unknown";

  const lines = own.slice(0, 12).map((c) => `    ${c.check_id} ${c.resource} — ${c.check_name}`);
  const more = own.length > 12 ? `\n    (+${own.length - 12} more)` : "";

  return (
    `checkov (${rel}): ${own.length} finding(s) in your own configuration — advisory, not blocking. ` +
    `${vendored ? `${vendored} further finding(s) inside downloaded modules were suppressed: they are ` +
      `not yours to fix and rewriting your files will not clear them. ` : ""}` +
    `${checksRun} check(s) ran against ${resources} resource(s), covering ${evaluated.size} of ` +
    `${present.length} .tf file(s) here; a file declaring no resources checkov has a policy for is ` +
    `not a gap.${parseNote}` +
    (lines.length ? `\n${lines.join("\n")}${more}` : "")
  );
}

/**
 * The census belongs to terraform-guard, so the loop and the tool share one definition of what
 * went missing rather than two that can disagree.
 *
 * Resolved the way the controls themselves are resolved -- an installed package first, the sibling
 * checkout second -- because it used to be the sibling path alone, and returned an empty list when
 * that directory was not there. Empty means "nothing went missing", so on every machine without
 * that checkout the census reported a clean result it had never computed. Same defect as
 * lockfilePresent, one severity lower only because this check is advisory.
 *
 * Returns { removals, unavailable }. `unavailable` is a string when the census could not run at
 * all, and that is reported rather than being rendered as an empty census.
 */
/**
 * Where the census module is, or null. Separated and exported so the not-found branch can be
 * tested: it is the branch that was wrong, and reproducing it in place would mean deleting a
 * sibling checkout that other work in this tree depends on.
 */
export function resolveCensusEntry(fromDir = __dirname, { resolver } = {}) {
  const require = resolver || createRequire(import.meta.url);
  for (const spec of [
    "@tjwitko/terraform-guard-mcp/lib/resource-census.mjs",
    "terraform-guard-mcp/lib/resource-census.mjs",
  ]) {
    try {
      return require.resolve(spec);
    } catch {
      /* not installed under that specifier */
    }
  }
  const sibling = path.join(path.resolve(fromDir, "..", ".."), "terraform-guard-mcp", "lib", "resource-census.mjs");
  return existsSync(sibling) ? sibling : null;
}

// Loaded from terraform-guard so the loop and the tool share one definition of what went
// missing. Absent sibling repo => no findings, the non-blocking direction.
async function pendingResourceRemovals(dir) {
  const entry = resolveCensusEntry();
  if (!entry) {
    // could-not-run: census-unresolved
    return { removals: [], unavailable: "terraform-guard's resource census could not be resolved from node_modules or a sibling checkout" };
  }
  try {
    const { pendingRemovals } = await import(pathToFileURL(entry).href);
    return { removals: [...pendingRemovals(dir)] };
  } catch (err) {
    // could-not-run: census-unresolved
    return { removals: [], unavailable: `terraform-guard's resource census could not be loaded — ${err && err.message}` };
  }
}

// An advisory with no severity score is one dep-audit returns marked `unscored`, at every threshold,
// and agent/lockless-npm.mjs's scanLockfiles the same. No score is not a low one: the Go vulnerability
// database scores nothing. It blocks where a high finding would, and is never called high: each is
// marked where it is listed, and a count counts the two kinds apart.
const noScore = (f) => (f?.unscored ? " (no severity score)" : "");
/**
 * "N finding(s)" and what they are, `where` after the count: "at or above high severity" when every one
 * has a score, "with no severity score" when none has, and both counts in brackets when some have.
 * lib/advisory-classes.mjs matches the advisory forms.
 */
const dependencyCount = (fs, where = "", { blocking = false } = {}) => {
  const n = (fs || []).length;
  const unscored = (fs || []).filter((f) => f?.unscored).length;
  const scored = n - unscored;
  if (!unscored) return `${n} finding(s) at or above high severity${where}`;
  if (!scored) return `${n} finding(s) with no severity score${blocking ? " (treated as blocking)" : ""}${where}`;
  return `${n} finding(s)${where} (${scored} at or above high severity, ${unscored} with no severity score${blocking ? "; treated as blocking" : ""})`;
};
const unscoredOf = (fs) => {
  const n = (fs || []).filter((f) => f?.unscored).length;
  return n ? ` ${n} of them ha${n === 1 ? "s" : "ve"} no severity score, and would block where a high finding does.` : "";
};

// Whether a dependency scan is authoritative. This reads agent/lockfiles.mjs, which holds its own
// copy of the rule ON PURPOSE -- see the comment there. It used to resolve the list from a sibling
// checkout and return false when that path was missing, so on every machine except one developer's
// every project counted as having no lockfile and every high-severity finding was silently
// downgraded to advisory. Do not re-introduce a sibling lookup here.
function lockfilePresent(projectDir) {
  return findsLockfile(projectDir);
}

// Carried across validation rounds within a single run. Module-level rather than threaded through
// the signature because one run is one process, and the comparison is only meaningful inside a run:
// across runs a missing file means a different project, not a regression.
let previousInventory = null;


// What terraform-guard answers, as a refusal, when running `terraform version` fails to give it a result
// (terraform-guard-mcp 1.3.0, index.mjs). That is so when terraform cannot be started, and can be so with
// terraform installed. So the gate confirms it with terraformCannotStart before reading the answer as a
// part of this machine.
export const TERRAFORM_ABSENT_ANSWER = "terraform is not installed or not on PATH. Install it with `brew install hashicorp/tap/terraform` and retry.";

/** Whether terraform_plan's answer, as the call gave it, is that one refusal and nothing more. */
export const isTerraformAbsent = (result, more = []) => result === `TOOL REPORTED A PROBLEM:\n${TERRAFORM_ABSENT_ANSWER}` && more.length === 0;

/**
 * Whether this machine cannot start terraform: none on PATH, or one that is not executable, a directory
 * named terraform included. Run from the filesystem's root with its output ignored, so that nothing in
 * the project, a lock file or a relative PATH entry, changes the answer, and nothing printed can fill a
 * buffer. Only those two failures to start count: one that started, whatever it did then, did not.
 */
export function terraformCannotStart({ env = process.env, run = spawnSync } = {}) {
  const r = run("terraform", ["version"], { cwd: OUTSIDE_PROJECT, env: { ...env, CHECKPOINT_DISABLE: "1" }, stdio: "ignore", timeout: 60_000 });
  return r?.error?.code === "ENOENT" || r?.error?.code === "EACCES";
}

/** The could-not-run line for a root terraform-guard could not plan or scan for want of terraform, on one line. */
export const terraformAbsentLine = (rel) =>
  `terraform_plan(${onOneLine(rel)}): terraform is not installed or not on PATH, so terraform-guard neither planned nor scanned this configuration, and none of its rules ran.`;

/** Whether terraform_plan's answer is the report of a scan that ran: an object that says so, with its violations or that there are none. */
const isScanReport = (r) => Boolean(r) && typeof r === "object" && !Array.isArray(r) && r.planScanned === true && (Array.isArray(r.violations) || r.ok === true);

// Why `terraform init` could not fetch from a host, by terraform-guard's `initFailure.kind`.
const INIT_FAILURE_WHY = {
  authentication: "the host refused the request for want of credentials",
  tls: "this machine does not trust the certificate the host presented",
  network: "the host could not be reached from this machine",
};

// What a could-not-run line for a failed init takes from terraform-guard's report. The host and the
// subject come from the project's own module and provider sources, so each is bounded, and a host that
// is not a host name (with a port, as a registry on a port is written) is not printed, nor the fix
// built from it.
const INIT_HOST_RE = /^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?(?::\d{1,5})?$/;
const clip = (text, max) => (text.length > max ? `${text.slice(0, max)}…` : text);

/** The report a refusal carries after the marker the gate puts before it, whatever it says; null if none. */
function refusalReport(result) {
  try {
    return JSON.parse(/^TOOL REPORTED A PROBLEM:\n([\s\S]*)$/.exec(result || "")?.[1] ?? "");
  } catch {
    return null;
  }
}

/** The report in an answer a control marked as a problem, or null. */
function reportAfterMarker(result) {
  try {
    const doc = JSON.parse(/^TOOL REPORTED A PROBLEM:\n([\s\S]*)$/.exec(result || "")?.[1] ?? "");
    return doc?.planScanned === false ? null : doc;
  } catch {
    return null;
  }
}

/** A text a control reports, with nothing in it that ends a line or moves what is printed. */
const onOneLine = (text) => text.replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]/g, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`);

/**
 * What a scan-only plan judged on a value terraform-guard placed for a variable with none, rather than
 * on the deployer's. A placed value is chosen so that it does not make a rule fire (a private CIDR for
 * a list feeding \`cidr_blocks\`), so a rule that reads such an attribute judged the placeholder, and
 * the deployer's ranges may be 0.0.0.0/0. terraform-guard names each as \`placeholderJudged\`, with the
 * rules that read it; a clean plan with one of those used to pass here with nothing said. \`null\` is
 * terraform-guard saying it could not tell which attributes, so every one set from a placed value is
 * unchecked. Absent (an older terraform-guard), nothing is said, as before.
 */
export function placeholderAdvisories(parsed, rel) {
  if (!parsed || typeof parsed !== "object" || !("placeholderJudged" in parsed)) return [];
  const judged = parsed.placeholderJudged;
  // null, or a shape this does not know: which attributes is not known.
  const named = (j) => [j?.address, j?.attribute, j?.variable].every((v) => typeof v === "string" && v.trim());
  if (!Array.isArray(judged) || !judged.every(named)) {
    const placed = Object.keys(parsed.placedValues || {}).map(onOneLine);
    return [
      `terraform_plan(${rel}): the plan ran on values placed for ${placed.join(", ") || "variables"}, which have none of their own, and which of its attributes they set is not known, so ` +
        `every attribute set from them is unchecked — the rules judged a placeholder, and the deployer's value was not. Give each a real value (terraform.tfvars, *.auto.tfvars or TF_VAR_*).`,
    ];
  }
  if (!judged.length) return [];
  return [
    `terraform_plan(${rel}): ${judged.length} attribute(s) a rule reads were judged on a value placed for a variable with none, so the deployer's value is unchecked — ` +
      judged
        .slice(0, 12)
        .map((j) => onOneLine(`${j.address} ${j.attribute} from var.${j.variable} (${(Array.isArray(j.rules) ? j.rules.filter((x) => typeof x === "string") : []).join(", ") || "a rule"})`))
        .join("; ") +
      `${judged.length > 12 ? `; +${judged.length - 12} more` : ""}. Give the variable its real value (terraform.tfvars, *.auto.tfvars or TF_VAR_*) and run the gate again to have it judged.`,
  ];
}

/**
 * Every directory under `projectDir` that is a Terraform ROOT: it holds .tf files and is not
 * referenced as a child module by another directory.
 *
 * A child module is not a root. A deliverable that split its infrastructure into
 * terraform/modules/{vpc,rds,eks,security_groups} -- the first here to modularise, and the right way
 * to write it -- drew FOUR blocking findings, one per module, every one of them
 * "provider-authentication". Of course: only the root declares `provider "aws"`, and planning a
 * child module standalone is meaningless. The gate was penalising the better practice, and only
 * because every earlier deliverable had been one flat directory.
 *
 * Read from the `source` attribute rather than guessed from the path, so `modules/` in a name proves
 * nothing either way and a genuine root that happens to live under one is still planned.
 */
export function terraformRoots(projectDir) {
  const dirs = [];
  const findTf = (dir) => {
    let entries;
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const e of entries) {
      // `.external_modules` holds Checkov's downloaded modules and lives INSIDE the project. Without
      // it here, a run with one vendored EKS module presented 2,499 Terraform roots, 2,490 of them
      // third-party, and the gate ran init+validate+plan against every one -- hours of work, and a
      // failure list so long the next request was 143,066 tokens against a 65,536 context, which
      // ended the run outright.
      if (SKIP_DIRS.has(e.name)) continue;
      const full = path.join(dir, e.name);
      // A directory declared a fixture is not a Terraform root of this project. terraform-guard's
      // own `fixtures/aws-insecure` is insecure on purpose -- it is what proves the scanner works --
      // and planning it produced the finding it was written to produce. See fixture-markers.mjs.
      if (e.isDirectory()) {
        if (!isDeclaredFixture(full)) findTf(full);
      } else if (e.name.endsWith(".tf") && !dirs.includes(dir)) dirs.push(dir);
    }
  };
  findTf(projectDir);

  const childModules = new Set();
  for (const dir of dirs) {
    for (const f of readdirSync(dir).filter((n) => n.endsWith(".tf"))) {
      let text = "";
      try {
        text = readFileSync(path.join(dir, f), "utf8");
      } catch {
        continue;
      }
      for (const m of text.matchAll(/\bsource\s*=\s*"(\.\.?\/[^"]*)"/g)) {
        childModules.add(path.resolve(dir, m[1]));
      }
    }
  }
  return dirs.filter((d) => !childModules.has(path.resolve(d)));
}

/**
 * What a control said when it answered with an error instead of a result, for the could-not-run
 * line -- or null when the reply was not a control's error.
 *
 * The line used to say only "the scan produced no parseable result", which dropped the control's own
 * explanation: with gitleaks missing, secret-guard answers "gitleaks is not installed or not on PATH.
 * Install it with `brew install gitleaks` and retry.", and a reader was told nothing they could act
 * on, while a missing semgrep was named with its install command. Only the control's sentence is
 * kept: anything after "stderr:" is a scanner's raw output and is cut, and the text is capped,
 * because this line is printed and logged and a scanner's output has no business there.
 */
export function controlProblem(result) {
  const m = /^(?:TOOL REPORTED A PROBLEM:\n|ERROR: )([\s\S]*)$/.exec(result || "");
  if (!m) return null;
  let text = m[1].split(/\s*stderr:/)[0].replace(/\s+/g, " ").trim();
  if (text.length > 300) text = `${text.slice(0, 300)}…`;
  return text || null;
}

/**
 * What secret-guard says a scan left unread, from the second block of its error: `{ target,
 * incomplete: true, skipped: [{ path, reason }] }`, sent from v1.0.4 on. Null when the reply has no
 * such block, which is every other error and every earlier release.
 */
export function incompleteScan(more) {
  try {
    const doc = JSON.parse((more || [])[0]);
    return doc && doc.incomplete === true && Array.isArray(doc.skipped) && doc.skipped.length ? doc : null;
  } catch {
    return null;
  }
}

// Where `p` is, as a real path, without following `p` itself when it is a link: a link is where it
// is, not where it points.
const realPlace = (p) => path.join(realOrResolved(path.dirname(p)), path.basename(p));

/**
 * The entries of a scan's `skipped` list the gate has not already accounted for: all of them, but
 * a path at or under a directory the gate itself could not list and git ignores (`ignored` in
 * sourceCoverage's `unreadDirs`). An entry with no path -- the scan stopped at its time limit,
 * gitleaks ended before it had read the content -- is never accounted for, nor is a path that is
 * not absolute, nor an entry that is not one.
 *
 * secret-guard v1.0.4 made a scan that left something unread an error, where gitleaks had walked
 * past it and reported a clean tree. That is right for a file of the project's, and it collided
 * with the directory git ignores that the gate cannot list (agent/coverage.mjs, ignoredByGit): a
 * container's bind mount, which the gate reports in a line above the verdict and does not judge.
 * Every run of such a project exited 3 again, on the scanner's word this time. The gate already
 * knows that directory, and has already said so; what the scanner adds is nothing new.
 *
 * Both sides are real paths, as in scanRootProblem: secret-guard reports them, and a project in
 * macOS's temp directory is /var/... to the gate.
 */
export function skipsNotAccountedFor(skipped, projectDir, unreadDirs) {
  const root = realOrResolved(projectDir);
  const known = (unreadDirs || []).filter((d) => d.ignored && d.dir && d.dir !== ".").map((d) => path.join(root, d.dir));
  return (Array.isArray(skipped) ? skipped : [skipped]).filter((s) => {
    if (!s || typeof s.path !== "string" || !path.isAbsolute(s.path)) return true;
    const at = realPlace(s.path);
    return !known.some((dir) => at === dir || at.startsWith(dir + path.sep));
  });
}

/**
 * The advisory for directories a control left out by name because git did not say which files are the
 * project's own (dep-audit from v1.1.0, identity-guard from v1.0.5: downloaded module sources, outside a
 * repository or in one git will not answer for), or null. What the project itself keeps in one was read by
 * nothing. `skippedByName` of a shape this does not know is said too.
 */
export function skippedByNameAdvisory(label, what, parsed) {
  const s = parsed?.skippedByName;
  if (s === undefined || s === null) return null;
  const dirs = Array.isArray(s.directories) ? s.directories.filter((d) => typeof d === "string" && d) : [];
  if (Array.isArray(s.directories) && !s.directories.length) return null;
  const shown = dirs.slice(0, 8).map((d) => (/[\u0000-\u001f\u007f]/.test(d) ? JSON.stringify(d) : d).slice(0, 200));
  const n = Array.isArray(s.directories) ? s.directories.length : 0;
  const list = shown.length ? ` — ${shown.join(", ")}${n > shown.length ? `, +${n - shown.length} more` : ""}` : "";
  return (
    `${label}: ${n || "some"} director${n === 1 ? "y" : "ies"} of downloaded module sources left out by name and ${what}, since git did not say which files there are the project's own${list}. ` +
    `In a git repository that git answers for, the files it tracks there are read: run the gate in a clone, or let git answer (\`git config --global --add safe.directory <path>\`).`
  );
}

/** Those entries in words, for the could-not-run line: paths from the project's top, five at most. */
function skipsInWords(list, projectDir) {
  const root = realOrResolved(projectDir);
  const said = (s) => (typeof s?.reason === "string" && s.reason.trim() ? s.reason.replace(/\s+/g, " ").trim().slice(0, 120) : null);
  const why = (s) => said(s) || "not read";
  const paths = list.filter((s) => s && typeof s.path === "string" && s.path);
  const shown = paths.slice(0, 5).map((s) => {
    const rel = path.isAbsolute(s.path) ? path.relative(root, realPlace(s.path)) : "..";
    const name = rel && !rel.startsWith("..") && !path.isAbsolute(rel) ? rel.split(path.sep).join("/") : s.path;
    return `${name} (${why(s)})`;
  });
  const rest = [...new Set(list.filter((s) => !(s && typeof s.path === "string" && s.path)).map((s) => said(s) || "it left part unread and did not say which"))];
  return [
    ...(paths.length ? [`it did not read ${shown.join(", ")}${paths.length > shown.length ? `, +${paths.length - shown.length} more` : ""}`] : []),
    ...rest,
  ].join("; ");
}

// The real path of `p`, or for a path that does not exist, the real path of its deepest ancestor that
// does with the rest appended. A scan root a control reports may already be gone -- a directory made
// for one scan and deleted -- and resolving only the side that exists would compare /private/var/...
// with /var/... again.
function realOrResolved(p) {
  let head = path.resolve(p);
  const tail = [];
  for (;;) {
    try {
      return path.join(realpathSync(head), ...tail);
    } catch {
      const up = path.dirname(head);
      if (up === head) return path.resolve(p);
      tail.unshift(path.basename(head));
      head = up;
    }
  }
}

/**
 * Why a control's reported scan root is not this project, or null when it is.
 *
 * The gate asks a control to scan the project's root, so anything other than the root itself is not
 * a scan of the project. This used to accept the root or anything under it, and that containment is
 * how test/fixtures/factory-scenario.mjs reached exit 0: a .wolfproof.json pointed secret-guard at an
 * empty subdirectory, the scan came back clean, and the subdirectory passed as the project. A scan of
 * part of the tree says nothing about the rest, and its silence is not evidence about it.
 *
 * Both sides are real paths. Compared as strings, a project in macOS's temp directory is /var/... to
 * the gate and /private/var/... to anything that resolved it, so the same scan was foreign on macOS and
 * accepted on Linux -- one verdict per platform, decided by a symlink.
 */
export function scanRootProblem(reported, projectDir) {
  if (!reported) return null;
  const scanned = realOrResolved(reported);
  const root = realOrResolved(projectDir);
  if (scanned === root) return null;
  const rel = path.relative(root, scanned);
  const inside = rel !== "" && !rel.startsWith("..") && !path.isAbsolute(rel);
  return inside
    ? { scanned, root, what: `only ${rel.split(path.sep).join("/")}, part of this project (${root})` }
    : { scanned, root, what: `not this project (${root})` };
}

/**
 * dep-audit's summarizeFindings, from the control the gate is running, so a scan the gate makes
 * itself bands severities exactly as the control does. It runs in a process of its own, since
 * dep-audit up to v1.0.2 deletes the importer's environment (childSummarizer says why it is never
 * imported here, whatever version is pinned); nothing starts until a manifest needs it.
 * null without a dep-audit entry. A test's registry passes its own as `summarize`.
 */
function depAuditSummarizer(depAudit) {
  if (depAudit?.summarize) return depAudit.summarize;
  return depAudit?.entry ? childSummarizer(depAudit.entry) : null;
}

export async function validateProject(projectDir, toolRegistry, taskText = "", { preCommit = false, reviews: pipelineReviews = null, known: knownOption = null, unreadOf = null } = {}) {
  // The project's git configuration as it is now, not as an earlier run in this process read it.
  rereadGitSettings();
  // Every check runs behind this. A Helm chart made one check throw on a shape it assumed, the
  // exception escaped checkManifestContract, and validateProject aborted — so ZERO of the fourteen
  // validators ran and the gate reported nothing at all. Fourteen checks in sequence with no
  // isolation is one point of failure, not fourteen.
  //
  // A crashed check is reported, never skipped quietly, and never treated as a pass: it appears in
  // `ran` as CRASHED so the run summary cannot be mistaken for a clean sweep. It is an advisory
  // rather than a failure on purpose — the defect is in this repository, not in the deliverable, and
  // blocking a run over a harness bug would make the model thrash on something it cannot fix, which
  // is the most expensive mistake this project knows how to make.
  const guarded = (name, fn) => {
    try {
      const out = fn();
      ran.push(name);
      // A check that ran but could not measure anything reports that upward rather than leaving an
      // advisory to be totalled up by a reader who will not total it up.
      // could-not-run: forwarded
      for (const why of out?.couldNotRun ?? []) couldNotRun.push(`${name}: ${why}`);
      for (const line of [...(out?.failures ?? []), ...(out?.advisories ?? []), ...(out?.couldNotRun ?? []).map((why) => `${name}: ${why}`)]) {
        if (!checkOf.has(line)) checkOf.set(line, name);
      }
      // What a check reports besides its findings -- the reviews it applied, the IDs it found -- is
      // passed through; a crashed check has none, so its reviews are not counted as stale either.
      return { reviewed: out?.reviewed, ids: out?.ids, blockingIds: out?.blockingIds, located: out?.located, unreadable: out?.unreadable, labels: out?.labels, ran: true, failures: out?.failures ?? [], advisories: out?.advisories ?? [] };
    } catch (err) {
      ran.push(`${name}(CRASHED)`);
      checkOf.set(`${name}: the check itself crashed and did not run — ${err && err.message}`, name);
      // The advisory below already says "do not read its silence as a pass" -- and then the exit
      // code read it as a pass anyway, because nothing carried it. A crashed check covers whatever
      // it covers exactly as little as a control that never started.
      // could-not-run: check-crashed
      couldNotRun.push(`${name}: the check itself crashed and did not run — ${err && err.message}`);
      const crashed = {
        failures: [],
        advisories: [
          `${name}: the check itself crashed and did not run — ${err && err.message}. This is a ` +
            `defect in the checking tool, not in the project, so nothing here is a finding about ` +
            `your code — but it also means this project is UNVERIFIED for whatever ${name} covers. ` +
            `Do not read its silence as a pass.`,
        ],
      };
      for (const line of crashed.advisories) checkOf.set(line, name);
      return crashed;
    }
  };

  const failures = [];
  // Reported to the reviewer, never blocking. See the resource-census block below.
  const advisories = [];
  const ran = [];
  // Checkers that could not run at all. Neither findings nor passes: they make the run incomplete,
  // the same as an MCP control that could not be reached.
  const couldNotRun = [];
  // Which check wrote each line, for the summary table (lib/summary.mjs). The checks run one after
  // another and write into the lists above, so a line is the check's whose section wrote it: a
  // guarded check names its own lines, and `tag` names every line since the last mark after the
  // other sections. `untag` passes over a stretch where two checks write, so their lines are named
  // by the label they start with instead. Text only: nothing here changes what blocks.
  const checkOf = new Map();
  const marks = { failures: 0, advisories: 0, couldNotRun: 0 };
  const lists = () => [["failures", failures], ["advisories", advisories], ["couldNotRun", couldNotRun]];
  const tag = (check) => {
    for (const [key, list] of lists()) {
      for (let i = marks[key]; i < list.length; i++) if (typeof list[i] === "string" && !checkOf.has(list[i])) checkOf.set(list[i], check);
      marks[key] = list.length;
    }
  };
  const untag = () => {
    for (const [key, list] of lists()) marks[key] = list.length;
  };
  // Reviewed findings: the project's own list and the pipeline's, today's date pinned as the EOL
  // check pins it, so a frozen verdict does not age.
  const projectReviews = loadProjectReviews(projectDir);
  const allReviews = [...projectReviews.entries, ...(pipelineReviews?.entries || [])];
  const review = {
    ...activeReviews(allReviews, setting(process.env, "TODAY") || undefined),
    ignored: [...projectReviews.ignored, ...(pipelineReviews?.ignored || [])],
    error: projectReviews.error,
  };
  // The snapshot of known findings (lib/known.mjs): the project's own and the pipeline's, or, for
  // `wolfproof known` with no snapshot yet, every blocking finding with an ID. Applied with the
  // reviews, each check setting aside what either names; a review wins over the snapshot's entry.
  const known = knownOption?.every
    ? { entries: [EVERY_FINDING], ignored: [], every: true }
    : (() => {
        const own = knownOption?.ignoreProject ? { entries: [], ignored: [] } : loadProjectKnown(projectDir);
        return {
          entries: [...own.entries, ...(knownOption?.pipeline?.entries || [])],
          ignored: [...own.ignored, ...(knownOption?.pipeline?.ignored || [])],
          error: own.error,
        };
      })();
  const aside = [...review.active, ...known.entries];
  // What each check set aside, and what each identified, for the reviewed and known lists, the
  // stale entries and the per-finding records. Filled as the checks run.
  const setAside = [];
  const located = [];
  const judged = new Set();
  // For `wolfproof known`: findings of lockfiles added since the snapshot held their package.json as
  // having none. Set in the dependency check.
  let relockedIds = [];
  // Dependency IDs come from two scans, the lockfile scan and the scan of a package.json with no
  // lockfile, so the family is not judged whole: an entry is stale only when every scan that could
  // have produced its ID ran to the end. Set in the dependency check; until then nothing is judged.
  let dependencyJudged = () => false;
  const collect = (family, out) => {
    setAside.push(...(out.reviewed || []));
    located.push(...(out.located || []));
    if (Array.isArray(out.located) && family !== "dependencies") judged.add(family);
  };
  // Tools with nothing in scope: reported so the reader can see they were considered, but not
  // counted as checks that could not run.
  const inapplicable = [];

  const buildCheck = toolRegistry.get("build_check");
  if (buildCheck) {
    const result = String(buildCheck.run({}));
    ran.push("build_check");
    // Checkers that did not run are pulled out FIRST, so the blocking test never sees them. They
    // make the run incomplete instead: the code was not checked, which is not the same as the code
    // being fine, and not the same as the code being broken.
    // could-not-run: forwarded
    for (const why of unavailableCheckers(result)) couldNotRun.push(`build_check: ${why}`);
    // Templates set aside are an advisory, and never read as the syntax errors they are not.
    const lines = result.split("\n").filter((line) => !line.startsWith(`${UNAVAILABLE}:`));
    advisories.push(...lines.filter((line) => JS_TEMPLATES_RE.test(line)));
    const judged = lines.filter((line) => !JS_TEMPLATES_RE.test(line)).join("\n");
    if (/ERRORS|SYNTAX ERROR|BUILD ERRORS/.test(judged)) failures.push(`build_check:\n${judged}`);
    const notRead = downloadedLine(projectDir);
    if (notRead) advisories.push(notRead);
  }
  tag("build_check");

  // Every Terraform ROOT under the project. Child modules are excluded: see terraformRoots.
  const tfDirs = terraformRoots(projectDir);
  // A tool that had nothing to examine is not a tool that failed to run. Without this, a project
  // with no Terraform -- which is most projects -- reported terraform_plan as a control that
  // connected and was never called, and the whole run came back INCOMPLETE. That is a false
  // could-not-run, and a gate that says INCOMPLETE on every ordinary project gets switched off,
  // which costs more than the silent pass the check exists to catch.
  if (!tfDirs.length) inapplicable.push({ tool: "terraform_plan", why: "no Terraform configuration was found" });

  const tfPlan = toolRegistry.get("terraform_plan");
  // Roots whose `terraform init` this machine could not run, by host and cause: a registry or mirror that wants
  // a token, presents a certificate this machine does not trust, or cannot be reached. Reported once
  // per host and cause after the loop, not once per root: a project of twelve roots behind one Artifactory read
  // as twelve "fix these schema errors" refusals, and the one thing missing was a token for one host.
  const initFailedHosts = new Map();
  // Whether the gate itself could not start terraform, asked once, the first time terraform-guard says so.
  let terraformAbsent;
  for (const dir of tfDirs) {
    if (!tfPlan) break;
    const rel = path.relative(projectDir, dir) || ".";
    const { text: result, more } = tfPlan.server.callBlocks
      ? await tfPlan.server.callBlocks("terraform_plan", { working_dir: rel })
      : { text: await tfPlan.server.call("terraform_plan", { working_dir: rel }), more: [] };
    ran.push(`terraform_plan(${rel})`);
    // terraform cannot be started on this machine: terraform-guard's whole answer, word for word, as a
    // refusal and nothing else, and the gate cannot start terraform either. terraform-guard gives this
    // answer for anything that stops it reading `terraform version`, so its word alone is not enough. Any
    // other refusal, one that quotes this sentence included, and this one when the gate can start
    // terraform, is judged below as it always was. Ahead of the refusal branch, which read this answer as a
    // finding about the configuration, a thing whoever fixes the code cannot act on.
    if (isTerraformAbsent(result, more) && (terraformAbsent ??= terraformCannotStart())) {
      // could-not-run: terraform-absent
      couldNotRun.push(terraformAbsentLine(rel));
      continue;
    }
    // A credentials failure means the plan-based rules could not run — an unscanned result, not a
    // passing one, but an environment limitation the model cannot fix by editing code. Schema
    // errors and violations are its problem; missing cloud credentials are not.
    //
    // This used to be decided by `/could not authenticate|credential/i` over the whole response,
    // which is wrong in both directions and was wrong in practice. Every credential finding
    // contains the word "credential", so a real hardcoded secret found by the credential-free
    // source scan was classified as an authentication failure and demoted to advisory — a run
    // shipped `db_password = "dummypassword"` in a .tfvars file and reported validation PASSED.
    // terraform_plan now reports `planScanned` and `violations` as structured fields; read those.
    let parsed = null;
    try {
      parsed = JSON.parse(result);
    } catch {
      /* older/plain-text responses fall back to the prose check below */
    }
    const planScanned = parsed ? parsed.planScanned !== false : !/could not authenticate/i.test(result);
    // `terraform init` failed on this machine (terraform-guard v1.3.0): a registry or mirror that wants
    // a token, a certificate this machine does not trust, or a host it cannot reach. No plan was made,
    // so no plan rule ran, and the configuration is not what stopped it: this is could-not-run, never a
    // pass and not a finding. It is reported once per host and cause, after the loop, with the fix. An init that
    // failed on the configuration's own account (a version that does not exist) or for a reason
    // terraform-guard could not name stays a refusal below, as it was.
    const refusal = parsed ?? refusalReport(result);
    const initFailure = refusal?.unscannableReason === "init-failed" ? refusal.initFailure : null;
    if (initFailure?.environment === true) {
      // By host and cause: one host can refuse a module for want of a token and be unreachable as a
      // provider mirror, and each needs its own fix.
      const host = typeof initFailure.host === "string" && INIT_HOST_RE.test(initFailure.host) ? initFailure.host : "";
      const key = JSON.stringify([host, initFailure.kind]);
      const entry = initFailedHosts.get(key) ?? { host, kind: initFailure.kind, fix: host && typeof initFailure.fix === "string" ? clip(initFailure.fix, 600) : "", subjects: new Set(), roots: [] };
      if (typeof initFailure.subject === "string") entry.subjects.add(clip(initFailure.subject, 120));
      entry.roots.push(rel);
      initFailedHosts.set(key, entry);
      // The source scan needs no init, and what it found is the model's to fix whatever stopped the plan.
      if (Array.isArray(refusal.violations) && refusal.violations.length > 0) failures.push(`terraform_plan(${rel}):\n${(refusal.message || result).slice(0, 1500)}`);
      continue;
    }
    // Findings are the model's problem whether or not the plan itself ran. The source scan needs no
    // credentials, so this is exactly the path where its findings are the only signal there is.
    const findings = parsed?.violations || [];
    if (findings.length > 0) {
      failures.push(
        `terraform_plan(${rel}):\n${(parsed.message || result).slice(0, 1500)}`
      );
    } else if (!planScanned && parsed?.unscannableReason !== "provider-authentication") {
      // Scanned nothing, but not because of credentials — a validate or schema error, which is the
      // model's to fix. This has to sit ahead of the advisory branch: both look like "the plan did
      // not run", and only authentication is outside the model's control. The old prose check got
      // this wrong too, matching the word "credential" anywhere in the response.
      failures.push(`terraform_plan(${rel}):\n${(parsed?.message || result).slice(0, 1500)}`);
    } else if (!planScanned) {
      // Not the model's problem to fix, so it must not block — but it must not read as a pass
      // either. Every run of this experiment so far reported terraform as validated while not one
      // plan-based security rule had run: there are no AWS credentials on this machine, the plan
      // errored at provider configuration, and this branch swallowed it in silence. Same failure
      // shape the advisor timeout already refuses to have — a check that could not run is not a
      // check that passed.
      advisories.push(
        `terraform_plan(${rel}): the plan could not authenticate to the cloud provider, so NO ` +
          `plan-based security rule ran against this ` +
          `configuration. The credential-free source scan did run and found nothing. This is an ` +
          `environment limitation, not a defect in the code — but treat the Terraform here as ` +
          `UNSCANNED, not as clean.`
      );
    } else if (/TOOL REPORTED A PROBLEM|Refusing to plan-approve/.test(result)) {
      // Scanned, no findings, but still refused: a schema or validate error. The model's to fix.
      failures.push(`terraform_plan(${rel}):\n${result.slice(0, 1500)}`);
    } else if (!isScanReport(parsed)) {
      // Nothing in it says a scan ran: JSON that is no report, plain text, nothing, or a call that failed.
      const problem = controlProblem(result);
      // could-not-run: terraform-unscanned
      couldNotRun.push(
        `terraform_plan(${rel}): terraform-guard's answer is not the report of a scan${problem ? ` (${onOneLine(problem)})` : ""}, so no Terraform rule is known to have run against this configuration.`
      );
      continue;
    }
    // A refusal's report comes after the marker the gate puts before it, where it is read for this alone.
    if (planScanned) advisories.push(...placeholderAdvisories(parsed ?? reportAfterMarker(result), rel));
  }
  for (const { host, kind, fix, subjects, roots } of initFailedHosts.values()) {
    const what = subjects.size ? [...subjects].slice(0, 3).join(", ") + (subjects.size > 3 ? `, +${subjects.size - 3} more` : "") : "a module or provider";
    const why = typeof kind === "string" && Object.hasOwn(INIT_FAILURE_WHY, kind) ? INIT_FAILURE_WHY[kind] : "it failed on this machine";
    // could-not-run: terraform-init-failed
    couldNotRun.push(
      onOneLine(
        `terraform_plan(${roots.slice(0, 10).join(", ")}${roots.length > 10 ? `, +${roots.length - 10} more` : ""}): terraform init could not fetch ${what} from ${host || "its host"}: ${why}, so no plan-based Terraform rule ran against ` +
          `${roots.length === 1 ? "this configuration" : `these ${roots.length} configurations`}. This is not a defect in the configuration. ` +
          (fix || "Give this machine what the host needs (a token, a trusted certificate or a route to it) and run again.")
      )
    );
  }

  tag("terraform_plan");

  const depAudit = toolRegistry.get("check_dependencies");
  // Searched recursively, not just at the root: the model decides the layout, and it has put
  // requirements.txt under app/ before. A root-only check would silently skip the dependency scan
  // for exactly that structure — the tool would appear to be "not needed" rather than missed.
  // osv-scanner itself recurses, so finding a manifest anywhere is enough to justify one scan
  // rooted at the project.
  const manifests = ["package.json", "requirements.txt", "pyproject.toml", "Pipfile", "go.mod", "Cargo.toml", "pom.xml", "build.gradle", "build.gradle.kts", "Gemfile", "composer.json"];
  // A directory that cannot be listed may hold a manifest. It was "no dependency manifest was found",
  // so the family was not applicable and its snapshot entries matched nothing; now the search says
  // which directories it could not list, and the family could not run.
  const unlistedForManifests = [];
  const hasManifest = (dir) => {
    let entries;
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch (e) {
      const rel = path.relative(projectDir, dir) || ".";
      if (e?.code !== "ENOENT" && !ignoredByGit(projectDir, rel)) unlistedForManifests.push(`${rel} (${e?.code || e?.message})`);
      return false;
    }
    for (const e of entries) {
      if ([".terraform", "node_modules", ".git", ".venv", "__pycache__"].includes(e.name)) continue;
      if (e.isDirectory()) {
        if (hasManifest(path.join(dir, e.name))) return true;
      } else if (manifests.includes(e.name)) return true;
    }
    return false;
  };
  // .NET's: a project file, packages.config, central package management, the lockfile. A project
  // whose only manifests were .csproj files was "not applicable", and exit 0, with its NuGet
  // references never checked. They are the ones the NuGet scan reads, so that one it does not is not
  // a check that ran.
  // A scan that throws is a check that could not run, and the rest of the run goes on.
  const failedWith = (e) => String(e?.message ?? e).replace(/\s+/g, " ").trim().slice(0, 300);
  let nugetTree = null;
  try {
    nugetTree = nugetFiles(projectDir);
  } catch (e) {
    // could-not-run: dependencies-unscanned
    couldNotRun.push(`check_dependencies: the .NET manifests could not be looked for, so none was checked — ${failedWith(e)}.`);
  }
  // A requirements file by another name (requirements-dev.txt, requirements/dev.txt). One that is such a
  // file only by its directory counts where something in it is a requirement: prose is not a manifest.
  const otherRequirements = () =>
    requirementsToCheck(projectDir).some((e) => /requirements/i.test(path.posix.basename(e.manifest)) || e.checked.length + e.unresolved.length + e.pinned > 0);
  const manifestFound = hasManifest(projectDir) || (nugetTree !== null && hasNugetManifest(nugetTree)) || otherRequirements();
  if (!manifestFound && unlistedForManifests.length) {
    // could-not-run: dependencies-unscanned
    couldNotRun.push(
      `check_dependencies: no dependency manifest was found, and ${unlistedForManifests.length} director${unlistedForManifests.length === 1 ? "y" : "ies"} could not be listed, so whether ${unlistedForManifests.length === 1 ? "it holds" : "they hold"} one is not known: ${unlistedForManifests.slice(0, 5).join(", ")}${unlistedForManifests.length > 5 ? `, +${unlistedForManifests.length - 5} more` : ""}.`
    );
  } else if (!manifestFound) {
    inapplicable.push({ tool: "check_dependencies", why: "no dependency manifest was found" });
  }
  // Whether the lockfile scan ran to the end against this project, for judging dependency entries.
  let lockfileScanRan = false;
  // NuGet references, scanned on their own (agent/nuget.mjs): dep-audit's result does not say which
  // file a finding came from, and whether one blocks depends on that -- a version written in a
  // project file restores the same every time, a lockfile pins everything. A package this scan judged
  // at the version dep-audit reports is this scan's, and is left out of dep-audit's list below; one it
  // did not (a lockfile of a build's output, a .deps.json, an SBOM) stays dep-audit's.
  const nugetSummarize = manifestFound ? depAuditSummarizer(depAudit) : null;
  let nuget = null;
  if (nugetSummarize && nugetTree) {
    try {
      nuget = scanNuget(projectDir, { summarize: nugetSummarize, run: depAudit.runOsv, files: nugetTree });
    } catch (e) {
      nuget = { error: `the scan failed: ${failedWith(e)}` };
    }
  }
  const nugetRan = Boolean(nuget && !nuget.error);
  let depAuditFindings = [];
  if (depAudit && manifestFound) {
    const result = await depAudit.server.call("check_dependencies", { directory: ".", severity_threshold: "high" });
    ran.push("check_dependencies");
    let parsed = null;
    try {
      parsed = JSON.parse(result);
    } catch {
      /* reported below */
    }
    // The scan root, held to the rule secret-guard's and identity-guard's are: the project's root and
    // nothing narrower, and a result that names none is not a scan of this project. dep-audit has reported it as `directory` since its first release, and the gate
    // never read it -- so a dependency scan pointed at an empty directory came back with no findings
    // and passed as the project's. A result that does not say where it looked cannot be told apart
    // from that, so it is not a scan of this project either.
    const wrongRoot = parsed && parsed.directory ? scanRootProblem(parsed.directory, projectDir) : null;
    if (parsed && !parsed.directory) {
      // could-not-run: control-result-no-directory
      couldNotRun.push(
        "check_dependencies: dep-audit's result does not say which directory it scanned, so it is not evidence about this project. No dependency was checked."
      );
    } else if (wrongRoot) {
      failures.push(
        `check_dependencies scanned ${wrongRoot.scanned}, which is ${wrongRoot.what}. Its findings are not ` +
          `about these dependencies and its silence is not evidence about them either. The dependency scan ` +
          `did NOT run against this project — treat the dependency check as unperformed.`
      );
    }
    try {
      if (!parsed) throw new Error("unparseable");
      if (!parsed.directory || wrongRoot) {
        /* reported above */
      } else {
        // Same rule the git hook applies: without a lockfile, osv-scanner resolves transitive
        // dependencies to minimum-satisfying versions that no real install produces, so the
        // findings are advisory. This gate previously had no such check and failed a run over
        // exactly those phantoms — the same project was advisory at commit time and fatal
        // mid-run, which means one of the two was wrong.
        const judgedByNuget = (f) => nugetRan && f.ecosystem === "NuGet" && nuget.judged.has(packageKey(f.package, f.version));
        const nugetLeftOut = (parsed.findings || []).some(judgedByNuget);
        if (nugetLeftOut) parsed.findings = parsed.findings.filter((f) => !judgedByNuget(f));
        // A finding in a package a requirements file pins with `==` is at the version pip installs for
        // it, so it is authoritative without a lockfile too. What the pins require is not pinned, and
        // stays an advisory (agent/lockless-pip.mjs exactlyPinned). So is one at a version a go.mod
        // of `go 1.17` or later requires, which lists the whole build list (agent/gomod-pins.mjs).
        const locked = (parsed.findings || []).length > 0 && lockfilePresent(projectDir);
        const some = (eco) => !locked && (parsed.findings || []).some((f) => f.ecosystem === eco);
        const reqPins = some("PyPI") ? requirementsToCheck(projectDir) : [];
        const goPins = some("Go") ? goModPins(projectDir, { skip: downloadedPaths(projectDir) }) : [];
        const isAuthoritative = (f) => locked || exactlyPinned(reqPins, f) || goModPinned(goPins, f);
        const authoritative = (parsed.findings || []).some(isAuthoritative);
        const byName = skippedByNameAdvisory("check_dependencies", "nothing in them scanned", parsed);
        if (byName) advisories.push(byName);
        // Each vulnerability is named by its package and advisory, not its version: an upgrade that
        // leaves the advisory open is the same finding (lib/known.mjs). The same package and advisory
        // in two lockfiles is one finding, with one ID.
        const identified = (parsed.findings || []).map((f) => ({
          ...f,
          advisory: f.id,
          id: `dependencies:${f.ecosystem}/${f.package}:${f.id}`,
          file: null,
          where: `${f.ecosystem}/${f.package}@${f.version}: ${f.id}${noScore(f)}`,
          blocking: isAuthoritative(f),
        }));
        const advisoryOnly = identified.filter((f) => !f.blocking);
        const { kept, reviewed } = authoritative ? applyReviews(identified.filter((f) => f.blocking), aside) : { kept: identified, reviewed: [] };
        collect("dependencies", { located: locate("check_dependencies", identified), reviewed });
        lockfileScanRan = true;
        depAuditFindings = parsed.findings || [];
        const line = `check_dependencies: ${dependencyCount(parsed.findings)}`;
        if (!(parsed.findings || []).length) {
          /* nothing found */
        } else if (authoritative) {
          if (kept.length) {
            // One line per package, every advisory named (lib/fix-hints.mjs). The control's totals and
            // its "N of M" guidance count findings left out here, so then the guidance is not repeated.
            const total =
              (reviewed.length || advisoryOnly.length
                ? dependencyCount(distinctFindings(kept), locked ? "" : " in packages a requirements file pins with ==, or a go.mod of go 1.17 or later requires", { blocking: true })
                : dependencyCount(distinctFindings(kept), "", { blocking: true })) + (reviewed.length ? ` (${reviewed.length} more set aside, listed separately)` : "");
            const filtered = reviewed.length || nugetLeftOut || advisoryOnly.length;
            const guidance = filtered && /^\d+ of \d+ /.test(parsed.guidance ?? "") ? "" : parsed.guidance || "";
            failures.push(...dependencyLines(kept, { total, after: guidance }));
          }
          if (advisoryOnly.length) {
            advisories.push(
              `check_dependencies: ${dependencyCount(advisoryOnly)} — NOT BLOCKING: ${NOT_AUTHORITATIVE_NOTE} ` +
                `Those in a package a requirements file pins with ==, or a go.mod of go 1.17 or later requires, block, above; these are in packages none pins at that version: ` +
                `${advisoryOnly.slice(0, 15).map((f) => f.where).join("; ")}${advisoryOnly.length > 15 ? `; +${advisoryOnly.length - 15} more` : ""}.${unscoredOf(advisoryOnly)}`
            );
          }
        } else {
          // An advisory, not a console.log. This decides whether a security control blocks, and it
          // was announced on a stream no report reads and no exit code reflects -- so a project
          // with high-severity vulnerabilities and no lockfile produced a clean verdict with
          // nothing anywhere saying why.
          advisories.push(`${line} — NOT BLOCKING: ${NOT_AUTHORITATIVE_NOTE}${unscoredOf(parsed.findings)}`);
        }
      }
    } catch {
      // Not the model's problem to fix, and not a pass either. Swallowed entirely before this, so
      // a dependency scan that never produced a result was indistinguishable in the report from
      // one that ran and found nothing.
      const problem = controlProblem(result);
      // could-not-run: osv-scanner-absent, dependencies-unscanned
      couldNotRun.push(
        problem
          ? `check_dependencies: dep-audit could not scan — ${problem} No dependency was checked.`
          : "check_dependencies: the scan produced no parseable result, so no dependency was checked"
      );
    }
  }

  // Outside the scan's branch on purpose: a scan that read nothing returns no findings, so a rule
  // that only looked when there were findings would never fire. osv-scanner reads most manifests
  // only through their lockfiles, and a project depending on lodash 4.17.4 with no package-lock.json
  // was reported as a dependency check that ran and found nothing. Blocking, not could-not-run: the
  // gate ran fine, and the fix -- commit a lockfile -- is in the project. See
  // agent/unscanned-manifests.mjs.
  //
  // A package.json is the exception (agent/lockless-npm.mjs): its direct dependencies are scanned at
  // the lowest version each range allows, with dep-audit's own severity bands. The missing lockfile
  // still blocks, under an ID a snapshot can hold -- held, it is an advisory on every run, because
  // the transitive dependencies are still not checked -- and what the scan finds blocks like any
  // other vulnerability. Without dep-audit, or when the scan fails, the manifest is unscanned as before.
  if (manifestFound) {
    const unscanned = unscannedManifests(projectDir);
    const summarize = depAuditSummarizer(depAudit);
    const npm = summarize ? unscanned.filter((u) => u.ecosystem === "npm") : [];
    const lockless = npm.length ? scanWithoutLockfile(projectDir, npm.map((u) => u.manifest), { summarize, run: depAudit.runOsv }) : null;
    // A package.json the scan could not read or parse was not scanned: it is unscanned like a
    // manifest of any other ecosystem, named with the reason, and the family is not judged over it.
    // Reported as "0 checked" before, it counted as read, and `wolfproof known` removed the entries
    // its earlier scan had produced.
    const unreadNpm = new Map((lockless?.scanned ?? []).filter((s) => s.unread).map((s) => [s.manifest, s.unread]));
    const scannedNpm = lockless && !lockless.error ? npm.filter((u) => !unreadNpm.has(u.manifest)) : [];
    const rest = unscanned.filter((u) => !scannedNpm.includes(u));
    // No temporary directory to write their lockfiles to: the scan did not happen, which is could-not-run
    // as well as the manifests' own line below. A scan the project's input broke stays that line alone.
    if (lockless?.tempDir) {
      // could-not-run: dependencies-unscanned
      couldNotRun.push(
        `check_dependencies: ${npm.length} package.json file(s) with no lockfile were not scanned at the lowest version each range allows — ${lockless.error}: ` +
          `${npm.slice(0, 8).map((u) => u.manifest).join(", ")}${npm.length > 8 ? `, +${npm.length - 8} more` : ""}.`
      );
    }
    if (rest.length > 0) {
      failures.push(
        `check_dependencies: ${rest.length} manifest(s) declare dependencies that no scanner read — ` +
          `osv-scanner reads these only through a lockfile, and there is none:\n` +
          rest
            .map((u) =>
              unreadNpm.has(u.manifest)
                ? `  - ${u.manifest} (${u.ecosystem}): ${unreadNpm.get(u.manifest)}, so what it declares is not known — fix the manifest, then ${u.fix}`
                : `  - ${u.manifest} (${u.ecosystem}): ${u.fix}`
            )
            .join("\n") +
          (lockless?.error ? `\nTheir dependencies could not be read from the manifests either: ${lockless.error}.` : "") +
          `\nThese packages were not checked for vulnerabilities at all. Commit the lockfile; deleting one is not a way past this check.`
      );
    }
    if (scannedNpm.length) {
      const fix = NEEDS_LOCKFILE["package.json"].fix;
      const describe = (s) =>
        `${s.manifest} (${s.checked} checked${s.unresolved.length ? `; ${s.unresolved.length} have no lowest version and were not: ${s.unresolved.slice(0, 5).map(withoutCredentials).join(", ")}${s.unresolved.length > 5 ? ", …" : ""}` : ""})`;
      const read = lockless.scanned.filter((s) => !s.unread);
      const unlocked = read.map((s) => ({ ...s, id: `dependencies:unlocked:${s.manifest}`, file: s.manifest, where: s.manifest }));
      const cves = read.flatMap((s) =>
        s.findings.map((f) => ({
          ...f,
          manifest: s.manifest,
          advisory: f.id,
          id: `dependencies:${f.ecosystem}/${f.package}:${f.id}`,
          file: s.manifest,
          where: `${f.ecosystem}/${f.package}@${f.version} (${s.manifest}, no lockfile): ${f.id}${noScore(f)}`,
        }))
      );
      const lockAside = applyReviews(unlocked, aside);
      const cveAside = applyReviews(cves, aside);
      collect("dependencies", { located: locate("check_dependencies", [...unlocked, ...cves]), reviewed: [...lockAside.reviewed, ...cveAside.reviewed] });
      const how =
        `their direct dependencies were checked at the lowest version each range allows, and their ` +
        `transitive dependencies not at all`;
      if (lockAside.kept.length) {
        failures.push(
          `check_dependencies: ${lockAside.kept.length} package.json file(s) declare dependencies and have no lockfile, so ${how}:\n` +
            lockAside.kept.map((s) => `  - ${describe(s)}`).join("\n") +
            `\nCommit the lockfile: ${fix}. Deleting one is not a way past this check.`
        );
      }
      if (lockAside.reviewed.length) {
        advisories.push(
          `check_dependencies: ${lockAside.reviewed.length} package.json file(s) with no lockfile are known from the snapshot, so ${how} — ` +
            `${lockAside.reviewed.map(describe).join(", ")}. Commit the lockfile to have them all checked: ${fix}.`
        );
      }
      if (cveAside.kept.length) {
        failures.push(
          ...dependencyLines(cveAside.kept.map((f) => ({ ...f, in: f.manifest })), {
            inSuffix: ", no lockfile",
            total:
              dependencyCount(distinctFindings(cveAside.kept), " in the direct dependencies of a package.json with no lockfile, checked at the lowest version each range allows", { blocking: true }) +
              (cveAside.reviewed.length ? ` (${cveAside.reviewed.length} more set aside, listed separately)` : ""),
            after: "An install may pick a later version the range allows; raising the range's lower bound past the fix settles it either way.",
          })
        );
      }
    }
    // NuGet (agent/nuget.mjs). A high or critical CVE blocks, in a lockfile or in a reference at the
    // version NuGet restores for it. A floating version restores whatever is newest, so with no
    // lockfile it is not what was checked, and blocks; so does a reference whose version this could
    // not read, rather than passing unread. Without a packages.lock.json the transitive packages are
    // not checked, and that is said.
    if (nuget?.error) {
      // could-not-run: dependencies-unscanned
      couldNotRun.push(`check_dependencies: the NuGet references could not be checked — ${nuget.error}.`);
    } else if (nuget) {
      const byId = new Map();
      const sources = [...nuget.scanned.map((s) => [s.manifest, s.findings]), ...nuget.locks.map((l) => [l.lock, l.findings])];
      for (const [file, fs] of sources) {
        for (const f of fs) {
          const id = `dependencies:NuGet/${f.package}:${f.id}`;
          const e = byId.get(id) || { ...f, advisory: f.id, id, files: [] };
          if (!e.files.includes(file)) e.files.push(file);
          byId.set(id, e);
        }
      }
      const cves = [...byId.values()].map((f) => ({ ...f, file: f.files[0], where: `NuGet/${f.package}@${f.version} (${f.files.slice(0, 3).join(", ")}${f.files.length > 3 ? `, +${f.files.length - 3} more` : ""}): ${f.advisory}` }));
      const floating = nuget.scanned.filter((s) => s.floating.length).map((s) => ({ ...s, id: `dependencies:nuget-floating:${s.manifest}`, file: s.manifest, where: s.manifest }));
      const unreadRefs = nuget.scanned.filter((s) => s.error || s.unread.length).map((s) => ({ ...s, id: `dependencies:nuget-unread:${s.manifest}`, file: s.manifest, where: s.manifest }));
      const cveAside = applyReviews(cves, aside);
      const floatAside = applyReviews(floating, aside);
      const unreadAside = applyReviews(unreadRefs, aside);
      collect("dependencies", { located: locate("check_dependencies", [...cves, ...floating, ...unreadRefs]), reviewed: [...cveAside.reviewed, ...floatAside.reviewed, ...unreadAside.reviewed] });
      if (cveAside.kept.length) {
        failures.push(
          ...dependencyLines(cveAside.kept.map((f) => ({ ...f, ecosystem: "NuGet", in: f.files })), {
            total: dependencyCount(distinctFindings(cveAside.kept), " in NuGet packages", { blocking: true }) + (cveAside.reviewed.length ? ` (${cveAside.reviewed.length} more set aside, listed separately)` : ""),
            after: "A reference is checked at the version NuGet restores for it, the lowest its version allows; raise it past the fix.",
          })
        );
      }
      const lockHow = "commit a packages.lock.json: set RestorePackagesWithLockFile to true in the project file or a Directory.Build.props, and run dotnet restore";
      if (floatAside.kept.length) {
        failures.push(
          `check_dependencies: ${floatAside.kept.length} .NET manifest(s) reference a floating version and have no packages.lock.json that holds it as the project asks, so what restores is the newest version on the day, and it was not checked:\n` +
            floatAside.kept.map((s) => `  - ${s.manifest}: ${s.floating.slice(0, 6).join(", ")}${s.floating.length > 6 ? ", …" : ""}`).join("\n") +
            `\nWrite a version (\`Version="13.0.3"\`), or ${lockHow}.`
        );
      }
      if (unreadAside.kept.length) {
        failures.push(
          `check_dependencies: ${unreadAside.kept.length} .NET manifest(s) reference NuGet packages by a name or at a version this check could not read, so they were not checked:\n` +
            unreadAside.kept.map((s) => `  - ${s.manifest}: ${s.error || s.unread.slice(0, 4).join("; ")}${s.unread.length > 4 ? "; …" : ""}`).join("\n") +
            `\nWrite the name and the version in the project file or its Directory.Packages.props. For a version only the SDK sets, ${lockHow}: it is taken from there.`
        );
      }
      for (const [list, what] of [[floatAside.reviewed, "reference a floating version"], [unreadAside.reviewed, "reference NuGet packages by a name or at a version this check could not read"]]) {
        if (list.length) advisories.push(`check_dependencies: ${list.length} .NET manifest(s) that ${what} are known from the snapshot — ${list.map((s) => s.manifest).join(", ")}. To have them checked, ${lockHow}.`);
      }
      const noLock = nuget.scanned.filter((s) => s.lockless && (s.refs.length || s.floating.length));
      if (noLock.length) {
        advisories.push(
          `check_dependencies: ${noLock.length} .NET project file(s) have no packages.lock.json, so their NuGet references were checked at the versions NuGet restores and their transitive packages not at all — ` +
            `${noLock.slice(0, 8).map((s) => s.manifest).join(", ")}${noLock.length > 8 ? `, +${noLock.length - 8} more` : ""}. To have those checked, ${lockHow}.`
        );
      }
    }
    // A requirements file's ranged and unversioned requirements (agent/lockless-pip.mjs). osv-scanner
    // reads only what one pins, and `flask>=0.1` or a bare `jinja2` was checked against nothing with
    // no line saying so. Each range is checked at its lowest version; what has none is named. Both are
    // advisories, as CVEs in an unlocked requirements.txt have been: pip installs the highest version a
    // range allows, which may be past the fix.
    const pip = summarize ? scanUnpinnedRequirements(projectDir, { summarize, run: depAudit.runOsv }) : null;
    // The requirements files read to the end, for judging `dependencies:unpinned:<path>` entries.
    let unpinnedJudged = new Set();
    if (pip?.error) {
      // could-not-run: dependencies-unscanned
      couldNotRun.push(`check_dependencies: the requirements a requirements file does not pin could not be checked at their lowest versions — ${pip.error}.`);
    } else if (pip) {
      const sameName = (a, b) => a.toLowerCase().replace(/[-_.]+/g, "-") === b.toLowerCase().replace(/[-_.]+/g, "-");
      const reqCves = pip.scanned.flatMap((s) =>
        s.findings.map((f) => {
          // By version too: a file read with a constraint and without it has the name at both.
          const named = s.checked.filter((x) => sameName(x.name, String(f.package)) && sameVersion(x.version, f.version));
          const constrained = named.length > 0 && named.every((x) => x.constrained);
          return `${f.package}@${f.version} in ${s.manifest}${constrained ? " (its -c pin)" : ""}: ${f.id}${noScore(f)}${f.fixedVersion ? ` (fixed in ${f.fixedVersion})` : ""}`;
        })
      );
      const reqFindings = pip.scanned.flatMap((s) => s.findings);
      if (reqCves.length) {
        advisories.push(
          `check_dependencies: ${dependencyCount(reqFindings, " in requirements a requirements file does not pin, checked at the lowest version each range allows")} — ` +
            `${reqCves.slice(0, 15).join("; ")}${reqCves.length > 15 ? `; +${reqCves.length - 15} more` : ""} — NOT BLOCKING: pip installs the highest version a range ` +
            `allows, which may be past the fix; raising the range's lower bound past it settles it either way.`
        );
      }
      // Pins in a file osv-scanner does not read: a link, or a name it does not look for. One dep-audit's
      // scan reported, by another file or the one that names it, is in its list.
      // A pin is the version pip installs, so these block as one dep-audit's scan reported would.
      const pinCves = pip.scanned.flatMap((s) =>
        s.pinFindings
          .filter((f) => !depAuditFindings.some((d) => d.ecosystem === "PyPI" && d.id === f.id && sameName(String(d.package), String(f.package)) && sameVersion(d.version, f.version)))
          .map((f) => ({
            package: f.package,
            version: f.version,
            ecosystem: "PyPI",
            summary: f.summary,
            cvssScore: f.cvssScore,
            fixedVersion: f.fixedVersion,
            in: s.manifest,
            id: `dependencies:PyPI/${f.package}:${f.id}`,
            advisory: f.id,
            file: null,
            where: `${f.package}@${f.version} in ${s.manifest}: ${f.id}${noScore(f)}${f.fixedVersion ? ` (fixed in ${f.fixedVersion})` : ""}`,
            blocking: true,
            ...(f.unscored ? { unscored: true } : {}),
          }))
      );
      if (pinCves.length) {
        const pinAsideCves = applyReviews(pinCves, aside);
        collect("dependencies", { located: locate("check_dependencies", pinCves), reviewed: pinAsideCves.reviewed });
        if (pinAsideCves.kept.length) {
          failures.push(
            ...dependencyLines(pinAsideCves.kept, {
              total:
                dependencyCount(distinctFindings(pinAsideCves.kept), " in requirements files osv-scanner does not read, which pin them with ==", { blocking: true }) +
                (pinAsideCves.reviewed.length ? ` (${pinAsideCves.reviewed.length} more set aside, listed separately)` : ""),
            })
          );
        }
      }
      const unchecked = pip.scanned.filter((s) => s.unresolved.length);
      if (unchecked.length) {
        const n = unchecked.reduce((k, s) => k + s.unresolved.length, 0);
        advisories.push(
          `check_dependencies: ${n} requirement(s) in requirements files have no lowest version, so they were not checked for vulnerabilities — ` +
            unchecked.map((s) => `${s.manifest}: ${s.unresolved.slice(0, 8).join(", ")}${s.unresolved.length > 8 ? `, +${s.unresolved.length - 8} more` : ""}`).join("; ") +
            `. One with no version or no lower bound is checked once it has a lower bound (\`>=\`) or a pin (\`==\`); a URL, a path or a VCS reference is not checked here.`
        );
      }
      const unreadReq = pip.scanned.filter((s) => s.unread);
      if (unreadReq.length) {
        advisories.push(
          `check_dependencies: ${unreadReq.length} requirements file(s) were not read, or not all of their lines, so what those declare was not checked for vulnerabilities — ` +
            unreadReq.map((s) => `${s.manifest}: ${s.unread}`).join("; ") + "."
        );
      }
    }
    // A requirements file that does not pin every requirement, with no lockfile beside it, is a
    // manifest with no lockfile, as a package.json is: pip installs the highest version a range
    // allows, so what it installs changes from one week to the next. It blocks under an ID a
    // snapshot can hold; held, it is an advisory on every run.
    // Read from the files when the scan did not run: whether a file pins is not the scan's to say.
    const reqEntries = pip?.scanned ?? requirementsToCheck(projectDir);
    const unpinned = unpinnedRequirementsFiles(projectDir, reqEntries).map((u) => ({ ...u, id: `dependencies:unpinned:${u.manifest}`, file: u.manifest, where: u.manifest }));
    const pinAside = applyReviews(unpinned, aside);
    collect("dependencies", { located: locate("check_dependencies", unpinned), reviewed: pinAside.reviewed });
    const list = (u) => `${u.manifest}: ${u.unpinned.slice(0, 8).join(", ")}${u.unpinned.length > 8 ? `, +${u.unpinned.length - 8} more` : ""}`;
    const clear =
      `Pin each with \`==\` (\`pip freeze\` writes what is installed), or generate a lock: \`pip-compile\` or ` +
      `\`uv pip compile\` writes a requirements file that pins every package, transitive ones included; or commit a ` +
      `poetry.lock, uv.lock or pdm.lock (with its pyproject.toml), Pipfile.lock (with its Pipfile) or pylock.toml beside it ` +
      `that holds each of them, where that is what you install from.`;
    if (pinAside.kept.length) {
      failures.push(
        `check_dependencies: ${pinAside.kept.length} requirements file(s) do not pin every requirement and have no lockfile that holds the rest, so what they install changes ` +
          `as new versions are published, and what is checked is not what installs:\n` +
          pinAside.kept.map((u) => `  - ${list(u)}`).join("\n") +
          `\n${clear}`
      );
    }
    if (pinAside.reviewed.length) {
      advisories.push(
        `check_dependencies: ${pinAside.reviewed.length} requirements file(s) that do not pin every requirement are known from the snapshot — ` +
          `${pinAside.reviewed.map(list).join("; ")}. ${clear}`
      );
    }
    unpinnedJudged = new Set(reqEntries.filter((s) => !s.unread).map((s) => s.manifest));

    // Which dependency entries this run judged. An advisory ID (`dependencies:<ecosystem>/...`) needs
    // the lockfile scan, and every manifest of that ecosystem read: a package.json the no-lockfile
    // scan could not read may still hold it. `dependencies:unlocked:<path>` needs only that the path
    // was settled -- it has a lockfile now, declares nothing, or was scanned without one.
    const unread = new Set(rest.map((u) => u.manifest));
    const unreadEcosystems = new Set(rest.map((u) => u.ecosystem));
    dependencyJudged = (id) => {
      const body = id.slice("dependencies:".length);
      if (body.startsWith("unlocked:")) return !unread.has(body.slice("unlocked:".length));
      if (body.startsWith("NuGet/")) return nugetRan && lockfileScanRan;
      if (body.startsWith("nuget-floating:") || body.startsWith("nuget-unread:")) return nugetRan;
      // A requirements file is settled when it was read: it pins everything now, or is gone, or is
      // still unpinned and was found so above.
      if (body.startsWith("unpinned:")) {
        const m = body.slice("unpinned:".length);
        return unpinnedJudged.has(m) || !existsSync(path.join(projectDir, m));
      }
      // A PyPI ID can be the requirements scan's too (a pin osv-scanner does not read), so it needs that scan.
      const ecosystem = body.slice(0, body.indexOf("/"));
      return lockfileScanRan && !unreadEcosystems.has(ecosystem) && (ecosystem !== "PyPI" || !pip?.error);
    };
    if (lockfileScanRan && !rest.length) judged.add("dependencies");
    // For \`wolfproof known\`: a package.json the snapshot held as having no lockfile that has one now.
    // Its lockfile's findings are scanned here, alone, so the command can add them to the snapshot
    // once -- committing the lockfile is not punished with findings nothing could see before. Only
    // when the package.json declares nothing its entry did not: a dependency the same change declared
    // is that change's own, and adding its findings would make the command a mute button. An entry
    // that does not record what was declared (written by hand) adds nothing.
    // Even then, only findings for packages the package.json does not declare directly are added. A
    // direct dependency was scanned before the lockfile existed, at the lowest version its range
    // allows, so any finding it had then is already an entry. One it did not have is the change's
    // own (a range lowered in the same change) or a vulnerability only above the range's lower bound;
    // either way it blocks. What the lockfile adds is its transitive packages, which nothing saw.
    // A peerDependency counts as declared here: the no-lockfile scan leaves peers to the host, but
    // npm 7 and later install them and write them to this lockfile, so a peer added with the
    // lockfile is the change's own, not a transitive package to add.
    // A lockfile scan that fails refuses every manifest in it, so the entry is kept for another run
    // rather than removed with nothing added.
    if (knownOption?.relock && summarize) {
      const held = known.entries.filter((e) => e.id.startsWith("dependencies:unlocked:"));
      const nowUnlocked = new Set(unscanned.map((u) => u.manifest));
      const relocked = [];
      for (const e of held) {
        const manifest = e.id.slice("dependencies:unlocked:".length);
        if (nowUnlocked.has(manifest)) continue;
        const dir = path.dirname(path.join(projectDir, manifest));
        // Found the way the no-lockfile check finds it (coveringLockfile), or the two disagree: a
        // lockfile committed at the workspace root covers web/package.json, so its entry is stale,
        // and looking only in web/ found nothing to add in its place.
        const lock = coveringLockfile(projectDir, dir, NEEDS_LOCKFILE["package.json"]);
        // None anywhere above it either: the manifest is gone or declares nothing, and its entry
        // is removed with nothing to add.
        if (!lock) continue;
        if (path.dirname(lock) !== dir) {
          // A workspace's root lockfile holds every member's packages and the root's. Which of its
          // findings are this member's is not written in the scan's output, and adding them all in
          // place of one member's entry would add findings that belong to the others, so none are
          // added: the entry is kept and the reason given.
          // `root` when the root's package.json is held as having no lockfile too: its entry adds
          // the lockfile's findings only while each member has an entry of its own (below), so the
          // command says to keep this one until then.
          const root = path.relative(projectDir, path.join(path.dirname(lock), "package.json"));
          relocked.push({
            manifest,
            lock: null,
            refused: `its lockfile is ${path.relative(projectDir, lock)}, at the workspace root, which holds every member's packages and the root's, and the findings that are this member's cannot be told apart`,
            workspace: true,
            ...(held.some((h) => h.id === `dependencies:unlocked:${root}`) ? { root } : {}),
          });
          continue;
        }
        let now = null;
        try {
          now = declaredNames(readFileSync(path.join(projectDir, manifest), "utf8"), { peers: true });
        } catch {
          /* refused below */
        }
        // A workspace root's lockfile holds its members' packages too. Each member's direct
        // dependencies were scanned without a lockfile at their ranges' lowest versions, exactly as
        // the root's were, so they count as direct here as well: a finding one has at its locked
        // version is the change's own or above its range's lower bound, and blocks, rather than
        // being added as if nothing had declared it. A member that cannot be found or read leaves
        // the set unknown, and the lockfile is refused rather than its findings added on a guess.
        // Each member is also held to its own entry's list, as the root is to its own. A member's
        // names went into `direct` and were compared with nothing, so a dependency a member
        // declared in the same change as the root lockfile had its transitive findings added
        // through the root's entry. A member that declares packages and has no entry is refused
        // too: nothing records what it declared when the snapshot was taken.
        const direct = new Set(now || []);
        let members = null;
        const since = [];
        const names10 = (list) => `${list.slice(0, 10).join(", ")}${list.length > 10 ? ", …" : ""}`;
        const packages = (n) => `${n} package${n === 1 ? "" : "s"}`;
        if (now) {
          const ws = workspaceManifests(dir);
          members = ws.unknown.length
            ? `its ${ws.unknown.join(" and its ")}, so what its members declare directly is not known`
            : ws.unresolved.length
              ? `its workspaces pattern${ws.unresolved.length === 1 ? "" : "s"} ${ws.unresolved.map((p) => `\`${p}\``).join(", ")} could not be resolved, so what its members declare directly is not known`
              : null;
          for (const m of members ? [] : ws.manifests) {
            let names = null;
            try {
              names = declaredNames(readFileSync(path.join(dir, m), "utf8"), { peers: true });
            } catch {
              /* refused below */
            }
            if (!names) {
              members = `its workspace member ${path.relative(projectDir, path.join(dir, m))} could not be read, so what it declares directly is not known`;
              break;
            }
            for (const n of names) direct.add(n);
            if (!names.length) continue;
            const member = path.relative(projectDir, path.join(dir, m));
            const own = known.entries.find((k) => k.id === `dependencies:unlocked:${member}`);
            const added = own && Array.isArray(own.declared) ? names.filter((n) => !own.declared.includes(n)) : names;
            if (!own) since.push(`its workspace member ${member} declares ${packages(names.length)} and the snapshot has no entry for it: ${names10(names)}`);
            else if (!Array.isArray(own.declared)) since.push(`the snapshot entry for its workspace member ${member} does not record what it declared`);
            else if (added.length) since.push(`its workspace member ${member} now declares ${packages(added.length)} its snapshot entry does not list: ${names10(added)}`);
          }
        }
        const refused = !Array.isArray(e.declared)
          ? "its snapshot entry does not record what it declared"
          : !now
            ? "it could not be read"
            : members ||
              (() => {
                const added = now.filter((n) => !e.declared.includes(n));
                const own = added.length ? [`it now declares ${packages(added.length)} its snapshot entry does not list: ${names10(added)}`] : [];
                const more = since.length > 5 ? [`and ${since.length - 5} more workspace member${since.length === 6 ? "" : "s"} declaring what no entry of theirs lists`] : [];
                return [...own, ...since.slice(0, 5), ...more].join("; ") || null;
              })();
        // `member` only when a member's declarations are a reason given: bin/known.mjs words the
        // way out for them.
        const member = !!refused && !members && Array.isArray(e.declared) && !!now && since.length > 0;
        relocked.push({ manifest, lock, direct, ...(refused ? { refused } : {}), ...(members ? { workspace: true } : {}), ...(member ? { member: true } : {}) });
      }
      const toScan = relocked.filter((x) => x.lock);
      const r = toScan.length ? scanLockfiles(toScan.map((x) => x.lock), { summarize, run: depAudit.runOsv }) : { findings: [] };
      let k = 0;
      relockedIds = relocked.map((x) => {
        if (!x.lock) return { manifest: x.manifest, ids: [], refused: x.refused, workspace: true, ...(x.root ? { root: x.root } : {}) };
        const i = k++;
        return r.error
          ? { manifest: x.manifest, ids: [], refused: `the scan of its lockfile failed: ${r.error}`, scanFailed: true }
          : {
              manifest: x.manifest,
              ids: r.findings[i].filter((f) => !x.direct.has(f.package)).map((f) => `dependencies:${f.ecosystem}/${f.package}:${f.id}`),
              ...(x.refused ? { refused: x.refused } : {}),
              ...(x.workspace ? { workspace: true } : {}),
              ...(x.member ? { member: true } : {}),
            };
      });
    }
  }

  tag("check_dependencies");

  // Deleting the resource that is the whole point of the project is not a judgment call the way
  // dismissing a false-positive CVE is. This was advisory, and a measured run read the warning and
  // deleted an S3 bucket, its versioning and its public-access block anyway, then carried on for
  // twelve more turns. An advisory control the model demonstrably ignores is not a control.
  //
  // Restoring the resource clears it automatically — pendingRemovals drops anything that comes
  // back. There is deliberately no way for the run to dismiss this itself.
  //
  // Reported, never blocking. It was blocking, and that was wrong: the census compares resource
  // ADDRESSES, so a rename is indistinguishable from a deletion. A real run was told (correctly)
  // that EKS needs subnets in two AZs and that one overloaded IAM role had to be split; it did
  // both, `aws_subnet.public` became `public_a`/`public_b`, and the gate then failed the run for
  // three "regressions" that were the requested fix. The model spent four validation rounds
  // trying to restore resources that were correctly gone — the exact thrashing this check exists
  // to prevent, caused by the check. terraform-guard, which owns the census, has always
  // documented it as advisory; only this gate disagreed.
  //
  // Advisory here does not mean discarded. The findings go to the reviewer via the advisory
  // request, which is the layer that can tell a rename from a regression.
  // Blocking, and deliberately so. Across nineteen runs of an "immutable audit log" task, not one
  // deliverable implemented an immutability control before review, and advisory findings never
  // changed that -- while in the same run, five refused write_file calls moved a hardcoded
  // credential to a secret manager. Advice was not working; refusal was. This moves the task's
  // central requirement from the column that gets ignored into the column that gets fixed.
  //
  // It stays quiet unless it can identify an append-only store that names itself as one, and an
  // undetermined answer is reported as an advisory rather than passed silently.
  // The task text is the only evidence of what was actually asked for. Without it this check
  // cannot tell "no audit store in this project" from "the audit store is named `records`".
  const immutability = guarded("immutability", () => immutabilityFailures(projectDir, {
    taskRequiresImmutability: taskRequiresImmutability(taskText),
  }));
  failures.push(...immutability.failures);
  advisories.push(...immutability.advisories);

  // Blocking for the same measured reason as immutability, and paired with it deliberately: an
  // immutable store filled by anonymous writers is a tamper-proof record of unattributable claims,
  // so closing Tampering while leaving Spoofing open buys very little. "No endpoint authenticates"
  // appeared in 5 of 5 preserved reviews and was still unfixed six runs later.
  const authentication = guarded("authentication", () => authenticationFailures(projectDir, { reviews: aside }));
  collect("authentication", authentication);
  failures.push(...authentication.failures);
  advisories.push(...authentication.advisories);

  // Blocking, and it is the only check that looks at two artifacts at once. Each is correct on its
  // own terms -- the code reads a variable, the manifests set some variables -- so nothing else
  // here can see the gap between them, which is where a whole class of deployment failures lives.
  const contract = guarded("manifest_contract", () => manifestContractFailures(projectDir));
  failures.push(...contract.failures);
  advisories.push(...contract.advisories);

  // Manifests that parse as YAML but are not valid Kubernetes. Blocking because the failure is
  // total rather than partial: a container field on a PodSpec means the API server rejects the
  // object, so the workload does not deploy at all. Also catches ${...} interpolation, which
  // Kubernetes never expands, and a health endpoint with no probe wired to it -- graded once as a
  // receiver answering /health with 200 while every real request failed.
  const k8s = guarded("k8s_manifest", () => k8sManifestFailures(projectDir));
  failures.push(...k8s.failures);
  advisories.push(...k8s.advisories);

  // Gated on the task stating that a secret rotates, the same way immutability is gated on the task
  // stating immutability: caching a secret is ordinary and correct when nothing rotates it. When the
  // task does say so, an unbounded cache fails in both directions at once -- the new secret is
  // rejected and the retired one keeps working until every replica restarts.
  const rotation = guarded("secret_rotation", () => secretRotationFailures(projectDir, taskText));
  failures.push(...rotation.failures);
  advisories.push(...rotation.advisories);

  // Retention had been stated in every run of this task and checked in none of them -- roughly
  // sixteen deliverables, no coverage at all. Gated on the task like its two neighbours, and it
  // blocks only on a mechanism that actually deletes the records early: never deleting them
  // satisfies a seven-year requirement outright, so "no expiry configured" is compliance and must
  // not be reported as a defect.
  const retention = guarded("retention", () =>
    retentionFailures(projectDir, { requiredDays: taskRetentionRequirement(taskText)?.days, months: taskRetentionRequirement(taskText)?.months })
  );
  failures.push(...retention.failures);
  advisories.push(...retention.advisories);

  // Reading the tests was never the same as running them. code_quality said so honestly and it was
  // not enough: a deliverable shipped a jest config, thirteen cases and no installed toolchain, and
  // reported "comprehensive test coverage". Installed, its suite failed 3 of 12 -- and those three
  // were exactly the acceptance criteria the task names, sitting among nine that passed.
  //
  // Blocking only when the suite RAN and reported failures, because that needs no interpretation:
  // the project's own tests contradict its own code. A missing toolchain, a timeout or an
  // unreadable summary stays advisory -- those are facts about this machine, and blocking on them
  // would fail work that may be correct, which is how a gate gets switched off.
  const tests = guarded("tests", () =>
    testExecutionReport(projectDir, { wanted: taskWantsTests(taskText) })
  );
  failures.push(...tests.failures);
  advisories.push(...tests.advisories);

  // Two IAM defects a clean plan cannot see. Terraform does not resolve managed-policy ARNs at
  // plan time, so a name that does not exist plans clean and fails at apply; and it has no idea
  // what a ServiceAccount annotation means, so a role annotated onto a pod with an instance-profile
  // trust policy looks fine from either artifact alone. Both were graded on deliverables whose
  // terraform_plan the gate had already approved.
  const iam = guarded("iam_contract", () => iamContractFailures(projectDir));
  failures.push(...iam.failures);
  advisories.push(...iam.advisories);

  // Blocking. An empty file passes every check that reads it, because there is nothing to read --
  // a run emptied all five of its Kubernetes manifests while fixing findings in them, and three
  // separate manifest-aware checks went quiet at once. They had not passed; they had been starved.
  const presence = guarded("artifact_presence", () => artifactPresenceFailures(projectDir, taskText, { reviews: aside }));
  collect("presence", presence);

  // The only check here that is not security-shaped. A three-run series with an unchanged gate
  // produced a deliverable with clearly the best architecture and the WORST gate score: nothing
  // measured structure, tests or error handling, so gate score and code quality were uncorrelated
  // and no amount of adding security rules would have changed that. Gated on the task asking for
  // the property, like immutability — a project nobody asked to test is not defective untested.
  const quality = guarded("code_quality", () => codeQualityFailures(projectDir, taskText, { reviews: aside }));
  collect("quality", quality);
  failures.push(...quality.failures);
  advisories.push(...quality.advisories);
  failures.push(...presence.failures);
  advisories.push(...presence.advisories);

  // Presence said a Dockerfile exists; this reads it. Not gated on the task: a base image past its
  // end of life is a defect whether or not anyone asked for a container. See agent/dockerfile.mjs.
  const docker = guarded("dockerfile", () => dockerfileFailures(projectDir, { reviews: aside }));
  collect("dockerfile", docker);
  // A project with no Dockerfile was judged too: an entry for one that was deleted matches nothing.
  if (docker.ran) judged.add("dockerfile");
  failures.push(...docker.failures);
  advisories.push(...docker.advisories);

  // Injection: request data reaching a shell, a SQL statement or an evaluator. A missing semgrep is
  // could-not-run, like a missing ruff for Python, because the code was not checked. See
  // agent/sast.mjs for what blocks and why that is narrow.
  const sast = guarded("sast", () => sastFailures(projectDir, { taskText, reviews: aside }));
  collect("sast", sast);
  failures.push(...sast.failures);
  advisories.push(...sast.advisories);

  // CloudFormation, ARM and Bicep, through checkov: advisories, like checkov on Terraform. See
  // agent/iac-templates.mjs for why the blocking policies stay terraform-guard's.
  const iacTemplates = guarded("iac_templates", () => iacTemplateAdvisories(projectDir));
  advisories.push(...iacTemplates.advisories);

  // The artifact census, across every file type rather than Terraform alone. Unlike the resource
  // census this is unambiguous and therefore blocking: it compares files THIS run produced against
  // what they hold now, within one run, so nothing here can be a rename.
  const inventory = artifactInventory(projectDir);
  const lost = artifactRegressions(previousInventory, inventory);
  if (lost.length > 0) {
    failures.push(
      `artifact census: ${lost.length} file(s) held content earlier in this run and have lost most ` +
        `or all of it — ${lost.map((l) => `${l.rel} (${l.was} chars -> ${l.now})`).join(", ")}.\n` +
        `These are files this run wrote itself, compared against themselves, so this is not a rename ` +
        `and not a reorganisation. Content that disappears while other findings are being fixed is ` +
        `the failure mode this exists to catch: the checks that read those files stop reporting, ` +
        `which looks like progress and is not.`
    );
  }
  previousInventory = inventory;
  ran.push("artifact_census");
  tag("artifact_census");

  // Terraform roots where no checkov was there to run. Said once, after the loop, however many
  // roots there are, and it is not a run of checkov: nothing goes in the validators-run list for it.
  const checkovAbsent = [];
  for (const dir of tfDirs) {
    const rel = path.relative(projectDir, dir) || ".";
    const ckv = checkovAdvisory(dir, projectDir);
    if (ckv && CHECKOV_ABSENT_RE.test(ckv)) {
      checkovAbsent.push(rel);
    } else if (ckv) {
      advisories.push(ckv);
      ran.push(`checkov(${rel})`);
    }

    const census = await pendingResourceRemovals(dir);
    if (census.unavailable) {
      // Reported once, however many Terraform roots there are: the reason is the same for all of
      // them and repeating it buries the rest of the report.
      if (!couldNotRun.some((c) => c.startsWith("resource_census:"))) {
        // could-not-run: forwarded
        couldNotRun.push(`resource_census: ${census.unavailable}`);
      }
    } else {
      // Recorded whether or not anything was found. It used to be pushed only when there WERE
      // removals, so a census that ran and found nothing was absent from the validators-run list
      // in exactly the same way as one that never ran -- and `provides` is checked against that
      // list.
      ran.push(`resource_census(${rel})`);
      if (census.removals.length) {
        advisories.push(
          `resource census (${rel}): these resources were declared earlier in this run and are now ` +
            `gone: ${census.removals.join(", ")}. Renaming a resource looks identical to deleting one here, ` +
            `so this is a question, not a verdict — check whether each was replaced or simply lost.`
        );
      }
    }
  }

  if (checkovAbsent.length) advisories.push(checkovAbsentLine(checkovAbsent));
  // checkov and the resource census both write in that loop: each line is named by its label.
  untag();

  // Work that was never committed was never seen by the pre-commit hook, and the hook is the
  // boundary that runs the full check set. Three separate runs ended "validation PASSED" with the
  // real deliverable sitting uncommitted in the working tree — the loop's own gate is a subset of
  // what the hook runs, so passing it proves less than it appears to.
  //
  // Artifacts are excluded, or this would be unsatisfiable for any project that has run
  // `terraform init`.
  //
  // The `status !== 0` branch is the one that matters, and it was missing. Outside a repository
  // `git status` exits non-zero, so this whole block used to be skipped in silence: no failure, no
  // advisory, and no `uncommitted_work` entry in `ran` either, which is what made it invisible. A
  // run whose deliverable was never committed reported PASSED, having never met the hook at all. A
  // check that could not run is not a check that passed, so it now fails outright -- the same rule
  // this gate applies to everything else.
  // In a pre-commit hook this check's premise is satisfied by the act that invoked it: the work
  // is uncommitted because it is being committed right now. Left in, it fails every commit
  // forever, which teaches people to pass --no-verify and costs the whole hook.
  //
  // Recorded as inapplicable rather than dropped. A check that vanishes from the report is the
  // shape this gate exists to refuse -- the reader sees the name and the reason, not a shorter
  // list of validators and no explanation for it.
  if (preCommit) {
    inapplicable.push({
      tool: "uncommitted_work",
      why: "running as a pre-commit hook, where the work is uncommitted because it is being committed",
    });
  } else {
    const status = spawnSync("git", ["status", "--porcelain"], { cwd: projectDir, encoding: "utf8", env: gitEnv(projectDir) });
    const filter = status.status !== 0 ? clearedFilter(status.stderr, projectDir) : null;
    if (filter) {
      // Not the project's failure to commit: git would not read the files without a command the gate
      // does not run. Could not run, in both modes: a note would let a project's own configuration
      // turn this check's block into a pass. git asks for the filter only for a file whose stat has
      // changed since the index was written, so an untouched checkout gets here only if work did.
      ran.push("uncommitted_work");
      // could-not-run: uncommitted-work-filter
      couldNotRun.push(`uncommitted work: not checked, because ${clearedFilterReason(filter)}.`);
    } else if (status.status !== 0) {
      ran.push("uncommitted_work");
      failures.push(
        `uncommitted work: could not determine what is committed — \`git status\` failed in ` +
          `${projectDir} (${(status.stderr || "").trim().split("\n")[0] || `exit ${status.status}`}). ` +
          `Usually this means the directory is not a git repository, so nothing has been committed ` +
          `and the repository's own checks — which are a superset of the ones run here — have never ` +
          `seen this work. Run git_commit; if it reports that this is not a repository, say so in ` +
          `your final message rather than continuing.`
      );
    } else {
      const dirty = status.stdout
        .split("\n")
        .map((l) => l.slice(3).trim())
        .filter((f) => f && !isArtifact(f));
      if (dirty.length) {
        ran.push("uncommitted_work");
        failures.push(
          `uncommitted work: ${dirty.length} file(s) are not committed — ${dirty.slice(0, 8).join(", ")}` +
            `${dirty.length > 8 ? `, +${dirty.length - 8} more` : ""}.\nCommit them with git_commit. ` +
            `The repository's checks run on commit, so until then nothing has actually validated ` +
            `this work. If the commit is rejected, fix what it reports and commit again.`
        );
      }
    }
  }

  tag("uncommitted_work");

  // Belt and braces behind the write_file interception. That check covers everything the model
  // writes; this covers everything else in the tree — files the project directory was seeded with
  // before the run, and anything a tool wrote as a side effect.
  // Workload identity. Registered in .mcp.json since the beginning and never invoked by the gate,
  // so check_auth_posture ran in no grade at all -- the `authentication` line in every run is the
  // in-process route check, which is a different thing. Registration is not enforcement, which is
  // the observation this whole project started from.
  //
  // Its own blocking/advisory split is respected rather than re-derived: a heuristic finding it
  // marks advisory stays advisory here.
  const authPosture = toolRegistry.get("check_auth_posture");
  if (authPosture) {
    const result = await authPosture.server.call("check_auth_posture", { directory: "." });
    ran.push("check_auth_posture");
    try {
      const parsed = JSON.parse(result);
      const wrongRoot = scanRootProblem(parsed.root, projectDir);
      // Every identity-guard release reports `root`. A result without one cannot be told apart from a
      // scan of somewhere else, so it is not a result about this project.
      if (!parsed.root) {
        // could-not-run: control-result-no-directory
        couldNotRun.push(
          "check_auth_posture: identity-guard's result does not say which directory it scanned, so it is not evidence about this project. No workload identity was checked."
        );
      } else if (wrongRoot) {
        failures.push(
          `check_auth_posture scanned ${wrongRoot.scanned}, which is ${wrongRoot.what}. The ` +
            `workload-identity check did NOT run against this project — treat it as unperformed.`
        );
      } else {
        const byName = skippedByNameAdvisory("workload identity", "nothing in them checked", parsed);
        if (byName) advisories.push(byName);
        const blockingAll = (parsed.findings || []).filter((f) => !f.heuristic && f.severity !== "low");
        const advisory = (parsed.findings || []).filter((f) => f.heuristic || f.severity === "low");
        // Each finding is named by its rule, its file and a hash of the line it is on, as an
        // injection finding is: an edit elsewhere in the file keeps the ID (lib/known.mjs). A
        // finding with no line -- a Kubernetes manifest, read parsed -- is named by rule and file.
        const lines = new Map();
        const lineText = (file, line) => {
          if (!lines.has(file)) {
            try {
              lines.set(file, readFileSync(path.join(projectDir, file), "utf8").split("\n"));
            } catch {
              lines.set(file, []);
            }
          }
          return lines.get(file)[line - 1] ?? "";
        };
        const identified = withIds(blockingAll, (f) =>
          f.line ? `identity:${f.ruleId}:${f.file}:${lineFingerprint(lineText(f.file, f.line))}` : `identity:${f.ruleId}:${f.file}`
        ).map((f) => ({ ...f, where: f.line ? `${f.file}:${f.line}` : f.file }));
        const { kept: blocking, reviewed: identityAside } = applyReviews(identified, aside);
        collect("identity", { located: locate("check_auth_posture", identified), reviewed: identityAside });
        for (const f of blocking) {
          failures.push(`workload identity: ${f.file}: ${f.message}${f.remediation ? ` — ${f.remediation}` : ""}`);
        }
        if (advisory.length) {
          advisories.push(
            `workload identity: ${advisory.length} heuristic finding(s) — ` +
              advisory.map((f) => `${f.file}: ${f.message}`).join("; ")
          );
        }
        // An allowance is never silence. Writing `# identity-guard:allow <rule> <reason>` costs a
        // model nothing and needs no understanding -- it is strictly easier to produce than any of
        // the fixes this gate asks for -- so every one is named in the report with its reason, and
        // a deliverable carrying five reads differently from one carrying none. The reader decides
        // whether the reason holds; the gate only guarantees they see it.
        const allowed = parsed.allowances || [];
        if (allowed.length) {
          advisories.push(
            `workload identity: ${allowed.length} finding(s) were opted out of in the manifests, ` +
              `not fixed — ` +
              allowed.map((a) => `${a.file}: ${a.ruleId} ("${a.reason}")`).join("; ") +
              `. Each is a claim someone made. Check that the reason is true of this project before ` +
              `treating the rule as satisfied.`
          );
        }
        for (const r of parsed.refusedAllowances || []) {
          advisories.push(
            `workload identity: an opt-out in ${r.file} names ${r.ruleId} and gives no reason, so it ` +
              `had no effect. An allowance has to say what it is for, or it does not exist.`
          );
        }
      }
    } catch {
      advisories.push(
        `workload identity: check_auth_posture returned output that could not be parsed, so nothing ` +
          `was established about how these workloads authenticate.`
      );
    }
  }

  tag("check_auth_posture");

  // What no check read: files over the size limit or unreadable, directories that cannot be listed
  // (agent/coverage.mjs). Walked here because the secret scan's own account of what it did not read
  // is held against it.
  const coverage = sourceCoverage(projectDir);
  const partScanned = (skipped) => {
    const unknown = skipsNotAccountedFor(skipped, projectDir, coverage.unreadDirs);
    return unknown.length
      ? `scan_path: secret-guard could not scan all of the project — ${skipsInWords(unknown, projectDir)}. What it did not read was not checked for credentials.`
      : null;
  };

  // What the scan left unread by design, as it says (secret-guard from v1.1.0). Factory mode blocks a
  // change that wrote there. It does not change this verdict. `secretUnreadUnanswered` is a scan about
  // this project that was asked and did not say: the caller reports it. A scan that failed, or scanned
  // somewhere else, has already been reported for that.
  let secretUnread;
  let secretUnreadUnanswered = false;
  const secretScan = toolRegistry.get("scan_path");
  if (secretScan) {
    // In factory mode, the paths the change wrote. Default mode asks about none.
    const asked = unreadOf?.length ? unreadOfArg(unreadOf) : {};
    // could-not-run: secrets-unscanned
    if (asked.error) couldNotRun.push(`scan_path: ${asked.error}`);
    const scanArgs = { target: ".", ...(asked.unread_of ? { unread_of: asked.unread_of } : {}) };
    const { text: result, more } = secretScan.server.callBlocks
      ? await secretScan.server.callBlocks("scan_path", scanArgs)
      : { text: await secretScan.server.call("scan_path", scanArgs), more: [] };
    ran.push("scan_path");
    try {
      const parsed = JSON.parse(result);
      if (parsed.target && !scanRootProblem(parsed.target, projectDir)) secretUnread = parsed.unread;
      // A scan pointed somewhere else is not a result about this project in either direction: its
      // findings are someone else's and its silence proves nothing here. This has happened -- the
      // server fell back to the caller's cwd and scanned a whole monorepo -- and it presented as
      // sixteen blocking credentials in a project that had none.
      const wrongRoot = scanRootProblem(parsed.target, projectDir);
      // Every secret-guard release reports `target`; one without it is held to the same rule as a
      // scan of somewhere else -- its silence proves nothing here.
      if (!parsed.target) {
        // could-not-run: control-result-no-directory
        couldNotRun.push(
          "scan_path: secret-guard's result does not say what it scanned, so it is not evidence about this project. No file was checked for credentials."
        );
      } else if (wrongRoot) {
        failures.push(
          `scan_path scanned ${wrongRoot.scanned}, which is ${wrongRoot.what}. Its findings are not ` +
            `about these files and its silence is not evidence about them either. The secret scan ` +
            `did NOT run against this project — treat the credential check as unperformed.`
        );
      } else if (!parsed.clean) {
        // One line per file, every credential named (lib/fix-hints.mjs), and a record for each.
        const secrets = secretFindings(parsed, projectDir);
        failures.push(...secrets.failures);
        located.push(...secrets.records);
      }
      // Findings come with what the scan did not read (`skipped`, secret-guard v1.0.4 on). The
      // findings stand, and the part not read is said beside them: with the findings fixed it
      // would be the whole answer. A report that calls itself clean and carries the list is held
      // to it as well.
      const part = parsed.target && !wrongRoot && parsed.skipped !== undefined ? partScanned(parsed.skipped) : null;
      // could-not-run: secrets-unscanned
      if (part) couldNotRun.push(part);
      else if (asked.unread_of && parsed.target && !wrongRoot && parsed.unread == null) secretUnreadUnanswered = true;
    } catch {
      // Same reasoning as the dependency scan above: a secret scan that produced nothing readable
      // has not cleared this project of hardcoded credentials.
      const problem = controlProblem(result);
      // An error that lists what the scan left unread, about this project: the scan ran and found
      // nothing in the rest. When the gate has already accounted for every path on the list
      // (skipsNotAccountedFor), that is a clean scan, and the line above the verdict is what says
      // the directory was not read. Otherwise it names what is left.
      const unread = incompleteScan(more);
      if (problem && unread && unread.target && !scanRootProblem(unread.target, projectDir)) {
        secretUnread = unread.unread;
        const part = partScanned(unread.skipped);
        // could-not-run: secrets-unscanned
        if (part) couldNotRun.push(part);
        else if (asked.unread_of && unread.unread == null) secretUnreadUnanswered = true;
      } else {
        // could-not-run: gitleaks-absent, secrets-unscanned
        couldNotRun.push(
          problem
            ? `scan_path: secret-guard could not scan — ${problem} No file was checked for credentials.`
            : "scan_path: the scan produced no parseable result, so no file was checked for credentials"
        );
      }
    }
  }

  tag("scan_path");

  // Reported, never silent. A directory that opted out is a fact the reader needs; an exemption
  // nobody can see is indistinguishable from a check that did not run.
  const exempt = declaredFixtures(projectDir);

  // Reviews (lib/reviewed.mjs): every finding a review covered, with its reason, and every entry that
  // did nothing -- one that matches no finding of a check that ran, one past its date, one ignored.
  const reviewed = setAside.filter((r) => r.review.kind !== "known").map(reviewedRecord);
  const found = new Set([...(sast.ids || []), ...(authentication.ids || [])]);
  const checked = new Set([...(sast.ids ? ["sast"] : []), ...(authentication.ids ? ["authentication"] : [])]);
  const stale = review.active.filter((e) => checked.has(e.id.split(":")[0]) && !found.has(e.id));
  if (stale.length) {
    advisories.push(staleReviewsLine(stale));
  }
  for (const e of review.expired) {
    advisories.push(`review: ${e.id} expired on ${e.expires} (${e.source}) and was not applied; the finding it names counts again.`);
  }
  for (const i of review.ignored) {
    advisories.push(`review: an entry in ${i.source} ${i.why}, so it was ignored: ${JSON.stringify(i.entry).slice(0, 200)}`);
  }
  if (review.error) advisories.push(`review: ${review.error}.`);

  // Known findings (lib/known.mjs): every finding the snapshot set aside, and every entry that did
  // nothing -- one that matches no finding of a check that ran to the end, one that was ignored.
  const knownAside = setAside.filter((r) => r.review.kind === "known");
  const foundAll = new Set(located.map((r) => r.id));
  // Files no check read: a Dockerfile that could not be opened, a source file over the size limit
  // or unreadable (agent/coverage.mjs). An entry naming one of them is not judged -- its check ran,
  // but not over that file, so "matches nothing" would only mean the file was not looked at. Every
  // family's ID carries the file between colons or at the end. (`coverage`, walked above.)
  // A code file the source checks skipped is a check that did not run over that code, in either
  // mode, as the unreadable Dockerfile is: a 600 KB server.js with an open DELETE /admin route
  // exited 0 with a line above the verdict. Data and configuration files stay that line.
  const skippedCode = skippedCodeLine(coverage);
  // could-not-run: source-unread
  if (skippedCode) couldNotRun.push(`source_files: ${skippedCode}`);
  // A directory no check could list: everything under it went unread, as a skipped file does.
  const unlistedDirs = unreadDirsLine(coverage);
  // could-not-run: source-unread
  if (unlistedDirs) couldNotRun.push(`source_files: ${unlistedDirs}`);
  const unreadFiles = [...(docker.unreadable || []), ...coverage.skipped.map((s) => s.file)];
  const namesUnread = (id) =>
    unreadFiles.some((f) => id.endsWith(`:${f}`) || id.includes(`:${f}:`)) ||
    coverage.unreadDirs.some((d) => d.dir === "." || id.includes(`:${d.dir}/`));
  const isJudged = (id) => !namesUnread(id) && (familyOf(id) === "dependencies" ? dependencyJudged(id) : judged.has(familyOf(id)));
  const staleKnown = known.every ? [] : known.entries.filter((e) => isJudged(e.id) && !foundAll.has(e.id));
  if (staleKnown.length) advisories.push(staleKnownLine(staleKnown));
  for (const i of known.ignored) {
    advisories.push(`known: an entry in ${i.source} ${i.why}, so it was ignored: ${JSON.stringify(i.entry).slice(0, 200)}`);
  }
  if (known.error) advisories.push(`known: ${known.error}.`);
  // One record per finding with an ID: where it is, whether it blocks, and whether a review or the
  // snapshot set it aside. The document's `records`; what a reviewer of a diff matches lines to.
  const kindOf = new Map(setAside.map((r) => [r.id, r.review.kind === "known" ? "known" : "reviewed"]));
  const records = located.map((r) => ({ ...r, known: kindOf.get(r.id) === "known", reviewed: kindOf.get(r.id) === "reviewed" }));

  // The blocking findings a review could name. The report points at `wolfproof review` when there
  // are any, since it prints no IDs itself; the agent loop reads `failures` and never sees this.
  const reviewable = [...(sast.blockingIds || []), ...(authentication.blockingIds || [])];

  // The reviews in force, for checks the caller runs after this one (the CodeQL scan in runGate).
  return {
    ran,
    failures,
    advisories,
    couldNotRun,
    // Which check wrote each line, where the section that wrote it is known (above). The rest -- the
    // reviews, the snapshot, what no check read -- are named by the label they start with.
    checkOf,
    inapplicable,
    exempt,
    // What was not read: code in a language nothing reads, and the files over the size limit or
    // unreadable that every check skipped. Printed above the verdict by the CLI.
    coverage,
    secretUnread,
    secretUnreadUnanswered,
    // The Terraform roots scanned, as the advisories about them are labelled. Factory mode reads a
    // label against this list, because a directory name can hold anything a message can
    // (lib/advisory-classes.mjs).
    terraformRoots: tfDirs.map((dir) => path.relative(projectDir, dir) || "."),
    // The same for the kinds of template checkov reported on (agent/iac-templates.mjs).
    iacTemplateLabels: iacTemplates.labels || [],
    unreadFiles,
    reviewed,
    reviewable,
    activeReviews: review.active,
    // For the checks the caller runs after this one (the CodeQL scan in runGate), and for
    // `wolfproof known`: what the snapshot held, what it set aside, which families were judged.
    aside,
    known: knownAside.map(knownRecord),
    knownEntries: known.every ? [] : known.entries,
    staleKnown,
    judgedKnown: [...judged],
    records,
    relocked: relockedIds,
  };
}

// The pre-commit hook is the only boundary that runs the *full* check set -- the workload-identity
// scan and terraform-guard's source scan run nowhere else in this pipeline. A project directory
// that is not a repository has no such boundary, and the loop cannot create one after the fact
// because git_commit fails on every call with "Not a git repository". One real run made 26
// write_file calls and 4 git_commit calls into a plain directory, committed nothing, and reported
// validation PASSED. Initializing here means the boundary exists before the model writes anything.
