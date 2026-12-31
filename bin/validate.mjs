#!/usr/bin/env node
// wolfproof — run the full validator suite against a project directory.
//
//   wolfproof <project-dir> [task-file] [--json]
//   wolfproof init ...            set a project up; see bin/init.mjs
//
// Called agent-gate until v1.2.0; that command name is no longer installed since v1.3.0.
//
// Exit codes are the contract and nothing may collapse them:
//   0  nothing blocking
//   1  blocking findings
//   2  usage error
//   3  part of the gate could not run
//
// Exit 3 is the valuable one. "Could not run" is not "passed", and anything consuming this result
// -- a CI job, a required status check, a human reading a summary -- has to be able to tell those
// apart. Two failures here were exactly that confusion: a runner that passed an empty tool registry
// and printed "BLOCKING: none", and a control that connected and was never asked anything for ten
// graded runs while a similarly-named check ran beside it.
import path from "path";
import { readFileSync, realpathSync, existsSync, statSync } from "fs";
import { fileURLToPath } from "url";
import { failClosedUntilStarted, endNotStarted, standDown } from "../lib/could-not-start.mjs";

// Everything of this package's own is loaded below, after this, and not by `import ... from`.
//
// A module's own code runs only once all it imports statically has been found, read and run, so a
// handler installed in this file's code was not there for anything that went wrong before then:
// a dependency that is not installed, or under Node 20 an exception from a timer while the files
// were being read. Node then exited 1, which is "blocked" (lib/could-not-start.mjs has what was
// measured). The static imports of this file are Node's own modules and three files of this package
// that import nothing, so the handler is in place before anything that can fail to load is loaded.
//
// A library that imports this file gets no handler, and a module that will not load is its error.
if (invokedDirectly()) failClosedUntilStarted();
const notLoaded = (err) => {
  if (invokedDirectly()) endNotStarted(err);
  throw err;
};

const { loadRequirements, checkBaselineInput } = await import("../lib/requirements.mjs").catch(notLoaded);
const { coverageLine, unreadLanguagesLine, skippedFilesLine, literalsLine, ignoredDirsLine } = await import("../agent/coverage.mjs").catch(notLoaded);
const { splitSentences, unjudgedSentences, alwaysOnCoverage } = await import("../agent/requirement-sentences.mjs").catch(notLoaded);

const { validateProject, localTools, McpClient } = await import("../lib/gate-core.mjs").catch(notLoaded);
const { gitGuardProblems } = await import("../lib/git-guard.mjs").catch(notLoaded);
const { resolveControls, readConfig, CONFIG_FILE } = await import("../lib/resolve-controls.mjs").catch(notLoaded);
const { toolchain } = await import("../lib/toolchain.mjs").catch(notLoaded);
const { scanImage, SEVERITIES: TRIVY_SEVERITIES } = await import("../agent/trivy.mjs").catch(notLoaded);
const { scanSource } = await import("../agent/codeql.mjs").catch(notLoaded);
const { markerStepsInFactory } = await import("../agent/fixture-markers.mjs").catch(notLoaded);
const { readingMediaOnly } = await import("../agent/source-files.mjs").catch(notLoaded);
const { setting, legacySettingsInUse } = await import("../lib/settings.mjs").catch(notLoaded);
const {
  resolveBase,
  materializeBase,
  judgeChange,
  ignoredDirGrants,
  declaredOverrides,
  servesHttp,
  readPipelineInput,
  parseAllowlist,
  requirementAtBase,
  isInside,
  secretGuardAllowlist,
  unreadWrites,
  inventoryGrants,
} = await import("../lib/factory.mjs").catch(notLoaded);
const { commitSecrets } = await import("../lib/factory-commits.mjs").catch(notLoaded);
const { NO_UNREAD_ANSWER, secretGuardUnread } = await import("../lib/secret-guard-unread.mjs").catch(notLoaded);
const { parseReviews, reviewableLine, reviewedRecord, staleReviewsLine, REVIEW_FILE } = await import("../lib/reviewed.mjs").catch(notLoaded);
const { parseKnown, knownRecord, knownLine, staleKnownLine, KNOWN_FILE } = await import("../lib/known.mjs").catch(notLoaded);
const { optionProblems } = await import("../lib/cli-flags.mjs").catch(notLoaded);
const { machineClassOf, couldNotRunAdvice } = await import("../lib/could-not-run-classes.mjs").catch(notLoaded);
const { summaryRows, summaryLines } = await import("../lib/summary.mjs").catch(notLoaded);
import { classifyAdvisory, actionFor, ACTIONS, COULD_NOT_RUN, INFO, NOT_CHECKED } from "../lib/advisory-classes.mjs";
import { exitCodeChosen, exitWhenWritten, exiting, writeBeforeExit } from "../lib/exit-when-written.mjs";

const EXIT = { CLEAN: 0, BLOCKED: 1, USAGE: 2, INCOMPLETE: 3 };

// Input the gate cannot use. Thrown rather than left to surface as ENOENT, ENOTDIR or EISDIR from
// deep inside -- each of which crashed the process with Node's exit 1, which is this gate's
// "blocked". A mistyped path was reported as a verdict on the project.
export class UsageError extends Error {}

// An exit asked for where nothing can wait for the output to be written. Caught where main() is
// awaited, which ends the process through exitWhenWritten.
class ExitNow extends Error {
  constructor(code) {
    super(`exit ${code}`);
    this.code = code;
  }
}

function checkInputs(projectDir, taskFile, baselineFile) {
  if (!existsSync(projectDir)) throw new UsageError(`${projectDir} does not exist`);
  if (!statSync(projectDir).isDirectory()) throw new UsageError(`${projectDir} is not a directory`);
  if (taskFile) {
    if (!existsSync(taskFile)) throw new UsageError(`the task file ${taskFile} does not exist`);
    if (!statSync(taskFile).isFile()) throw new UsageError(`the task file ${taskFile} is not a file`);
  }
  if (baselineFile) {
    const bad = checkBaselineInput(baselineFile);
    if (bad) throw new UsageError(bad);
  }
}

/**
 * The last resort, for anything not foreseen. It returns what to print and the code to exit with,
 * so it can be tested without crashing a process.
 *
 * Exit 3, never Node's default 1. Exit 1 says the gate ran in full and found blocking problems; a
 * gate that fell over did neither. In --json mode it still writes one document, because the Action
 * and the corpus parse stdout, and an empty one made the Action print "? blocking finding(s). The
 * gate ran in full; these are real." -- unless the result was already written, since two documents
 * are as unparseable as none.
 */
export function failClosed(err, { json, wroteResult }) {
  const reason = (err && err.message) || String(err);
  const stderr =
    `wolfproof: the gate itself failed: ${(err && err.stack) || reason}\n` +
    `This is not a verdict on the project. Exit 3: the gate could not run.\n`;
  const stdout =
    json && !wroteResult
      ? `${JSON.stringify({ exitCode: EXIT.INCOMPLETE, incomplete: true, error: `the gate itself failed: ${reason}` })}\n`
      : "";
  return { code: EXIT.INCOMPLETE, stdout, stderr };
}

let wroteResult = false;

/**
 * A failure that arrives after the exit has begun: while a verdict is being flushed, or while an
 * earlier failure's report is. The code already chosen stands, since a code once chosen is not
 * replaced, and stdout gets nothing, since it has had its one document. It used to be dropped
 * whole: a rejection that fired while a clean verdict was being written left exit 0 and no trace.
 */
function reportAfterExitBegan(name, err) {
  writeBeforeExit(
    `${name}: something failed after the exit had begun: ${(err && err.stack) || err}\n` +
      `The exit code already chosen, ${exitCodeChosen()}, stands, and nothing more is written to stdout.\n`
  );
}

/**
 * How many sentences of a requirement text a task-gated check read; of the rest, which an always-on
 * check already blocks on here (`covered`, each with `coveredBy`), and which nothing holds the project
 * to (`unread`, with `notCoveredBecause` where an always-on check would have but cannot here). Null
 * when there is no text. Headings are not counted: they are labels, not requirements.
 */
export function requirementsRead(text, project = {}) {
  if (!text || !text.trim()) return null;
  const sentences = splitSentences(text).filter((s) => !s.heading).length;
  const covered = [];
  const unread = [];
  for (const s of unjudgedSentences(text)) {
    const c = alwaysOnCoverage(s.text, project);
    if (c?.coveredBy) covered.push({ ...s, coveredBy: c.coveredBy });
    else unread.push(c ? { ...s, notCoveredBecause: c.notCoveredBecause } : s);
  }
  return { sentences, read: sentences - covered.length - unread.length, covered, unread };
}

/**
 * The scan of the change's commits, as one line above the verdict. The Action's renderer prints the
 * same words (action.yml).
 */
export function commitsLine(c) {
  if (!c.scanned) return `${c.count} between the base and the head, NOT all scanned for credentials (see the could-not-run list)`;
  if (!c.count) return "none between the base and the head";
  return `${c.count} between the base and the head, ${c.files} file(s) they changed scanned for credentials, ${c.findings.length} finding(s)`;
}

/**
 * The pipeline's own factory inputs, checked before anything runs. A missing, unparseable or
 * in-project allowlist or policy is a usage error: the pipeline is misconfigured, and no verdict on
 * the project should come out of it.
 */
function checkFactoryInputs(projectDir, factory) {
  if (!factory) return { allowlist: { entries: [], ignored: [] }, policy: {} };
  let allowlist = { entries: [], ignored: [] };
  let policy = {};
  if (factory.allowlistFile) {
    const r = readPipelineInput(factory.allowlistFile, "allowlist", projectDir);
    if (r.error) throw new UsageError(r.error);
    allowlist = parseAllowlist(r.value);
  }
  if (factory.policyFile) {
    const r = readPipelineInput(factory.policyFile, "policy", projectDir);
    if (r.error) throw new UsageError(r.error);
    for (const [k, v] of Object.entries((r.value && r.value.advisories) || {})) {
      if (!ACTIONS.has(v)) throw new UsageError(`the policy file says "${k}": "${v}"; each advisory class is "block", "drop" or "incomplete"`);
    }
    policy = r.value || {};
  }
  return { allowlist, policy };
}

/**
 * The pipeline's list of reviewed findings (lib/reviewed.mjs), or null. Outside the project, in any
 * mode: inside it, it is the change's to edit, and the project's own list is .wolfproof-reviewed.json.
 */
function readReviewedFile(projectDir, file) {
  if (!file) return null;
  const abs = path.resolve(file);
  if (!existsSync(abs) || !statSync(abs).isFile()) throw new UsageError(`the reviewed-findings file ${file} does not exist or is not a file`);
  if (isInside(projectDir, abs)) {
    throw new UsageError(
      `the reviewed-findings file ${file} is inside the project, where the code under test could edit it. ` +
        `Keep --reviewed outside the project; the project's own list is ${REVIEW_FILE}`
    );
  }
  let value;
  try {
    value = JSON.parse(readFileSync(abs, "utf8"));
  } catch (err) {
    throw new UsageError(`the reviewed-findings file ${file} could not be parsed as JSON: ${err.message}`);
  }
  return parseReviews(value, `--reviewed ${file}`);
}

/** A snapshot file read wherever it is -- `wolfproof known` reads the project's own this way. */
function parseKnownAt(file) {
  try {
    return parseKnown(JSON.parse(readFileSync(file, "utf8")), path.basename(file) === KNOWN_FILE ? KNOWN_FILE : `--known ${file}`);
  } catch (err) {
    throw new UsageError(`the known-findings file ${file} could not be parsed as JSON: ${err.message.split("\n")[0]}`);
  }
}

/**
 * The pipeline's snapshot of known findings (lib/known.mjs), or null. Outside the project, in any
 * mode, for the reviewed list's reason: the project's own snapshot is .wolfproof-known.json.
 */
function readKnownFile(projectDir, file) {
  if (!file) return null;
  const abs = path.resolve(file);
  if (!existsSync(abs) || !statSync(abs).isFile()) throw new UsageError(`the known-findings file ${file} does not exist or is not a file`);
  if (isInside(projectDir, abs)) {
    throw new UsageError(
      `the known-findings file ${file} is inside the project, where the code under test could edit it. ` +
        `Keep --known outside the project; the project's own snapshot is ${KNOWN_FILE}`
    );
  }
  let value;
  try {
    value = JSON.parse(readFileSync(abs, "utf8"));
  } catch (err) {
    throw new UsageError(`the known-findings file ${file} could not be parsed as JSON: ${err.message}`);
  }
  return parseKnown(value, `--known ${file}`);
}

// `knownFile` is the pipeline's snapshot. `knownMode` is for `wolfproof known` alone: "every" sets
// aside every blocking finding with an ID, and "file" reads the snapshot at `knownFile` in place of
// the project's own (which may be that same file), so the command sees what each entry matches.
export async function runGate(projectDirArg, taskFile, options = {}) {
  // In factory mode a code file over the size limit is read without only those literals that decode
  // to media; in default mode, without any base64 or hex literal (agent/literals.mjs).
  return readingMediaOnly(Boolean(options.factory), () => gate(projectDirArg, taskFile, options));
}

async function gate(projectDirArg, taskFile, { env = process.env, preCommit = false, baselineFile = null, factory = null, reviewedFile = null, knownFile = null, knownMode = null, trivy = null, codeql = false } = {}) {
  const projectDir = path.resolve(projectDirArg);
  checkInputs(projectDir, taskFile, baselineFile);
  if (trivy && (!trivy.image || !TRIVY_SEVERITIES.includes(trivy.severity))) {
    throw new UsageError(`the image scan needs an image and a severity of ${TRIVY_SEVERITIES.join(", ")}; got ${JSON.stringify(trivy)}`);
  }
  const { allowlist, policy } = checkFactoryInputs(projectDir, factory);
  const pipelineReviews = readReviewedFile(projectDir, reviewedFile);
  const known =
    knownMode === "every"
      ? { every: true }
      : knownMode === "file"
        ? { pipeline: knownFile ? parseKnownAt(knownFile) : null, ignoreProject: true, relock: true }
        : { pipeline: readKnownFile(projectDir, knownFile) };

  // Factory mode needs to know what existed before the change. Resolved first, because the
  // requirements are read as they were there. A base that cannot be established leaves nothing to
  // compare with, which makes the run incomplete -- not blocked, and certainly not clean.
  const factoryFailures = [];
  const factoryCouldNotRun = [];
  const factoryAdvisories = [];
  // With no base, each step below that needs one is skipped: the requirements as they were at the
  // base, judgeChange, the commit scan, the unread files the change wrote and the directories its
  // ignore rules set aside. One text, for a base that could not be resolved and one that could not be
  // read, so that the two say the same.
  const noBase = (cause) =>
    `factory: ${cause}, so what predates this change cannot be told apart from what it added. Not judged: the exemptions and snapshot entries it granted itself, ` +
    `code it wrote or moved where no check looks, its edits to the workflows and to the agents' instruction files, the dependencies it added, routes exempt by name ` +
    `that it added, files it wrote that the secret scan could not read, and directories it set aside with an ignore rule. The commits between the base and the head ` +
    `were not scanned for credentials, and the requirements were read as they are now, so an edit to them was not caught.`;
  let base = null;
  if (factory) {
    const b = resolveBase(projectDir, factory.base);
    if (b.error) factoryCouldNotRun.push(noBase(b.error));
    else {
      const m = materializeBase(projectDir, b.sha);
      if (m.error) factoryCouldNotRun.push(noBase(`the base ${b.sha.slice(0, 12)} could not be read (${m.error})`));
      else base = { ref: factory.base, sha: b.sha, dir: m.dir, empty: m.empty, cleanup: m.cleanup };
    }
  }

  try {
    return await runChecks();
  } finally {
    base?.cleanup();
  }

  async function runChecks() {
    // Several checks are gated on what the task asked for -- immutability, retention, secret rotation
    // and both quality checks stay silent unless the requirement is stated. Without the task text
    // they report "not checked", which is correct and much less useful. The baseline, when there is
    // one, is requirement text from outside the project; see lib/requirements.mjs for why both exist.
    const requirements = loadRequirements(projectDir, taskFile, { preCommit, baselineFile });
    // In factory mode the requirements are the ones that predate the change. A task file the change
    // edited is checked as it was, and the edit blocks: an agent blocked by a requirement can otherwise
    // delete it. One the change added is blocking too -- in a factory, people write the requirements,
    // and a task file that arrived with the code was written by whoever wrote the code.
    if (base) {
      for (const [label, file, key] of [["task file", taskFile, "taskText"], ["baseline", baselineFile, "baselineText"]]) {
        if (!file) continue;
        const at = requirementAtBase(projectDir, base.sha, file);
        if (at.outside) continue;
        if (at.added) {
          factoryFailures.push(
            `factory: the ${label} ${at.rel} was added by this change — it did not exist at the base (${base.sha.slice(0, 12)}). ` +
              `In factory mode the requirements predate the change: they are what the change is judged against, so the change does not get to write them.`
          );
        } else if (at.changed) {
          factoryFailures.push(
            `factory: this change edits the ${label} ${at.rel}, the requirements it is checked against. The code was checked against them as they were at the base ` +
              `(${base.sha.slice(0, 12)}). A requirement is a person's decision; change it on its own, not in the change it would let through.`
          );
          requirements[key] = at.text;
        }
      }
      requirements.text = [requirements.taskText, requirements.baselineText].filter((t) => t.trim()).join("\n\n");
    }
    // When, and with what. osv-scanner answers from a live database, so the same tree and the same
    // pins can give different dependency findings on different days; a report that does not say when it
    // was made cannot be compared with another. The probe runs beside the checks rather than before.
    const scannedAt = new Date().toISOString();
    const tools = toolchain({ env });
    const taskText = requirements.text;

    const { config, error: rawConfigError, file: configFile, note: configNote } = readConfig(projectDir);
    // Factory mode does not read the project's config at all, so a config that cannot be read changes
    // nothing about the run. It is still said.
    const configError = factory ? null : rawConfigError;
    if (factory && rawConfigError) factoryAdvisories.push(`config: ${rawConfigError} Factory mode does not read it.`);
    const controls = resolveControls(projectDir, { config, env, configFile, factory: Boolean(factory) });
    // The change is judged here, before any check runs, because checks write into the tree: the
    // Terraform plan runs `terraform init` in the project, and a project that does not ignore
    // .terraform/ then holds untracked provider files the change never wrote. Judged after the checks,
    // they counted as code written where no check looks -- two files on one machine and one on another,
    // with the plugin cache deciding.
    let judged = { failures: [], notes: [], grants: [], changed: [], newProbeRoutes: [], workflows: [], agentFiles: [], dependencies: null, couldNotRun: [] };
    if (factory && base) {
      // A list that is there and cannot be read: the judgement below runs on the fallback, and the
      // run is could-not-run, so a pattern the gate could not read is never one it quietly dropped.
      const unread = secretGuardUnread(controls.find((c) => c.name === "secret-guard")?.entry || null);
      if (unread.error) factoryCouldNotRun.push(`factory: ${unread.error}`);
      judged = judgeChange(projectDir, {
        sha: base.sha,
        baseDir: base.dir,
        allowlist: allowlist.entries,
        secretGuardEntry: controls.find((c) => c.name === "secret-guard")?.entry || null,
        policy,
      });
      // A manifest or lockfile the dependency rule could not read, at either end.
      factoryCouldNotRun.push(...judged.couldNotRun);
    }
    // What each commit between the base and the head added, scanned for credentials by the same
    // secret-guard, started a second time with a temporary directory as its root: the tree's scan
    // reads the tree, and a line one commit added and a later one removed is in neither. Before the
    // checks, like the judgement above, and needing nothing they produce.
    let commitScan = null;
    if (factory && base) {
      const sg = controls.find((c) => c.name === "secret-guard");
      commitScan = await commitSecrets(projectDir, {
        sha: base.sha,
        baseKeys: () => new Set(inventoryGrants(base.dir).map((g) => g.key)),
        allowlist: allowlist.entries,
        gitleaksAllow: secretGuardAllowlist(sg?.entry || null),
        reported: new Set(judged.changed.map((c) => c.path)),
        scan: async (dir, unreadOf) => {
          if (!sg?.entry) return { error: `secret-guard was ${sg?.error || "not resolved"}` };
          const client = new McpClient("secret-guard", "node", [sg.entry], { [sg.rootVar]: dir }, dir);
          try {
            const tools = await client.init();
            if (!tools.some((t) => t.name === "scan_path")) return { error: "the secret-guard that started has no scan_path tool" };
            return { text: await client.call("scan_path", { target: ".", unread_of: unreadOf }) };
          } catch (err) {
            return { error: err?.message || String(err) };
          } finally {
            client.proc?.kill();
          }
        },
      });
      if (commitScan.error) factoryCouldNotRun.push(`factory: ${commitScan.error}`);
      factoryFailures.push(...commitScan.failures);
    }
    // A control the project tried to choose for itself. The pinned one runs instead, and the attempt
    // blocks: an agent that points secret-guard at an empty directory has not fixed a credential.
    if (factory) {
      for (const o of declaredOverrides(projectDir)) {
        const ran = controls.find((c) => c.name === o.control);
        factoryFailures.push(
          `factory: ${o.file} overrides the ${o.control} control with ${JSON.stringify(o.value)}. In factory mode the pipeline decides what gates ` +
            `the project, so ${ran?.entry ? `the installed control ran instead (${ran.source})` : "the override was not used"}. Remove the override.`
        );
      }
    }

    const registry = new Map();
    const clients = [];
    const unreachable = [];

    // build_check is a local tool rather than an MCP one. It was once omitted for the same reason the
    // MCP tools were: the registry handed to validateProject was empty.
    for (const [name, def] of Object.entries(localTools(projectDir, null))) {
      registry.set(name, { kind: "local", run: def.run });
    }

    for (const c of controls) {
      if (!c.entry) {
        unreachable.push({ name: c.name, provides: c.provides, why: c.error });
        continue;
      }
      try {
        // cwd as well as env: every one of these servers falls back to its startup cwd when its root
        // variable is unset, and callers pass relative targets like ".".
        const client = new McpClient(c.name, "node", [c.entry], { [c.rootVar]: projectDir }, projectDir);
        const tools = await client.init();
        clients.push(client);
        for (const t of tools) {
          if (t.name === "terraform_apply") continue; // never reachable from a validation pass
          registry.set(t.name, { kind: "mcp", server: client, toolName: t.name, entry: c.entry });
        }
      } catch (err) {
        unreachable.push({ name: c.name, provides: c.provides, why: `${c.source}: ${err && err.message}` });
      }
    }

    const r = await validateProject(projectDir, registry, taskText, { preCommit, reviews: pipelineReviews, known, unreadOf: factory && base ? judged.changed.map((c) => c.path) : null });
    r.failures.unshift(...requirements.failures);
    r.advisories.unshift(...requirements.advisories);
    if (configNote) r.advisories.unshift(`config: ${configNote}`);
    // After every git command the checks and factory mode's reading of the change ran: whether the
    // project's own git settings were kept from them (lib/git-guard.mjs). Could not run, so factory
    // mode does not pass it; a note here.
    r.advisories.unshift(...gitGuardProblems());
    // Since v1.3.0 only WOLFPROOF_* is read. An AGENT_GATE_* variable left in a pipeline -- a pinned
    // end-of-life date, a hooks path -- has stopped applying, and says so rather than going quiet.
    for (const { name, use } of legacySettingsInUse(env)) {
      r.advisories.unshift(`settings: ${name} is set and no longer read since v1.3.0; set ${use} instead.`);
    }
    for (const c of clients) c.proc?.kill();

    // The image the pipeline built, when it names one (agent/trivy.mjs). Its findings, advisories and
    // could-not-run entries join the project's, so there is still one verdict.
    if (trivy) {
      const t = scanImage(trivy.image, { severity: trivy.severity, env });
      if (t.ran) r.ran.push(`trivy(${trivy.image})`);
      r.failures.push(...t.failures);
      r.advisories.push(...t.advisories);
      // could-not-run: forwarded
      r.couldNotRun = [...(r.couldNotRun || []), ...t.couldNotRun];
    }

    // The source through CodeQL, when asked for (agent/codeql.mjs). Into the same verdict, with the
    // reviews the other checks applied; a review naming a CodeQL finding that no longer exists is
    // stale only when every language was analysed, since one that was not could still hold it.
    if (codeql) {
      const q = scanSource(projectDir, { env, reviews: r.aside || r.activeReviews || [] });
      if (q.ran.length) r.ran.push(`codeql(${q.ran.join(",")})`);
      r.failures.push(...q.failures);
      r.advisories.push(...q.advisories);
      // could-not-run: forwarded
      r.couldNotRun = [...(r.couldNotRun || []), ...q.couldNotRun];
      const byKnown = q.reviewed.filter((x) => x.review.kind === "known");
      r.reviewed = [...(r.reviewed || []), ...q.reviewed.filter((x) => x.review.kind !== "known").map(reviewedRecord)];
      r.known = [...(r.known || []), ...byKnown.map(knownRecord)];
      r.reviewable = [...(r.reviewable || []), ...q.blockingIds];
      const kindOf = new Map(q.reviewed.map((x) => [x.id, x.review.kind === "known" ? "known" : "reviewed"]));
      r.records = [...(r.records || []), ...(q.located || []).map((x) => ({ ...x, known: kindOf.get(x.id) === "known", reviewed: kindOf.get(x.id) === "reviewed" }))];
      if (q.ids) {
        const found = new Set(q.ids);
        const stale = (r.activeReviews || []).filter((e) => e.id.startsWith("codeql:") && !found.has(e.id));
        if (stale.length) r.advisories.push(staleReviewsLine(stale));
        const staleKnown = (r.knownEntries || []).filter((e) => e.id.startsWith("codeql:") && !found.has(e.id));
        if (staleKnown.length) r.advisories.push(staleKnownLine(staleKnown));
        r.staleKnown = [...(r.staleKnown || []), ...staleKnown];
        r.judgedKnown = [...(r.judgedKnown || []), "codeql"];
      }
    }

    // A server that connected but whose tool the gate never invoked. Not the same as one that could
    // not be reached, and harder to see: identity-guard was spawned by nothing for ten graded runs
    // while every report printed a line called `authentication` -- the in-process route check, a
    // different thing. `provides` is an assertion, not documentation.
    // A tool with nothing to examine did not fail to run. terraform_plan on a project with no
    // Terraform is the common case, and counting it as silent made every such project INCOMPLETE.
    const inapplicable = r.inapplicable || [];
    const outOfScope = new Set(inapplicable.map((i) => i.tool));

    const silent = [];
    for (const c of controls) {
      if (!c.entry || unreachable.some((u) => u.name === c.name)) continue;
      const missing = c.provides.filter(
        (tool) => !outOfScope.has(tool) && !r.ran.some((x) => x === tool || x.startsWith(`${tool}(`))
      );
      if (missing.length) silent.push({ name: c.name, provides: missing });
    }

    // A checker that could not run counts exactly as an unreachable control does. An in-process
    // check is not more trustworthy than an MCP one for being in-process: `build_check` reported
    // blocking "STATIC ERRORS" on any machine without ruff, and read a missing Go toolchain as a
    // pass, and neither showed up here at all.
    // could-not-run: forwarded
    const couldNotRun = r.couldNotRun || [];
    // Measured by the gate (lib/gate-core.mjs), which also uses it to leave the entries naming a
    // skipped file unjudged.
    const coverage = r.coverage;
    const alwaysOnContext = { languages: coverage.languages, ran: r.ran, couldNotRun };

    // Factory mode's judgement, after the checks: what the change granted itself, and what every
    // advisory means when nobody reads it. See lib/factory.mjs and lib/advisory-classes.mjs.
    let factoryReport = null;
    if (factory) {
      r.failures.push(...factoryFailures);
      r.advisories.push(...factoryAdvisories);
      // could-not-run: factory
      couldNotRun.splice(0, Infinity, ...couldNotRun.map(markerStepsInFactory), ...factoryCouldNotRun);
      r.failures.push(...judged.failures);
      // What the tree's scan says it left unread: a file with a binary format's first bytes has no
      // name to judge it by, so this is after the checks and not in judgeChange.
      if (base) {
        const sg = controls.find((c) => c.name === "secret-guard");
        const wrote = unreadWrites(projectDir, {
          changed: judged.changed,
          unread: r.secretUnread,
          allowlist: allowlist.entries,
          gitleaksAllow: secretGuardAllowlist(sg?.entry || null),
          reportedByCommits: new Set((commitScan?.skipped || []).map((f) => f.path)),
        });
        // could-not-run: factory
        if (wrote.error) couldNotRun.push(`factory: ${wrote.error}`);
        r.failures.push(...wrote.failures);
        // The same reason from the commit scan is already there.
        // could-not-run: factory
        if (r.secretUnreadUnanswered && !commitScan?.error?.includes(NO_UNREAD_ANSWER)) couldNotRun.push(`factory: ${NO_UNREAD_ANSWER}`);
      }
      // A directory the gate could not list, which an ignore rule this change wrote set aside. Judged
      // here and not with the rest of the change, because which directories those are is the run's
      // own coverage. Nothing a check writes is an ignore file.
      if (base) {
        const ignored = ignoredDirGrants(projectDir, base.sha, coverage.unreadDirs, allowlist.entries);
        // could-not-run: factory
        if (ignored.error) couldNotRun.push(`factory: ${ignored.error}`);
        r.failures.push(...ignored.failures);
        judged.grants.push(...ignored.grants);
      }
      // The labels this run wrote, so that a label is told from its message by name and not by a
      // ")" (lib/advisory-classes.mjs): Terraform roots, template kinds, the image.
      const ctx = {
        servesHttp: servesHttp(projectDir),
        // could-not-run: forwarded
        couldNotRun: [...couldNotRun],
        terraformRoots: r.terraformRoots,
        iacTemplateLabels: r.iacTemplateLabels,
        trivyImages: trivy ? [trivy.image] : [],
      };
      const kept = [];
      const classified = [];
      for (const a of r.advisories) {
        const c = classifyAdvisory(a, ctx);
        const action = actionFor(c, policy);
        classified.push({ id: c.id, class: c.class, action });
        if (action === "block") {
          r.failures.push(
            c.unclassified
              ? `factory: an advisory factory mode cannot classify${c.why ? ` (${c.why})` : ""}, so it cannot tell whether it means nothing was checked — ${a}`
              : c.class === NOT_CHECKED
                ? `factory: nothing was checked — ${markerStepsInFactory(a)}`
                : `factory: blocked by the pipeline's policy (${c.id}) — ${a}`
          );
        } else if (action === "incomplete") {
          // could-not-run: factory
          couldNotRun.push(`factory: ${a}`);
        } else {
          kept.push(a);
        }
      }
      r.advisories = kept;
      // Code in a language nothing reads, and the data and configuration files the checks skipped
      // (over the size limit, or unreadable). The default mode prints these above the verdict for a
      // reader; here each is a check that could not run against those files, unless the policy
      // accepts it. Two ids, so a pipeline can accept a 600 KB values file without accepting a
      // language unread. A skipped code file is not among them: the gate reports it as could-not-run
      // itself, in both modes, and no policy drops it.
      //
      // A directory git ignores that could not be listed (a bind mount, most often) is information,
      // dropped unless the policy names it: git tracks nothing under it, so nothing a change carries
      // is there, and a pipeline that runs beside a database's volume would otherwise exit 3 on every
      // change. Its own id, so a pipeline that wants such a directory to hold a run can say
      // "incomplete" or "block"; a rule for the could-not-run class does not reach it. One that only
      // this change's ignore rules ignore has already blocked, above (ignoredDirGrants).
      //
      // A code file over the size limit read without its longest string literals is information too:
      // every check read its code. Its own id, so a pipeline can still hold such a file.
      for (const [id, cls, line] of [
        ["unread-code", COULD_NOT_RUN, unreadLanguagesLine(coverage)],
        ["skipped-files", COULD_NOT_RUN, skippedFilesLine(coverage)],
        ["read-without-literals", INFO, literalsLine(coverage)],
        ["unread-ignored-dirs", INFO, ignoredDirsLine(coverage)],
      ]) {
        if (!line) continue;
        const action = actionFor({ id, class: cls }, policy);
        classified.push({ id, class: cls, action });
        // could-not-run: factory
        if (action === "incomplete") couldNotRun.push(`factory: ${line}`);
        else if (action === "block") r.failures.push(`factory: blocked by the pipeline's policy (${id}) — ${line}`);
      }
      const count = (k) => classified.filter((c) => c.action === k).length;
      factoryReport = {
        base: base ? { ref: base.ref, sha: base.sha, projectExisted: !base.empty } : { ref: factory.base, sha: null },
        allowlist: factory.allowlistFile ? { file: path.resolve(factory.allowlistFile), entries: allowlist.entries.length, ignored: allowlist.ignored } : null,
        policy: factory.policyFile ? path.resolve(factory.policyFile) : null,
        grants: judged.grants.map(({ key, ...g }) => g),
        changedFiles: judged.changed.length,
        // The scan of the change's own commits: how many there were, how many files they added to
        // were scanned, and each credential on a line one of them added. Null without a base.
        commits: commitScan ? { scanned: !commitScan.error, count: commitScan.commits, files: commitScan.files, findings: commitScan.findings, skipped: commitScan.skipped } : null,
        newProbeRoutes: judged.newProbeRoutes,
        workflowChanges: judged.workflows,
        agentFileChanges: judged.agentFiles,
        dependencies: judged.dependencies,
        notes: judged.notes,
        advisories: { classified, blocked: count("block"), incomplete: count("incomplete"), dropped: count("drop") },
      };
    }

    const incomplete =
      unreachable.length > 0 || silent.length > 0 || couldNotRun.length > 0 || Boolean(configError);
    const projectChosen = chosenByConfig({ controls, configFile, unreachable, silent, couldNotRun });
    const localWarning = localWarningFor({ preCommit, ci: runningInCi(env), factory, incomplete, configError, projectChosen, couldNotRun, failures: r.failures });
    const verdict = incomplete ? EXIT.INCOMPLETE : r.failures.length ? EXIT.BLOCKED : EXIT.CLEAN;
    const advice = couldNotRun.map((line) => couldNotRunAdvice(line, { chosen: projectChosen.map((p) => p.line).filter(Boolean) }));
    // One row per check, printed last (lib/summary.mjs): the run at a glance, from the lines above.
    const summary = summaryRows({
      ran: r.ran, failures: r.failures, advisories: r.advisories, couldNotRun, inapplicable, records: r.records || [],
      checkOf: r.checkOf, advice, unreachable: [...unreachable, ...silent], configError,
    });
    return {
      factory: factoryReport,
      projectDir,
      // As it was given, for the line pointing at `wolfproof review`, which the reader may run as is.
      projectArg: projectDirArg,
      taskFile: taskFile || null,
      baseline: requirements.baseline,
      scannedAt,
      // End-of-life dates are judged as of this day instead of the clock when it is set, as the corpus
      // does to keep a frozen verdict from ageing. Recorded so a pinned run does not pass for a live one.
      judgedAsOf: setting(env, "TODAY") || null,
      toolchain: await tools,
      // Which sentences of the requirements switched no check on. A gated-off check says only "not
      // checked", so a requirement nothing recognised was otherwise visible nowhere.
      requirementsRead: {
        task: requirementsRead(requirements.taskText, alwaysOnContext),
        baseline: requirementsRead(requirements.baselineText, alwaysOnContext),
      },
      coverage,
      configError,
      controls,
      ran: r.ran,
      failures: r.failures,
      advisories: r.advisories,
      unreachable,
      silent,
      couldNotRun,
      // The same lines, each with whether it is about this machine rather than the project, and what to
      // do: the reading an agent needs to tell "install something here" from "change the code". A line
      // about a control the project's configuration names is the project's, whatever its class.
      couldNotRunAdvice: advice,
      summary,
      inapplicable,
      exempt: r.exempt || [],
      reviewed: r.reviewed || [],
      reviewable: r.reviewable || [],
      known: r.known || [],
      knownSources: [...new Set((r.known || []).map((k) => k.source))],
      knownEntries: r.knownEntries || [],
      staleKnown: r.staleKnown || [],
      judgedKnown: r.judgedKnown || [],
      records: r.records || [],
      relocked: r.relocked || [],
      incomplete,
      localWarning,
      // The verdict, which --pre-commit does not change: a reader of the JSON that checks this field
      // alone must never read could-not-run as a pass.
      exitCode: verdict,
      // What the process returns. Differs from the verdict only under localWarning.
      processExit: localWarning ? EXIT.CLEAN : verdict,
    };
  }
}

/**
 * The local hook only: part of the gate could not run, every part that could not run is a part of
 * the gate this machine lacks (lib/could-not-run-classes.mjs), and nothing that ran blocks, so the
 * commit goes through with a warning. Decided by how the gate was run (--pre-commit, which the hook
 * passes and factory mode refuses), and not where the environment says it is CI, which gets CI's
 * verdict whatever flag it passed. Everything else that could not run blocks as it does in CI: a
 * file too large to read, a scan that timed out, a suite that did not finish, a check that crashed,
 * a control the project's configuration names, a configuration that could not be read. The work
 * under check can bring each of those about. CI runs without --pre-commit, so the same tree is exit
 * 3 there whatever the reason.
 */
export function localWarningFor({ preCommit, ci = false, factory, incomplete, configError, projectChosen = [], couldNotRun = [], failures = [] }) {
  const machineOnly = couldNotRun.every((c) => machineClassOf(c) !== null);
  return Boolean(preCommit && !ci && !factory && incomplete && !configError && projectChosen.length === 0 && machineOnly && failures.length === 0);
}

/**
 * What did not run because of a control the project's own config names (controls.<name>): the
 * config can point a control at a file that does not exist, at one that never answers, or at one
 * that answers with whatever it likes, and the work under check can edit the config. So such a
 * control that did not run, and every could-not-run line about a tool it provides, whatever class
 * the line has, is the project switching a check off, and never a warning.
 */
export function chosenByConfig({ controls = [], configFile, unreachable = [], silent = [], couldNotRun = [] }) {
  const named = controls.filter((c) => c.source?.startsWith(`${configFile} controls.`));
  const fromNamed = (line) => named.some((c) => (c.provides || []).some((tool) => line.startsWith(`${tool}:`) || line.startsWith(`${tool}(`)));
  return [
    ...[...unreachable, ...silent].filter((u) => named.some((c) => c.name === u.name)),
    ...couldNotRun.filter(fromNamed).map((line) => ({ line })),
  ];
}

/** Whether the environment says it is CI: CI or GITHUB_ACTIONS set, to anything but false or 0. */
export function runningInCi(env) {
  return ["CI", "GITHUB_ACTIONS"].some((k) => env[k] !== undefined && env[k] !== "" && !/^(false|0)$/i.test(env[k]));
}

export const CI_PRE_COMMIT_WARNING =
  "wolfproof: WARNING: --pre-commit is for the local pre-commit hook, and this looks like CI, so it is\n" +
  "           ignored for the verdict: a check that could not run exits 3, as in CI. Run the gate in CI\n" +
  "           without --pre-commit.";

// What the local hook prints when it lets a commit through that part of the gate could not check.
export const LOCAL_WARNING =
  "WARNING         : part of the gate is not on this machine (above), and nothing that ran blocks,\n" +
  "                  so the pre-commit hook lets this commit through. It carries work those checks\n" +
  "                  have not judged. CI runs the gate without --pre-commit and exits 3 on the same\n" +
  "                  tree until they can run there.\n";

function human(result) {
  const out = [];
  out.push(`project        : ${result.projectDir}`);
  out.push(`task text      : ${result.taskFile || (result.baseline ? "NONE — the baseline only" : "NONE — checks gated on the task will report as not checked")}`);
  if (result.baseline) out.push(`baseline       : ${result.baseline}`);
  const taskRead = result.requirementsRead?.task;
  if (taskRead) {
    out.push(
      `task sentences : ${taskRead.sentences}, ${taskRead.read} read by a check, ` +
        `${taskRead.covered.length ? `${taskRead.covered.length} covered by an always-on check, ` : ""}` +
        `${taskRead.unread.length} by none${taskRead.unread.length ? " (--json lists them)" : ""}`
    );
  }
  for (const c of result.controls) {
    const v = c.entry ? (c.version ? `v${c.version}` : "v?").padEnd(8) : "";
    out.push(`control        : ${c.name.padEnd(16)} ${v}${c.entry ? c.source : `NOT RESOLVED — ${c.error}`}`);
  }
  out.push(`validators run : ${result.ran.join(", ")}\n`);

  // Printed before the verdict, deliberately. A reader who stops at "BLOCKING: none" must not be
  // able to miss that a control was absent.
  if (result.configError) out.push(`!! ${result.configError}\n`);
  if (result.unreachable.length) {
    out.push(`!! ${result.unreachable.length} CONTROL(S) COULD NOT BE REACHED — this run is INCOMPLETE`);
    for (const u of result.unreachable) out.push(`   - ${u.name}: ${u.why} — ${u.provides.join(", ")} did NOT run`);
    out.push("");
  }
  if (result.silent.length) {
    out.push(`!! ${result.silent.length} CONTROL(S) CONNECTED AND WERE NEVER CALLED — this run is INCOMPLETE`);
    for (const s of result.silent) out.push(`   - ${s.name} connected, but ${s.provides.join(", ")} was never called`);
    out.push("   A server that starts and is never asked anything reports nothing, which is");
    out.push("   indistinguishable from a server that found nothing.");
    out.push("");
  }
  // A baseline is requirements set from outside the project, by someone who meant every sentence. A
  // sentence of it that no check reads is one the project is not being held to, and the person who
  // wrote it is not the one reading the task file -- so each is printed, above the verdict.
  const baselineUnread = result.requirementsRead?.baseline?.unread || [];
  const baselineCovered = result.requirementsRead?.baseline?.covered || [];
  if (baselineUnread.length) {
    out.push(`!! ${baselineUnread.length} BASELINE SENTENCE(S) NO CHECK READ — the project is not held to these:`);
    for (const s of baselineUnread) out.push(`   - line ${s.line}: ${s.text}${s.notCoveredBecause ? ` (${s.notCoveredBecause})` : ""}`);
    out.push("");
  }
  // Not a warning: each of these is something a check that runs on every project blocks on, and it
  // read this project's code. Listed so the reader can see the baseline was accounted for.
  if (baselineCovered.length) {
    out.push("baseline covered by an always-on check:");
    for (const s of baselineCovered) out.push(`   - line ${s.line}: ${s.text} — ${s.coveredBy}`);
    out.push("");
  }
  // Above the verdict for the same reason as the lines before it: a Rust project exited 0, and the
  // only sign that none of its code was read was one advisory among several.
  const notRead = coverageLine(result.coverage);
  if (notRead) out.push(`!! ${notRead}\n`);

  if (result.couldNotRun.length) {
    out.push(`!! ${result.couldNotRun.length} CHECK(S) COULD NOT RUN — this run is INCOMPLETE`);
    for (const [i, c] of result.couldNotRun.entries()) {
      out.push(`   - ${c}`);
      const note = result.couldNotRunAdvice?.[i]?.note;
      if (note) out.push(`     ${note}`);
    }
    out.push("   The code was not checked. That is not the same as the code being fine.");
    out.push("");
  }

  for (const i of result.inapplicable || []) {
    out.push(`not applicable  : ${i.tool} — ${i.why}`);
  }
  for (const e of result.exempt || []) {
    out.push(`exempt          : ${e.path} — ${e.reason} (${e.marker})`);
  }
  // A reviewed finding is listed on every run with its reason: a review hides a finding from the
  // verdict, never from the reader.
  for (const r of result.reviewed || []) {
    out.push(`reviewed        : ${r.line}`);
  }
  // Known findings are counted, not listed: a legacy repository's snapshot holds hundreds.
  if ((result.known || []).length) out.push(`known           : ${knownLine(result.known.length, result.knownSources)}`);
  if ((result.inapplicable || []).length || (result.exempt || []).length || (result.reviewed || []).length || (result.known || []).length) out.push("");

  // What factory mode compared against and what it decided, above the verdict for the same reason as
  // everything else here. The decisions themselves are in BLOCKING and in the could-not-run list.
  if (result.factory) {
    const f = result.factory;
    const n = (s) => f.grants.filter((g) => g.status === s).length;
    out.push(
      `factory        : base ${f.base.ref}${f.base.sha ? ` (${f.base.sha.slice(0, 12)})` : " — NOT RESOLVED"}; ` +
        `allowlist ${f.allowlist ? f.allowlist.file : "none"}; policy ${f.policy || "none, the defaults"}`
    );
    if (f.grants.length) {
      out.push(`factory grants : ${n("pre-existing")} predate the change, ${n("allowlisted")} allowlisted, ${n("added")} added by it`);
    }
    if (f.commits) out.push(`factory commits: ${commitsLine(f.commits)}`);
    for (const line of dependencyLines(f.dependencies)) out.push(`factory deps   : ${line}`);
    for (const note of f.notes) out.push(`factory note   : ${note}`);
    for (const i of f.allowlist?.ignored || []) out.push(`factory note   : allowlist entry ignored — it ${i.why}: ${JSON.stringify(i.entry)}`);
    out.push(
      `factory advisories: ${f.advisories.blocked} blocked, ${f.advisories.incomplete} made the run incomplete, ` +
        `${f.advisories.dropped} counted and not blocking (--json lists each with its class)`
    );
    out.push("");
  }

  const qualifier = result.incomplete ? " FROM THE CHECKS THAT RAN (see above)" : "";
  out.push(`BLOCKING        : ${result.failures.length ? result.failures.length : `none${qualifier}`}\n`);
  for (const f of result.failures) out.push(`  - ${f}\n`);
  // The report prints no IDs -- one line can hold several findings -- so it says where they are.
  const reviewable = result.failures.length ? (result.reviewable || []).length : 0;
  const viaCodeql = (result.reviewable || []).some((id) => id.startsWith("codeql:"));
  if (reviewable) out.push(`reviewable      : ${reviewableLine(reviewable, result.projectArg ?? result.projectDir, viaCodeql)}\n`);
  out.push(`advisory        : ${result.advisories.length || "none"}\n`);
  for (const a of result.advisories) out.push(`  · ${a}\n`);
  // Last, so it is what the reader sees when the run ends. Every line it counts is printed above.
  const table = summaryLines(result.summary || []);
  if (table.length) out.push(`${table.join("\n")}\n`);
  if (result.localWarning) out.push(LOCAL_WARNING);
  return out.join("\n");
}

/**
 * What the dependency rule decided, and what it did not read: one line for the counts, one for each
 * manifest of an ecosystem it does not read that the change wrote. action.yml prints the same.
 */
export function dependencyLines(d) {
  if (!d) return [];
  const out = [];
  const blocking = d.findings.filter((x) => x.blocking).length;
  const approved = d.findings.length - blocking;
  if (d.findings.length) out.push(`${d.findings.length} added by this change need approval: ${blocking} blocking, ${approved} approved by the allowlist`);
  // A file's name is the repository's text: a control character in it does not get to start a line.
  for (const n of d.notRead) out.push(`not checked by this rule: ${String(n.path).replace(/[\x00-\x1f\x7f]/g, "?")} (${n.ecosystem})`);
  return out;
}

function machine(result) {
  return JSON.stringify(
    {
      project: result.projectDir,
      taskFile: result.taskFile,
      baseline: result.baseline,
      // Null unless --factory: the base compared against, every self-granted loosening with whether
      // it predates the change, and each advisory's class and what factory mode did with it.
      factory: result.factory,
      scannedAt: result.scannedAt,
      judgedAsOf: result.judgedAsOf,
      // Per requirement text: sentences, how many a check read, and the ones none did.
      requirementsRead: result.requirementsRead,
      notRead: result.coverage.unread,
      // Files a check that reads their kind skipped: over the size limit, or unreadable. `code`
      // marks the ones that are could-not-run; `coverage` below is the line for the rest.
      skippedFiles: result.coverage.skipped,
      // Code files over the size limit the checks read without their longest string literals, with
      // how many were left out. Read, so not in skippedFiles; named in the `coverage` line.
      readWithoutLiterals: result.coverage.literals,
      // Directories no check could list, so nothing under them was read: could-not-run, or, with
      // `ignored`, ones git ignores and tracks nothing under, which are the `coverage` line.
      unreadDirectories: result.coverage.unreadDirs,
      coverage: coverageLine(result.coverage),
      // The verdict. --pre-commit never changes it; see processExit.
      exitCode: result.exitCode,
      // What the process returned: the verdict, except under localWarning, where it is 0.
      processExit: result.processExit ?? result.exitCode,
      incomplete: result.incomplete,
      // True only under --pre-commit, where an incomplete run with nothing blocking exits 0 while
      // exitCode stays 3.
      localWarning: Boolean(result.localWarning),
      // A configuration that could not be read makes the run incomplete on its own, and is said here
      // as the human report says it: a reader of this document could not otherwise tell why.
      configError: result.configError || null,
      blocking: result.failures.length,
      controls: result.controls.map((c) => ({
        name: c.name,
        provides: c.provides,
        resolvedFrom: c.source,
        version: c.version || null,
        entry: c.entry,
        status: !c.entry
          ? "could-not-run"
          : result.unreachable.some((u) => u.name === c.name) || result.silent.some((s) => s.name === c.name)
            ? "could-not-run"
            : "ran",
        error: c.error || null,
      })),
      // Every tool the checks shell out to, null where it is not on PATH.
      toolchain: result.toolchain,
      validatorsRun: result.ran,
      couldNotRun: result.couldNotRun,
      // Parallel to couldNotRun: whether each line is about this machine rather than the project, its
      // class, the fix, and the note both renderers print under it (lib/could-not-run-classes.mjs).
      couldNotRunAdvice: result.couldNotRunAdvice || [],
      // One row per check (lib/summary.mjs): check, name, result, detail, and the counts behind them.
      summary: result.summary || [],
      notApplicable: result.inapplicable,
      exempt: result.exempt,
      reviewed: (result.reviewed || []).map(({ line, ...r }) => r),
      // The IDs of the blocking findings a review can name: what `wolfproof review` lists as BLOCKING.
      reviewable: result.reviewable || [],
      // Findings the snapshot set aside, each with where it is (lib/known.mjs).
      known: result.known || [],
      // One record per finding with an ID: check, file, line, whether it blocks, and whether a
      // review or the snapshot set it aside. A finding without an ID is only in `findings`.
      records: result.records || [],
      findings: result.failures.map((f) => ({ severity: "blocking", message: f })),
      advisories: result.advisories.map((a) => ({ severity: "advisory", message: a })),
    },
    null,
    2
  );
}

const USAGE = `usage: wolfproof <project-dir> [task-file] [--baseline=<file>] [--json] [--pre-commit]
       wolfproof <project-dir> [task-file] --factory --base=<ref> [--allowlist=<file>] [--policy=<file>] ...
       wolfproof init [project-dir] [--hook] [--task <file>] ...   set a project up (--upgrade refreshes it)
       wolfproof review <project-dir> [<finding-id> --reason "..."]   list findings by ID, or mark one reviewed
       wolfproof known <project-dir> [task-file]   snapshot the findings that exist now, so only new ones block
       wolfproof sandbox <project-dir> [task-file]   the gate in a container, for a project you did not write
       wolfproof --version     this release, its four controls, and the scanners on PATH
       wolfproof --help

exit 0 nothing blocking, 1 blocking findings, 2 usage, 3 part of the gate could not run.

controls resolve from, in order: an env var, ${CONFIG_FILE} in the project,
node_modules, then a sibling checkout. A control that resolves from nowhere exits 3.

--factory is for pipelines where no person reviews the change. Nothing the change grants itself
loosens the gate: controls come only from an env var or node_modules, an exemption or opt-out is
honoured only if it existed at --base or the --allowlist approves it, and an advisory that means
"nothing was checked" blocks. --allowlist and --policy are JSON files outside the project.

--reviewed=<file> names findings that have been reviewed, outside the project; the project's own
list is ${REVIEW_FILE}. Each reviewed finding is listed on every run and does not block.

--known=<file> is a snapshot of findings that existed before, outside the project; the project's
own is ${KNOWN_FILE}, written by \`wolfproof known\`. A finding in it is counted and does not block.

--trivy-image=<ref> also scans that container image with the trivy on PATH. A vulnerability at
--trivy-severity (${TRIVY_SEVERITIES.join(", ")}; default HIGH) or above with a fixed version blocks;
the rest are advisories. Without trivy, or when the scan fails, the run exits 3.

--codeql also analyses the source with the codeql on PATH (the bundle, with its query packs), using
the code-scanning suites; Go, Swift and Kotlin are built first with CodeQL's autobuild, which runs
the project's build. A result at error level blocks, the rest are advisories, and a language that
could not be analysed exits 3. CodeQL's licence allows this without GitHub Advanced Security only
for open-source code: see docs/checks.md.`;

/**
 * A factory option's value: undefined when absent, null when given without "=value". `--base` is
 * matched whole, so it is never confused with `--baseline`.
 */
function optionValue(args, name) {
  const a = args.find((x) => x === `--${name}` || x.startsWith(`--${name}=`));
  if (a === undefined) return undefined;
  const v = a.slice(`--${name}=`.length);
  return a.startsWith(`--${name}=`) && v ? v : null;
}

// Every option the gate defines. One it does not is a usage error (lib/cli-flags.mjs); a new option
// goes here as well as where it is read, and a test fails on one the usage text does not name.
export const GATE_OPTIONS = {
  flags: ["--help", "-h", "--version", "--json", "--pre-commit", "--factory", "--codeql"],
  values: ["--baseline", "--base", "--allowlist", "--policy", "--reviewed", "--known", "--trivy-image", "--trivy-severity"],
};

async function main() {
  const args = process.argv.slice(2);
  const json = args.includes("--json");
  // Thrown, since the checks below call it where nothing can wait: the exit is made where main()
  // is awaited, after the output has been written.
  const usageExit = (message) => {
    console.error(`wolfproof: ${message}`);
    if (json) process.stdout.write(`${JSON.stringify({ exitCode: EXIT.USAGE, error: message })}\n`);
    throw new ExitNow(EXIT.USAGE);
  };
  // Before anything is answered, --help and --version included: an option that is not one of the
  // gate's was stepped over, and the run went on in a mode nobody asked for.
  const problems = optionProblems(args, GATE_OPTIONS);
  if (problems.length) usageExit(`${problems.join("; ")}. wolfproof --help lists the options`);
  // What you are on, and which controls that brings with it. Answered before anything else, because
  // the first question during an upgrade is whether the upgrade took -- and "the package moved" is
  // not the same answer as "the controls that will run moved". v1.1.1 is the release where they
  // did not.
  if (args.includes("--help") || args.includes("-h")) {
    console.log(USAGE);
    await exitWhenWritten(EXIT.CLEAN);
  }
  if (args.includes("--version")) {
    const self = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
    console.log(`wolfproof ${self.version}`);
    for (const c of resolveControls(process.cwd())) {
      const v = c.entry ? (c.version ? `v${c.version}` : "v?").padEnd(8) : "".padEnd(8);
      console.log(`  ${c.name.padEnd(16)} ${v}${c.entry ? c.source : `NOT RESOLVED — ${c.error}`}`);
    }
    // The controls are a fraction of what decides a verdict; the scanners they and the checks shell
    // out to are the rest. A missing one is listed as missing -- leaving it out is how a machine
    // without Go came to look like one where Go's checks had passed.
    console.log("tools on PATH");
    for (const [name, v] of Object.entries(await toolchain())) {
      console.log(`  ${name.padEnd(16)} ${v === null ? "not found" : v}`);
    }
    await exitWhenWritten(EXIT.CLEAN);
  }
  // Set by the pre-commit hook `wolfproof init` writes. It disables exactly one check, the one
  // whose premise a commit satisfies by existing; everything else runs, and the skip is reported.
  const preCommit = args.includes("--pre-commit");
  const positional = args.filter((a) => !a.startsWith("--"));
  // Requirement text from outside the project, which the project cannot edit. `=` form only: a
  // separate value would be read as the task file.
  const baselineArg = args.find((a) => a.startsWith("--baseline"));
  if (baselineArg !== undefined && !/^--baseline=.+/.test(baselineArg)) {
    console.error("wolfproof: --baseline takes a file: --baseline=<file>");
    await exitWhenWritten(EXIT.USAGE);
  }
  const baselineFile = baselineArg ? baselineArg.slice("--baseline=".length) : null;
  if (positional.length < 1) {
    console.error(USAGE);
    await exitWhenWritten(EXIT.USAGE);
  }
  // Factory mode. Its options are refused without it rather than ignored: a pipeline that passes an
  // allowlist and forgets --factory believes it is in a mode it is not in.
  const factoryFlag = args.includes("--factory");
  const factoryOptions = { base: optionValue(args, "base"), allowlist: optionValue(args, "allowlist"), policy: optionValue(args, "policy") };
  for (const [name, v] of Object.entries(factoryOptions)) {
    if (v === null) usageExit(`--${name} takes a value: --${name}=<${name === "base" ? "ref" : "file"}>`);
    if (v !== undefined && !factoryFlag) usageExit(`--${name} is a factory-mode option and means nothing without --factory`);
  }
  if (factoryFlag && preCommit) {
    usageExit("--pre-commit is the local hook's, and factory mode has no hook: a check that could not run is exit 3 there, as in CI");
  }
  // A workflow is the project's own file, so it could pass the flag and get exit 0 where CI should
  // stop. Where the environment says CI, the flag does not change the verdict (localWarningFor), and
  // this says so. Not a usage error: a pre-commit service that runs the hook in CI gets CI's verdict,
  // not a crash.
  if (preCommit && runningInCi(process.env)) console.error(CI_PRE_COMMIT_WARNING);
  if (factoryFlag && !factoryOptions.base) {
    usageExit("--factory needs --base=<ref>, the commit the change under test is compared with: a pull request's base, or the commit before a push");
  }
  const factory = factoryFlag
    ? { base: factoryOptions.base, allowlistFile: factoryOptions.allowlist || null, policyFile: factoryOptions.policy || null }
    : null;
  const reviewedFile = optionValue(args, "reviewed");
  if (reviewedFile === null) usageExit("--reviewed takes a file: --reviewed=<file>");
  const knownFile = optionValue(args, "known");
  if (knownFile === null) usageExit("--known takes a file: --known=<file>");
  const trivyImage = optionValue(args, "trivy-image");
  const trivySeverity = optionValue(args, "trivy-severity");
  if (trivyImage === null) usageExit("--trivy-image takes an image: --trivy-image=<ref>");
  if (trivySeverity === null) usageExit(`--trivy-severity takes one of ${TRIVY_SEVERITIES.join(", ")}: --trivy-severity=HIGH`);
  if (trivySeverity !== undefined && trivyImage === undefined) usageExit("--trivy-severity means nothing without --trivy-image");
  if (trivySeverity !== undefined && !TRIVY_SEVERITIES.includes(trivySeverity.toUpperCase())) {
    usageExit(`--trivy-severity is one of ${TRIVY_SEVERITIES.join(", ")}, not ${JSON.stringify(trivySeverity)}`);
  }
  const trivy = trivyImage ? { image: trivyImage, severity: (trivySeverity || "HIGH").toUpperCase() } : null;
  const codeqlArg = args.find((a) => a === "--codeql" || a.startsWith("--codeql="));
  if (codeqlArg !== undefined && codeqlArg !== "--codeql") usageExit("--codeql takes no value: --codeql");
  const codeql = codeqlArg !== undefined;
  // A project and a task file, and nothing more, counted after the options that take a value, so
  // `--base HEAD` is told it needs `--base=HEAD`: a third word was dropped without a word, so a
  // mistyped option or a second project went unchecked while the run looked like what was asked.
  if (positional.length > 2) usageExit(`one project and at most one task file, not ${positional.length} arguments: ${positional.slice(2).map((a) => JSON.stringify(a)).join(", ")} ${positional.length === 3 ? "is" : "are"} extra. ${USAGE.split("\n")[0]}`);
  // In --json mode stdout carries exactly one thing: the result document. The validators share
  // their code with the agent loop, which narrates progress to console.log, so a single narration
  // line lands in front of the JSON and makes it unparseable. That is how the corpus first failed
  // on CI -- `[gate] check_dependencies: ... (no lockfile)` wedged ahead of the document, and a
  // SyntaxError pointing at the narration rather than at the gate.
  //
  // Silencing the one line that leaked would leave every other console.log in that shared code one
  // refactor away from doing the same, so stdout is closed to narration for the duration instead.
  // The narration is not discarded -- it goes to stderr, where a human still reads it.
  const narrate = console.log;
  if (json) console.log = (...a) => console.error(...a);
  let result;
  try {
    result = await runGate(positional[0], positional[1], { preCommit, baselineFile, factory, reviewedFile: reviewedFile || null, knownFile: knownFile || null, trivy, codeql });
  } catch (err) {
    if (!(err instanceof UsageError)) throw err;
    console.log = narrate;
    console.error(`wolfproof: ${err.message}`);
    console.error("usage: wolfproof <project-dir> [task-file] [--baseline=<file>] [--json] [--pre-commit]");
    if (json) process.stdout.write(`${JSON.stringify({ exitCode: EXIT.USAGE, error: err.message })}\n`);
    await exitWhenWritten(EXIT.USAGE);
  } finally {
    console.log = narrate;
  }
  // A crash handler that fired while the gate was still running has printed its own document and
  // chosen the exit code.
  if (exiting()) return;
  wroteResult = true;
  process.stdout.write(`${json ? machine(result) : human(result)}\n`);
  // Not process.exit: on a pipe that cut the document at 64 KB (lib/exit-when-written.mjs).
  await exitWhenWritten(result.processExit ?? result.exitCode);
}

// Whether this file was executed rather than imported.
//
// This used `path.resolve(process.argv[1])`, which does not resolve symlinks -- and npm installs a
// bin as a symlink, so `npx agent-gate` had argv[1] pointing at node_modules/.bin/agent-gate while
// import.meta.url pointed at the real file. The comparison was false, main() never ran, and the
// command exited 0 with no output. Silent success, from the entry point of a tool whose whole
// subject is checks that quietly do not run.
//
// Nothing caught it because nothing ran the installed command: the corpus and the GitHub Action
// both invoke `node bin/validate.mjs` by path, which is the one way it worked.
function invokedDirectly() {
  if (!process.argv[1]) return false;
  try {
    return realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    // A path that cannot be resolved is not this file.
    return false;
  }
}

// Anything that escapes main() -- a throw, a rejected promise, an 'error' event nobody listened for
// -- would otherwise end the process with Node's exit 1, which is "blocked".
//
// `init` is handed over before any of that is installed. Setup has its own exit contract -- 70 for
// "failed" -- and the gate's crash handler would turn a setup crash into 3, which means nothing there.
if (invokedDirectly() && process.argv[2] === "init") {
  const { runInit } = await import("./init.mjs").catch(notLoaded);
  // runInit installs its own, with its own code for a crash.
  standDown();
  await runInit(process.argv.slice(3));
} else if (invokedDirectly() && process.argv[2] === "review") {
  // review's contract is 0, 2 and 3, and it had no handler: a throw that escaped it was Node's 1.
  //
  // Its own handler, and not the one from before it started left in place. That one ends the
  // process at once, which is right while nothing has been written and wrong after: measured on
  // b122cf2, a failure delivered while a 214,804-byte list was being flushed gave a reader on a
  // pipe 65,536 bytes of it and exit 3 in place of 0, and after a usage error, 3 in place of 2.
  const { runReview } = await import("./review.mjs").catch(notLoaded);
  const crash = (err) => {
    if (exiting()) return reportAfterExitBegan("wolfproof review", err);
    process.stderr.write(
      `wolfproof review: the command itself failed: ${(err && err.stack) || err}\n` +
        `Exit 3: it did not finish. If it was writing an entry, read the file before committing it.\n`
    );
    exitWhenWritten(EXIT.INCOMPLETE);
  };
  process.on("uncaughtException", crash);
  process.on("unhandledRejection", crash);
  standDown();
  await exitWhenWritten(await runReview(process.argv.slice(3)));
} else if (invokedDirectly() && process.argv[2] === "known") {
  // known's contract is 0, 2 and 3. A throw that escaped it -- the build check's walk over a
  // directory it could not list did -- ended the process with Node's 1, a code it does not have and
  // the gate's "blocked". The command ran the gate and did not finish, so 3, said as the gate says it.
  const crash = (err) => {
    if (exiting()) return reportAfterExitBegan("wolfproof known", err);
    process.stderr.write(
      `wolfproof known: the command itself failed: ${(err && err.stack) || err}\n` +
        `Exit 3: it did not finish. Read the change to ${KNOWN_FILE} before committing it, if there is one.\n`
    );
    exitWhenWritten(EXIT.INCOMPLETE);
  };
  process.on("uncaughtException", crash);
  process.on("unhandledRejection", crash);
  standDown();
  const { runKnown } = await import("./known.mjs");
  await exitWhenWritten(await runKnown(process.argv.slice(3), { gate: { runGate, UsageError } }));
} else if (invokedDirectly() && process.argv[2] === "sandbox") {
  // sandbox's contract is the gate's. A throw that escaped it is a gate that did not run: 3.
  const crash = (err) => {
    if (exiting()) return reportAfterExitBegan("wolfproof sandbox", err);
    process.stderr.write(`wolfproof sandbox: the command itself failed: ${(err && err.stack) || err}\nExit 3: the project was not checked.\n`);
    exitWhenWritten(EXIT.INCOMPLETE);
  };
  process.on("uncaughtException", crash);
  process.on("unhandledRejection", crash);
  standDown();
  const { runSandbox } = await import("./sandbox.mjs").catch(notLoaded);
  await exitWhenWritten(await runSandbox(process.argv.slice(3)));
} else if (invokedDirectly()) {
  const json = process.argv.includes("--json");
  const crash = (err) => {
    // One document on stdout and one exit code. A failure after the exit has begun gets neither,
    // and is said on stderr.
    if (exiting()) return reportAfterExitBegan("wolfproof", err);
    const r = failClosed(err, { json, wroteResult });
    if (r.stdout) process.stdout.write(r.stdout);
    process.stderr.write(r.stderr);
    exitWhenWritten(r.code);
  };
  process.on("uncaughtException", crash);
  process.on("unhandledRejection", crash);
  standDown();
  try {
    await main();
  } catch (err) {
    if (err instanceof ExitNow) await exitWhenWritten(err.code);
    else crash(err);
  }
}
