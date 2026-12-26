// wolfproof sandbox: the gate, run inside a container, for a project whose code you did not write.
//
//   wolfproof sandbox <project-dir> [task-file] [--network=none|full] [--image=<ref>] [gate options]
//
// The gate runs a project's tests and builds, and so the project's code. Here that happens in a
// container built from sandbox/Dockerfile: the project mounted read-only and copied into memory, no
// network unless --network=full, no home directory, no Docker socket, no capabilities, and CPU,
// memory, processes and time capped. The `docker run` line is printed first, and is all this does.
//
// It never builds or pulls the image. A missing image is exit 3, with the command that builds it.
//
// Exit codes are the inner gate's: 0, 1, 2, 3. A container that could not start, was killed or ran
// out of memory, or did not finish in time, is 3, with a line starting "sandbox:". So is a run this
// command was told to stop (Ctrl-C, SIGTERM, SIGHUP): the container is stopped with it.

import { existsSync, readFileSync, statSync } from "fs";
import { randomBytes } from "crypto";
import { spawn, spawnSync } from "child_process";
import path from "path";
import { fileURLToPath } from "url";

import { optionProblems } from "../lib/cli-flags.mjs";
import { setting } from "../lib/settings.mjs";

const EXIT = { OK: 0, BLOCKED: 1, USAGE: 2, INCOMPLETE: 3 };
const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const VERSION = JSON.parse(readFileSync(path.join(ROOT, "package.json"), "utf8")).version;
export const DEFAULT_IMAGE = `wolfproof-sandbox:${VERSION}`;
const USAGE =
  "usage: wolfproof sandbox <project-dir> [task-file] [--network=none|full] [--image=<ref>] " +
  "[--json] [--pre-commit] [--factory --base=<sha>] [--codeql]";

/**
 * Where the project, its copy and the task are inside the container. Named with the run's own random
 * `token`, so that a path in the report that is the container's can be told from the project's own
 * text: "/project" and "/work" are also routes, and a finding's ID holds its route.
 */
export const containerPaths = (token) => ({
  project: `/wolfproof-project-${token}`,
  work: `/wolfproof-work-${token}`,
  task: `/wolfproof-task-${token}/task.txt`,
});
/**
 * Who the container runs as: whoever runs this, so that it can read what they can. A bind mount on
 * Linux keeps the files' owners and modes, and a .env is often its owner's alone. Not root, nor
 * root's group: for root, and where there are no such numbers, an id of the image's own.
 */
export function containerUser({ uid, gid } = { uid: process.geteuid?.(), gid: process.getegid?.() }) {
  if (!uid) return { uid: IMAGE_ID, gid: IMAGE_ID };
  return { uid, gid: gid || IMAGE_ID };
}
const IMAGE_ID = 10001;
const LIMITS = { memory: "4g", cpus: "2", pids: "512", tmp: "2g", work: "4g" };
const DEFAULT_TIMEOUT_S = 60 * 60;
// The most a timer here can hold, in seconds (2^31 - 1 ms): setTimeout fires at once past it.
const MAX_TIMEOUT_S = 2147483;
// The container ends itself this much later (sandbox/entrypoint.sh), for a run whose command is gone:
// killed outright, it cannot stop its container.
const INSIDE_GRACE_S = 60;
/** How long `docker run`'s output is waited for once its container is stopped. */
const CLOSE_GRACE_MS = 3000;
/** How long a container that `docker run` was asked for, and docker does not have yet, is waited for. */
const CREATE_WAIT_MS = 60_000;
/**
 * Whether `docker rm -f` found no container: it names what it removes on stdout, and for one that is not
 * there it exits 0 saying nothing (Docker 29) or that there is no such container (before it).
 */
const notThere = ({ status, out, why }) => (status === 0 && !out.trim()) || /no such container/i.test(why);
const STOP_SIGNALS = ["SIGINT", "SIGTERM", "SIGHUP"];

/** How long the run may take, in seconds: WOLFPROOF_SANDBOX_TIMEOUT, or an hour. */
export function sandboxTimeout(env) {
  const v = setting(env, "SANDBOX_TIMEOUT");
  if (v === undefined) return { seconds: DEFAULT_TIMEOUT_S };
  const seconds = /^\s*[1-9]\d*\s*$/.test(v) ? Number(v) : NaN;
  if (!(seconds <= MAX_TIMEOUT_S)) return { error: `WOLFPROOF_SANDBOX_TIMEOUT is ${JSON.stringify(v)}, which is not a whole number of seconds from 1 to ${MAX_TIMEOUT_S}, so the sandbox was not started.` };
  return { seconds };
}

// The gate's own options that mean the same inside: passed on as they are.
const PASSED_FLAGS = ["--json", "--pre-commit", "--factory", "--codeql"];
const PASSED_VALUES = ["--base"];
// The gate's options that name a file or an image on this machine, which the container cannot see.
const NOT_IN_SANDBOX = ["--baseline", "--allowlist", "--policy", "--reviewed", "--known", "--trivy-image", "--trivy-severity"];
// The settings passed into the container. The others name a path or a program on this machine.
export const PASSED_SETTINGS = ["TEST_TIMEOUT", "TODAY", "REQUIRE_SCANNERS", "DOCKER_TIMEOUT_MS"];

const FULL_NETWORK_WARNING =
  "sandbox: --network=full: code the project runs (its tests, its build) can reach any host, this " +
  "machine's own network and host.docker.internal included, and send there whatever is in the " +
  "container, the project's files among it.";

/** A field of `docker run --mount`, which docker reads as CSV: quoted when it has to be. */
const mountField = (s) => (/[",\n]/.test(s) ? `"${s.split('"').join('""')}"` : s);

/** A command line as it can be pasted into a shell. */
const shellLine = (argv) => argv.map((a) => (/^[\w@%+=:,./-]+$/.test(a) ? a : `'${a.split("'").join("'\\''")}'`)).join(" ");

/**
 * Control characters shown as \xNN, so a file name or tool output from the project cannot move the
 * cursor, clear the screen or rewrite what was printed. Newlines and tabs stay.
 */
export const escapeControls = (s) =>
  String(s).replace(/[\x00-\x08\x0b-\x1f\x7f-\x9f]/g, (c) => `\\x${c.charCodeAt(0).toString(16).padStart(2, "0")}`);

/** The container's paths (`at`, from containerPaths) as this machine's: the copy and the project as the project, the task as given. */
export function hostPaths(s, { at, project, task }) {
  let out = String(s);
  if (task) out = out.split(at.task).join(task);
  return out.split(at.work).join(project).split(at.project).join(project);
}

/** JSON with DEL and the C1 controls escaped too, which JSON.stringify leaves as they are. */
const jsonLine = (doc) => `${JSON.stringify(doc).replace(/[\x7f-\x9f]/g, (c) => `\\u00${c.charCodeAt(0).toString(16)}`)}\n`;

function mapStrings(value, f) {
  if (typeof value === "string") return f(value);
  if (Array.isArray(value)) return value.map((v) => mapStrings(v, f));
  if (value && typeof value === "object") return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, mapStrings(v, f)]));
  return value;
}

function parse(args) {
  const problems = optionProblems(args, { flags: ["--help", "-h", ...PASSED_FLAGS], values: ["--network", "--image", ...PASSED_VALUES, ...NOT_IN_SANDBOX] });
  if (problems.length) return { error: `${problems.join("; ")}. ${USAGE}` };
  if (args.includes("--help") || args.includes("-h")) return { help: true };
  const value = (name) => {
    const a = args.filter((x) => x === name || x.startsWith(`${name}=`));
    if (!a.length) return undefined;
    if (a.length > 1) return { error: `${name} is given more than once` };
    return a[0].includes("=") ? a[0].slice(name.length + 1) : { error: `${name} takes a value: ${name}=<value>` };
  };
  for (const name of NOT_IN_SANDBOX) {
    if (args.some((x) => x === name || x.startsWith(`${name}=`))) {
      return { error: `${name} names a file or an image on this machine, which the sandbox cannot see, so it cannot be used with wolfproof sandbox` };
    }
  }
  const network = value("--network") ?? "none";
  if (network.error) return network;
  if (network !== "none" && network !== "full") return { error: `--network is none or full, not ${JSON.stringify(network)}` };
  const image = value("--image") ?? DEFAULT_IMAGE;
  if (image.error) return image;
  if (!image) return { error: "--image takes a value: --image=<ref>" };
  const base = value("--base");
  if (base?.error) return base;
  const positional = args.filter((a) => !a.startsWith("-"));
  if (positional.length < 1 || positional.length > 2) return { error: USAGE };
  const passed = args.filter((a) => PASSED_FLAGS.includes(a) || PASSED_VALUES.some((v) => a.startsWith(`${v}=`)));
  return { project: positional[0], task: positional[1], network, image, passed };
}

/**
 * The `docker run` command, as an argv. `imageId` is the image as inspected, so that what runs is
 * what was looked at.
 */
export function dockerRunArgs({ project, task, network, imageId, name, at, user, timeoutS, passed, env = process.env }) {
  const argv = [
    "run", "--rm", "--pull=never", "--name", name,
    "--network", network === "full" ? "bridge" : "none",
    "--read-only",
    "--tmpfs", `/tmp:rw,exec,size=${LIMITS.tmp},mode=1777`,
    // The sandbox user's own: git refuses a work tree whose top belongs to another user (root, for a
    // tmpfs by default), and the entrypoint's copy could not set its times.
    "--tmpfs", `${at.work}:rw,exec,size=${LIMITS.work},uid=${user.uid},gid=${user.gid},mode=0700`,
    // Where the entrypoint writes that user's account (sandbox/entrypoint.sh).
    "--tmpfs", `/run/wolfproof:rw,size=1m,uid=${user.uid},gid=${user.gid},mode=0755`,
    "--mount", `type=bind,${mountField(`src=${project}`)},dst=${at.project},readonly`,
  ];
  if (task) argv.push("--mount", `type=bind,${mountField(`src=${task}`)},dst=${at.task},readonly`);
  argv.push(
    "--user", `${user.uid}:${user.gid}`, "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
    "--pids-limit", LIMITS.pids, "--memory", LIMITS.memory, "--memory-swap", LIMITS.memory, "--cpus", LIMITS.cpus,
    "-e", "HOME=/tmp/home", "-e", `SANDBOX_WORK=${at.work}`, "-e", `SANDBOX_LIMIT_S=${timeoutS + INSIDE_GRACE_S}`,
  );
  for (const s of PASSED_SETTINGS) {
    const v = setting(env, s);
    if (v !== undefined) argv.push("-e", `WOLFPROOF_${s}=${v}`);
  }
  argv.push(imageId, at.project, ...(task ? [at.task] : []), ...passed);
  return argv;
}

/**
 * The command that builds `image`. The build needs the repository's lock file, which a package
 * installed from npm does not carry: from a checkout, it builds that checkout; otherwise from a clone
 * of this release.
 */
export function buildCommand(root, image, version = VERSION) {
  if (existsSync(path.join(root, "sandbox", "Dockerfile")) && existsSync(path.join(root, "package-lock.json"))) {
    return shellLine(["docker", "build", "-t", image, "-f", path.join(root, "sandbox", "Dockerfile"), root]);
  }
  return (
    `${shellLine(["git", "clone", "--depth", "1", "--branch", `v${version}`, "https://github.com/tjwitko/wolfproof", "wolfproof-src"])} && ` +
    shellLine(["docker", "build", "-t", image, "-f", "wolfproof-src/sandbox/Dockerfile", "wolfproof-src"])
  );
}

/** Why a container's exit, or the lack of one, is not the gate's verdict; null when it is. */
export function containerProblem({ code, signal, error, timedOut, stoppedBy, notStopped, timeoutS, stderr, user }) {
  const tail = escapeControls(String(stderr || "").trim().split("\n").slice(-3).join(" ").slice(0, 400));
  const left = notStopped ? ` The container could not be stopped (${escapeControls(notStopped.why)}) and may still be running: docker rm -f ${notStopped.name}` : "";
  if (stoppedBy) return `${stoppedBy} stopped the run before the gate finished, so the project was not fully checked.${left}`;
  if (timedOut) return `the run did not finish within ${timeoutS}s and was stopped, so the project was not fully checked. WOLFPROOF_SANDBOX_TIMEOUT sets the limit, in seconds.${left}`;
  if (error) return `docker could not be run (${error.code || error.message})`;
  if (code === null) return `docker ended by signal ${signal || "unknown"} before the gate finished`;
  if (code >= 0 && code <= 3) return null;
  if (code === 125) return `docker could not start the container${tail ? ` — ${tail}` : ""}`;
  if (code === 126 || code === 127) return `the image's entrypoint could not be run${tail ? ` — ${tail}` : ""}`;
  const unread = code === 96 && String(stderr).match(/^sandbox: copying the project .*Permission denied$/m);
  if (unread) {
    return (
      `the project could not be copied, since the container's user, uid ${user.uid}, cannot read all of it, so nothing was checked. ` +
      `Run it as the user the files belong to${user.uid === IMAGE_ID ? ", which is not root" : ""}, or on a copy that uid ${user.uid} can read. ` +
      escapeControls(unread[0].replace(/^sandbox: /, "").slice(0, 1600))
    );
  }
  if (code === 137) return `the container was killed before the gate finished: it used its ${LIMITS.memory} of memory, or something stopped it`;
  return `the container ended with exit ${code}, which is not one of the gate's, so the gate did not finish${tail ? ` — ${tail}` : ""}`;
}

/**
 * Ends a docker command started detached, and anything it started: `docker` may be a script that runs
 * the real one, which would live on.
 */
function killGroup(child) {
  try {
    process.kill(-child.pid, "SIGKILL");
  } catch {
    // Never started, or already gone.
  }
}

/** Lets go of a command that is not waited for any longer: its open pipes would keep this one alive. */
function letGo(child) {
  child.stdout?.destroy();
  child.stderr?.destroy();
  child.unref();
}

/**
 * Runs docker with `args`, out of the terminal's reach: a second Ctrl-C must not stop what stops the
 * container. Resolves within `capMs`, whatever docker does.
 */
export function docker(args, env, capMs = 60_000) {
  return new Promise((resolve) => {
    const child = spawn("docker", args, { env, detached: true, stdio: ["ignore", "pipe", "pipe"] });
    let out = "";
    let stderr = "";
    const timer = setTimeout(() => {
      killGroup(child);
      letGo(child);
      end(null, `docker did not answer within ${capMs / 1000}s`);
    }, capMs);
    const end = (status, why) => {
      clearTimeout(timer);
      resolve({ status, out, why });
    };
    child.stdout.setEncoding("utf8").on("data", (d) => (out += d));
    child.stderr.setEncoding("utf8").on("data", (d) => (stderr += d));
    child.on("error", (e) => end(null, e.code || e.message));
    child.on("close", (status, signal) => end(status, stderr.trim().split("\n")[0].slice(0, 300) || `docker ended with ${signal || `exit ${status}`}`));
  });
}

/**
 * Stops the container `name` and removes it; null, or why it may still be there. `run` is the
 * `docker run` that was to start it, ended only once that is settled: docker may still be creating the
 * container, and goes on with that when `docker run` is killed. While it runs, a container that is not
 * there is one still to come. Once it has ended by itself, there is none to come.
 */
export async function stopContainer(run, name, env, waitMs = CREATE_WAIT_MS) {
  const by = Date.now() + waitMs;
  try {
    for (;;) {
      const over = run.exitCode !== null;
      const late = Date.now() >= by;
      const said = await docker(["rm", "-f", name], env);
      if (!notThere(said)) {
        // --rm may have got there first.
        return said.status === 0 || /removal of container .* is already in progress/i.test(said.why) ? null : { name, why: said.why };
      }
      if (over) return null;
      if (late) return { name, why: `docker had not created it after ${waitMs / 1000}s` };
      await new Promise((resolve) => setTimeout(resolve, 250));
    }
  } finally {
    killGroup(run);
  }
}

/**
 * Runs the container and waits for it: { code, signal, error, stdout, stderr }, with timedOut or
 * stoppedBy when it was stopped, and notStopped when that may not have worked. `announce` says what is
 * about to run, and `progress` is given the gate's stderr, whole lines at a time.
 */
async function runContainer({ argv, name, env, timeoutS, announce, progress }) {
  // From before anything says there is a run to stop. A signal that arrives while docker is being
  // started waits for that; without a handler it would end this command and not the container.
  let stoppedBy = null;
  let onStop = null;
  const onSignal = (signal) => {
    stoppedBy ??= signal;
    onStop?.();
  };
  for (const s of STOP_SIGNALS) process.on(s, onSignal);
  try {
    await announce();
    if (stoppedBy) return { code: null, stoppedBy, notStopped: null, stdout: "", stderr: "" };
    return await started({ argv, name, env, timeoutS, progress, whenStopped: (f) => (onStop = () => f({ stoppedBy })) });
  } finally {
    for (const s of STOP_SIGNALS) process.off(s, onSignal);
  }
}

function started({ argv, name, env, timeoutS, progress, whenStopped }) {
  return new Promise((resolve) => {
    // A group of its own, so that what it started can be ended with it. Ctrl-C then reaches it through `stop`.
    const child = spawn("docker", argv, { env, detached: true, stdio: ["ignore", "pipe", "pipe"] });
    let stdout = "";
    let stderr = "";
    let pending = "";
    let stopping = null;
    let ended = false;
    const why = {};
    const stop = (reason) => {
      if (stopping) return;
      Object.assign(why, reason);
      stopping = stopContainer(child, name, env);
      // Its `close` waits for every holder of its pipes. Once the container is dealt with, not for long.
      stopping.then(() => setTimeout(() => {
        if (ended) return;
        letGo(child);
        end({ code: null, signal: "SIGKILL" });
      }, CLOSE_GRACE_MS).unref());
    };
    const timer = setTimeout(() => stop({ timedOut: true }), timeoutS * 1000);
    whenStopped(stop);
    // This command ending some other way (its output closed under it) with the container still running.
    // As stopContainer, but for less long: nothing else can happen meanwhile.
    const onExit = () => {
      for (let i = 0; i < 20; i++) {
        const r = spawnSync("docker", ["rm", "-f", name], { env, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], timeout: 60_000, killSignal: "SIGKILL" });
        if (r.error || !notThere({ status: r.status, out: r.stdout, why: r.stderr })) break;
        Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 250);
      }
      killGroup(child);
    };
    process.on("exit", onExit);
    const end = async (result) => {
      if (ended) return;
      ended = true;
      clearTimeout(timer);
      const notStopped = stopping ? await stopping : null;
      process.off("exit", onExit);
      resolve({ ...result, ...why, notStopped, stdout, stderr });
    };
    // Decoded by the stream, so that a character split between two chunks is one character.
    child.stdout.setEncoding("utf8").on("data", (d) => (stdout += d));
    child.stderr.setEncoding("utf8").on("data", (d) => {
      stderr += d;
      pending += d;
      const at = pending.lastIndexOf("\n") + 1;
      if (at) progress(pending.slice(0, at));
      pending = pending.slice(at);
    });
    child.stderr.on("end", () => pending && progress(pending));
    child.on("error", (error) => end({ error }));
    child.on("close", (code, signal) => end({ code, signal }));
  });
}

/**
 * Runs the sandbox. Writes to `out` and `err` and returns the exit code.
 */
export async function runSandbox(args, { env = process.env, out = process.stdout, err = process.stderr } = {}) {
  const o = parse(args);
  // Read here and not from `o`, which is only the error when the arguments are wrong.
  const json = args.includes("--json");
  const write = (stream, s) => new Promise((resolve) => stream.write(s, resolve));
  const usage = async (message) => {
    await write(err, `wolfproof sandbox: ${message}\n`);
    if (json) await write(out, `${JSON.stringify({ exitCode: EXIT.USAGE, error: message })}\n`);
    return EXIT.USAGE;
  };
  if (o.help) {
    await write(out, `${USAGE}\n\nRuns the gate in a container built from sandbox/Dockerfile. See docs/sandbox.md.\n`);
    return EXIT.OK;
  }
  if (o.error) return usage(o.error);
  const project = path.resolve(o.project);
  if (!existsSync(project) || !statSync(project).isDirectory()) return usage(`${o.project} is not a directory`);
  const task = o.task ? path.resolve(o.task) : null;
  if (task && (!existsSync(task) || !statSync(task).isFile())) return usage(`${o.task} is not a file`);
  const sandbox = { image: o.image, digest: null, network: o.network };

  // The report when the gate did not give one: one could-not-run line, as the gate writes them.
  const incomplete = async (why) => {
    const line = `sandbox: ${why}`;
    if (json) {
      await write(err, `${line}\n`);
      // could-not-run: sandbox-not-run
      await write(out, jsonLine({ exitCode: EXIT.INCOMPLETE, blocking: 0, findings: [], advisories: [], couldNotRun: [line], sandbox }));
    } else {
      await write(out, `COULD NOT RUN\n  ${line}\n`);
    }
    return EXIT.INCOMPLETE;
  };

  const limit = sandboxTimeout(env);
  if (limit.error) return incomplete(limit.error);
  const timeoutS = limit.seconds;

  // The image as it is on this machine, never fetched.
  const inspect = spawnSync("docker", ["image", "inspect", "--format", "{{.Id}}", o.image], { encoding: "utf8", env, timeout: 60_000, killSignal: "SIGKILL" });
  if (inspect.error) {
    return incomplete(inspect.error.code === "ENOENT" ? "docker is not installed or not on PATH, so the sandbox could not start." : `docker could not be run (${inspect.error.code || inspect.error.message}), so the sandbox could not start.`);
  }
  const imageId = inspect.status === 0 ? inspect.stdout.trim() : "";
  if (!/^sha256:[0-9a-f]{64}$/.test(imageId)) {
    const why = escapeControls((inspect.stderr || "").trim().split("\n")[0].slice(0, 300));
    if (/Cannot connect to the Docker daemon|Is the docker daemon running/i.test(why)) {
      return incomplete("Docker is installed and its daemon is not running, so the sandbox could not start. Start Docker Desktop, or `colima start`, and run again.");
    }
    if (inspect.status === null) return incomplete("docker did not answer within 60s while looking for the image, so the sandbox could not start.");
    if (inspect.status === 0 || !/no such (image|object)/i.test(why)) {
      return incomplete(`docker could not say whether the image ${o.image} is on this machine (${why || `exit ${inspect.status}`}), so the sandbox could not start.`);
    }
    return incomplete(
      `the image ${o.image} is not on this machine, and wolfproof sandbox never builds or pulls one. ` +
        `Build it with: ${buildCommand(ROOT, o.image)}`
    );
  }
  sandbox.digest = imageId;

  const token = randomBytes(6).toString("hex");
  const name = `wolfproof-sandbox-${token}`;
  const at = containerPaths(token);
  const user = containerUser();
  const here = (s) => hostPaths(s, { at, project, task });
  const argv = dockerRunArgs({ project, task, network: o.network, imageId, name, at, user, timeoutS, passed: o.passed, env });
  const unpassed = Object.keys(env)
    .filter((k) => k.startsWith("WOLFPROOF_") && env[k] !== "" && k !== "WOLFPROOF_SANDBOX_TIMEOUT" && !PASSED_SETTINGS.includes(k.slice("WOLFPROOF_".length)))
    .sort();
  const announce = async () => {
    await write(err, `${shellLine(["docker", ...argv])}\n`);
    if (unpassed.length) await write(err, `sandbox: not passed into the container, since each names something on this machine: ${unpassed.join(", ")}\n`);
    if (o.network === "full") await write(err, `${FULL_NETWORK_WARNING}\n`);
  };

  // The gate's progress as it comes, with the container's paths as this machine's.
  const result = await runContainer({ argv, name, env, timeoutS, announce, progress: (text) => err.write(escapeControls(here(text))) });

  const problem = containerProblem({ ...result, stderr: here(result.stderr), timeoutS, user });
  if (problem) return incomplete(problem);

  if (json) {
    let doc;
    try {
      doc = JSON.parse(result.stdout);
    } catch {
      return incomplete(`the gate in the container exited ${result.code} and its report was not JSON, so it could not be read.`);
    }
    if (!doc || typeof doc !== "object" || doc.exitCode !== result.code) {
      return incomplete(`the gate in the container exited ${result.code}, and its report says ${JSON.stringify(doc?.exitCode)}, so it could not be read.`);
    }
    const shown = mapStrings(doc, here);
    await write(out, jsonLine({ ...shown, sandbox }));
    return result.code;
  }
  await write(out, `sandbox: ${o.image} (${imageId}), network: ${o.network}\n`);
  await write(out, escapeControls(here(result.stdout)));
  return result.code;
}
