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
// out of memory, or did not finish in time, is 3, with a line starting "sandbox:".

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

// Inside the container: where the project and the task are, and the limits.
const PROJECT_AT = "/project";
const TASK_AT = "/task/task.txt";
const WORK_AT = "/work";
const LIMITS = { memory: "4g", cpus: "2", pids: "512", tmp: "2g", work: "4g" };
const DEFAULT_TIMEOUT_S = 60 * 60;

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

/** The container's paths as this machine's: /work and /project as the project, the task as given. */
export function hostPaths(s, { project, task }) {
  let out = String(s);
  if (task) out = out.split(TASK_AT).join(task);
  return out.replace(/(?<![\w./-])\/(?:work|project)(?=\/|$|[^\w.-])/g, project);
}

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
export function dockerRunArgs({ project, task, network, imageId, name, passed, env = process.env }) {
  const argv = [
    "run", "--rm", "--pull=never", "--name", name,
    "--network", network === "full" ? "bridge" : "none",
    "--read-only",
    "--tmpfs", `/tmp:rw,exec,size=${LIMITS.tmp},mode=1777`,
    // The sandbox user's own: git refuses a work tree whose top belongs to another user (root, for a
    // tmpfs by default), and the entrypoint's copy could not set its times.
    "--tmpfs", `${WORK_AT}:rw,exec,size=${LIMITS.work},uid=10001,gid=10001,mode=0700`,
    "--mount", `type=bind,${mountField(`src=${project}`)},dst=${PROJECT_AT},readonly`,
  ];
  if (task) argv.push("--mount", `type=bind,${mountField(`src=${task}`)},dst=${TASK_AT},readonly`);
  argv.push(
    "--user", "10001:10001", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
    "--pids-limit", LIMITS.pids, "--memory", LIMITS.memory, "--memory-swap", LIMITS.memory, "--cpus", LIMITS.cpus,
    "-e", "HOME=/tmp/home",
  );
  for (const s of PASSED_SETTINGS) {
    const v = setting(env, s);
    if (v !== undefined) argv.push("-e", `WOLFPROOF_${s}=${v}`);
  }
  argv.push(imageId, PROJECT_AT, ...(task ? [TASK_AT] : []), ...passed);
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
export function containerProblem({ code, signal, error, timedOut, timeoutS, stderr }) {
  const tail = escapeControls(String(stderr || "").trim().split("\n").slice(-3).join(" ").slice(0, 400));
  if (timedOut) return `the run did not finish within ${timeoutS}s and was stopped, so the project was not fully checked. WOLFPROOF_SANDBOX_TIMEOUT sets the limit, in seconds.`;
  if (error) return `docker could not be run (${error.code || error.message})`;
  if (code === null) return `docker ended by signal ${signal || "unknown"} before the gate finished`;
  if (code >= 0 && code <= 3) return null;
  if (code === 125) return `docker could not start the container${tail ? ` — ${tail}` : ""}`;
  if (code === 126 || code === 127) return `the image's entrypoint could not be run${tail ? ` — ${tail}` : ""}`;
  if (code === 137) return `the container was killed before the gate finished: it used its ${LIMITS.memory} of memory, or something stopped it`;
  return `the container ended with exit ${code}, which is not one of the gate's, so the gate did not finish${tail ? ` — ${tail}` : ""}`;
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
  const timeoutS = Number(setting(env, "SANDBOX_TIMEOUT")) || DEFAULT_TIMEOUT_S;
  const sandbox = { image: o.image, digest: null, network: o.network };

  // The report when the gate did not give one: one could-not-run line, as the gate writes them.
  const incomplete = async (why) => {
    const line = `sandbox: ${why}`;
    if (json) {
      await write(err, `${line}\n`);
      // could-not-run: sandbox-not-run
      await write(out, `${JSON.stringify({ exitCode: EXIT.INCOMPLETE, blocking: 0, findings: [], advisories: [], couldNotRun: [line], sandbox })}\n`);
    } else {
      await write(out, `COULD NOT RUN\n  ${line}\n`);
    }
    return EXIT.INCOMPLETE;
  };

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

  const name = `wolfproof-sandbox-${randomBytes(6).toString("hex")}`;
  const argv = dockerRunArgs({ project, task, network: o.network, imageId, name, passed: o.passed, env });
  const unpassed = Object.keys(env)
    .filter((k) => k.startsWith("WOLFPROOF_") && env[k] !== "" && k !== "WOLFPROOF_SANDBOX_TIMEOUT" && !PASSED_SETTINGS.includes(k.slice("WOLFPROOF_".length)))
    .sort();
  await write(err, `${shellLine(["docker", ...argv])}\n`);
  if (unpassed.length) await write(err, `sandbox: not passed into the container, since each names something on this machine: ${unpassed.join(", ")}\n`);
  if (o.network === "full") await write(err, `${FULL_NETWORK_WARNING}\n`);

  const result = await new Promise((resolve) => {
    const child = spawn("docker", argv, { env, stdio: ["ignore", "pipe", "pipe"] });
    let stdout = "";
    let stderr = "";
    let timedOut = false;
    child.stdout.on("data", (d) => (stdout += d));
    // The gate's progress, a line at a time as it comes, with the container's paths as this machine's.
    let pending = "";
    const shown = (text) => err.write(escapeControls(hostPaths(text, { project, task })));
    child.stderr.on("data", (d) => {
      stderr += d;
      pending += d;
      const end = pending.lastIndexOf("\n");
      if (end >= 0) {
        shown(pending.slice(0, end + 1));
        pending = pending.slice(end + 1);
      }
    });
    child.stderr.on("end", () => pending && shown(pending));
    const timer = setTimeout(() => {
      timedOut = true;
      spawnSync("docker", ["kill", name], { env, stdio: "ignore", timeout: 60_000, killSignal: "SIGKILL" });
      child.kill("SIGKILL");
    }, timeoutS * 1000);
    child.on("error", (error) => {
      clearTimeout(timer);
      resolve({ error, stdout, stderr });
    });
    child.on("close", (code, signal) => {
      clearTimeout(timer);
      resolve({ code, signal, stdout, stderr, timedOut });
    });
  });

  const problem = containerProblem({ ...result, timeoutS });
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
    const shown = mapStrings(doc, (s) => hostPaths(s, { project, task }));
    await write(out, `${JSON.stringify({ ...shown, sandbox })}\n`);
    return result.code;
  }
  await write(out, `sandbox: ${o.image} (${imageId}), network: ${o.network}\n`);
  await write(out, escapeControls(hostPaths(result.stdout, { project, task })));
  return result.code;
}
