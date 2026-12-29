/**
 * spawnSync for a command that starts others, with nothing it started left when it ends.
 *
 * spawnSync's time limit stops the one process it started. Semgrep is three: `semgrep` runs the scan in
 * `semgrep-core`, which was left running after a timeout, taking the processor from the smaller batches
 * tried next. So the command gets a process group of its own, and the whole group is stopped. Out of the
 * terminal's group it no longer gets Ctrl-C, and nothing here runs while spawnSync waits, so a small
 * process of ours (run-group-child.mjs) starts it, and stops it when this process is gone.
 */
import { spawnSync } from "child_process";
import path from "path";
import { fileURLToPath } from "url";

const CHILD = path.join(path.dirname(fileURLToPath(import.meta.url)), "run-group-child.mjs");
// The limit is kept in the child process. This is for one that does not answer.
const GRACE_MS = 10_000;

/** What spawnSync would return for `command`: { stdout, stderr, status, signal, error }. */
export function runGroup(command, args, { timeoutMs, env = process.env, maxBuffer, graceMs = GRACE_MS, child = CHILD }) {
  const r = spawnSync(process.execPath, [child, String(process.pid), String(timeoutMs), command, ...args], {
    encoding: "utf8",
    env,
    timeout: timeoutMs + graceMs,
    killSignal: "SIGKILL",
    // Out of this group too: SIGKILL to all of it, as a harness sends at its own time limit, would take
    // the one process that can stop the command. Node takes this for spawnSync and does not document it.
    detached: true,
    maxBuffer,
    stdio: ["ignore", "pipe", "pipe", "pipe"],
  });
  const said = Object.assign({}, ...(r.output?.[3] || "").split("\n").filter(Boolean).map((line) => JSON.parse(line)));
  const failed = (code) => Object.assign(new Error(`spawnSync ${command} ${code}`), { code });
  const out = { stdout: r.stdout, stderr: r.stderr, status: null, signal: null };
  if (said.ended && !r.error) {
    const { status, signal, code } = said.ended;
    return { ...out, status, signal, ...(code ? { error: failed(code) } : {}) };
  }
  // Stopped before it could stop the group itself.
  if (said.group && !said.ended) {
    try {
      process.kill(-said.group, "SIGKILL");
    } catch {
      // Already gone.
    }
  }
  if (r.error) return { ...out, signal: r.signal, error: failed(r.error.code || r.error.message) };
  return { ...out, status: r.status, signal: r.signal };
}
