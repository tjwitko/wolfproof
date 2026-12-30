/**
 * Runs a command in a process group of its own and stops the whole group at the time limit, on a signal,
 * or when the process that asked for it is gone. Started by run-group.mjs, which reads fd 3.
 */
import { spawn } from "child_process";
import { rmSync, writeSync } from "fs";

const [asker, timeoutMs, remove, command, ...args] = process.argv.slice(2);
const STOP_GRACE_MS = 2000;
const WATCH_MS = 250;

const say = (what) => {
  try {
    writeSync(3, JSON.stringify(what) + "\n");
  } catch {
    // Nobody is left to read it.
  }
};

let timedOut = false;
let stoppedBy = null;
const signalGroup = (signal) => {
  try {
    process.kill(-child.pid, signal);
  } catch {
    // Already gone.
  }
};
// Whatever the signal was, the group gets the one Ctrl-C sends: semgrep removes its temporary files on
// that one, and leaves them on the others.
const stop = (signal) => {
  if (stoppedBy) return;
  stoppedBy = signal;
  signalGroup("SIGINT");
  setTimeout(() => signalGroup("SIGKILL"), STOP_GRACE_MS);
};

const askerGone = () => process.ppid !== Number(asker);
const end = (ended) => {
  say({ ended });
  if (askerGone()) for (const dir of JSON.parse(remove)) rmSync(dir, { recursive: true, force: true });
  process.exit(0);
};
for (const signal of ["SIGINT", "SIGTERM", "SIGHUP"]) process.on(signal, () => stop(signal));
const child = spawn(command, args, { detached: true, stdio: ["ignore", "inherit", "inherit"] });
child.on("error", (e) => end({ status: null, signal: null, code: e.code || e.message }));
child.on("exit", (status, signal) => {
  // Something it started can outlive it, when it was stopped by a signal of its own.
  signalGroup("SIGKILL");
  // Stopped half way is not a result, whatever status the command ends with then.
  if (timedOut) end({ status: null, signal: "SIGKILL", code: "ETIMEDOUT" });
  else end(stoppedBy ? { status: null, signal: stoppedBy } : { status, signal });
});
if (child.pid) {
  say({ group: child.pid });
  setTimeout(() => {
    timedOut = true;
    signalGroup("SIGKILL");
  }, Number(timeoutMs));
  setInterval(() => askerGone() && stop("SIGTERM"), WATCH_MS);
}
