import test from "node:test";
import assert from "node:assert/strict";
import { spawn } from "child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "fs";
import { tmpdir } from "os";
import path from "path";
import { pathToFileURL } from "url";

import { runGroup } from "./run-group.mjs";

const MODULE = pathToFileURL(path.join(import.meta.dirname, "run-group.mjs")).href;
// A command that starts a worker, as semgrep does, and writes both their pids to `pids`. Both end by
// themselves after a minute, so a failing test leaves nothing for long.
const LAST = "setTimeout(() => {}, 60_000);";
const DEAF = `for (const s of ["SIGTERM", "SIGINT", "SIGHUP"]) process.on(s, () => {});`;
const command = ({ then = LAST, worker = LAST } = {}) => `
const { spawn } = require("child_process");
const fs = require("fs");
const w = spawn(process.execPath, ["-e", ${JSON.stringify(`${worker}\nprocess.send?.("up");`)}], { stdio: ["ignore", "inherit", "inherit", "ipc"] });
w.on("message", () => {
  fs.writeFileSync(process.argv[1] + ".part", process.pid + " " + w.pid);
  fs.renameSync(process.argv[1] + ".part", process.argv[1]);
  w.disconnect();
  w.unref();
  ${then}
});`;

const within = async (fn) => {
  const dir = mkdtempSync(path.join(tmpdir(), "run-group-test-"));
  const file = path.join(dir, "pids");
  const pids = () => readFileSync(file, "utf8").split(" ").map(Number);
  try {
    return await fn({ file, pids });
  } finally {
    if (existsSync(file)) for (const pid of pids()) if (alive(pid)) process.kill(pid, "SIGKILL");
    rmSync(dir, { recursive: true, force: true });
  }
};

// Running, and not a zombie: in a container a killed process may never be asked after.
const alive = (pid) => {
  try {
    process.kill(pid, 0);
    return !/^State:\s+Z/m.test(existsSync(`/proc/${pid}/status`) ? readFileSync(`/proc/${pid}/status`, "utf8") : "");
  } catch {
    return false;
  }
};
const until = async (done, ms = 10_000) => {
  for (const by = Date.now() + ms; !done() && Date.now() < by; ) await new Promise((resolve) => setTimeout(resolve, 50));
  return done();
};
const allGone = (pids) => until(() => !pids.some(alive));

const run = (source, file, more) => runGroup(process.execPath, ["-e", source, file], { timeoutMs: 30_000, ...more });

test("at the time limit the command and what it started are stopped, and nothing else is", async () => {
  await within(async ({ file, pids }) => {
    // The same program, started by somebody else.
    const other = spawn(process.execPath, ["-e", LAST, file], { stdio: "ignore" });
    try {
      const r = run(command({ then: DEAF + LAST, worker: DEAF + LAST }), file, { timeoutMs: 3000 });
      assert.equal(r.error?.code, "ETIMEDOUT");
      assert.ok(await allGone(pids()), "still running");
      assert.ok(alive(other.pid), "a process it did not start was stopped");
    } finally {
      other.kill("SIGKILL");
    }
  });
});

test("a command that ends by itself gives what spawnSync gives", () => {
  const r = runGroup(process.execPath, ["-e", 'process.stdout.write("out é"); process.stderr.write("err"); process.exitCode = 7'], { timeoutMs: 30_000 });
  assert.deepEqual(r, { stdout: "out é", stderr: "err", status: 7, signal: null });
  assert.equal(runGroup("sh", ["-c", 'printf %s "$WHO"'], { timeoutMs: 30_000, env: { ...process.env, WHO: "them" } }).stdout, "them");
});

test("not installed, not executable, and too much output are told apart, in spawnSync's words", async () => {
  const missing = runGroup("no-such-command-here", [], { timeoutMs: 30_000 });
  assert.deepEqual([missing.error.code, missing.error.message, missing.signal], ["ENOENT", "spawnSync no-such-command-here ENOENT", null]);
  await within(({ file }) => {
    writeFileSync(file + ".sh", "#!/bin/sh\n", { mode: 0o644 });
    assert.equal(runGroup(file + ".sh", [], { timeoutMs: 30_000 }).error.message, `spawnSync ${file}.sh EACCES`);
  });
  const loud = runGroup(process.execPath, ["-e", 'process.stdout.write("x".repeat(100_000))'], { timeoutMs: 30_000, maxBuffer: 1000 });
  assert.equal(loud.error.code, "ENOBUFS");
});

test("a command stopped by a signal is reported by it, not as slow, and its worker does not outlive it", async () => {
  await within(async ({ file, pids }) => {
    const r = run(command({ then: 'process.kill(process.pid, "SIGKILL");' }), file);
    assert.deepEqual([r.status, r.signal, r.error], [null, "SIGKILL", undefined]);
    assert.ok(await allGone(pids()), "the worker is still running");
  });
});

test("when whoever asked is stopped, alone or with its whole group, the command and its worker are too", async () => {
  const source = `import(${JSON.stringify(MODULE)}).then(({ runGroup }) => runGroup(process.execPath, ["-e", process.argv[1], process.argv[2]], { timeoutMs: 60_000 }))`;
  for (const [signal, group, deaf] of [["SIGTERM", false, false], ["SIGKILL", false, false], ["SIGHUP", true, false], ["SIGINT", true, false], ["SIGINT", true, true], ["SIGQUIT", true, false], ["SIGKILL", true, false], ["SIGKILL", true, true]]) {
    await within(async ({ file, pids }) => {
      const body = deaf ? DEAF + LAST : LAST;
      const asker = spawn(process.execPath, ["-e", source, command({ then: body, worker: body }), file], { detached: true, stdio: "ignore" });
      assert.ok(await until(() => existsSync(file)), "never started");
      process.kill(group ? -asker.pid : asker.pid, signal);
      assert.ok(await allGone(pids()), `still running after ${signal} ${group ? "to the group" : "to it alone"}${deaf ? ", which they ignore" : ""}`);
    });
  }
});

test("a signal to the runner alone stops the command, and is what is reported", async () => {
  await within(async ({ file, pids }) => {
    const r = run(command({ then: 'process.kill(process.ppid, "SIGTERM");' + LAST }), file);
    assert.deepEqual([r.status, r.signal, r.error], [null, "SIGTERM", undefined]);
    assert.ok(await allGone(pids()), "still running");
  });
});

test("the command is asked once to stop, as Ctrl-C asks, and has time to remove its own files", async () => {
  // semgrep does on SIGINT and does not on SIGTERM.
  const tidy = `for (const s of ["SIGINT", "SIGTERM", "SIGHUP"]) process.on(s, () => { fs.appendFileSync(process.argv[1] + ".asked", s + " "); setTimeout(() => { fs.appendFileSync(process.argv[1] + ".asked", "tidied"); process.exit(0); }, 1000); });`;
  const asked = (file) => existsSync(file + ".asked") && readFileSync(file + ".asked", "utf8");
  await within(({ file }) => {
    const r = run(command({ then: `${tidy} process.kill(process.ppid, "SIGTERM"); setTimeout(() => process.kill(process.ppid, "SIGTERM"), 300); ${LAST}` }), file);
    assert.equal(asked(file), "SIGINT tidied");
    assert.deepEqual([r.status, r.signal], [null, "SIGTERM"], "stopped half way, and taken for a result");
  });
  for (const signal of ["SIGTERM", "SIGKILL"]) {
    await within(async ({ file, pids }) => {
      const source = `import(${JSON.stringify(MODULE)}).then(({ runGroup }) => runGroup(process.execPath, ["-e", process.argv[1], process.argv[2]], { timeoutMs: 60_000 }))`;
      const asker = spawn(process.execPath, ["-e", source, command({ then: tidy + LAST }), file], { detached: true, stdio: "ignore" });
      assert.ok(await until(() => existsSync(file)), "never started");
      process.kill(asker.pid, signal);
      assert.ok(await allGone(pids()), `still running after ${signal}`);
      assert.equal(asked(file), "SIGINT tidied");
    });
  }
});

test("a runner that is itself killed is waited for to the limit, and leaves nothing", async () => {
  await within(async ({ file, pids }) => {
    // The command's parent is the runner. What it started still holds the output open.
    const r = run(command({ then: 'process.kill(process.ppid, "SIGKILL");' + LAST }), file, { timeoutMs: 2000, graceMs: 500 });
    assert.equal(r.error?.code, "ETIMEDOUT");
    assert.ok(await allGone(pids()), "still running");
  });
});

test("a runner that does not stop at the limit is not waited for, and one that says nothing is no result", async () => {
  await within(({ file }) => {
    writeFileSync(file + ".mjs", LAST);
    assert.equal(run("", file, { child: file + ".mjs", timeoutMs: 300, graceMs: 200 }).error.code, "ETIMEDOUT");
    writeFileSync(file + ".mjs", 'import { writeSync } from "fs"; writeSync(3, JSON.stringify({ ended: { status: 0, signal: null } })); process.stdout.write("x".repeat(100_000));');
    assert.equal(run("", file, { child: file + ".mjs", maxBuffer: 1000 }).error.code, "ENOBUFS", "cut short, whatever the runner said");
    writeFileSync(file + ".mjs", "process.exit(3)");
    const r = run("", file, { child: file + ".mjs" });
    assert.deepEqual([r.status, r.signal, r.stdout, r.error], [3, null, "", undefined]);
  });
});

test("the directories whoever asked would have removed are removed where it is gone, and only there", async () => {
  await within(async ({ file, pids }) => {
    const [kept, ...left] = ["kept", "a", "b"].map((n) => `${file}-${n}`);
    for (const dir of [kept, ...left]) {
      mkdirSync(dir);
      writeFileSync(path.join(dir, "copy.tsx"), "x");
    }
    assert.equal(run("", file, { remove: [kept] }).status, 0);
    assert.ok(existsSync(path.join(kept, "copy.tsx")), "removed while whoever asked for it is there");

    const source = `import(${JSON.stringify(MODULE)}).then(({ runGroup }) => runGroup(process.execPath, ["-e", process.argv[1], process.argv[2]], { timeoutMs: 60_000, remove: process.argv.slice(3) }))`;
    const asker = spawn(process.execPath, ["-e", source, command(), file, ...left], { detached: true, stdio: "ignore" });
    assert.ok(await until(() => existsSync(file)), "never started");
    process.kill(-asker.pid, "SIGKILL");
    assert.ok(await allGone(pids()));
    assert.ok(await until(() => !left.some(existsSync)), "left behind");
    assert.ok(existsSync(kept));
  });
});

test("a line the runner did not finish is no result, and the group it started is stopped", async () => {
  await within(async ({ file }) => {
    const group = spawn(process.execPath, ["-e", LAST], { detached: true, stdio: "ignore" });
    try {
      writeFileSync(file + ".mjs", `import { writeSync } from "fs"; writeSync(3, JSON.stringify({ group: ${group.pid} }) + "\\n" + '{"ended":{"status":0,"sig'); process.exit(3);`);
      const r = run("", file, { child: file + ".mjs" });
      assert.deepEqual([r.status, r.signal, r.error], [3, null, undefined]);
      assert.ok(await allGone([group.pid]), "still running");
    } finally {
      if (alive(group.pid)) process.kill(group.pid, "SIGKILL");
    }
  });
});
