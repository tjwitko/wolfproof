// sandbox/entrypoint.sh, run here with a stand-in gate: the project copied whole into the work
// directory, the gate run on the copy with the arguments given, and its exit passed on.
import test from "node:test";
import assert from "node:assert/strict";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "fs";
import { spawnSync } from "child_process";
import { tmpdir } from "os";
import path from "path";
import { fileURLToPath } from "url";

// A machine without one (macOS) gets a stand-in that runs the command and
// keeps no time, and the test that needs the time kept is skipped there.
const HAS_TIMEOUT = spawnSync("timeout", ["--version"], { encoding: "utf8" }).status === 0;
const ENTRY = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "sandbox", "entrypoint.sh");

function setup() {
  const d = realpathSync(mkdtempSync(path.join(tmpdir(), "sandbox-entry-")));
  const project = path.join(d, "project");
  const work = path.join(d, "work");
  mkdirSync(path.join(project, ".git"), { recursive: true });
  mkdirSync(work);
  writeFileSync(path.join(project, "app.py"), "x = 1\n");
  writeFileSync(path.join(project, ".env.example"), "A=1\n");
  writeFileSync(path.join(project, ".git", "HEAD"), "ref: refs/heads/main\n");
  // The stand-in gate: records what it was given and where it ran, writes into what it judges, exits as told.
  const gate = path.join(d, "gate.mjs");
  writeFileSync(
    gate,
    `import { writeFileSync, readdirSync } from "fs";\n` +
      `const [dir, ...rest] = process.argv.slice(2);\n` +
      `writeFileSync(${JSON.stringify(path.join(d, "seen.json"))}, JSON.stringify({ dir, rest, files: readdirSync(dir).sort(), sandbox: process.env.WOLFPROOF_SANDBOX ?? null, own: Object.keys(process.env).filter((k) => /^(SANDBOX_|GATE$)/.test(k)), user: [process.env.USER, process.env.LOGNAME] }));\n` +
      `writeFileSync(dir + "/written-by-a-check", "x");\n` +
      `if (process.env.GATE_HANGS) { process.on("SIGTERM", () => {}); setInterval(() => {}, 1000); }\n` +
      `else process.exit(Number(process.env.GATE_EXIT || 0));\n`
  );
  const bin = path.join(d, "bin");
  mkdirSync(bin);
  // Says what it was asked, then hands over to the real one where there is one.
  writeFileSync(path.join(bin, "timeout"), `#!/bin/sh\nprintf '%s\\n' "$*" > '${path.join(d, "timeout-args")}'\n${HAS_TIMEOUT ? 'PATH="$REAL_PATH" exec timeout "$@"' : 'shift 3; exec "$@"'}\n`);
  chmodSync(path.join(bin, "timeout"), 0o755);
  // The image's own account files, and where the entrypoint writes.
  const etc = path.join(d, "etc");
  const accounts = path.join(d, "accounts");
  for (const x of [etc, accounts]) mkdirSync(x);
  writeFileSync(path.join(etc, "passwd.image"), "root:x:0:0:root:/root:/bin/bash\n");
  writeFileSync(path.join(etc, "group.image"), "root:x:0:\ndialout:x:20:\n");
  const PATH = `${bin}:${process.env.PATH}`;
  const run = (args, env = {}) =>
    spawnSync("sh", [ENTRY, ...args], { encoding: "utf8", env: { PATH, REAL_PATH: process.env.PATH, HOME: path.join(d, "home"), SANDBOX_WORK: work, SANDBOX_ETC: etc, SANDBOX_ACCOUNTS: accounts, GATE: gate, ...env }, timeout: 60_000 });
  return { d, project, work, bin, etc, accounts, run, timeoutArgs: () => readFileSync(path.join(d, "timeout-args"), "utf8").trim(), gate, seen: () => JSON.parse(readFileSync(path.join(d, "seen.json"), "utf8")), done: () => rmSync(d, { recursive: true, force: true }) };
}

test("the project, .git and dotfiles included, is copied, and the gate runs on the copy with the arguments given", () => {
  const s = setup();
  try {
    const r = s.run([s.project, "/task/task.txt", "--json"]);
    assert.equal(r.status, 0, r.stderr);
    assert.deepEqual(s.seen(), { dir: s.work, rest: ["/task/task.txt", "--json"], files: [".env.example", ".git", "app.py"], sandbox: "1", own: [], user: ["sandbox", "sandbox"] }, "and not the entrypoint's own settings");
    assert.equal(readFileSync(path.join(s.work, ".git", "HEAD"), "utf8"), "ref: refs/heads/main\n");
    assert.ok(!existsSync(path.join(s.project, "written-by-a-check")), "what a check writes goes to the copy");
    assert.ok(existsSync(path.join(s.d, "home")), "HOME is made");
  } finally {
    s.done();
  }
});

test("the gate's exit is the entrypoint's", () => {
  const s = setup();
  try {
    for (const code of [0, 1, 2, 3]) assert.equal(s.run([s.project], { GATE_EXIT: String(code) }).status, code);
  } finally {
    s.done();
  }
});

test("the user it runs as has an account, first, under a name that is not theirs, beside the image's own", () => {
  const s = setup();
  try {
    assert.equal(s.run([s.project]).status, 0);
    const [uid, gid] = [process.getuid(), process.getgid()];
    assert.equal(readFileSync(path.join(s.accounts, "passwd"), "utf8"), `sandbox:x:${uid}:${gid}:sandbox:${path.join(s.d, "home")}:/bin/sh\nroot:x:0:0:root:/root:/bin/bash\n`);
    assert.equal(readFileSync(path.join(s.accounts, "group"), "utf8"), `sandbox:x:${gid}:\nroot:x:0:\ndialout:x:20:\n`);
  } finally {
    s.done();
  }
});

test("no account could be written: exit 96 saying so, and the gate does not run", () => {
  for (const [what, gone] of [["the image's file", "passwd.image"], ["the image's group file", "group.image"], ["the mount", null]]) {
    const s = setup();
    try {
      rmSync(gone ? path.join(s.etc, gone) : s.accounts, { recursive: true });
      const r = s.run([s.project]);
      assert.equal(r.status, 96, what);
      assert.match(r.stderr, /^sandbox: the container has no account for its user: .*(No such file|cannot create|nonexistent)/m, what);
      assert.ok(!existsSync(path.join(s.d, "seen.json")), what);
    } finally {
      s.done();
    }
  }
});

test("the gate has the time it is given, or a little over an hour, and is killed at the end of it", () => {
  const s = setup();
  try {
    s.run([s.project, "--json"], { SANDBOX_LIMIT_S: "62" });
    assert.equal(s.timeoutArgs(), `-s KILL 62 node ${s.gate} ${s.work} --json`);
    s.run([s.project]);
    assert.equal(s.timeoutArgs(), `-s KILL 3660 node ${s.gate} ${s.work}`);
  } finally {
    s.done();
  }
});

test("a gate still running at the limit, SIGTERM ignored, is ended, with none of the gate's codes", { skip: !HAS_TIMEOUT && "no timeout on this machine" }, () => {
  const s = setup();
  try {
    const r = s.run([s.project], { SANDBOX_LIMIT_S: "2", GATE_HANGS: "1" });
    assert.ok(existsSync(path.join(s.d, "seen.json")), "the gate had started");
    assert.equal(r.error, undefined, "it ended by itself");
    // 137 from the image's timeout, 124 from another, or killed with the gate's own group.
    assert.ok(r.signal === "SIGKILL" || r.status > 3, `${r.status} ${r.signal}`);
  } finally {
    s.done();
  }
});

test("no project is exit 96, none of the gate's codes, and the gate does not run", () => {
  const s = setup();
  try {
    const none = s.run([]);
    assert.equal(none.status, 96);
    assert.match(none.stderr, /^sandbox: the entrypoint was given no project$/m);
    assert.ok(!existsSync(path.join(s.d, "seen.json")));
  } finally {
    s.done();
  }
});

test("many files that cannot be copied: the first is named whole, with how many more", { skip: process.getuid?.() === 0 && "root can read every file, so the copy succeeds" }, () => {
  const s = setup();
  // Which the copy meets first is the file system's order, so it is asked of cp itself.
  const cp = `#!/bin/sh\n/bin/cp "$@" 2> '${s.d}/cp-said'; e=$?; cat '${s.d}/cp-said' >&2; exit $e\n`;
  writeFileSync(path.join(s.bin, "cp"), cp);
  chmodSync(path.join(s.bin, "cp"), 0o755);
  const names = Array.from({ length: 30 }, (_, i) => path.join(s.project, `secret-${i}-${"x".repeat(60)}`));
  try {
    for (const n of names) {
      writeFileSync(n, "x");
      chmodSync(n, 0o000);
    }
    const r = s.run([s.project]);
    assert.equal(r.status, 96);
    assert.equal(r.stderr.trim().split("\n").length, 1);
    assert.match(r.stderr, /^sandbox: copying the project into the container failed: \(and 29 more\) cp: .*secret-\d+-x{60}.*Permission denied$/m);
    const first = readFileSync(path.join(s.d, "cp-said"), "utf8").split("\n")[0];
    assert.ok(r.stderr.includes(first), `${first} | ${r.stderr}`);
  } finally {
    for (const n of names) chmodSync(n, 0o600);
    s.done();
  }
});

test("a project that cannot be copied whole is exit 96, and the gate does not run", { skip: process.getuid?.() === 0 && "root can read every file, so the copy succeeds" }, () => {
  const s = setup();
  const unread = path.join(s.project, "secret");
  try {
    writeFileSync(unread, "x");
    chmodSync(unread, 0o000);
    const r = s.run([s.project]);
    assert.equal(r.status, 96);
    assert.match(r.stderr, /^sandbox: copying the project into the container failed: .*secret.*Permission denied$/m);
    assert.doesNotMatch(r.stderr, /more\)/);
    assert.ok(!existsSync(path.join(s.d, "seen.json")), "the gate did not run on a partial copy");
  } finally {
    chmodSync(unread, 0o600);
    s.done();
  }
});

// In the image /work is a tmpfs's root, owned by root, and `cp -p <project>/. /work/` failed as uid
// 10001 setting /work's own times. Here the work directory is the test's own, so that failure cannot
// happen: a cp that records what it was given shows that no copy is of the project's "." onto it.
test("each entry is copied on its own, so the work directory's own times are never set", () => {
  const s = setup();
  try {
    const calls = path.join(s.d, "cp-calls");
    writeFileSync(path.join(s.bin, "cp"), `#!/bin/sh\nprintf '%s\\n' "$*" >> '${calls}'\nexec /bin/cp "$@"\n`);
    chmodSync(path.join(s.bin, "cp"), 0o755);
    const r = s.run([s.project]);
    assert.equal(r.status, 0, r.stderr);
    const made = readFileSync(calls, "utf8");
    assert.doesNotMatch(made, /\/\.( |$)/m, made);
    assert.deepEqual(s.seen().files, [".env.example", ".git", "app.py"]);
  } finally {
    s.done();
  }
});
