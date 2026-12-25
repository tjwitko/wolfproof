// sandbox/entrypoint.sh, run here with a stand-in gate: the project copied whole into the work
// directory, the gate run on the copy with the arguments given, and its exit passed on.
import test from "node:test";
import assert from "node:assert/strict";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "fs";
import { spawnSync } from "child_process";
import { tmpdir } from "os";
import path from "path";
import { fileURLToPath } from "url";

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
      `writeFileSync(${JSON.stringify(path.join(d, "seen.json"))}, JSON.stringify({ dir, rest, files: readdirSync(dir).sort(), sandbox: process.env.WOLFPROOF_SANDBOX ?? null }));\n` +
      `writeFileSync(dir + "/written-by-a-check", "x");\n` +
      `process.exit(Number(process.env.GATE_EXIT || 0));\n`
  );
  const run = (args, env = {}) =>
    spawnSync("sh", [ENTRY, ...args], { encoding: "utf8", env: { PATH: process.env.PATH, HOME: path.join(d, "home"), WORK: work, GATE: gate, ...env } });
  return { d, project, work, run, seen: () => JSON.parse(readFileSync(path.join(d, "seen.json"), "utf8")), done: () => rmSync(d, { recursive: true, force: true }) };
}

test("the project, .git and dotfiles included, is copied, and the gate runs on the copy with the arguments given", () => {
  const s = setup();
  try {
    const r = s.run([s.project, "/task/task.txt", "--json"]);
    assert.equal(r.status, 0, r.stderr);
    assert.deepEqual(s.seen(), { dir: s.work, rest: ["/task/task.txt", "--json"], files: [".env.example", ".git", "app.py"], sandbox: "1" });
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

test("no project, or one that cannot be copied, is exit 96, none of the gate's codes, and the gate does not run", () => {
  const s = setup();
  try {
    const none = s.run([]);
    assert.equal(none.status, 96);
    assert.match(none.stderr, /^sandbox: the entrypoint was given no project$/m);
    const unread = path.join(s.project, "secret");
    writeFileSync(unread, "x");
    chmodSync(unread, 0o000);
    const r = s.run([s.project]);
    // As root every file is readable, and the copy succeeds: nothing to test there.
    if (process.getuid?.() !== 0) {
      assert.equal(r.status, 96);
      assert.match(r.stderr, /^sandbox: copying the project into the container failed: .*secret/m);
      assert.ok(!existsSync(path.join(s.d, "seen.json")), "the gate did not run on a partial copy");
    }
    chmodSync(unread, 0o600);
  } finally {
    s.done();
  }
});

// In the image /work is a tmpfs's root, owned by root, and `cp -p <project>/. /work/` failed as uid
// 10001 setting /work's own times. Here the work directory is the test's own, so that failure cannot
// happen: a cp that records what it was given shows that no copy is of the project's "." onto it.
test("each entry is copied on its own, so the work directory's own times are never set", () => {
  const s = setup();
  try {
    const bin = path.join(s.d, "bin");
    mkdirSync(bin);
    const calls = path.join(s.d, "cp-calls");
    writeFileSync(path.join(bin, "cp"), `#!/bin/sh\nprintf '%s\\n' "$*" >> '${calls}'\nexec /bin/cp "$@"\n`);
    chmodSync(path.join(bin, "cp"), 0o755);
    const r = s.run([s.project], { PATH: `${bin}:${process.env.PATH}` });
    assert.equal(r.status, 0, r.stderr);
    const made = readFileSync(calls, "utf8");
    assert.doesNotMatch(made, /\/\.( |$)/m, made);
    assert.deepEqual(s.seen().files, [".env.example", ".git", "app.py"]);
  } finally {
    s.done();
  }
});
