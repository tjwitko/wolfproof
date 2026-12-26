// wolfproof sandbox, against a fake `docker` on PATH: what it runs, what it never runs, and how the
// container's exit and report become the command's. Nothing here builds or starts a real container.
import test from "node:test";
import assert from "node:assert/strict";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "fs";
import { spawn, spawnSync } from "child_process";
import { tmpdir } from "os";
import path from "path";
import { fileURLToPath } from "url";

import { buildCommand, containerPaths, containerProblem, containerUser, docker, stopContainer, escapeControls, hostPaths, sandboxTimeout } from "./sandbox.mjs";

const VALIDATE = path.join(path.dirname(fileURLToPath(import.meta.url)), "validate.mjs");
const ID = `sha256:${"ab".repeat(32)}`;

// mode: ok (default) | missing | garbage | daemon-down | hang. The run prints `stdout`, writes `stderr`,
// exits `exit`; in both, @WORK@, @PROJECT@ and @TASK@ are the container's own paths, as the gate prints
// them. hang ignores every signal it can and runs until it is removed, printing a line a turn once there
// is a file `say`. script starts the client and waits for it, as a `docker` that is a script does, and
// apart starts one in a process group of its own; either client writes its pid to `client` and runs on,
// whatever is removed (script's also prints on `say`, and is not ended by finding nobody there to read it).
// slow is a docker that takes two seconds to create the container, and goes on with it whatever becomes of
// `docker run`: until then `rm -f` says nothing and exits 0, as Docker 29 does. `rm` is what docker rm
// says, one line per call, the last again after that: "" is success, which names the container, and
// "silent" is Docker 29's answer when there is none.
function fake({ mode = "ok", stdout = "", stderr = "", exit = 0, rm = [""], name = "the project" } = {}) {
  const d = realpathSync(mkdtempSync(path.join(tmpdir(), "fake-sandbox-")));
  const bin = path.join(d, "bin");
  mkdirSync(bin);
  writeFileSync(path.join(d, "stdout"), stdout);
  writeFileSync(path.join(d, "stderr"), stderr);
  writeFileSync(path.join(d, "rm"), rm.join("\n") + "\n");
  writeFileSync(
    path.join(bin, "docker"),
    "#!/bin/sh\n" +
      `D='${d}'\n` +
      'echo "$1" >> "$D/verbs"\n' +
      'case "$1" in\n' +
      "  image)\n" +
      `    case '${mode}' in\n` +
      "      missing) echo 'Error response from daemon: No such image: x' >&2; exit 1 ;;\n" +
      "      garbage) echo 'not an id'; exit 0 ;;\n" +
      "      daemon-down) echo 'Cannot connect to the Docker daemon at unix:///x/docker.sock. Is the docker daemon running?' >&2; exit 1 ;;\n" +
      `      *) echo '${ID}'; exit 0 ;;\n` +
      "    esac ;;\n" +
      '  run) shift; for a in "$@"; do printf \'%s\\0\' "$a"; done > "$D/run"\n' +
      `    [ '${mode}' = hang ] && { trap '' INT TERM HUP; echo up >&2; while [ -e "$D/rm" ] && [ ! -e "$D/gone" ]; do sleep 0.2; [ ! -e "$D/say" ] || echo said >&2; done; exit 137; }\n` +
      `    [ '${mode}' = script ] && { (trap '' PIPE; while [ -e "$D/rm" ]; do sleep 0.2; [ ! -e "$D/say" ] || echo said >&2; done) & echo $! > "$D/client"; echo up >&2; wait; exit 0; }\n` +
      `    [ '${mode}' = apart ] && { '${process.execPath}' -e 'const c = require("child_process").spawn("sleep", ["120"], { detached: true, stdio: "inherit" }); require("fs").writeFileSync(process.argv[1], String(c.pid)); c.unref()' "$D/client"; echo up >&2; sleep 120; exit 0; }\n` +
      `    [ '${mode}' = slow ] && { echo asked >&2; '${process.execPath}' -e 'require("child_process").spawn("sh", ["-c", "sleep 2; [ ! -d \\"$0\\" ] || : > \\"$0/created\\"", process.argv[1]], { detached: true, stdio: "ignore" }).unref()' "$D"; while [ -e "$D/rm" ] && [ ! -e "$D/created" ] && [ ! -e "$D/gone" ]; do sleep 0.1; done; while [ -e "$D/created" ]; do sleep 0.1; done; exit 125; }\n` +
      '    T=$(tr "\\0" "\\n" < "$D/run" | sed -n "s/^SANDBOX_WORK=.wolfproof-work-//p")\n' +
      '    P="s|@WORK@|/wolfproof-work-$T|g; s|@PROJECT@|/wolfproof-project-$T|g; s|@TASK@|/wolfproof-task-$T/task.txt|g"\n' +
      `    sed "$P" "$D/stdout"; sed "$P" "$D/stderr" >&2; exit ${exit} ;;\n` +
      `  rm) [ '${mode}' != slow ] || { [ -e "$D/created" ] && { rm "$D/created"; : > "$D/gone"; echo "$3"; } || :; exit 0; }\n` +
      '    echo "$*" >> "$D/removed"; n=$(wc -l < "$D/removed"); all=$(wc -l < "$D/rm"); [ "$n" -gt "$all" ] && n=$all\n' +
      '    said=$(sed -n "$((n))p" "$D/rm"); [ "$said" != silent ] || exit 0; [ -z "$said" ] || { echo "$said" >&2; exit 1; }; : > "$D/gone"; echo "$3"; exit 0 ;;\n' +
      "esac\nexit 0\n"
  );
  chmodSync(path.join(bin, "docker"), 0o755);
  const project = path.join(d, name);
  mkdirSync(project);
  const environment = (env) => ({ PATH: `${bin}:/usr/bin:/bin`, HOME: d, ...env });
  const lines = (file) => (existsSync(path.join(d, file)) ? readFileSync(path.join(d, file), "utf8").trim().split("\n") : []);
  return {
    d, bin, project,
    run: (args, env = {}) => {
      const r = spawnSync(process.execPath, [VALIDATE, "sandbox", ...args], {
        encoding: "utf8",
        env: environment(env),
        timeout: 60_000,
      });
      return { ...r, json: () => JSON.parse(r.stdout) };
    },
    // The command started and left running, in a process group of its own as a terminal starts one:
    // `up` once the container is, `ended` with its exit.
    start: (args, env = {}) => {
      const c = spawn(process.execPath, [VALIDATE, "sandbox", ...args], { detached: true, env: environment(env), stdio: ["ignore", "pipe", "pipe"] });
      let [stdout, stderr] = ["", ""];
      c.stdout.on("data", (x) => (stdout += x));
      const up = new Promise((resolve) => c.stderr.on("data", (x) => (stderr += x, /^(up|asked)$/m.test(stderr) && resolve())));
      // A command that does not end fails its test, and is not waited for.
      const late = setTimeout(() => process.kill(-c.pid, "SIGKILL"), 30_000);
      const ended = new Promise((resolve) => c.on("close", (code, signal) => (clearTimeout(late), resolve({ code, signal, stdout, stderr }))));
      return { pid: c.pid, child: c, up, ended };
    },
    argv: () => (existsSync(path.join(d, "run")) ? readFileSync(path.join(d, "run"), "utf8").split("\0").slice(0, -1) : null),
    verbs: () => lines("verbs"),
    removed: () => lines("removed"),
    client: () => Number(lines("client")[0]),
    done: () => rmSync(d, { recursive: true, force: true }),
  };
}

const after = (argv, flag) => argv[argv.indexOf(flag) + 1];
// Who the container runs as: whoever runs these tests, or an id of the image's own for root.
const ME = process.getuid() === 0 ? "10001:10001" : `${process.getuid()}:${process.getgid() || 10001}`;
// The container's own paths, by the token its name ends in.
const inside = (argv) => containerPaths(after(argv, "--name").replace("wolfproof-sandbox-", ""));

test("the container: no network, read-only, no capabilities, not root, capped, the inspected image, the project read-only", () => {
  const f = fake({ stdout: "OK\n" });
  try {
    const r = f.run([f.project]);
    assert.equal(r.status, 0, r.stderr);
    const argv = f.argv();
    assert.equal(argv[0], "--rm");
    for (const want of ["--pull=never", "--read-only", "--rm"]) assert.ok(argv.includes(want), want);
    assert.equal(after(argv, "--network"), "none");
    assert.equal(after(argv, "--cap-drop"), "ALL");
    assert.equal(after(argv, "--security-opt"), "no-new-privileges");
    assert.equal(after(argv, "--user"), ME);
    assert.equal(after(argv, "--memory"), "4g");
    assert.equal(after(argv, "--memory-swap"), "4g");
    assert.equal(after(argv, "--pids-limit"), "512");
    assert.equal(after(argv, "--cpus"), "2");
    const at = inside(argv);
    assert.match(at.project, /^\/wolfproof-project-[0-9a-f]{12}$/);
    assert.deepEqual(argv.filter((a, i) => argv[i - 1] === "--tmpfs"), ["/tmp:rw,exec,size=2g,mode=1777", `${at.work}:rw,exec,size=4g,uid=${ME.replace(":", ",gid=")},mode=0700`, `/run/wolfproof:rw,size=1m,uid=${ME.replace(":", ",gid=")},mode=0755`], "the copy is the same user's");
    assert.equal(after(argv, "--mount"), `type=bind,src=${f.project},dst=${at.project},readonly`);
    // What runs is what was inspected, by its ID, then the gate's arguments.
    assert.deepEqual(argv.slice(argv.indexOf(ID)), [ID, at.project]);
    // Never built or pulled.
    assert.deepEqual(f.verbs(), ["image", "run"]);
    // The command is printed first, on stderr, as it can be pasted.
    assert.match(r.stderr.split("\n")[0], /^docker run --rm --pull=never --name wolfproof-sandbox-[0-9a-f]{12} --network none /);
    assert.match(r.stderr, /'type=bind,src=.*\/the project,dst=\/wolfproof-project-[0-9a-f]{12},readonly'/);
  } finally {
    f.done();
  }
});

test("only the settings it knows go in; the rest are named, and the host's environment is not passed", () => {
  const f = fake({ stdout: "OK\n" });
  try {
    const r = f.run([f.project], { WOLFPROOF_TODAY: "2026-12-01", WOLFPROOF_TEST_TIMEOUT: "100", WOLFPROOF_HOOKS_PATH: "/x", WOLFPROOF_CODEQL: "/y", SSH_AUTH_SOCK: "/s", AWS_SECRET_ACCESS_KEY: "k" });
    const env = f.argv().filter((a, i, all) => all[i - 1] === "-e");
    assert.deepEqual(env, ["HOME=/tmp/home", `SANDBOX_WORK=${inside(f.argv()).work}`, "SANDBOX_LIMIT_S=3660", "WOLFPROOF_TEST_TIMEOUT=100", "WOLFPROOF_TODAY=2026-12-01"]);
    assert.ok(!f.argv().some((a) => /SSH_AUTH_SOCK|AWS_|HOOKS_PATH|CODEQL/.test(a)));
    assert.match(r.stderr, /^sandbox: not passed into the container, since each names something on this machine: WOLFPROOF_CODEQL, WOLFPROOF_HOOKS_PATH$/m);
  } finally {
    f.done();
  }
});

test("the container's user is whoever runs the command, and never root or root's group", () => {
  assert.deepEqual(containerUser({ uid: 1000, gid: 1001 }), { uid: 1000, gid: 1001 });
  assert.deepEqual(containerUser({ uid: 0, gid: 0 }), { uid: 10001, gid: 10001 });
  assert.deepEqual(containerUser({ uid: 0, gid: 1000 }), { uid: 10001, gid: 10001 });
  assert.deepEqual(containerUser({ uid: 1000, gid: 0 }), { uid: 1000, gid: 10001 });
  assert.deepEqual(containerUser({ uid: undefined, gid: undefined }), { uid: 10001, gid: 10001 }, "Windows has none");
});

test("a project the container's user cannot read: exit 3 naming the file as this machine's, and what to do", () => {
  const f = fake({ exit: 96, stderr: "sandbox: copying the project into the container failed: (and 2 more) cp: cannot open '@PROJECT@/.env' for reading: Permission denied\n" });
  try {
    const r = f.run([f.project, "--json"]);
    assert.equal(r.status, 3);
    const uid = ME.split(":")[0];
    assert.deepEqual(r.json().couldNotRun, [
      `sandbox: the project could not be copied, since the container's user, uid ${uid}, cannot read all of it, so nothing was checked. ` +
        `Run it as the user the files belong to${uid === "10001" ? ", which is not root" : ""}, or on a copy that uid ${uid} can read. ` +
        `copying the project into the container failed: (and 2 more) cp: cannot open '${f.project}/.env' for reading: Permission denied`,
    ]);
    const root = containerProblem({ code: 96, stderr: "sandbox: copying the project into the container failed: x: Permission denied", user: containerUser({ uid: 0, gid: 0 }) });
    assert.match(root, /Run it as the user the files belong to, which is not root, or on a copy that uid 10001 can read/);
    const full = containerProblem({ code: 96, stderr: "sandbox: copying the project into the container failed: cp: write error: No space left on device", user: containerUser({ uid: 7, gid: 7 }) });
    assert.match(full, /exit 96, .*No space left on device$/);
  } finally {
    f.done();
  }
});

test("--json: a control character JSON leaves as it is, DEL or a C1, is escaped, and reads back the same", () => {
  const message = "a\x7fb\x9bc\x80d\x1be é";
  const f = fake({ stdout: JSON.stringify({ exitCode: 0, findings: [], advisories: [{ message }], couldNotRun: [] }) });
  try {
    const r = f.run([f.project, "--json"]);
    assert.match(r.stdout, /a\\u007fb\\u009bc\\u0080d\\u001be é/);
    assert.doesNotMatch(r.stdout, /[\x00-\x09\x0b-\x1f\x7f-\x9f]/);
    assert.equal(r.json().advisories[0].message, message);
  } finally {
    f.done();
  }
});

test("--network=full is a bridge network, and says what it lets the project's code do", () => {
  const f = fake({ stdout: "OK\n" });
  try {
    const r = f.run([f.project, "--network=full"]);
    assert.equal(after(f.argv(), "--network"), "bridge");
    assert.match(r.stderr, /^sandbox: --network=full: code the project runs .* can reach any host/m);
    const quiet = f.run([f.project]);
    assert.doesNotMatch(quiet.stderr, /--network=full/);
  } finally {
    f.done();
  }
});

test("the gate's exit is the command's, under a header naming the image, with the container's paths as this machine's", () => {
  for (const code of [0, 1, 2, 3]) {
    const f = fake({ stdout: "validate: @WORK@\n  BLOCKING  @WORK@/app.py:3 something\n", exit: code });
    try {
      const r = f.run([f.project]);
      assert.equal(r.status, code);
      const lines = r.stdout.split("\n");
      assert.equal(lines[0], `sandbox: wolfproof-sandbox:${JSON.parse(readFileSync(new URL("../package.json", import.meta.url))).version} (${ID}), network: none`);
      assert.equal(lines[1], `validate: ${f.project}`);
      assert.equal(lines[2], `  BLOCKING  ${f.project}/app.py:3 something`);
    } finally {
      f.done();
    }
  }
});

test("--json: the gate's document, its paths as this machine's, with a sandbox key", () => {
  const doc = { exitCode: 1, blocking: 1, findings: ["@WORK@/app.py: injection"], advisories: [], couldNotRun: [], nested: { at: ["@WORK@"], route: "authentication:POST /project/:id:server.js" } };
  const f = fake({ stdout: JSON.stringify(doc), exit: 1 });
  try {
    const r = f.run([f.project, "--json"]);
    assert.equal(r.status, 1);
    const got = r.json();
    assert.deepEqual(got.findings, [`${f.project}/app.py: injection`]);
    assert.deepEqual(got.nested, { at: [f.project], route: "authentication:POST /project/:id:server.js" }, "a route is the project's own text, and its ID is the one a run outside gives");
    assert.deepEqual(got.sandbox, { image: got.sandbox.image, digest: ID, network: "none" });
    assert.ok(f.argv().includes("--json"), "passed on to the gate");
  } finally {
    f.done();
  }
});

test("--json: a report that is not JSON, or whose exit code disagrees with the container's, is exit 3", () => {
  for (const [stdout, exit] of [["not json", 0], [JSON.stringify({ exitCode: 0, findings: [] }), 1]]) {
    const f = fake({ stdout, exit });
    try {
      const r = f.run([f.project, "--json"]);
      assert.equal(r.status, 3);
      assert.match(r.json().couldNotRun[0], /^sandbox: the gate in the container exited \d/);
    } finally {
      f.done();
    }
  }
});

test("a container that did not start, was killed, or ended with a code that is not the gate's, is exit 3", () => {
  for (const [exit, said] of [[125, /could not start the container — boom/], [126, /entrypoint could not be run/], [137, /killed before the gate finished: it used its 4g of memory/], [42, /ended with exit 42, which is not one of the gate's/]]) {
    for (const json of [false, true]) {
      const f = fake({ stdout: JSON.stringify({ exitCode: 0 }), stderr: "boom\n", exit });
      try {
        const r = f.run([f.project, ...(json ? ["--json"] : [])]);
        assert.equal(r.status, 3, `${exit}`);
        const line = json ? r.json().couldNotRun[0] : r.stdout.split("\n")[1].trim();
        assert.match(line, /^sandbox: /);
        assert.match(line, said);
        if (!json) assert.equal(r.stdout.split("\n")[0], "COULD NOT RUN");
      } finally {
        f.done();
      }
    }
  }
});

test("an image not on this machine is exit 3, with the command that builds it, and is never pulled", () => {
  const f = fake({ mode: "missing" });
  try {
    const r = f.run([f.project, "--image=wolfproof-sandbox:test"]);
    assert.equal(r.status, 3);
    const root = path.resolve(path.dirname(VALIDATE), "..");
    assert.ok(r.stdout.includes(`sandbox: the image wolfproof-sandbox:test is not on this machine, and wolfproof sandbox never builds or pulls one. Build it with: ${buildCommand(root, "wolfproof-sandbox:test")}\n`), r.stdout);
    assert.deepEqual(f.verbs(), ["image"]);
  } finally {
    f.done();
  }
});

test("an image lookup that answers with no image ID is exit 3, and nothing runs", () => {
  const f = fake({ mode: "garbage" });
  try {
    const r = f.run([f.project]);
    assert.equal(r.status, 3);
    assert.match(r.stdout, /sandbox: docker could not say whether the image \S+ is on this machine \(exit 0\)/);
    assert.deepEqual(f.verbs(), ["image"]);
  } finally {
    f.done();
  }
});

test("a Docker that is not running, and no docker at all, are exit 3 saying which", () => {
  const f = fake({ mode: "daemon-down" });
  try {
    const r = f.run([f.project]);
    assert.equal(r.status, 3);
    assert.match(r.stdout, /sandbox: Docker is installed and its daemon is not running/);
    // A PATH with only the stand-in's directory on it: a machine's own docker can be in /usr/bin.
    rmSync(path.join(f.bin, "docker"));
    const none = f.run([f.project], { PATH: f.bin });
    assert.equal(none.status, 3);
    assert.match(none.stdout, /sandbox: docker is not installed or not on PATH/);
  } finally {
    f.done();
  }
});

test("a signal to the command, or Ctrl-C to its group, stops the container, and the run is exit 3 saying so", async () => {
  for (const [signal, group] of [["SIGTERM", false], ["SIGHUP", false], ["SIGINT", true]]) {
    const f = fake({ mode: "hang" });
    try {
      const c = f.start([f.project, "--json"]);
      await c.up;
      process.kill(group ? -c.pid : c.pid, signal);
      const r = await c.ended;
      assert.equal(r.code, 3, `${signal}: ${r.signal}`);
      assert.deepEqual(JSON.parse(r.stdout).couldNotRun, [`sandbox: ${signal} stopped the run before the gate finished, so the project was not fully checked.`]);
      assert.deepEqual(f.removed(), [`rm -f ${after(f.argv(), "--name")}`]);
    } finally {
      f.done();
    }
  }
});

// Running, and not a zombie: one that was killed answers signal 0 until its parent has asked after it,
// which in a container may be never.
const alive = (pid) => {
  try {
    process.kill(pid, 0);
    return !/^State:\s+Z/m.test(existsSync(`/proc/${pid}/status`) ? readFileSync(`/proc/${pid}/status`, "utf8") : "");
  } catch {
    return false;
  }
};

// Whether it is gone within five seconds: one that was sent SIGKILL is still there until it is next run,
// which on a busy machine can be after what killed it has ended.
const gone = async (pid) => {
  for (let i = 0; i < 50 && alive(pid); i++) await new Promise((resolve) => setTimeout(resolve, 100));
  return !alive(pid);
};

test("a docker client that does not end does not keep the command: a script's client is ended with it, one out of reach is not waited for", async () => {
  for (const [mode, left] of [["script", false], ["apart", true]]) {
    const f = fake({ mode });
    let client = 0;
    try {
      const c = f.start([f.project, "--json"]);
      await c.up;
      client = f.client();
      assert.ok(alive(client), mode);
      const asked = Date.now();
      process.kill(c.pid, "SIGTERM");
      const r = await c.ended;
      assert.equal(r.code, 3, `${mode}: ${r.signal}`);
      assert.ok(Date.now() - asked < 20_000, mode);
      assert.match(JSON.parse(r.stdout).couldNotRun[0], /^sandbox: SIGTERM stopped the run/);
      assert.equal(f.removed().length, 1, "the container is removed whatever the client does");
      if (left) assert.ok(alive(client), mode);
      else assert.ok(await gone(client), mode);
    } finally {
      if (client && alive(client)) process.kill(client, "SIGKILL");
      f.done();
    }
  }
});

test("a docker command that does not answer is given up at its limit, with what it started, and says so", async () => {
  const f = fake();
  try {
    writeFileSync(path.join(f.bin, "docker"), `#!/bin/sh\nsleep 120 & echo $! > '${f.d}/client'\nwait\n`);
    const asked = Date.now();
    assert.deepEqual(await docker(["rm", "-f", "x"], { PATH: `${f.bin}:/usr/bin:/bin` }, 1000), { status: null, out: "", why: "docker did not answer within 1s" });
    assert.ok(Date.now() - asked < 20_000);
    assert.ok(await gone(f.client()));
  } finally {
    f.done();
  }
});

// Loaded before the command, to send it a signal at a moment that is otherwise a matter of load: as it
// prints the docker line, or as docker is started and before that call returns.
const signalAt = (d, when) => {
  const file = path.join(d, "signal-at.mjs");
  writeFileSync(
    file,
    `import cp from "child_process";
import { syncBuiltinESMExports } from "module";
const now = () => { process.kill(process.pid, "SIGTERM"); Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 300); };
` +
      (when === "line"
        ? `const write = process.stderr.write;
process.stderr.write = function (s, done) { if (!/^docker run /.test(s)) return write.call(this, s, done); return write.call(this, s, () => { now(); setTimeout(done, 300); }); };\n`
        : `const spawn = cp.spawn;
cp.spawn = (...a) => { const c = spawn(...a); if (a[1][0] === "run") now(); return c; };
syncBuiltinESMExports();\n`)
  );
  return { NODE_OPTIONS: `--import=${file}` };
};

test("a signal as the docker line is printed: nothing is started; one while docker is being started: the container is removed", async () => {
  for (const [when, ran] of [["line", false], ["spawn", true]]) {
    const f = fake({ mode: "hang" });
    try {
      const r = await f.start([f.project, "--json"], signalAt(f.d, when)).ended;
      assert.equal(r.code, 3, `${when}: ${r.signal} ${r.stderr}`);
      assert.deepEqual(JSON.parse(r.stdout).couldNotRun, ["sandbox: SIGTERM stopped the run before the gate finished, so the project was not fully checked."]);
      assert.equal(f.removed().length > 0, ran, when);
      if (!ran) assert.equal(f.argv(), null, "docker run was never asked for");
    } finally {
      f.done();
    }
  }
});

test("a container docker is still creating when the run is stopped is waited for and removed", async () => {
  const f = fake({ mode: "slow" });
  try {
    const c = f.start([f.project, "--json"]);
    await c.up;
    process.kill(c.pid, "SIGTERM");
    const r = await c.ended;
    assert.equal(r.code, 3);
    assert.deepEqual(JSON.parse(r.stdout).couldNotRun, ["sandbox: SIGTERM stopped the run before the gate finished, so the project was not fully checked."]);
    assert.ok(existsSync(path.join(f.d, "gone")), "it was created, and removed");
    assert.ok(!existsSync(path.join(f.d, "created")));
  } finally {
    f.done();
  }
});

test("stopContainer: when docker run has ended by itself, no container is none to come; while it runs, one may be, and is named", async () => {
  const absent = "Error response from daemon: No such container: x";
  for (const [what, rm, script, waitMs, want] of [
    ["docker run ended by itself", [absent], "exit 125", 60_000, null],
    ["docker run ended by itself, and Docker 29", ["silent"], "exit 125", 60_000, null],
    ["there at the second time of asking", [absent, ""], "sleep 120", 60_000, null],
    ["there at the third time of asking, and Docker 29", ["silent", "silent", ""], "sleep 120", 60_000, null],
    ["on its way out by --rm", ["Error response from daemon: removal of container x is already in progress"], "sleep 120", 60_000, null],
    ["never seen, and docker run still at it", [absent], "sleep 120", 600, { name: "x", why: "docker had not created it after 0.6s" }],
    ["never seen, and Docker 29", ["silent"], "sleep 120", 600, { name: "x", why: "docker had not created it after 0.6s" }],
    ["never seen, and docker run killed by another", [absent], "kill -9 $$", 600, { name: "x", why: "docker had not created it after 0.6s" }],
    ["not to be removed", ["permission denied"], "sleep 120", 60_000, { name: "x", why: "permission denied" }],
  ]) {
    const f = fake({ rm });
    const run = spawn("sh", ["-c", script], { detached: true, stdio: "ignore" });
    try {
      if (!script.startsWith("sleep")) await new Promise((resolve) => run.on("exit", resolve));
      const asked = Date.now();
      assert.deepEqual(await stopContainer(run, "x", { PATH: `${f.bin}:/usr/bin:/bin` }, waitMs), want, what);
      assert.equal(f.removed().length >= rm.length, true, `${what}: asked again`);
      assert.ok(Date.now() - asked < 20_000, what);
      assert.ok(await gone(run.pid), `${what}: docker run is ended`);
    } finally {
      if (alive(run.pid)) process.kill(-run.pid, "SIGKILL");
      f.done();
    }
  }
});

test("stopContainer: docker run ending while docker is being asked, its container just created, is asked about once more", async () => {
  const f = fake();
  const run = spawn("sh", ["-c", 'while [ ! -e "$0/asked" ]; do sleep 0.05; done; exit 0', f.d], { detached: true, stdio: "ignore" });
  try {
    // The first answer is "none", and by the time it comes docker run has ended.
    writeFileSync(path.join(f.bin, "docker"), `#!/bin/sh\necho "$*" >> '${f.d}/removed'\n[ -e '${f.d}/asked' ] && { echo "$3"; exit 0; }\n: > '${f.d}/asked'\nwhile kill -0 ${run.pid} 2>/dev/null && ! grep -q '^State:.Z' /proc/${run.pid}/status 2>/dev/null; do sleep 0.05; done\nsleep 0.3\nexit 0\n`);
    assert.equal(await stopContainer(run, "x", { PATH: `${f.bin}:/usr/bin:/bin` }), null);
    assert.deepEqual(f.removed(), ["rm -f x", "rm -f x"]);
  } finally {
    if (alive(run.pid)) process.kill(-run.pid, "SIGKILL");
    f.done();
  }
});

test("a container that will not go is named in the report, with the command that removes it", async () => {
  const f = fake({ mode: "hang", rm: ["permission denied"] });
  try {
    const c = f.start([f.project, "--json"]);
    await c.up;
    process.kill(c.pid, "SIGTERM");
    assert.match(JSON.parse((await c.ended).stdout).couldNotRun[0], /The container could not be stopped \(permission denied\) and may still be running: docker rm -f wolfproof-sandbox-[0-9a-f]{12}$/);
  } finally {
    f.done();
  }
});

test("the command ending because its output closed takes the container with it, and docker's client", async () => {
  const f = fake({ mode: "script" });
  try {
    const c = f.start([f.project]);
    await c.up;
    // Closed under it, as by `2>&1 | head`; the next line it prints is what it finds that out with.
    c.child.stderr.destroy();
    c.child.stdout.destroy();
    writeFileSync(path.join(f.d, "say"), "");
    const r = await c.ended;
    assert.notEqual(r.code, 0);
    assert.deepEqual(f.removed(), [`rm -f ${after(f.argv(), "--name")}`]);
    assert.ok(await gone(f.client()));
  } finally {
    f.done();
  }
});

test("the command ending because its output closed, with the container still being created, waits for it too", async () => {
  const f = fake({ mode: "slow" });
  try {
    // Ends the command as an error would, once docker has been asked for the container.
    const file = path.join(f.d, "end.mjs");
    writeFileSync(file, 'const write = process.stderr.write; process.stderr.write = function (s, done) { if (/^asked$/m.test(s)) process.exit(1); return write.call(this, s, done); };\n');
    const r = await f.start([f.project], { NODE_OPTIONS: `--import=${file}` }).ended;
    assert.equal(r.code, 1);
    assert.ok(existsSync(path.join(f.d, "gone")) && !existsSync(path.join(f.d, "created")), "it was created, and removed");
  } finally {
    f.done();
  }
});

test("WOLFPROOF_SANDBOX_TIMEOUT that is not a whole number of seconds a timer can hold is exit 3, and nothing runs", () => {
  for (const v of ["-5", "0", "3000000", "2147484", "1.5", "soon", "1e3", "9".repeat(400)]) assert.match(sandboxTimeout({ WOLFPROOF_SANDBOX_TIMEOUT: v }).error, /is not a whole number of seconds from 1 to 2147483, so the sandbox was not started\.$/, v);
  assert.deepEqual(sandboxTimeout({ WOLFPROOF_SANDBOX_TIMEOUT: "2147483" }), { seconds: 2147483 });
  assert.deepEqual(sandboxTimeout({ WOLFPROOF_SANDBOX_TIMEOUT: " 90 " }), { seconds: 90 });
  assert.deepEqual(sandboxTimeout({}), { seconds: 3600 });
  const f = fake({ stdout: "OK\n" });
  try {
    const r = f.run([f.project, "--json"], { WOLFPROOF_SANDBOX_TIMEOUT: "-5" });
    assert.equal(r.status, 3);
    assert.deepEqual(r.json().couldNotRun, ['sandbox: WOLFPROOF_SANDBOX_TIMEOUT is "-5", which is not a whole number of seconds from 1 to 2147483, so the sandbox was not started.']);
    assert.deepEqual(f.verbs(), []);
  } finally {
    f.done();
  }
});

test("a project path with $& and $1 in it is written into the report as it is", () => {
  const f = fake({ stdout: "validate: @WORK@/a.py\n", stderr: "reading @PROJECT@\n", name: "a$&b$1" });
  try {
    const r = f.run([f.project]);
    assert.equal(r.stdout.split("\n")[1], `validate: ${f.project}/a.py`);
    assert.ok(r.stderr.includes(`reading ${f.project}\n`), r.stderr);
  } finally {
    f.done();
  }
});

test("a container that ended by itself has its reason shown with this machine's paths", () => {
  const f = fake({ stderr: "sandbox: copying the project into the container failed: cp: @PROJECT@/x\n", exit: 96 });
  try {
    assert.ok(f.run([f.project]).stdout.includes(`failed: cp: ${f.project}/x`));
  } finally {
    f.done();
  }
});

test("a character split between two chunks of the container's output is one character", () => {
  const f = fake();
  try {
    // é is C3 A9: each half written on its own, far enough apart to be read on its own.
    const docker = path.join(f.bin, "docker");
    writeFileSync(docker, readFileSync(docker, "utf8").replace("    T=$(tr", "    printf 'caf\\303'; printf 'caf\\303' >&2; sleep 0.5; printf '\\251\\n'; printf '\\251\\n' >&2; exit 0\n    T=$(tr"));
    const r = f.run([f.project]);
    assert.equal(r.stdout.split("\n")[1], "café");
    assert.match(r.stderr, /^café$/m);
  } finally {
    f.done();
  }
});

test("a run past WOLFPROOF_SANDBOX_TIMEOUT: the container is removed by its name, and the run is exit 3", () => {
  const f = fake({ mode: "hang" });
  try {
    const started = Date.now();
    const r = f.run([f.project, "--json"], { WOLFPROOF_SANDBOX_TIMEOUT: "2" });
    assert.ok(Date.now() - started < 30_000);
    assert.equal(r.status, 3);
    assert.match(r.json().couldNotRun[0], /^sandbox: the run did not finish within 2s and was stopped/);
    assert.deepEqual(f.removed(), [`rm -f ${after(f.argv(), "--name")}`]);
    assert.ok(f.argv().includes("SANDBOX_LIMIT_S=62"), "the container's own limit is just past the run's");
    assert.ok(!r.stderr.includes("WOLFPROOF_SANDBOX_TIMEOUT,"), "its own setting is not listed as left out");
  } finally {
    f.done();
  }
});

test("control characters from the container are shown, not sent to the terminal", () => {
  const f = fake({ stdout: "file \x1b[2Jcleared\rback\n", stderr: "progress \x1b]0;title\x07\n" });
  try {
    const r = f.run([f.project]);
    assert.equal(r.stdout.split("\n")[1], "file \\x1b[2Jcleared\\x0dback");
    assert.match(r.stderr, /^progress \\x1b\]0;title\\x07$/m);
    assert.doesNotMatch(r.stdout + r.stderr, /\x1b/);
  } finally {
    f.done();
  }
});

test("the task file is mounted read-only and given to the gate; a name with a comma or a quote stays one field", () => {
  const f = fake({ stdout: "OK\n" });
  try {
    const task = path.join(f.d, 'task, "one".txt');
    writeFileSync(task, "build a thing\n");
    f.run([f.project, task, "--factory", "--base=abc123"]);
    const argv = f.argv();
    const mounts = argv.filter((a, i) => argv[i - 1] === "--mount");
    const at = inside(argv);
    assert.equal(mounts[1], `type=bind,"src=${task.split('"').join('""')}",dst=${at.task},readonly`);
    assert.deepEqual(argv.slice(argv.indexOf(ID)), [ID, at.project, at.task, "--factory", "--base=abc123"]);
  } finally {
    f.done();
  }
});

test("usage errors are exit 2, and nothing runs", () => {
  const f = fake({ stdout: "OK\n" });
  try {
    const cases = [
      [[f.project, "--baseline=b.json"], /--baseline names a file or an image on this machine/],
      [[f.project, "--network=lookups"], /--network is none or full, not "lookups"/],
      [[f.project, "--network", "full"], /--network takes a value/],
      [[f.project, "--network=none", "--network=full"], /--network is given more than once/],
      [[f.project, "--netwrk=full"], /--netwrk/],
      [[], /usage: wolfproof sandbox/],
      [[path.join(f.d, "nope")], /is not a directory/],
      [[f.project, path.join(f.d, "nope.txt")], /is not a file/],
    ];
    for (const [args, said] of cases) {
      const r = f.run(args);
      assert.equal(r.status, 2, args.join(" "));
      assert.match(r.stderr, said);
    }
    const j = f.run([f.project, "--network=x", "--json"]);
    assert.equal(j.json().exitCode, 2);
    assert.equal(f.argv(), null);
  } finally {
    f.done();
  }
});

test("the build command: the checkout itself when it has the Dockerfile and the lock, a clone of the release when not", () => {
  const d = realpathSync(mkdtempSync(path.join(tmpdir(), "sandbox-root-")));
  try {
    const clone = "git clone --depth 1 --branch v9.9.9 https://github.com/tjwitko/wolfproof wolfproof-src && docker build -t img:1 -f wolfproof-src/sandbox/Dockerfile wolfproof-src";
    assert.equal(buildCommand(d, "img:1", "9.9.9"), clone);
    mkdirSync(path.join(d, "sandbox"));
    writeFileSync(path.join(d, "sandbox", "Dockerfile"), "FROM x\n");
    assert.equal(buildCommand(d, "img:1", "9.9.9"), clone, "an installed package has no lock file");
    writeFileSync(path.join(d, "package-lock.json"), "{}");
    assert.equal(buildCommand(d, "img:1", "9.9.9"), `docker build -t img:1 -f ${d}/sandbox/Dockerfile ${d}`);
  } finally {
    rmSync(d, { recursive: true, force: true });
  }
});

test("hostPaths rewrites the container's paths, and no path or route of the project's own", () => {
  const at = containerPaths("0123456789ab");
  const to = { at, project: "/home/me/p", task: "/home/me/t.txt" };
  assert.equal(hostPaths(`${at.work}/a.py ${at.work} ${at.project}/b "${at.work}" (${at.work}/c) ${at.task}`, to), "/home/me/p/a.py /home/me/p /home/me/p/b \"/home/me/p\" (/home/me/p/c) /home/me/t.txt");
  const theirs = "POST /project/:id /work/:id /work /task/task.txt /workspace /wolfproof-work /wolfproof-work-ba9876543210";
  assert.equal(hostPaths(theirs, to), theirs);
  assert.equal(escapeControls("a\tb\nc\x00\x9b"), "a\tb\nc\\x00\\x9b");
});

test("the image's build context leaves out what the package leaves out, and keeps what it keeps", () => {
  const root = path.resolve(path.dirname(VALIDATE), "..");
  const files = JSON.parse(readFileSync(path.join(root, "package.json"), "utf8")).files;
  const lines = readFileSync(path.join(root, ".dockerignore"), "utf8").split("\n").map((l) => l.trim()).filter((l) => l && !l.startsWith("#"));
  const strip = (p) => p.replace(/\/$/, "");
  // What the package publishes from the code directories, and leaves out of them.
  const code = ["bin", "lib", "agent", "templates"];
  assert.deepEqual(files.filter((f) => !f.startsWith("!") && code.includes(strip(f))).map(strip).sort(), [...code].sort());
  const leftOut = files.filter((f) => f.startsWith("!")).map((f) => strip(f.slice(1))).filter((f) => code.some((c) => f.startsWith(`${c}/`))).sort();
  const ignored = lines.filter((l) => l !== "*" && !l.startsWith("!")).map(strip).sort();
  assert.deepEqual(ignored, leftOut);
  assert.deepEqual(lines.filter((l) => l.startsWith("!")).map((l) => strip(l.slice(1))).sort(), [...code, "package-lock.json", "package.json", "sandbox"].sort());
  // The file the gate could not start without, in the first image built.
  assert.ok(existsSync(path.join(root, "agent", "fixtures", "aws-managed-policies.txt")));
  assert.ok(!ignored.some((p) => "agent/fixtures/aws-managed-policies.txt".startsWith(`${p}/`) || p === "agent/fixtures"));
});
