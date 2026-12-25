// wolfproof sandbox, against a fake `docker` on PATH: what it runs, what it never runs, and how the
// container's exit and report become the command's. Nothing here builds or starts a real container.
import test from "node:test";
import assert from "node:assert/strict";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "fs";
import { spawnSync } from "child_process";
import { tmpdir } from "os";
import path from "path";
import { fileURLToPath } from "url";

import { buildCommand, escapeControls, hostPaths } from "./sandbox.mjs";

const VALIDATE = path.join(path.dirname(fileURLToPath(import.meta.url)), "validate.mjs");
const ID = `sha256:${"ab".repeat(32)}`;

// mode: ok (default) | missing | daemon-down | hang. The run prints `stdout`, writes `stderr`, exits `exit`.
function fake({ mode = "ok", stdout = "", stderr = "", exit = 0 } = {}) {
  const d = realpathSync(mkdtempSync(path.join(tmpdir(), "fake-sandbox-")));
  const bin = path.join(d, "bin");
  mkdirSync(bin);
  writeFileSync(path.join(d, "stdout"), stdout);
  writeFileSync(path.join(d, "stderr"), stderr);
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
      `    [ '${mode}' = hang ] && { trap '' TERM; while :; do sleep 1; done; }\n` +
      `    cat "$D/stdout"; cat "$D/stderr" >&2; exit ${exit} ;;\n` +
      '  kill) echo "$2" > "$D/killed"; exit 0 ;;\n' +
      "esac\nexit 0\n"
  );
  chmodSync(path.join(bin, "docker"), 0o755);
  const project = path.join(d, "the project");
  mkdirSync(project);
  return {
    d, bin, project,
    run: (args, env = {}) => {
      const r = spawnSync(process.execPath, [VALIDATE, "sandbox", ...args], {
        encoding: "utf8",
        env: { PATH: `${bin}:/usr/bin:/bin`, HOME: d, ...env },
        timeout: 60_000,
      });
      return { ...r, json: () => JSON.parse(r.stdout) };
    },
    argv: () => (existsSync(path.join(d, "run")) ? readFileSync(path.join(d, "run"), "utf8").split("\0").slice(0, -1) : null),
    verbs: () => (existsSync(path.join(d, "verbs")) ? readFileSync(path.join(d, "verbs"), "utf8").trim().split("\n") : []),
    killed: () => (existsSync(path.join(d, "killed")) ? readFileSync(path.join(d, "killed"), "utf8").trim() : null),
    done: () => rmSync(d, { recursive: true, force: true }),
  };
}

const after = (argv, flag) => argv[argv.indexOf(flag) + 1];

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
    assert.equal(after(argv, "--user"), "10001:10001");
    assert.equal(after(argv, "--memory"), "4g");
    assert.equal(after(argv, "--memory-swap"), "4g");
    assert.equal(after(argv, "--pids-limit"), "512");
    assert.equal(after(argv, "--cpus"), "2");
    assert.equal(argv.filter((a) => a.startsWith("/tmp:") || a.startsWith("/work:")).length, 2);
    assert.ok(argv.includes("/work:rw,exec,size=4g,uid=10001,gid=10001,mode=0700"), "/work is the sandbox user's");
    assert.equal(after(argv, "--mount"), `type=bind,src=${f.project},dst=/project,readonly`);
    // What runs is what was inspected, by its ID, then the gate's arguments.
    assert.deepEqual(argv.slice(argv.indexOf(ID)), [ID, "/project"]);
    // Never built or pulled.
    assert.deepEqual(f.verbs(), ["image", "run"]);
    // The command is printed first, on stderr, as it can be pasted.
    assert.match(r.stderr.split("\n")[0], /^docker run --rm --pull=never --name wolfproof-sandbox-[0-9a-f]{12} --network none /);
    assert.match(r.stderr, /'type=bind,src=.*\/the project,dst=\/project,readonly'/);
  } finally {
    f.done();
  }
});

test("only the settings it knows go in; the rest are named, and the host's environment is not passed", () => {
  const f = fake({ stdout: "OK\n" });
  try {
    const r = f.run([f.project], { WOLFPROOF_TODAY: "2026-12-01", WOLFPROOF_TEST_TIMEOUT: "100", WOLFPROOF_HOOKS_PATH: "/x", WOLFPROOF_CODEQL: "/y", SSH_AUTH_SOCK: "/s", AWS_SECRET_ACCESS_KEY: "k" });
    const env = f.argv().filter((a, i, all) => all[i - 1] === "-e");
    assert.deepEqual(env, ["HOME=/tmp/home", "WOLFPROOF_TEST_TIMEOUT=100", "WOLFPROOF_TODAY=2026-12-01"]);
    assert.ok(!f.argv().some((a) => /SSH_AUTH_SOCK|AWS_|HOOKS_PATH|CODEQL/.test(a)));
    assert.match(r.stderr, /^sandbox: not passed into the container, since each names something on this machine: WOLFPROOF_CODEQL, WOLFPROOF_HOOKS_PATH$/m);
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
    const f = fake({ stdout: "validate: /work\n  BLOCKING  /work/app.py:3 something\n", exit: code });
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
  const doc = { exitCode: 1, blocking: 1, findings: ["/work/app.py: injection"], advisories: [], couldNotRun: [], nested: { at: ["/work"] } };
  const f = fake({ stdout: JSON.stringify(doc), exit: 1 });
  try {
    const r = f.run([f.project, "--json"]);
    assert.equal(r.status, 1);
    const got = r.json();
    assert.deepEqual(got.findings, [`${f.project}/app.py: injection`]);
    assert.deepEqual(got.nested, { at: [f.project] });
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
    rmSync(path.join(f.bin, "docker"));
    const none = f.run([f.project]);
    assert.equal(none.status, 3);
    assert.match(none.stdout, /sandbox: docker is not installed or not on PATH/);
  } finally {
    f.done();
  }
});

test("a run past WOLFPROOF_SANDBOX_TIMEOUT: the container is killed by its name, and the run is exit 3", () => {
  const f = fake({ mode: "hang" });
  try {
    const started = Date.now();
    const r = f.run([f.project, "--json"], { WOLFPROOF_SANDBOX_TIMEOUT: "2" });
    assert.ok(Date.now() - started < 30_000);
    assert.equal(r.status, 3);
    assert.match(r.json().couldNotRun[0], /^sandbox: the run did not finish within 2s and was stopped/);
    assert.equal(f.killed(), after(f.argv(), "--name"));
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
    assert.equal(mounts[1], `type=bind,"src=${task.split('"').join('""')}",dst=/task/task.txt,readonly`);
    assert.deepEqual(argv.slice(argv.indexOf(ID)), [ID, "/project", "/task/task.txt", "--factory", "--base=abc123"]);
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

test("hostPaths rewrites the container's paths and nothing that only starts like one", () => {
  const at = { project: "/home/me/p", task: "/home/me/t.txt" };
  assert.equal(hostPaths("/work/a.py /work /project/b \"/work\" (/work/c)", at), "/home/me/p/a.py /home/me/p /home/me/p/b \"/home/me/p\" (/home/me/p/c)");
  assert.equal(hostPaths("/workspace /x/work/a work/a /work.txt /task/task.txt", at), "/workspace /x/work/a work/a /work.txt /home/me/t.txt");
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
