// Through the CLI, with the real terraform-guard: a machine without terraform. terraform-guard answers
// each root with a refusal that says terraform is not installed, and that is a part of the gate this
// machine lacks, not a finding about the configuration: a could-not-run line per root, exit 3, and a
// warning from the local hook, as for the other tools a machine can lack. With terraform on PATH,
// what each kind of root gets is as it was.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync, symlinkSync, realpathSync, chmodSync, readFileSync } from "fs";
import { spawnSync } from "child_process";
import { tmpdir } from "os";
import path from "path";
import { fileURLToPath } from "url";

import { terraformAbsentLine, terraformCannotStart, TERRAFORM_ABSENT_ANSWER } from "../lib/gate-core.mjs";
import { machineClassOf } from "../lib/could-not-run-classes.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const CLI = path.join(HERE, "validate.mjs");
const TERRAFORM_GUARD = path.join(HERE, "..", "node_modules", "@tjwitko", "terraform-guard-mcp", "index.mjs");
const which = (name) => spawnSync("sh", ["-c", `command -v ${name}`], { encoding: "utf8" }).stdout.trim();
const TERRAFORM = which("terraform");

const ROOT_TF = 'output "x" {\n  value = 1\n}\n';
const NOTE = "on this machine, not in the project: install Terraform (`brew install hashicorp/tap/terraform`), then run again. Do not change the project to get past this line.";
// Nothing here blocks.
const CLEAN_CODE = { "app.js": "console.log(1);\n" };
const OPEN_ROUTE = { "server.js": 'const express = require("express");\nconst app = express();\napp.post("/orders", (req, res) => res.send("ok"));\napp.listen(3000);\n' };

/**
 * A committed project, run with only node and git on PATH, and terraform where asked. `base` is
 * committed first and `files` on top, so factory mode has a base to judge the change against.
 */
function project({ base = CLEAN_CODE, files, terraform = false, server }, fn) {
  const d = realpathSync(mkdtempSync(path.join(tmpdir(), "tf-absent-")));
  const bin = path.join(d, "bin");
  const proj = path.join(d, "proj");
  mkdirSync(bin);
  mkdirSync(proj);
  symlinkSync(which("git"), path.join(bin, "git"));
  symlinkSync(process.execPath, path.join(bin, "node"));
  if (terraform === true) symlinkSync(TERRAFORM, path.join(bin, "terraform"));
  else if (typeof terraform === "string") {
    writeFileSync(path.join(bin, "terraform"), terraform);
    chmodSync(path.join(bin, "terraform"), 0o755);
  }
  const write = (set) => {
    for (const [rel, text] of Object.entries(set)) {
      mkdirSync(path.dirname(path.join(proj, rel)), { recursive: true });
      writeFileSync(path.join(proj, rel), text);
    }
  };
  const git = (...a) => {
    const r = spawnSync("git", ["-C", proj, "-c", "user.email=t@example.invalid", "-c", "user.name=t", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", ...a], { encoding: "utf8" });
    assert.equal(r.status, 0, r.stderr);
  };
  git("init", "-q", "-b", "main");
  write(base);
  git("add", "-A");
  git("commit", "-qm", "base");
  write(files);
  git("add", "-A");
  git("commit", "-qm", "change");
  // CI's own variables are left out unless a test sets them, so these runs are local ones in CI too.
  const { CI: _ci, GITHUB_ACTIONS: _gha, ...env } = process.env;
  const cli = (...args) => {
    const extra = typeof args[0] === "object" ? args.shift() : {};
    const stub = server ? path.join(d, "stub.mjs") : null;
    if (stub) writeFileSync(stub, server);
    const r = spawnSync(process.execPath, [CLI, proj, ...args], { encoding: "utf8", env: { ...env, PATH: `${bin}:/usr/bin:/bin`, ...(stub ? { TFGUARD_SERVER: stub } : {}), ...extra }, timeout: 300_000, maxBuffer: 1 << 26 });
    return { code: r.status, stdout: r.stdout || "", stderr: r.stderr || "" };
  };
  const json = (...args) => {
    const r = cli(...args, "--json");
    let doc = null;
    try {
      doc = JSON.parse(r.stdout);
    } catch {
      /* the assertion says what came instead */
    }
    assert.ok(doc, `no verdict: ${r.stdout}${r.stderr}`.slice(0, 900));
    const messages = (xs) => (xs || []).map((x) => (typeof x === "string" ? x : x.message));
    const tf = (xs) => messages(xs).filter((m) => m.startsWith("terraform_plan"));
    return { ...r, doc, tf: { findings: tf(doc.findings), couldNotRun: tf(doc.couldNotRun), advisories: tf(doc.advisories) }, all: { findings: messages(doc.findings), couldNotRun: messages(doc.couldNotRun) } };
  };
  try {
    fn({ cli, json, proj, dir: d });
  } finally {
    rmSync(d, { recursive: true, force: true });
  }
}

const roots = (...names) => Object.fromEntries(names.map((n) => [path.join(n, "main.tf"), ROOT_TF]));

for (const names of [["infra"], ["infra", "envs/prod (eu-west-1)", "net work"]]) {
  const files = roots(...names);
  // In the order the roots are found, which is by name.
  const lines = [...names].sort().map(terraformAbsentLine);

  test(`without terraform, ${names.length} root(s): a could-not-run line each, and exit 3`, () => {
    project({ files }, ({ cli, json }) => {
      const r = json();
      assert.equal(r.code, 3, r.stdout.slice(0, 900));
      assert.deepEqual(r.tf, { findings: [], couldNotRun: lines, advisories: [] });
      assert.equal(r.doc.blocking, 0, r.all.findings.join("\n"));
      for (const line of lines) {
        assert.equal(machineClassOf(line), "terraform-absent", line);
        const advice = r.doc.couldNotRunAdvice[r.doc.couldNotRun.indexOf(line)];
        assert.deepEqual([advice.line, advice.onThisMachine, advice.class, advice.note], [line, true, "terraform-absent", NOTE]);
      }
      // The report prints the fix under each line.
      const text = cli();
      assert.equal(text.code, 3);
      for (const line of lines) {
        const at = text.stdout.indexOf(line);
        assert.ok(at >= 0, text.stdout.slice(0, 2000));
        assert.equal(text.stdout.slice(at).split("\n")[1].trim(), NOTE);
      }
      assert.doesNotMatch(text.stdout, /TOOL REPORTED A PROBLEM/);
    });
  });

  test(`without terraform, ${names.length} root(s), under --pre-commit: the hook warns and lets the commit through`, () => {
    project({ files }, ({ json }) => {
      const r = json("--pre-commit");
      assert.equal(r.code, 0, r.stdout.slice(0, 900));
      assert.deepEqual([r.doc.exitCode, r.doc.processExit, r.doc.localWarning, r.doc.blocking], [3, 0, true, 0]);
      assert.deepEqual(r.tf, { findings: [], couldNotRun: lines, advisories: [] });
    });
  });

  test(`without terraform, ${names.length} root(s), in factory mode: a could-not-run line each, and exit 3`, () => {
    project({ files }, ({ json }) => {
      const r = json("--factory", "--base=HEAD~1");
      assert.equal(r.code, 3, r.stdout.slice(0, 900));
      assert.equal(r.doc.exitCode, 3);
      assert.deepEqual(r.tf, { findings: [], couldNotRun: lines, advisories: [] });
    });
  });
}

test("without terraform, a root whose name the class cannot tell apart from the rest of the line: the hook blocks", () => {
  project({ files: roots("infra", "a): b") }, ({ json }) => {
    const r = json("--pre-commit");
    assert.deepEqual(r.tf.couldNotRun, ["a): b", "infra"].map(terraformAbsentLine));
    assert.deepEqual(r.tf.couldNotRun.map(machineClassOf), [null, "terraform-absent"]);
    assert.equal(r.code, 3, r.stdout.slice(0, 900));
    assert.deepEqual([r.doc.exitCode, r.doc.processExit, r.doc.localWarning], [3, 3, false]);
  });
});

test("without terraform, a finding from another check still blocks beside the line, in the hook too", () => {
  project({ files: { ...roots("infra"), ...OPEN_ROUTE } }, ({ json }) => {
    for (const args of [[], ["--pre-commit"]]) {
      const r = json(...args);
      assert.equal(r.code, 3, `${args}: ${r.stdout.slice(0, 900)}`);
      assert.ok(r.doc.blocking > 0, r.all.findings.join("\n"));
      assert.ok(r.all.findings.some((f) => f.startsWith("authentication")), r.all.findings.join("\n"));
      assert.deepEqual(r.tf.couldNotRun, [terraformAbsentLine("infra")]);
      assert.deepEqual([r.doc.processExit, r.doc.localWarning], [3, false], String(args));
    }
  });
});

test("without terraform, the same answer from a terraform-guard the project's config names stops the commit", () => {
  const config = { ".wolfproof.json": JSON.stringify({ controls: { "terraform-guard": TERRAFORM_GUARD } }) };
  project({ files: { ...roots("infra"), ...config } }, ({ json, cli }) => {
    const r = json("--pre-commit");
    const line = terraformAbsentLine("infra");
    assert.deepEqual(r.tf.couldNotRun, [line]);
    assert.equal(r.doc.controls.find((c) => c.name === "terraform-guard").resolvedFrom, ".wolfproof.json controls.terraform-guard");
    assert.equal(r.code, 3, r.stdout.slice(0, 900));
    assert.deepEqual([r.doc.exitCode, r.doc.processExit, r.doc.localWarning], [3, 3, false]);
    const advice = r.doc.couldNotRunAdvice[r.doc.couldNotRun.indexOf(line)];
    assert.deepEqual([advice.onThisMachine, advice.note], [false, null]);
    const text = cli("--pre-commit");
    const at = text.stdout.indexOf(line);
    assert.ok(at >= 0, text.stdout.slice(0, 2000));
    assert.doesNotMatch(text.stdout.slice(at).split("\n")[1], /on this machine, not in the project/);
  });
});

// With terraform: each kind of root gets what it got before. No root here needs a provider, so
// nothing is fetched.
const withTerraform = { skip: !TERRAFORM && "terraform is not on PATH" };

test("with terraform, a clean root passes, a violation and a validate error block, and so does an init failure", withTerraform, () => {
  const files = {
    "clean/main.tf": ROOT_TF,
    "violation/main.tf":
      'locals {\n  policy = jsonencode({\n    Statement = [{ Effect = "Allow", Principal = "*", Action = "s3:GetObject", Resource = "arn:aws:s3:::b/*" }]\n  })\n}\noutput "p" {\n  value = local.policy\n}\n',
    "invalid/main.tf": 'output "x" {\n  value = local.missing\n}\n',
    "noinit/main.tf": 'module "m" {\n  source = "./missing"\n}\n',
  };
  project({ files, terraform: true }, ({ json }) => {
    const r = json();
    const of = (root, xs) => xs.filter((m) => m.startsWith(`terraform_plan(${root}):`));
    assert.deepEqual(r.tf.couldNotRun, [], r.tf.couldNotRun.join("\n"));
    assert.deepEqual([of("clean", r.tf.findings), of("clean", r.tf.advisories)], [[], []]);
    for (const root of ["violation", "invalid", "noinit"]) assert.equal(of(root, r.tf.findings).length, 1, `${root}: ${r.tf.findings.join("\n")}`);
    assert.match(of("violation", r.tf.findings)[0], /Principal/);
    assert.match(of("invalid", r.tf.findings)[0], /^terraform_plan\(invalid\):\nTOOL REPORTED A PROBLEM:\nRefusing to plan-approve/);
    assert.match(of("noinit", r.tf.findings)[0], /^terraform_plan\(noinit\):\nTOOL REPORTED A PROBLEM:\n/);
    assert.ok(r.doc.blocking >= 3, r.all.findings.join("\n"));
  });
});

// The gate does not take terraform-guard's word that terraform is missing: terraform-guard says so for
// anything that stops it reading `terraform version`, and it runs in the project, where a large lock file
// makes that print more than it reads. With terraform installed, that answer is a finding, as before.
const VIOLATION = { "infra/main.tf": 'locals {\n  policy = jsonencode({\n    Statement = [{ Effect = "Allow", Principal = "*", Action = "s3:GetObject", Resource = "arn:aws:s3:::b/*" }]\n  })\n}\noutput "p" {\n  value = local.policy\n}\n' };
// Each provider in it is a line `terraform version` prints when run where the file is: about 1.5 MB in all.
const BIG_LOCK = Array.from({ length: 13_000 }, (_, i) => `provider "registry.terraform.io/averyveryverylongnamespacefortesting/provider${i}abcdefghijklmnopqrstuvwxyz" {\n  version = "1.0.0"\n}\n`).join("\n");

test("with terraform, a lock file that makes it print more than terraform-guard reads is not a machine without terraform", withTerraform, () => {
  project({ files: { ...VIOLATION, ".terraform.lock.hcl": BIG_LOCK }, terraform: true }, ({ json, proj }) => {
    const printed = spawnSync(TERRAFORM, ["version"], { cwd: proj, encoding: "utf8", maxBuffer: 1 << 26, env: { ...process.env, CHECKPOINT_DISABLE: "1" } }).stdout.length;
    assert.ok(printed > 1024 * 1024, `terraform version printed ${printed} bytes here, which terraform-guard reads whole`);
    for (const args of [[], ["--pre-commit"], ["--factory", "--base=HEAD~1"]]) {
      const r = json(...args);
      assert.deepEqual(r.tf.couldNotRun, [], `${args}: ${r.tf.couldNotRun.join("\n")}`);
      assert.equal(r.tf.findings.length, 1, `${args}: ${r.stdout.slice(0, 900)}`);
      assert.match(r.tf.findings[0], /^terraform_plan\(infra\):\nTOOL REPORTED A PROBLEM:\nterraform is not installed or not on PATH\./);
      assert.equal(r.code, 3, String(args));
      assert.deepEqual([r.doc.processExit, r.doc.localWarning], [3, false], String(args));
    }
  });
});

test("whether terraform can be started is asked of terraform itself, from outside the project, with its output ignored", () => {
  const calls = [];
  const asked = (error, status = null) => terraformCannotStart({ env: { PATH: "/p" }, run: (cmd, args, opts) => (calls.push([cmd, args, opts]), { error: error && Object.assign(new Error(error), { code: error }), status }) });
  assert.equal(asked("ENOENT"), true);
  assert.equal(asked("EACCES"), true);
  for (const error of ["ENOEXEC", "ETIMEDOUT", "ENOBUFS", "EPERM", null]) assert.equal(asked(error, error ? null : 1), false, String(error));
  assert.equal(asked(null, 0), false);
  assert.equal(terraformCannotStart({ run: () => undefined }), false);
  for (const [cmd, args, opts] of calls) {
    assert.deepEqual([cmd, args, opts.stdio, opts.cwd, opts.env.PATH, opts.env.CHECKPOINT_DISABLE], ["terraform", ["version"], "ignore", "/", "/p", "1"]);
    assert.ok(opts.timeout > 0);
  }
  // And for real: what is called terraform on PATH, if anything.
  const d = realpathSync(mkdtempSync(path.join(tmpdir(), "tf-start-")));
  try {
    for (const [what, make, absent] of [
      ["nothing", () => {}, true],
      ["a directory", (p) => mkdirSync(p), true],
      ["a file that is not executable", (p) => writeFileSync(p, "#!/bin/sh\nexit 0\n"), true],
      ["a program that exits 0", (p) => { writeFileSync(p, "#!/bin/sh\nexit 0\n"); chmodSync(p, 0o755); }, false],
      ["a program that exits 1", (p) => { writeFileSync(p, "#!/bin/sh\nexit 1\n"); chmodSync(p, 0o755); }, false],
      ["a program that prints 2 MB", (p) => { writeFileSync(p, "#!/bin/sh\nhead -c 2097152 /dev/zero\n"); chmodSync(p, 0o755); }, false],
    ]) {
      const bin = mkdtempSync(path.join(d, "bin-"));
      make(path.join(bin, "terraform"));
      assert.equal(terraformCannotStart({ env: { PATH: `${bin}:/usr/bin:/bin` } }), absent, what);
    }
  } finally {
    rmSync(d, { recursive: true, force: true });
  }
});

// A control that answers every terraform_plan call with the refusal for want of terraform, as
// terraform-guard does, without running terraform itself.
const ABSENT_SERVER = `
import { createInterface } from "readline";
const send = (o) => process.stdout.write(JSON.stringify(o) + "\\n");
createInterface({ input: process.stdin }).on("line", (line) => {
  if (!line.trim()) return;
  const msg = JSON.parse(line);
  if (msg.method === "initialize") send({ jsonrpc: "2.0", id: msg.id, result: { protocolVersion: msg.params?.protocolVersion ?? "2024-11-05", capabilities: { tools: {} }, serverInfo: { name: "stub", version: "1.3.0" } } });
  else if (msg.method === "tools/list") send({ jsonrpc: "2.0", id: msg.id, result: { tools: [{ name: "terraform_plan", description: "stub", inputSchema: { type: "object" } }] } });
  else if (msg.method === "tools/call") send({ jsonrpc: "2.0", id: msg.id, result: { content: [{ type: "text", text: ${JSON.stringify(TERRAFORM_ABSENT_ANSWER)} }], isError: true } });
  else if (msg.id !== undefined) send({ jsonrpc: "2.0", id: msg.id, result: {} });
});
`;

test("the gate asks once a run whether it can start terraform, and each root's answer is judged by that", () => {
  project({ files: roots("a", "b", "c"), server: ABSENT_SERVER, terraform: "#!/bin/sh\necho \"$(pwd) ${CHECKPOINT_DISABLE:-}\" >> \"$(dirname \"$0\")/../started\"\n" }, ({ json, dir }) => {
    // Unset, whatever the machine running the test has, so that the gate's own setting is what shows.
    const r = json({ CHECKPOINT_DISABLE: "" });
    assert.deepEqual(r.tf.couldNotRun, []);
    assert.equal(r.tf.findings.length, 3, r.tf.findings.join("\n"));
    // Each start, by the directory it ran in and whether it asked terraform not to check for updates:
    // the gate's question is asked once, from the filesystem's root, with CHECKPOINT_DISABLE. The
    // listing of tool versions runs it too, from the same root, without it.
    const started = readFileSync(path.join(dir, "started"), "utf8").trim().split("\n");
    assert.equal(started.filter((l) => l === "/ 1").length, 1, started.join(", "));
    assert.equal(started.filter((l) => l === "/ ").length, 1, started.join(", "));
    assert.ok(started.every((l) => !l.startsWith(path.join(dir, "proj"))), started.join(", "));
  });
});
