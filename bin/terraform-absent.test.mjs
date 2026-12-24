// Through the CLI, with the real terraform-guard: a machine without terraform. terraform-guard answers
// each root with a refusal that says terraform is not installed, and that is a part of the gate this
// machine lacks, not a finding about the configuration: a could-not-run line per root, exit 3, and a
// warning from the local hook, as for the other tools a machine can lack. With terraform on PATH,
// what each kind of root gets is as it was.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync, symlinkSync, realpathSync } from "fs";
import { spawnSync } from "child_process";
import { tmpdir } from "os";
import path from "path";
import { fileURLToPath } from "url";

import { terraformAbsentLine } from "../lib/gate-core.mjs";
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
function project({ base = CLEAN_CODE, files, terraform = false }, fn) {
  const d = realpathSync(mkdtempSync(path.join(tmpdir(), "tf-absent-")));
  const bin = path.join(d, "bin");
  const proj = path.join(d, "proj");
  mkdirSync(bin);
  mkdirSync(proj);
  symlinkSync(which("git"), path.join(bin, "git"));
  symlinkSync(process.execPath, path.join(bin, "node"));
  if (terraform) symlinkSync(TERRAFORM, path.join(bin, "terraform"));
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
    const r = spawnSync(process.execPath, [CLI, proj, ...args], { encoding: "utf8", env: { ...env, PATH: `${bin}:/usr/bin:/bin`, ...extra }, timeout: 300_000, maxBuffer: 1 << 26 });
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
    fn({ cli, json, proj });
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
