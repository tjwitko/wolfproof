// Through the CLI: what a scan-only Terraform plan judged on a value terraform-guard placed for a
// variable with none. A clean plan with one of those said nothing here, so a rule that judged a
// placeholder read as a passed check on the deployer's value. The control is a stub that answers
// terraform_plan in terraform-guard's shape, so the test needs no terraform, provider or network.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, mkdirSync, rmSync, realpathSync, chmodSync, symlinkSync } from "fs";
import { tmpdir } from "os";
import path from "path";
import { spawnSync } from "child_process";
import { fileURLToPath } from "url";

import { placeholderAdvisories, TERRAFORM_ABSENT_ANSWER, terraformAbsentLine } from "../lib/gate-core.mjs";
import { classifyAdvisory } from "../lib/advisory-classes.mjs";
import { machineClassOf } from "../lib/could-not-run-classes.mjs";

const CLI = fileURLToPath(new URL("./validate.mjs", import.meta.url));

// A minimal MCP server over stdio: the handshake, the one tool, and its canned report.
// As terraform-guard does, it answers with isError where the report is a refusal.
const STUB = (report, refused = report?.ok === false, more = []) => `
import { createInterface } from "readline";
const report = ${JSON.stringify(report)};
const refused = ${JSON.stringify(refused)};
const more = ${JSON.stringify(more)};
const tools = [{ name: "terraform_plan", description: "stub", inputSchema: { type: "object", properties: { working_dir: { type: "string" } } } }];
const send = (o) => process.stdout.write(JSON.stringify(o) + "\\n");
createInterface({ input: process.stdin }).on("line", (line) => {
  if (!line.trim()) return;
  const msg = JSON.parse(line);
  if (msg.method === "initialize") send({ jsonrpc: "2.0", id: msg.id, result: { protocolVersion: msg.params?.protocolVersion ?? "2024-11-05", capabilities: { tools: {} }, serverInfo: { name: "stub", version: "1.2.0" } } });
  else if (msg.method === "tools/list") send({ jsonrpc: "2.0", id: msg.id, result: { tools } });
  else if (msg.method === "tools/call" && refused === "error-report") send({ jsonrpc: "2.0", id: msg.id, error: { code: -32000, message: report } });
  else if (msg.method === "tools/call" && refused === "error") send({ jsonrpc: "2.0", id: msg.id, error: { code: -32000, message: "stub\\nfailed" } });
  else if (msg.method === "tools/call") send({ jsonrpc: "2.0", id: msg.id, result: { content: [{ type: "text", text: typeof report === "string" ? report : JSON.stringify(report) }, ...more.map((text) => ({ type: "text", text }))], ...(refused ? { isError: true } : {}) } });
  else if (msg.id !== undefined) send({ jsonrpc: "2.0", id: msg.id, result: {} });
});
`;

const SCANNED = { ok: true, planId: null, applyable: false, planScanned: true, violations: [], violationCount: 0, message: "Scanned clean: 0 violations." };

// What is called terraform on the PATH a run is given, when a test sets it: nothing, a program that
// starts, a directory, a file that is not executable, and an executable with no interpreter line.
const TERRAFORM_ON_PATH = {
  none: () => {},
  runs: (p) => { writeFileSync(p, "#!/bin/sh\nexit 0\n"); chmodSync(p, 0o755); },
  dir: (p) => mkdirSync(p),
  noexec: (p) => writeFileSync(p, "#!/bin/sh\nexit 0\n"),
  noshebang: (p) => { writeFileSync(p, "exit 0\n"); chmodSync(p, 0o755); },
};

/** The PATH for a run with only node, git and the terraform asked for, or this process's when none is. */
function pathWith(dir, terraform) {
  if (!terraform) return process.env.PATH;
  const bin = path.join(dir, "bin");
  mkdirSync(bin);
  symlinkSync(process.execPath, path.join(bin, "node"));
  symlinkSync(spawnSync("sh", ["-c", "command -v git"], { encoding: "utf8" }).stdout.trim(), path.join(bin, "git"));
  TERRAFORM_ON_PATH[terraform](path.join(bin, "terraform"));
  return `${bin}:/usr/bin:/bin`;
}

function gate(report, refused, more, terraform) {
  const dir = realpathSync(mkdtempSync(path.join(tmpdir(), "tf-placeholders-")));
  try {
    const proj = path.join(dir, "proj");
    mkdirSync(path.join(proj, "terraform"), { recursive: true });
    writeFileSync(path.join(proj, "terraform", "main.tf"), 'variable "allowed_cidrs" {\n  type = list(string)\n}\nresource "aws_security_group" "lb" {\n  name = "lb"\n}\n');
    const git = (...a) => spawnSync("git", ["-C", proj, "-c", "user.email=t@example.invalid", "-c", "user.name=t", "-c", "commit.gpgsign=false", ...a], { encoding: "utf8" });
    git("init", "-q", "-b", "main");
    git("add", "-A");
    git("commit", "-qm", "x");
    const stub = path.join(dir, "stub.mjs");
    writeFileSync(stub, STUB(report, refused, more));
    const r = spawnSync(process.execPath, [CLI, proj, "--json"], { encoding: "utf8", timeout: 300_000, maxBuffer: 1 << 26, env: { ...process.env, TFGUARD_SERVER: stub, PATH: pathWith(dir, terraform) } });
    let doc = null;
    try {
      doc = JSON.parse(r.stdout);
    } catch {
      /* the assertions say what came instead */
    }
    const of = (xs) => (xs || []).map((x) => (typeof x === "string" ? x : x.message)).filter((m) => m.startsWith("terraform_plan"));
    assert.ok(doc, `no verdict: ${r.stdout}${r.stderr}`.slice(0, 900));
    return { code: r.status, couldNotRun: of(doc.couldNotRun), out: `${r.stdout}${r.stderr}`.slice(0, 900), advisories: of(doc?.advisories), findings: of(doc?.findings) };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

const JUDGED = [{ address: "aws_security_group.lb", attribute: "ingress", variable: "allowed_cidrs", rules: ["aws.network.sg-open-ingress-sensitive-port"] }];

test("an attribute a rule judged on a placeholder is reported as unchecked, through the CLI", () => {
  const r = gate({ ...SCANNED, placedValues: { allowed_cidrs: '["10.255.0.0/24","10.255.1.0/24"]' }, placeholderJudged: JUDGED });
  assert.deepEqual(r.findings, [], r.out);
  assert.match(
    r.advisories.join("\n"),
    /^terraform_plan\(terraform\): 1 attribute\(s\) a rule reads were judged on a value placed for a variable with none, so the deployer's value is unchecked — aws_security_group\.lb ingress from var\.allowed_cidrs \(aws\.network\.sg-open-ingress-sensitive-port\)/m,
    r.out
  );
  // A clean plan on placed values that decided no rule's attribute says nothing more.
  assert.deepEqual(gate({ ...SCANNED, placedValues: { name: "x" }, placeholderJudged: [] }).advisories, []);
  // A server that does not report the field, as an older terraform-guard does not, says nothing.
  assert.deepEqual(gate({ ...SCANNED }).advisories, []);
});

test("a plan whose placeholder attributes are unknown treats every placed value as unchecked, through the CLI", () => {
  const r = gate({ ...SCANNED, placedValues: { allowed_cidrs: "x", region: "y" }, placeholderJudged: null });
  assert.match(
    r.advisories.join("\n"),
    /^terraform_plan\(terraform\): the plan ran on values placed for allowed_cidrs, region, which have none of their own, and which of its attributes they set is not known, so every attribute set from them is unchecked/m,
    r.out
  );
});

test("a plan with violations says what it judged on a placeholder too, and a report of another shape is not none", () => {
  const r = gate({ ...SCANNED, ok: false, violations: [{ ruleId: "x", severity: "high", address: "aws_s3_bucket.b", message: "m" }], violationCount: 1, message: "Refusing", placedValues: { allowed_cidrs: "x" }, placeholderJudged: JUDGED });
  assert.match(r.findings.join("\n"), /^terraform_plan\(terraform\):/m, r.out);
  assert.match(r.advisories.join("\n"), /1 attribute\(s\) a rule reads were judged on a value placed/, r.out);
  const entry = { address: "a.b", attribute: "c", variable: "v", rules: ["r"] };
  for (const placeholderJudged of [null, undefined, {}, "x", [null], ["aws_security_group.lb"], [{}], [[]], ...["address", "attribute", "variable"].flatMap((k) => [undefined, null, "", " ", 1, {}].map((v) => [entry, { ...entry, [k]: v }]))]) {
    const said = placeholderAdvisories({ placedValues: { a: "x" }, placeholderJudged }, "t");
    assert.match(said.join("\n"), /^terraform_plan\(t\): the plan ran on values placed for a, .* so every attribute set from them is unchecked/, JSON.stringify(placeholderJudged));
    assert.doesNotMatch(said.join("\n"), /undefined|\[object/, JSON.stringify(placeholderJudged));
  }
  assert.match(placeholderAdvisories({ placeholderJudged: null }, "t").join("\n"), /values placed for variables, /);
  assert.match(placeholderAdvisories({ placeholderJudged: [{ address: "a.b", attribute: "c", variable: "v" }] }, "t").join("\n"), /a\.b c from var\.v \(a rule\)/);
  assert.match(placeholderAdvisories({ placeholderJudged: Array.from({ length: 14 }, (_, i) => ({ address: `a.b${i}`, attribute: "c", variable: "v", rules: ["r"] })) }, "t").join("\n"), /: 14 attribute\(s\) .*a\.b11 c from var\.v \(r\); \+2 more\./);
  for (const rules of [undefined, null, "r", {}, [], [null], [{}]]) assert.match(placeholderAdvisories({ placeholderJudged: [{ ...entry, rules }] }, "t").join("\n"), /: 1 attribute\(s\) .* — a\.b c from var\.v \(a rule\)\./, JSON.stringify(rules));
  assert.match(placeholderAdvisories({ placeholderJudged: [entry] }, "t").join("\n"), /: 1 attribute\(s\) .* — a\.b c from var\.v \(r\)\./);
  for (const parsed of [null, undefined, {}, [], 5, "x", true, { placeholderJudged: [] }]) assert.deepEqual(placeholderAdvisories(parsed, "t"), []);
});

test("an answer that is not a report of a scan could not run, through the CLI", () => {
  // As text: what the server's answer holds. Each passed, with nothing said.
  for (const answer of ["123", '"text"', "true", "null", "[]", "0", "[{}]", JSON.stringify([SCANNED]), "{}", "", "Scanned clean: 0 violations.", "{", '{"ok":true}', '{"planScanned":true}', '{"violations":[]}', '{"planScanned":true,"ok":"yes"}', '{"planScanned":"true","ok":true,"violations":[]}', '{"planScanned":true,"violations":{}}']) {
    const r = gate(answer);
    assert.match(r.couldNotRun.join("\n"), /^terraform_plan\(terraform\): terraform-guard's answer is not the report of a scan\b.*no Terraform rule is known to have run/m, `${answer}: ${r.out}`);
    assert.deepEqual([r.code, r.findings, r.advisories], [3, [], []], answer);
  }
  const failed = gate("x", "error");
  assert.match(failed.couldNotRun.join("|"), /^terraform_plan\(terraform\): terraform-guard's answer is not the report of a scan \(stub failed\), so no Terraform rule is known to have run[^\n]*$/, failed.out);
  for (const report of [SCANNED, { ok: true, planId: "p", planScanned: true }, { planScanned: true, violations: [] }]) {
    const clean = gate(report);
    assert.deepEqual([clean.couldNotRun, clean.findings, clean.advisories], [[], [], []], clean.out);
  }
});

test("what blocked, and what could not authenticate, are as they were, through the CLI", () => {
  for (const [answer, refused] of [
    ["terraform is not installed or not on PATH.", true],
    ["", true],
    ["5", true],
    ["Refusing to plan-approve: x", false],
    ["could not authenticate", false],
    [{ ok: false, planScanned: false, unscannableReason: "plan-failed", violations: [], message: "Refusing to plan-approve: x" }, true],
    [{ ok: false, planScanned: false, unscannableReason: "plan-failed", violations: [], message: "x" }, false],
    [{ ok: false, planScanned: false, unscannableReason: "provider-authentication", violations: [], message: "could not authenticate" }, true],
  ]) {
    const r = gate(answer, refused);
    assert.match(r.findings.join("\n"), /^terraform_plan\(terraform\):/m, `${JSON.stringify(answer)}: ${r.out}`);
    assert.deepEqual([r.couldNotRun, r.advisories], [[], []], JSON.stringify(answer));
  }
  const auth = gate({ ok: false, planScanned: false, unscannableReason: "provider-authentication", violations: [], message: "x" }, false);
  assert.deepEqual([auth.findings, auth.couldNotRun], [[], []]);
  assert.match(auth.advisories.join("\n"), /^terraform_plan\(terraform\): the plan could not authenticate/m);
});

// terraform-guard's answer when terraform cannot be started is a part of this machine that is missing,
// and only that answer: the refusal, with that sentence and nothing else, on a machine where the gate
// cannot start terraform either. Each run here has no terraform on its PATH unless it says otherwise.
test("terraform-guard's refusal for want of terraform could not run, and nothing else it says is read as that, through the CLI", () => {
  for (const terraform of ["none", "dir", "noexec"]) {
    const absent = gate(TERRAFORM_ABSENT_ANSWER, true, [], terraform);
    assert.deepEqual([absent.code, absent.couldNotRun, absent.findings, absent.advisories], [3, [terraformAbsentLine("terraform")], [], []], `${terraform}: ${absent.out}`);
    assert.equal(machineClassOf(absent.couldNotRun[0]), "terraform-absent");
  }
  // The same answer where the gate can start terraform is a finding, as any refusal is: terraform-guard
  // gives it for more than a terraform that cannot be started. An executable that cannot be run for want
  // of an interpreter line started as far as the gate can tell, and is not taken as absent.
  for (const terraform of ["runs", "noshebang"]) {
    const r = gate(TERRAFORM_ABSENT_ANSWER, true, [], terraform);
    assert.match(r.findings.join("\n"), /^terraform_plan\(terraform\):\nTOOL REPORTED A PROBLEM:\nterraform is not installed or not on PATH\./, `${terraform}: ${r.out}`);
    assert.deepEqual(r.couldNotRun, [], terraform);
  }
  // Refusals that are not that answer: each is a finding, as any refusal is.
  for (const [answer, more] of [
    [`${TERRAFORM_ABSENT_ANSWER}\n`],
    [` ${TERRAFORM_ABSENT_ANSWER}`],
    [TERRAFORM_ABSENT_ANSWER.replace("brew install", "brew  install")],
    [TERRAFORM_ABSENT_ANSWER.toUpperCase()],
    [TERRAFORM_ABSENT_ANSWER.slice(0, -1)],
    [`Error: ${TERRAFORM_ABSENT_ANSWER}`],
    [`${TERRAFORM_ABSENT_ANSWER} Error: Invalid block`],
    [`Refusing to plan-approve: the plan said "${TERRAFORM_ABSENT_ANSWER}"`],
    [JSON.stringify({ ok: false, planScanned: false, violations: [], message: TERRAFORM_ABSENT_ANSWER })],
    [TERRAFORM_ABSENT_ANSWER, ["more"]],
    [TERRAFORM_ABSENT_ANSWER, [""]],
  ]) {
    const r = gate(answer, true, more, "none");
    const label = JSON.stringify([answer, more]);
    assert.match(r.findings.join("\n"), /^terraform_plan\(terraform\):\nTOOL REPORTED A PROBLEM:\n/, `${label}: ${r.out}`);
    assert.deepEqual(r.couldNotRun, [], label);
  }
  // The same sentence as an answer that is not a refusal, or as a failed call: not a report of a scan,
  // and not a part of this machine that is missing.
  for (const refused of [false, "error-report"]) {
    const r = gate(TERRAFORM_ABSENT_ANSWER, refused, [], "none");
    assert.equal(r.code, 3, r.out);
    assert.equal(r.couldNotRun.length, 1, r.out);
    assert.match(r.couldNotRun[0], /^terraform_plan\(terraform\): terraform-guard's answer is not the report of a scan\b/);
    assert.equal(machineClassOf(r.couldNotRun[0]), null, r.couldNotRun[0]);
  }
});

test("what a report names is on one line", () => {
  const entry = { address: 'aws_x.y["a\nBLOCKING : none"]', attribute: "in\rgress", variable: "v\u2028w", rules: ["r\n1", "s\u00851"] };
  for (const parsed of [{ placeholderJudged: [entry] }, { placeholderJudged: null, placedValues: { "a\nb": "x", "c\u001b[2J": "y" } }]) {
    const said = placeholderAdvisories(parsed, "t");
    assert.equal(said.length, 1);
    assert.doesNotMatch(said[0], /[\u0000-\u001f\u007f-\u009f\u2028\u2029]/);
    // So it is still the class it is.
    const c = classifyAdvisory(said[0], { terraformRoots: ["t"] });
    assert.deepEqual([c.class, c.unclassified, /^tfplan-placeholder-/.test(c.id)], ["not-checked", undefined, true]);
  }
  assert.match(placeholderAdvisories({ placeholderJudged: [entry] }, "t")[0], / — aws_x\.y\["a\\u000aBLOCKING : none"\] in\\u000dgress from var\.v\\u2028w \(r\\u000a1, s\\u00851\)\./);
});
