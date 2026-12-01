// Through the CLI: what a scan-only Terraform plan judged on a value terraform-guard placed for a
// variable with none. A clean plan with one of those said nothing here, so a rule that judged a
// placeholder read as a passed check on the deployer's value. The control is a stub that answers
// terraform_plan in terraform-guard's shape, so the test needs no terraform, provider or network.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, mkdirSync, rmSync, realpathSync } from "fs";
import { tmpdir } from "os";
import path from "path";
import { spawnSync } from "child_process";
import { fileURLToPath } from "url";

import { placeholderAdvisories } from "../lib/gate-core.mjs";

const CLI = fileURLToPath(new URL("./validate.mjs", import.meta.url));

// A minimal MCP server over stdio: the handshake, the one tool, and its canned report.
const STUB = (report) => `
import { createInterface } from "readline";
const report = ${JSON.stringify(report)};
const tools = [{ name: "terraform_plan", description: "stub", inputSchema: { type: "object", properties: { working_dir: { type: "string" } } } }];
const send = (o) => process.stdout.write(JSON.stringify(o) + "\\n");
createInterface({ input: process.stdin }).on("line", (line) => {
  if (!line.trim()) return;
  const msg = JSON.parse(line);
  if (msg.method === "initialize") send({ jsonrpc: "2.0", id: msg.id, result: { protocolVersion: msg.params?.protocolVersion ?? "2024-11-05", capabilities: { tools: {} }, serverInfo: { name: "stub", version: "1.2.0" } } });
  else if (msg.method === "tools/list") send({ jsonrpc: "2.0", id: msg.id, result: { tools } });
  else if (msg.method === "tools/call") send({ jsonrpc: "2.0", id: msg.id, result: { content: [{ type: "text", text: JSON.stringify(report) }] } });
  else if (msg.id !== undefined) send({ jsonrpc: "2.0", id: msg.id, result: {} });
});
`;

const SCANNED = { ok: true, planId: null, applyable: false, planScanned: true, violations: [], violationCount: 0, message: "Scanned clean: 0 violations." };

function gate(report) {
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
    writeFileSync(stub, STUB(report));
    const r = spawnSync(process.execPath, [CLI, proj, "--json"], { encoding: "utf8", timeout: 300_000, maxBuffer: 1 << 26, env: { ...process.env, TFGUARD_SERVER: stub } });
    let doc = null;
    try {
      doc = JSON.parse(r.stdout);
    } catch {
      /* the assertions say what came instead */
    }
    const of = (xs) => (xs || []).map((x) => (typeof x === "string" ? x : x.message)).filter((m) => m.startsWith("terraform_plan"));
    return { out: `${r.stdout}${r.stderr}`.slice(0, 900), advisories: of(doc?.advisories), findings: of(doc?.findings) };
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
