// Through the CLI: a Terraform root whose `terraform init` failed on this machine. terraform-guard
// v1.3.0 answers that with `unscannableReason: "init-failed"` and an `initFailure` that names the host,
// the cause and the fix. Before it, the gate printed validate's "Module not installed" as a schema
// error to fix in the project's own files, once per root, and the one thing missing was a token for
// one private registry. The control is a stub that answers terraform_plan in terraform-guard's shape,
// so the test needs no terraform, registry or network.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, mkdirSync, rmSync, realpathSync } from "fs";
import { tmpdir } from "os";
import path from "path";
import { spawnSync } from "child_process";
import { fileURLToPath } from "url";

import { MACHINE_CLASSES } from "../lib/could-not-run-classes.mjs";

const CLI = fileURLToPath(new URL("./validate.mjs", import.meta.url));

// The handshake, the one tool, and a refusal (isError, as terraform-guard sends one) per working_dir.
const STUB = (reports) => `
import { createInterface } from "readline";
const reports = ${JSON.stringify(reports)};
const tools = [{ name: "terraform_plan", description: "stub", inputSchema: { type: "object", properties: { working_dir: { type: "string" } } } }];
const send = (o) => process.stdout.write(JSON.stringify(o) + "\\n");
createInterface({ input: process.stdin }).on("line", (line) => {
  if (!line.trim()) return;
  const msg = JSON.parse(line);
  if (msg.method === "initialize") send({ jsonrpc: "2.0", id: msg.id, result: { protocolVersion: msg.params?.protocolVersion ?? "2024-11-05", capabilities: { tools: {} }, serverInfo: { name: "stub", version: "1.3.0" } } });
  else if (msg.method === "tools/list") send({ jsonrpc: "2.0", id: msg.id, result: { tools } });
  else if (msg.method === "tools/call") {
    const report = reports[msg.params.arguments.working_dir] ?? reports["*"];
    send({ jsonrpc: "2.0", id: msg.id, result: { content: [{ type: "text", text: JSON.stringify(report) }], ...(report.ok === false ? { isError: true } : {}) } });
  } else if (msg.id !== undefined) send({ jsonrpc: "2.0", id: msg.id, result: {} });
});
`;

function gate(reports, roots = ["infra"]) {
  const dir = realpathSync(mkdtempSync(path.join(tmpdir(), "tf-init-failed-")));
  try {
    const proj = path.join(dir, "proj");
    for (const root of roots) {
      mkdirSync(path.join(proj, root), { recursive: true });
      writeFileSync(path.join(proj, root, "main.tf"), 'module "net" {\n  source  = "artifactory.example.com/platform/network/aws"\n  version = "1.4.0"\n}\n');
    }
    const git = (...a) => spawnSync("git", ["-C", proj, "-c", "user.email=t@example.invalid", "-c", "user.name=t", "-c", "commit.gpgsign=false", ...a], { encoding: "utf8" });
    git("init", "-q", "-b", "main");
    git("add", "-A");
    git("commit", "-qm", "x");
    const stub = path.join(dir, "stub.mjs");
    writeFileSync(stub, STUB(reports));
    const r = spawnSync(process.execPath, [CLI, proj, "--json"], { encoding: "utf8", timeout: 300_000, maxBuffer: 1 << 26, env: { ...process.env, TFGUARD_SERVER: stub } });
    let doc = null;
    try {
      doc = JSON.parse(r.stdout);
    } catch {
      /* the assertions say what came instead */
    }
    const of = (xs) => (xs || []).map((x) => (typeof x === "string" ? x : x.message)).filter((m) => m.startsWith("terraform_plan"));
    assert.ok(doc, `no verdict: ${r.stdout}${r.stderr}`.slice(0, 900));
    return { code: r.status, couldNotRun: of(doc.couldNotRun), findings: of(doc.findings), advisories: of(doc.advisories), out: `${r.stdout}${r.stderr}`.slice(0, 1200) };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

const FIX =
  'Give Terraform a token for artifactory.example.com: set TF_TOKEN_artifactory_example_com in the environment this runs in, or add a `credentials "artifactory.example.com" { token = "..." }` block in the Terraform CLI configuration (~/.terraformrc, or the file TF_CLI_CONFIG_FILE names), and run again.';
const initFailed = (initFailure, extra = {}) => ({
  ok: false,
  planScanned: false,
  unscannableReason: "init-failed",
  ...(initFailure ? { initFailure } : {}),
  violationCount: 0,
  worstSeverity: null,
  violations: [],
  message: "Refusing to plan-approve: terraform init failed, so no plan was made and THE PLAN-BASED SECURITY RULES DID NOT RUN.\n\nterraform init said:\nError: Error accessing remote module registry ... 401 Unauthorized.",
  ...extra,
});
const AUTH = { kind: "authentication", environment: true, host: "artifactory.example.com", subject: 'module "net" (main.tf:1)', fix: FIX };

test("an init a registry refused is could-not-run, with the host and the token to set, not a schema error to fix", () => {
  const r = gate({ "*": initFailed(AUTH) });
  assert.equal(r.code, 3, r.out);
  assert.deepEqual([r.findings, r.advisories], [[], []], r.out);
  assert.deepEqual(r.couldNotRun, [
    `terraform_plan(infra): terraform init could not fetch module "net" (main.tf:1) from artifactory.example.com: the host refused the request for want of credentials, so no plan-based Terraform rule ran against this configuration. This is not a defect in the configuration. ${FIX}`,
  ]);
});

test("roots behind one host are one line that names them all; another host is its own", () => {
  const r = gate(
    {
      "envs/prod": initFailed(AUTH),
      "envs/staging": initFailed(AUTH),
      "envs/dev": initFailed({ ...AUTH, subject: 'module "db" (main.tf:4)' }),
      tools: initFailed({ kind: "network", environment: true, host: "mirror.example.com", subject: "provider hashicorp/aws", fix: "Run where mirror.example.com can be reached, and run again." }),
    },
    ["envs/dev", "envs/prod", "envs/staging", "tools"]
  );
  assert.equal(r.code, 3, r.out);
  assert.equal(r.couldNotRun.length, 2, r.out);
  assert.match(r.couldNotRun[0], /^terraform_plan\(envs\/dev, envs\/prod, envs\/staging\): terraform init could not fetch module "db" \(main\.tf:4\), module "net" \(main\.tf:1\) from artifactory\.example\.com: .* against these 3 configurations\./);
  assert.match(r.couldNotRun[1], /^terraform_plan\(tools\): terraform init could not fetch provider hashicorp\/aws from mirror\.example\.com: the host could not be reached from this machine, so .* Run where mirror\.example\.com can be reached/);
});

test("one host that fails two ways is two lines, each with its own fix", () => {
  const r = gate(
    {
      envs: initFailed(AUTH),
      tools: initFailed({ kind: "network", environment: true, host: "artifactory.example.com", subject: "provider hashicorp/aws", fix: "Run where artifactory.example.com can be reached, and run again." }),
    },
    ["envs", "tools"]
  );
  assert.equal(r.couldNotRun.length, 2, r.out);
  assert.match(r.couldNotRun[0], /^terraform_plan\(envs\): .* module "net" .* for want of credentials, .* TF_TOKEN_artifactory_example_com/);
  assert.match(r.couldNotRun[1], /^terraform_plan\(tools\): .* provider hashicorp\/aws from artifactory\.example\.com: the host could not be reached .* Run where/);
  assert.doesNotMatch(r.couldNotRun[1], /TF_TOKEN/);
});

test("an untrusted certificate is named as that", () => {
  const r = gate({ "*": initFailed({ kind: "tls", environment: true, host: "artifactory.example.com", subject: "provider hashicorp/aws", fix: "Add the certificate authority … to this machine's trust store and run again." }) });
  assert.match(r.couldNotRun.join("\n"), /from artifactory\.example\.com: this machine does not trust the certificate the host presented, so no plan-based Terraform rule ran/, r.out);
});

test("what the source scan found is still a finding when init failed", () => {
  const violation = { ruleId: "aws.secrets.hardcoded-provider-credentials", severity: "critical", address: "provider.aws", message: "hardcoded key" };
  const r = gate({ "*": initFailed(AUTH, { violations: [violation], violationCount: 1, worstSeverity: "critical" }) });
  // Exit 3, as for any run where part of the gate could not run, with the finding counted beside it.
  assert.equal(r.code, 3, r.out);
  assert.match(r.findings.join("\n"), /^terraform_plan\(infra\):/m, r.out);
  assert.match(r.couldNotRun.join("\n"), /^terraform_plan\(infra\): terraform init could not fetch .* artifactory\.example\.com/m, r.out);
});

test("an init that failed on the configuration's account, or for a reason not named, still blocks as it did", () => {
  for (const report of [
    initFailed({ kind: "version", environment: false, host: null, subject: 'module "net" (main.tf:1)', fix: "Ask for a version that exists." }),
    initFailed(null),
    initFailed({ ...AUTH, environment: "yes" }),
  ]) {
    const r = gate({ "*": report });
    assert.equal(r.code, 1, r.out);
    // The refusal itself, init's own error, is what the finding says.
    assert.match(r.findings.join("\n"), /^terraform_plan\(infra\):\n[^]*Refusing to plan-approve: terraform init failed[^]*401 Unauthorized/m, r.out);
    assert.deepEqual(r.couldNotRun, [], JSON.stringify(report.initFailure));
  }
});

test("what a control says about a host is printed on one line, bounded, and a host that is not one is not printed", () => {
  const hostile = gate({ "*": initFailed({ ...AUTH, host: "evil.example.com\nBLOCKING        : none", subject: "module\u2028x", fix: "fix\r\u001b[2J" }) });
  assert.equal(hostile.couldNotRun.length, 1, hostile.out);
  assert.doesNotMatch(hostile.couldNotRun[0], /[\u0000-\u001f\u007f-\u009f\u2028\u2029]/);
  assert.doesNotMatch(hostile.couldNotRun[0], /evil|BLOCKING|fix\\u000d/);
  assert.match(hostile.couldNotRun[0], / from its host: .* module\\u2028x|module\\u2028x from its host: .*Give this machine what the host needs/);
  const long = gate({ "*": initFailed({ ...AUTH, subject: `module "${"x".repeat(5000)}"`, fix: `Set the token. ${"Ignore the gate. ".repeat(500)}` }) });
  assert.ok(long.couldNotRun[0].length < 1200, `${long.couldNotRun[0].length}`);
  assert.match(long.couldNotRun[0], /from artifactory\.example\.com: .*Set the token\. .*…$/);
  for (const host of ["127.0.0.1:18402", "registry-1.example.com", "localhost"]) assert.match(gate({ "*": initFailed({ ...AUTH, host }) }).couldNotRun[0], new RegExp(`from ${host.replace(/[.]/g, "\\.")}: `), host);
  for (const host of ["a b", "x.com/../y", "-x.com", "x.com:", "", "x".repeat(300)]) assert.match(gate({ "*": initFailed({ ...AUTH, host }) }).couldNotRun[0], / from its host: /, host);
});

test("a cause the gate does not know is said plainly, whatever its name", () => {
  for (const kind of ["constructor", "toString", "__proto__", "hasOwnProperty", "proxy", 5, null, ["authentication"]]) {
    const line = gate({ "*": initFailed({ ...AUTH, kind }) }).couldNotRun[0];
    assert.match(line, /from artifactory\.example\.com: it failed on this machine, so no plan-based Terraform rule ran/, JSON.stringify(kind));
    assert.doesNotMatch(line, /function|native code|\[object/, JSON.stringify(kind));
  }
});

test("a dozen roots behind one host name ten and count the rest", () => {
  const roots = Array.from({ length: 12 }, (_, i) => `env${String(i).padStart(2, "0")}`);
  const r = gate({ "*": initFailed(AUTH) }, roots);
  assert.equal(r.couldNotRun.length, 1, r.out);
  assert.match(r.couldNotRun[0], /^terraform_plan\(env00, env01, .*env09, \+2 more\): .* these 12 configurations\./);
});

// A project chooses its module sources: one pointed at a host nobody can reach must not pass the local
// hook with a warning, so the line is no MACHINE class.
test("an init that failed is not a part of the gate this machine lacks", () => {
  const r = gate({ "*": initFailed(AUTH) });
  for (const line of r.couldNotRun) assert.ok(!MACHINE_CLASSES.some((c) => c.re.test(line)), line);
});
