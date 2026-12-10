import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "fs";
import path from "path";
import { fileURLToPath } from "url";
import { summaryRows, summaryLines, summaryMarkdown, checkOfLabel, CHECK_NAMES } from "./summary.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

// Every check the gate runs has a name in the table, so no row shows a bare identifier and a line
// named by its label lands on the row of the check that wrote it.
test("every check the gate records as run has a name in the summary table", () => {
  const core = readFileSync(path.join(ROOT, "lib/gate-core.mjs"), "utf8");
  const ids = new Set([
    ...[...core.matchAll(/guarded\("([a-z_]+)"/g)].map((m) => m[1]),
    ...[...core.matchAll(/ran\.push\(["`]([a-z_]+)/g)].map((m) => m[1]),
    ...[...core.matchAll(/\btag\("([a-z_]+)"\)/g)].map((m) => m[1]),
  ]);
  assert.ok(ids.size > 15, [...ids].join(", "));
  for (const id of ids) assert.ok(CHECK_NAMES[id], `${id} has no name in lib/summary.mjs`);
});

test("a line is the check's the gate says wrote it, and otherwise the check its label names", () => {
  assert.equal(checkOfLabel("workload identity: k8s/deployment.yaml: container ..."), "check_auth_posture");
  assert.equal(checkOfLabel("terraform_plan(infra/prod): terraform init could not fetch ..."), "terraform_plan");
  assert.equal(checkOfLabel("checkov (infra): 3 finding(s) ..."), "checkov");
  assert.equal(checkOfLabel("code quality: none of the 3 test file(s) ..."), "code_quality");
  assert.equal(checkOfLabel("build_check: docker is not installed ..."), "build_check");
  assert.equal(checkOfLabel("codeql (go): CodeQL could not build ..."), "codeql");
  assert.equal(checkOfLabel("review: abc expired on ..."), "review");
  // A label nobody named is its own row; a line with no label is "other". Neither is dropped.
  assert.equal(checkOfLabel("something new: a line"), "something new");
  assert.equal(checkOfLabel("no label at all"), "other");
  // A label that names a member of every object is still only a label.
  for (const label of ["constructor", "Constructor", "hasOwnProperty", "toString", "valueOf"]) {
    assert.equal(typeof checkOfLabel(`${label}: x`), "string", label);
    const [row] = summaryRows({ ran: [], failures: [`${label}: x`] });
    assert.ok(typeof row.check === "string" && typeof row.name === "string", label);
    assert.equal(row.name, label.toLowerCase());
  }
  const checkOf = new Map([["authentication: GET /x is open", "authentication"], ["workload identity: y", "authentication"]]);
  const rows = summaryRows({ ran: ["authentication"], failures: ["authentication: GET /x is open", "workload identity: y"], checkOf });
  assert.deepEqual(rows.map((r) => [r.check, r.blocking]), [["authentication", 2]]);
});

test("every line is counted once, on one row: the rows add up to the lists", () => {
  const failures = ["authentication: a", "authentication: b", "dockerfile: c", "unheard of: d"];
  const advisories = ["tests: ran 2 of 2", "authentication: e", "checkov (infra): f"];
  const couldNotRun = ["scan_path: secret-guard could not scan — gitleaks is not installed", "sast: semgrep is not installed", "source_files: 1 code file(s) were not read"];
  const advice = [{ onThisMachine: true }, { onThisMachine: true }, { onThisMachine: false }];
  const rows = summaryRows({
    ran: ["authentication", "dockerfile", "tests", "sast", "scan_path", "checkov(infra)", "checkov(app)", "immutability", "iam_contract"],
    failures, advisories, couldNotRun, advice,
    inapplicable: [{ tool: "terraform_plan", why: "no Terraform configuration was found" }],
    unreachable: [{ name: "dep-audit", provides: ["check_dependencies"] }],
    configError: ".wolfproof.json is not valid JSON",
  });
  const sum = (k) => rows.reduce((n, r) => n + r[k], 0);
  assert.equal(sum("blocking"), failures.length);
  assert.equal(sum("advisory"), advisories.length);
  assert.equal(sum("couldNotRun"), couldNotRun.length + 2);
  const by = Object.fromEntries(rows.map((r) => [r.check, r]));
  assert.equal(by.authentication.result, "BLOCKING");
  assert.equal(by.authentication.detail, "2 blocking, 1 advisory");
  assert.equal(by["unheard of"].result, "BLOCKING");
  assert.equal(by.scan_path.result, "COULD NOT RUN");
  assert.equal(by.scan_path.detail, "1 could not run, on this machine");
  assert.equal(by.source_files.detail, "1 could not run");
  assert.equal(by.check_dependencies.result, "COULD NOT RUN");
  assert.equal(by.config.result, "COULD NOT RUN");
  assert.equal(by.checkov.detail, "1 advisory, 2 parts");
  assert.equal(by.terraform_plan.result, "not applicable");
  assert.equal(by.terraform_plan.detail, "no Terraform configuration was found");
  assert.equal(by.immutability.result, "clean");
  // Blocking first, then what could not run, then clean, then not applicable.
  const order = rows.map((r) => r.result);
  assert.deepEqual(order, [...order].sort((a, b) => ["BLOCKING", "COULD NOT RUN", "clean", "not applicable"].indexOf(a) - ["BLOCKING", "COULD NOT RUN", "clean", "not applicable"].indexOf(b)));
});

test("a crashed check is its own result, and a check that ran is not called not applicable", () => {
  const rows = summaryRows({
    ran: ["retention(CRASHED)", "tests"],
    couldNotRun: ["retention: the check itself crashed and did not run — boom"],
    inapplicable: [{ tool: "tests", why: "no test files" }],
  });
  const by = Object.fromEntries(rows.map((r) => [r.check, r]));
  assert.equal(by.retention.result, "CRASHED");
  assert.match(by.retention.detail, /the check crashed/);
  assert.equal(by.tests.result, "clean");
});

test("the printed table folds the checks that said nothing into one row, and the JSON keeps them all", () => {
  const rows = summaryRows({ ran: ["authentication", "immutability", "retention", "iam_contract", "tests"], failures: ["authentication: a"], advisories: ["tests: b"] });
  assert.equal(rows.length, 5);
  const lines = summaryLines(rows);
  assert.equal(lines[0], "SUMMARY");
  assert.match(lines[1], /^ {2}check +result +detail$/);
  assert.match(lines[2], /^ {2}authentication +BLOCKING +1 blocking$/);
  assert.match(lines[3], /^ {2}tests +clean +1 advisory$/);
  assert.match(lines[4], /^ {2}3 checks +clean +immutability, retention, IAM contract$/);
  assert.equal(lines.length, 5);
  assert.deepEqual(summaryLines([]), []);
  // One quiet check is shown as itself.
  assert.match(summaryLines(summaryRows({ ran: ["immutability"] })).at(-1), /^ {2}immutability +clean$/);
});

test("names and details from the project cannot start a line or a table cell", () => {
  const rows = summaryRows({ ran: [], failures: ["evil\n::error ::x: a"], inapplicable: [{ tool: "a|b\nc", why: "x|y\r\nz" }] });
  for (const line of summaryLines(rows)) assert.doesNotMatch(line, /[\r\n]/);
  const md = summaryMarkdown(rows).trimEnd().split("\n");
  assert.equal(md[0], "| Check | Result | Detail |");
  for (const line of md.slice(2)) assert.equal(line.replace(/\\\|/g, "").split("|").length, 5, line);
  assert.match(summaryMarkdown(summaryRows({ ran: ["authentication"], failures: ["authentication: a"] })), /\| authentication \| \*\*BLOCKING\*\* \| 1 blocking \|/);
});
