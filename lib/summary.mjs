// The summary table: one row per check, what it came to, and how many lines of each kind it wrote.
// Printed last by the CLI, and by the Action from the same rows in the JSON (`summary`), so a reader
// -- a person, or an agent writing for one -- sees the run at a glance before reading the lines.
//
// It states what the gate knows and nothing else. Whether a finding is a false positive is a reader's
// judgement, and the table has no column for it. Text only: nothing here changes what blocks, what
// is counted, or the exit code; every line above the table is still printed.

/** How a check is named in the table. A check missing here is shown by its own name. */
// Both tables have no prototype: a label is looked up among the names written here and nothing
// else, so a line labelled `constructor:` is an unknown label like any other.
export const CHECK_NAMES = Object.assign(Object.create(null), {
  build_check: "build",
  terraform_plan: "Terraform plan",
  check_dependencies: "dependencies",
  immutability: "immutability",
  authentication: "authentication",
  manifest_contract: "manifest contract",
  k8s_manifest: "Kubernetes manifests",
  secret_rotation: "secret rotation",
  retention: "retention",
  tests: "tests",
  iam_contract: "IAM contract",
  artifact_presence: "artifact presence",
  code_quality: "code quality",
  dockerfile: "Dockerfile",
  sast: "injection (sast)",
  iac_templates: "IaC templates (checkov)",
  artifact_census: "artifact census",
  checkov: "Terraform (checkov)",
  resource_census: "resource census",
  uncommitted_work: "uncommitted work",
  check_auth_posture: "workload identity",
  scan_path: "secrets",
  codeql: "CodeQL",
  trivy: "image (trivy)",
  source_files: "source files",
  config: "configuration",
  review: "reviews",
  known: "known findings",
  factory: "factory",
});

/** The labels lines start with that are not the check's own name. */
const ALIASES = Object.assign(Object.create(null), {
  "build check": "build_check",
  "code quality": "code_quality",
  "workload identity": "check_auth_posture",
  "secret rotation": "secret_rotation",
  "iac templates": "iac_templates",
  "resource census": "resource_census",
  "artifact census": "artifact_census",
  "retention period": "retention",
  dependencies: "check_dependencies",
  "factory note": "factory",
});

/**
 * The check a line belongs to, by the label it starts with: `name:`, `name (part):` or
 * `name(part):`. A label nobody named is its own check, so a line is never left out of the table.
 */
export function checkOfLabel(line) {
  const m = /^([A-Za-z][A-Za-z_ ]{0,40}?)\s*(?:\([^)\n]*\))?\s*:/.exec(String(line));
  if (!m) return "other";
  const label = m[1].trim();
  const lower = label.toLowerCase();
  return ALIASES[lower] ?? (CHECK_NAMES[lower] ? lower : CHECK_NAMES[lower.replace(/ /g, "_")] ? lower.replace(/ /g, "_") : lower);
}

const baseOf = (ran) => String(ran).replace(/\(CRASHED\)$/, "").replace(/\(.*\)$/, "");

/**
 * One row per check that ran, wrote a line, or had nothing to examine. `checkOf` is the gate's own
 * account of which check wrote a line (lib/gate-core.mjs), and the label the line starts with is
 * used where it has none. Lines about this machine, as `advice` reads them, are counted apart. A
 * control that could not be reached (`unreachable`, with the controls never called) counts as a
 * could-not-run for each tool it provides, and a configuration error as one for the configuration.
 */
export function summaryRows({ ran = [], failures = [], advisories = [], couldNotRun = [], inapplicable = [], records = [], checkOf = null, advice = [], unreachable = [], configError = null }) {
  const of = (line) => (checkOf && typeof checkOf.get === "function" ? checkOf.get(line) : undefined) ?? checkOfLabel(line);
  const rows = new Map();
  const row = (check) => {
    if (!rows.has(check)) {
      rows.set(check, { check, name: CHECK_NAMES[check] ?? check, ran: false, crashed: false, parts: 0, blocking: 0, couldNotRun: 0, onThisMachine: 0, advisory: 0, reviewed: 0, known: 0, notApplicable: null });
    }
    return rows.get(check);
  };
  for (const r of ran) {
    const x = row(baseOf(r));
    x.ran = true;
    x.parts += 1;
    if (/\(CRASHED\)$/.test(r)) x.crashed = true;
  }
  for (const f of failures) row(of(f)).blocking += 1;
  for (const a of advisories) row(of(a)).advisory += 1;
  couldNotRun.forEach((c, i) => {
    const x = row(of(c));
    x.couldNotRun += 1;
    if (advice[i]?.onThisMachine) x.onThisMachine += 1;
  });
  // A control that could not be reached or was never called: each tool it provides did not run.
  for (const u of unreachable) for (const tool of u.provides || []) row(baseOf(tool)).couldNotRun += 1;
  if (configError) row("config").couldNotRun += 1;
  for (const r of records) {
    if (r.reviewed) row(r.check).reviewed += 1;
    if (r.known) row(r.check).known += 1;
  }
  for (const i of inapplicable) {
    const x = row(baseOf(i.tool));
    if (!x.ran && !x.blocking && !x.couldNotRun && !x.advisory) x.notApplicable = i.why;
  }
  const out = [...rows.values()].map((x) => ({ ...x, result: resultOf(x), detail: detailOf(x) }));
  const order = { BLOCKING: 0, "COULD NOT RUN": 1, CRASHED: 1, clean: 2, "not applicable": 3 };
  return out.sort((a, b) => order[a.result] - order[b.result] || b.blocking - a.blocking);
}

function resultOf(x) {
  if (x.blocking) return "BLOCKING";
  if (x.crashed) return "CRASHED";
  if (x.couldNotRun) return "COULD NOT RUN";
  if (x.notApplicable !== null) return "not applicable";
  return "clean";
}

function detailOf(x) {
  if (x.notApplicable !== null && !x.ran) return x.notApplicable;
  const parts = [];
  if (x.blocking) parts.push(`${x.blocking} blocking`);
  if (x.couldNotRun) {
    const here = x.onThisMachine === x.couldNotRun ? ", on this machine" : x.onThisMachine ? `, ${x.onThisMachine} on this machine` : "";
    parts.push(`${x.couldNotRun} could not run${here}`);
  }
  if (x.crashed) parts.push("the check crashed");
  if (x.advisory) parts.push(`${x.advisory} advisory`);
  if (x.reviewed) parts.push(`${x.reviewed} reviewed`);
  if (x.known) parts.push(`${x.known} known`);
  if (x.parts > 1) parts.push(`${x.parts} parts`);
  return parts.join(", ");
}

// Names and details come from the project (a Terraform root, a label) or the gate: a control
// character or a line break does not get to start a line of the table.
const clean = (v) => String(v).replace(/[\x00-\x1f\x7f-\x9f\u2028\u2029]/g, " ");

// The checks that ran clean and wrote nothing are one row, named: a dozen rows that say nothing
// bury the ones that do. The JSON keeps a row for each.
function shown(rows) {
  const quiet = rows.filter((r) => r.result === "clean" && !r.detail);
  const rest = rows.filter((r) => !quiet.includes(r));
  if (quiet.length < 2) return rows;
  const at = rest.findIndex((r) => r.result === "not applicable");
  const row = { name: `${quiet.length} checks`, result: "clean", detail: quiet.map((r) => r.name).join(", ") };
  return at < 0 ? [...rest, row] : [...rest.slice(0, at), row, ...rest.slice(at)];
}

/** The table as the CLI prints it, one string per line. */
export function summaryLines(rows) {
  if (!rows.length) return [];
  const view = shown(rows);
  const w = Math.min(28, Math.max(5, ...view.map((r) => clean(r.name).length)));
  return [
    "SUMMARY",
    `  ${"check".padEnd(w)}  ${"result".padEnd(14)}  detail`,
    ...view.map((r) => `  ${clean(r.name).padEnd(w)}  ${r.result.padEnd(14)}  ${clean(r.detail)}`.trimEnd()),
  ];
}

/** The same rows as a Markdown table, for a CI job's summary page. */
export function summaryMarkdown(rows) {
  if (!rows.length) return "";
  const cell = (v) => clean(v).replace(/\|/g, "\\|");
  return [
    "| Check | Result | Detail |",
    "|---|---|---|",
    ...shown(rows).map((r) => `| ${cell(r.name)} | ${r.result === "BLOCKING" || r.result === "COULD NOT RUN" || r.result === "CRASHED" ? `**${r.result}**` : r.result} | ${cell(r.detail)} |`),
  ].join("\n") + "\n";
}
