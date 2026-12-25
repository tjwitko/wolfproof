// What kept each part of a run from running, by class, for the one decision that needs it: whether
// the local pre-commit hook may let a commit through with a warning (bin/validate.mjs,
// localWarningFor).
//
// The hook warns, and exits 0, only when every part that could not run is a part of the gate this
// machine lacks: a scanner or toolchain that is not installed, a control the gate resolved from its
// own install, a setting in this machine's environment. Nothing in the project can bring those
// about, so blocking on them fails work that may be correct, on one machine and not in CI. Anything
// else that could not run blocks the hook with exit 3, as it does in CI: a file too large to read, a
// scan that timed out on the project's input, a suite that did not finish, a check that crashed. A
// project can cause each of those, and a warning for them would let it pass the hook by being large
// or slow.
//
// So the list below is an allow-list. A could-not-run line that matches no MACHINE class blocks,
// which is what a new source of could-not-run gets until someone decides otherwise here.
//
// Every place the gate writes a could-not-run line carries a `// could-not-run: <class>[, <class>]`
// comment naming the classes it can write, and lib/could-not-run-classes.test.mjs fails on a site
// without one, on a class the table does not have, and on a class no site names. A site that passes
// on what another check returned is `forwarded`; that check's own sites carry the classes.
//
// Matched on the whole line, start to end, with no line break inside: the parts a project chooses (a
// directory, an image, a Terraform root) sit where the pattern allows any text, and a line the
// project shaped differently from these falls through to "blocks", never the other way.

import { LANGUAGE_NAMES, SUITE } from "../agent/codeql.mjs";

const literal = (text) => text.replace(/[.*+?^${}()|[\]\\/]/g, "\\$&");

/** Parts of the gate this machine lacks. Each pattern matches only what its one site writes. */
export const MACHINE_CLASSES = [
  {
    id: "python3-absent",
    fix: "install Python 3 so that `python3` is on the PATH the gate runs with, then run again.",
    re: /^build_check: python3 is not installed or not on PATH, so \d+ Python file\(s\) were not syntax-checked\.$/,
    example: "build_check: python3 is not installed or not on PATH, so 2 Python file(s) were not syntax-checked.",
  },
  {
    id: "ruff-absent",
    fix: "install ruff (`pipx install ruff` or `brew install ruff`), then run again.",
    re: /^build_check: ruff is not installed or not on PATH, so the Python static check did not run\.$/,
    example: "build_check: ruff is not installed or not on PATH, so the Python static check did not run.",
  },
  {
    id: "go-toolchain-absent",
    fix: "install Docker (Docker Desktop, or Colima and the docker CLI on a Mac), or put `docker` on the PATH the gate runs with, then run again. The Go build runs in a golang container; a Go installed here is not used.",
    re: /^build_check: (?:docker is not installed or not on PATH, so the Go build did not run|the Go toolchain could not be started \(spawnSync docker ENOENT\))\.$/,
    example: "build_check: docker is not installed or not on PATH, so the Go build did not run.",
  },
  {
    id: "semgrep-absent",
    re: /^sast: semgrep is not installed, so \d+ [^\n]+ file\(s\) were not checked for injection\. Install it — `brew install semgrep` or `pipx install semgrep` — and re-run\.$/,
    example: "sast: semgrep is not installed, so 1 JavaScript/TypeScript file(s) were not checked for injection. Install it — `brew install semgrep` or `pipx install semgrep` — and re-run.",
  },
  {
    id: "gitleaks-absent",
    re: /^scan_path: secret-guard could not scan — gitleaks is not installed or not on PATH\. Install it with `brew install gitleaks` and retry\. No file was checked for credentials\.$/,
    example: "scan_path: secret-guard could not scan — gitleaks is not installed or not on PATH. Install it with `brew install gitleaks` and retry. No file was checked for credentials.",
  },
  {
    id: "osv-scanner-absent",
    re: /^check_dependencies: dep-audit could not scan — osv-scanner is not installed or not on PATH\. Install it with `brew install osv-scanner` and retry\. No dependency was checked\.$/,
    example: "check_dependencies: dep-audit could not scan — osv-scanner is not installed or not on PATH. Install it with `brew install osv-scanner` and retry. No dependency was checked.",
  },
  {
    id: "terraform-absent",
    fix: "install Terraform (`brew install hashicorp/tap/terraform`), then run again.",
    // The root is the text up to the first "): ", and what follows it is the whole of the gate's own
    // sentence. A root whose name holds "): " does not match, so its line blocks.
    re: /^terraform_plan\((?:(?!\): )[^\n])+\): terraform is not installed or not on PATH, so terraform-guard neither planned nor scanned this configuration, and none of its rules ran\.$/,
    example: "terraform_plan(infra): terraform is not installed or not on PATH, so terraform-guard neither planned nor scanned this configuration, and none of its rules ran.",
  },
  {
    id: "codeql-absent",
    fix: "install the CodeQL bundle, or point the configuration at where it is, then run again.",
    re: /^codeql: (?:codeql is not installed|[^\n]+ does not exist|[^\n]+ did not report its version \([^\n]*\)), so the source was not analysed\.$/,
    example: "codeql: codeql is not installed, so the source was not analysed.",
  },
  {
    id: "codeql-swift-off-macos",
    fix: "run the gate on macOS to analyse the Swift source.",
    re: /^codeql \(swift\): CodeQL analyses Swift only on macOS, so the Swift source was not analysed\.$/,
    example: "codeql (swift): CodeQL analyses Swift only on macOS, so the Swift source was not analysed.",
  },
  {
    id: "codeql-suite-absent",
    // One alternative per language, each with the suite, the language and its name as agent/codeql.mjs
    // writes them; the directory is the CodeQL install's.
    re: new RegExp(
      `^codeql \\((?:${Object.entries(LANGUAGE_NAMES)
        .map(([id, name]) => `${literal(id)}\\): the ${literal(SUITE)} suite for ${literal(id)} is not in [^\\n]+, so ${literal(name)}`)
        .join("|")}) was not analysed\\. Install the CodeQL bundle, not the CLI alone\\.$`
    ),
    example: "codeql (go): the code-scanning suite for go is not in /opt/codeql, so Go was not analysed. Install the CodeQL bundle, not the CLI alone.",
  },
  {
    id: "trivy-absent",
    fix: "install trivy (`brew install trivy`), then run again.",
    re: /^trivy \([^\n]+\): (?:trivy is not installed|[^\n]+ does not exist), so the image was not scanned\.$/,
    example: "trivy (registry/app:1): trivy is not installed, so the image was not scanned.",
  },
  {
    id: "census-unresolved",
    fix: "reinstall wolfproof where it is installed (`npm ci`), so that terraform-guard is beside it, then run again.",
    re: /^resource_census: terraform-guard's resource census could not be (?:resolved from node_modules or a sibling checkout|loaded — [^\n]*)$/,
    example: "resource_census: terraform-guard's resource census could not be resolved from node_modules or a sibling checkout",
  },
  {
    // A runner this machine does not have. A runner the project declares and did not install is a
    // failure, not this (agent/test-execution.mjs, declaredRunnerMissing).
    id: "test-runner-absent",
    fix: "install the runner the line names, then run again. The project's own dependencies are a separate step.",
    re: new RegExp(
      "^tests: (?:in [^\\n]+, )?(?:" +
        [
          "the tests are Python and pytest is not installed here",
          "the tests are [A-Za-z]+(?: and [A-Za-z]+)? and (?:Maven is not installed here \\(mvn is not on PATH\\)|Gradle is not installed here \\(gradle is not on PATH\\))",
          "the tests are C# and the \\.NET SDK is not installed here \\(dotnet is not on PATH\\)",
          "the tests are Rust and cargo is not installed here",
          "the tests are PHP and php is not installed here",
          "the tests are Ruby and (?:bundle|rspec|ruby) is not installed here",
          "(?:pytest|go test)(?: in [^\\n]+)? could not be started \\(spawnSync (?:python3|go) ENOENT\\)",
        ].join("|") +
        ")$"
    ),
    example: "tests: the tests are Python and pytest is not installed here",
  },
  {
    id: "test-timeout-unreadable",
    fix: "set WOLFPROOF_TEST_TIMEOUT to a whole number of seconds, or unset it, then run again.",
    re: /^tests: WOLFPROOF_TEST_TIMEOUT is "[^"\n]*", which is not a whole number of seconds, so the suite was not run$/,
    example: 'tests: WOLFPROOF_TEST_TIMEOUT is "soon", which is not a whole number of seconds, so the suite was not run',
  },
  {
    // A control's version that does not say where it scanned. The control is the gate's own install.
    id: "control-result-no-directory",
    fix: "the control this install found is older than the gate needs: reinstall wolfproof where it is installed (`npm ci`), then run again.",
    re: /^(?:check_dependencies: dep-audit's result does not say which directory it scanned, so it is not evidence about this project\. No dependency was checked\.|check_auth_posture: identity-guard's result does not say which directory it scanned, so it is not evidence about this project\. No workload identity was checked\.|scan_path: secret-guard's result does not say what it scanned, so it is not evidence about this project\. No file was checked for credentials\.)$/,
    example: "scan_path: secret-guard's result does not say what it scanned, so it is not evidence about this project. No file was checked for credentials.",
  },
];

/**
 * Everything else that can keep part of a run from running. Named so that every site carries a
 * class; none of these lets the hook warn. Each example is a line its class writes, and the test
 * holds that it matches no MACHINE class.
 */
export const OTHER_CLASSES = [
  { id: "check-crashed", example: "authentication: the check itself crashed and did not run — Cannot read properties of undefined" },
  { id: "source-unread", example: "source_files: 1 code file was not read by any check, because it is larger than 512 KB: server.js" },
  // The container wolfproof sandbox runs the gate in did not start, or did not finish: nothing of the
  // project was checked. Not a MACHINE class, though a stopped Docker daemon is one cause: a sandboxed
  // run that warned and passed would be no sandbox at all.
  { id: "sandbox-not-run", example: "sandbox: the image wolfproof-sandbox:1.26.0 is not on this machine, and wolfproof sandbox never builds or pulls one. Build it with: docker build -t wolfproof-sandbox:1.26.0 -f sandbox/Dockerfile ." },
  { id: "build-incomplete", example: "build_check: the Go build did not finish within 300s, so whether it compiles is unknown." },
  { id: "sast-incomplete", example: "sast: semgrep timed out on 1 file(s), so injection in them was not checked, nor injection through the helpers they define: big.js" },
  { id: "dependencies-unscanned", example: "check_dependencies: dep-audit could not scan — the lockfile could not be parsed. No dependency was checked." },
  { id: "secrets-unscanned", example: "scan_path: secret-guard could not scan — 2 path(s) could not be read. No file was checked for credentials." },
  // Not a MACHINE class, though the cause is a token, a CA or a route this machine lacks: the project
  // chooses its module and provider sources, and one pointed at a host nobody can reach would pass the
  // local hook with a warning.
  {
    id: "terraform-init-failed",
    example:
      'terraform_plan(infra): terraform init could not fetch module "net" (main.tf:1) from artifactory.example.com: the host refused the request for want of credentials, so no plan-based Terraform rule ran against this configuration. This is not a defect in the configuration. Give Terraform a token for artifactory.example.com: set TF_TOKEN_artifactory_example_com in the environment this runs in, and run again.',
  },
  { id: "terraform-unscanned", example: "terraform_plan(infra): terraform-guard's answer is not the report of a scan (Error: Invalid block), so no Terraform rule is known to have run against this configuration." },
  { id: "codeql-incomplete", example: "codeql (go): CodeQL could not build and extract the Go source, so it was not analysed — exit 1" },
  { id: "trivy-incomplete", example: "trivy (registry/app:1): the scan failed, so the image was not checked — no such image" },
  { id: "dockerfile-unreadable", example: "dockerfile: Dockerfile could not be read (EACCES), so its base images were not checked for end of life" },
  { id: "tests-not-run", example: "tests: go test did not finish within 300s and was killed; WOLFPROOF_TEST_TIMEOUT raises the limit, in seconds" },
  // Not a MACHINE class, though the fix is in the user's git configuration: the project chooses the
  // filter and marks it required, and a warning would let its own configuration pass this check.
  { id: "uncommitted-work-filter", example: 'uncommitted work: not checked, because git needs the filter "crypt" (filter.crypt.required), whose command is named by the project\'s own configuration, which the gate does not run.' },
  { id: "factory", example: "factory: the commit range could not be read" },
  { id: "forwarded", example: null },
];

/**
 * What a reader -- a person, or an agent working in the project -- should do about a could-not-run
 * line, when the line is about this machine. Whether a line is about this machine is the hook's own
 * decision (machineClassOf), so the advice can never call a line machine-side that the hook blocks
 * on. A line about a control the project's own configuration names is the project's, whatever its
 * class (bin/validate.mjs, chosenByConfig): pass those lines as `chosen`.
 *
 * `fix` is the class's own, or null where the line already says what to install. `note` is the
 * sentence both renderers print under the line (the CLI, and the Action from the JSON).
 */
export function couldNotRunAdvice(line, { chosen = [] } = {}) {
  const id = chosen.includes(line) ? null : machineClassOf(line);
  if (!id) return { line, onThisMachine: false, class: null, fix: null, note: null };
  const c = MACHINE_CLASSES.find((m) => m.id === id);
  const advice = { line, onThisMachine: true, class: id, fix: c.fix ?? null };
  return { ...advice, note: onThisMachineNote(advice) };
}

/** The sentence printed under a line about this machine: whose it is, then the class's fix. */
export function onThisMachineNote(advice) {
  if (!advice?.onThisMachine) return null;
  return `on this machine, not in the project${advice.fix ? `: ${advice.fix}` : "."} Do not change the project to get past this line.`;
}

/** The MACHINE class a could-not-run line belongs to, or null when it is anything else. */
export function machineClassOf(line) {
  const text = String(line);
  for (const c of MACHINE_CLASSES) if (c.re.test(text)) return c.id;
  return null;
}
