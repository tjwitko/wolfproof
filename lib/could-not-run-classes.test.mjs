import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "fs";
import path from "path";
import { fileURLToPath } from "url";
import { MACHINE_CLASSES, OTHER_CLASSES, machineClassOf, couldNotRunAdvice, onThisMachineNote } from "./could-not-run-classes.mjs";
import { terraformAbsentLine } from "./gate-core.mjs";
import { LANGUAGE_NAMES, SUITE } from "../agent/codeql.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

// Where a could-not-run line is written: pushed onto or assigned to a couldNotRun list, a build_check
// line marked UNAVAILABLE, or a test suite's `unavailable` reason, which the tests check passes up.
const SITE = [/couldNotRun(?:\.push\(|:\s*\[(?!\])|\s*=\s*(?!\[\])\S)/, /`\$\{UNAVAILABLE\}: /, /\bunavailable:/];
const ANNOTATION = /\/\/ could-not-run: ([\w-]+(?:, [\w-]+)*)\s*$/;

function sites() {
  const out = [];
  for (const dir of ["lib", "agent", "bin"]) {
    for (const f of readdirSync(path.join(ROOT, dir))) {
      if (!f.endsWith(".mjs") || f.endsWith(".test.mjs")) continue;
      const lines = readFileSync(path.join(ROOT, dir, f), "utf8").split("\n");
      lines.forEach((line, i) => {
        if (/^\s*\/\//.test(line) || !SITE.some((r) => r.test(line))) return;
        // On the line itself, or on the line above.
        const m = ANNOTATION.exec(line) || ANNOTATION.exec(lines[i - 1] || "");
        out.push({ where: `${dir}/${f}:${i + 1}`, line: line.trim(), ids: m ? m[1].split(", ") : null });
      });
    }
  }
  return out;
}

const KNOWN = new Set([...MACHINE_CLASSES, ...OTHER_CLASSES].map((c) => c.id));

test("every place the gate writes a could-not-run line names its classes, and each class is in the table", () => {
  const all = sites();
  assert.ok(all.length > 50, `only ${all.length} sites found: the pattern that finds them has stopped matching`);
  const missing = all.filter((s) => !s.ids).map((s) => `${s.where}: ${s.line.slice(0, 100)}`);
  assert.deepEqual(missing, [], "a could-not-run site with no `// could-not-run: <class>` comment above it");
  const unknown = all.flatMap((s) => (s.ids || []).filter((id) => !KNOWN.has(id)).map((id) => `${s.where}: ${id}`));
  assert.deepEqual(unknown, [], "a class the table in lib/could-not-run-classes.mjs does not have");
});

test("every class in the table is named by a site, so none is left over from code that is gone", () => {
  const used = new Set(sites().flatMap((s) => s.ids || []));
  assert.deepEqual([...KNOWN].filter((id) => !used.has(id)), []);
});

test("ids are unique, and each machine class has its own example, which it and no other class matches", () => {
  const ids = [...MACHINE_CLASSES, ...OTHER_CLASSES].map((c) => c.id);
  assert.equal(new Set(ids).size, ids.length);
  for (const c of MACHINE_CLASSES) {
    assert.equal(machineClassOf(c.example), c.id, c.id);
    assert.equal(MACHINE_CLASSES.filter((o) => o.re.test(c.example)).length, 1, `${c.id}: matched by more than one class`);
  }
});

test("no example of another class reads as a part of the gate this machine lacks", () => {
  for (const c of OTHER_CLASSES) if (c.example) assert.equal(machineClassOf(c.example), null, c.id);
});

test("a machine line with anything added before, after or inside it, or a line break, is not a machine line", () => {
  for (const c of MACHINE_CLASSES) {
    assert.equal(machineClassOf(`x${c.example}`), null, `${c.id}: text before`);
    assert.equal(machineClassOf(`${c.example} and 1 file was too large to read`), null, `${c.id}: text after`);
    assert.equal(machineClassOf(`${c.example}\n`), null, `${c.id}: a trailing line break`);
  }
  // The parts a project chooses, given a line break.
  assert.equal(machineClassOf("trivy (app\n:1): trivy is not installed, so the image was not scanned."), null);
  assert.equal(machineClassOf(`terraform_plan(a\nb): ${terraformAbsentLine("X").slice("terraform_plan(X): ".length)}`), null);
  assert.equal(machineClassOf("tests: in a\nb, the tests are Python and pytest is not installed here"), null);
});

// The root is whatever directory the project has, so terraform-absent takes the root up to the first
// "): " and requires the rest of the line to be the gate's own sentence. A root with "): " in its name
// cannot be told apart from the rest, and its line blocks.
test("terraform-absent is the gate's own line for a root, whatever the root is called, and no other line", () => {
  for (const root of [".", "infra", "net work", "envs/prod (eu-west-1)", "(a)", "a)", "a)b", "a:b", "a:)", "日本/ü", "a).b", "x (y) z"]) {
    assert.equal(machineClassOf(terraformAbsentLine(root)), "terraform-absent", root);
  }
  // A root with a line break or another control character is written escaped, on one line.
  for (const root of ["a\nb", "a\rb", "a\u2028b", "a\u001b[2Jb"]) {
    assert.doesNotMatch(terraformAbsentLine(root), /[\u0000-\u001f\u007f-\u009f\u2028\u2029]/, JSON.stringify(root));
    assert.equal(machineClassOf(terraformAbsentLine(root)), "terraform-absent", JSON.stringify(root));
  }
  for (const root of ["a): b", "infra): x", "(a): (b)", ""]) assert.equal(machineClassOf(terraformAbsentLine(root)), null, JSON.stringify(root));
  const sentence = terraformAbsentLine("X").slice("terraform_plan(X): ".length);
  for (const line of [
    // The gate's other Terraform lines, with the sentence where a root or a control's text goes.
    `terraform_plan(infra): terraform-guard's answer is not the report of a scan (${sentence}), so no Terraform rule is known to have run against this configuration.`,
    `terraform_plan(infra): terraform-guard's answer is not the report of a scan (terraform is not installed or not on PATH. Install it with \`brew install hashicorp/tap/terraform\` and retry.), so no Terraform rule is known to have run against this configuration.`,
    `terraform_plan(infra): terraform init could not fetch a module or provider from h: it failed on this machine, so no plan-based Terraform rule ran against this configuration. This is not a defect in the configuration. x): ${sentence}`,
    `terraform_plan(infra, x): ${sentence}`.replace("infra, x", "infra): y, (x"),
    `terraform_plan(infra):  ${sentence}`,
    `terraform_plan(infra): ${sentence} ${sentence}`,
    `terraform_plan (infra): ${sentence}`,
    `terraform_plan(): ${sentence}`,
  ]) {
    assert.equal(machineClassOf(line), null, line);
  }
});

// The suite, the language and its name are the ones agent/codeql.mjs writes, one language at a time;
// only the directory of the CodeQL install can be anything.
test("codeql-suite-absent is the gate's own line for each language, wherever CodeQL is, and no other line", () => {
  const line = (id, name, dist, suite = SUITE) => `codeql (${id}): the ${suite} suite for ${id} is not in ${dist}, so ${name} was not analysed. Install the CodeQL bundle, not the CLI alone.`;
  for (const [id, name] of Object.entries(LANGUAGE_NAMES)) {
    for (const dist of ["/opt/codeql", "/Users/a b/code ql (2.27)", "C:\\codeql", "/x, so y"]) assert.equal(machineClassOf(line(id, name, dist)), "codeql-suite-absent", `${id} ${dist}`);
    assert.equal(machineClassOf(line(id, name, "")), null, id);
    assert.equal(machineClassOf(line(id, name, "/a\nb")), null, id);
    assert.equal(machineClassOf(line(id, name, "/opt/codeql", "security-extended")), null, id);
    assert.equal(machineClassOf(line(id, `${name}x`, "/opt/codeql")), null, id);
    for (const [other, otherName] of Object.entries(LANGUAGE_NAMES)) {
      if (other === id) continue;
      assert.equal(machineClassOf(line(id, otherName, "/opt/codeql")), null, `${id} named ${otherName}`);
      assert.equal(machineClassOf(`codeql (${id}): the ${SUITE} suite for ${other} is not in /opt/codeql, so ${name} was not analysed. Install the CodeQL bundle, not the CLI alone.`), null, `${id} for ${other}`);
      assert.equal(machineClassOf(`codeql (${other}): the ${SUITE} suite for ${id} is not in /opt/codeql, so ${name} was not analysed. Install the CodeQL bundle, not the CLI alone.`), null, `${other} label on ${id}`);
    }
  }
  assert.equal(machineClassOf(line("php", "PHP", "/opt/codeql")), null);
  assert.equal(machineClassOf(line("Go", "Go", "/opt/codeql")), null);
  assert.equal(machineClassOf(line("go", "Go", "/opt/codeql").replace("codeql (go)", "codeql (php)")), null);
  const go = line("go", "Go", "/opt/codeql");
  for (const text of [
    // The gate's other CodeQL lines for a language, with the sentence where a tool's text goes.
    `codeql (go): the analysis failed, so Go was not checked — ${go.slice("codeql (go): ".length)}`,
    `codeql (go): CodeQL could not extract the Go source, so it was not analysed — ${go.slice("codeql (go): ".length)}`,
    `codeql (go): CodeQL could not build and extract the Go source, so it was not analysed — ${go}`,
    `codeql (go): the analysis finished without readable SARIF (${go}), so Go was not checked.`,
    `codeql: the source was not analysed — ${go}`,
  ]) {
    assert.equal(machineClassOf(text), null, text);
  }
});

test("the same reasons that are a project's to cause are not machine lines", () => {
  for (const line of [
    // A runner the project names, not one this machine lacks.
    "tests: jest could not be started (spawnSync /p/node_modules/.bin/jest ENOENT)",
    // Only pytest and go test are runners this machine provides; another label is the project's.
    "tests: mocha in web could not be started (spawnSync go ENOENT)",
    // Started, and failed for another reason.
    "tests: pytest could not be started (spawnSync python3 EACCES)",
    "build_check: the Go toolchain could not be started (spawnSync docker ENOBUFS).",
    "build_check: the Go toolchain could not be started (no exit status).",
    "build_check: docker did not answer within 300s while obtaining golang:1.22. A daemon or credential helper that has stopped responding looks exactly like this; restart Docker, or raise WOLFPROOF_DOCKER_TIMEOUT_MS if the link is simply slow, so the Go build did not run.",
    // A control that ran and could not scan this project.
    "scan_path: secret-guard could not scan — 1 path could not be read. No file was checked for credentials.",
    "check_dependencies: dep-audit could not scan — osv-scanner exited 127. No dependency was checked.",
    "terraform_plan(infra): terraform-guard's answer is not the report of a scan, so no Terraform rule is known to have run against this configuration.",
    "sast: semgrep timed out on 1 file(s), so injection in them was not checked: big.js",
    "source_files: 1 code file was not read by any check, because it is larger than 512 KB: server.js",
    "tests: under pytest, the package fakepkg is not installed.",
    "trivy (app:1): trivy did not finish (ETIMEDOUT), so the image was not checked.",
  ]) {
    assert.equal(machineClassOf(line), null, line);
  }
});

// What the output tells a reader -- a person, or an agent in the project -- to do about a line. An agent
// unsure whose a line is may change the project to make it go away: a line about this machine says
// it is not the project's, and how to get the part that is missing.
test("a line about this machine says so, says what to install where the line does not, and not to change the project", () => {
  for (const c of MACHINE_CLASSES) {
    const a = couldNotRunAdvice(c.example);
    assert.equal(a.onThisMachine, true, c.id);
    assert.equal(a.class, c.id);
    assert.equal(a.line, c.example);
    assert.match(a.note, /^on this machine, not in the project[.:]/, c.id);
    assert.match(a.note, /Do not change the project to get past this line\.$/, c.id);
    // Every class says how to get what is missing: in the line itself, or in its fix.
    assert.ok(c.fix || /Install|install it/.test(c.example), `${c.id} says nowhere what to do`);
    if (c.fix) assert.ok(a.note.includes(c.fix), c.id);
  }
  const docker = couldNotRunAdvice("build_check: docker is not installed or not on PATH, so the Go build did not run.");
  assert.match(docker.fix, /install Docker/);
  assert.match(docker.fix, /a Go installed here is not used/);
});

test("any other line, and a machine line from a control the project chose, is not called this machine's", () => {
  for (const c of OTHER_CLASSES) {
    if (!c.example) continue;
    assert.deepEqual(couldNotRunAdvice(c.example), { line: c.example, onThisMachine: false, class: null, fix: null, note: null }, c.id);
  }
  const line = MACHINE_CLASSES.find((c) => c.id === "gitleaks-absent").example;
  assert.equal(couldNotRunAdvice(line, { chosen: [line] }).onThisMachine, false);
  assert.equal(couldNotRunAdvice(line, { chosen: ["something else"] }).onThisMachine, true);
  assert.equal(onThisMachineNote(null), null);
  assert.equal(onThisMachineNote({ onThisMachine: false }), null);
});
