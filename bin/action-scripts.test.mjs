// Every `run:` script in action.yml parses, as the runner receives it.
//
// The renderer is JavaScript inside a single-quoted `node -e '...'`, so one apostrophe in a comment
// ends the quote, and bash then fails with a syntax error after the gate has run: the verdict is
// computed and never reported. Nothing else in the test suite runs these scripts, so this checks
// all of them, not the one comment that broke it.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { Script } from "node:vm";
import YAML from "yaml";

const yml = readFileSync(new URL("../action.yml", import.meta.url), "utf8");
const steps = YAML.parse(yml).runs.steps.filter((s) => typeof s.run === "string");

// GitHub replaces each ${{ ... }} expression in a `run:` script with its value as text before the
// shell sees it. A placeholder that is a plain word stands in for any value.
const asReceived = (run) => run.replace(/\$\{\{[^}]*\}\}/g, "EXPR");

test("action.yml has the run steps this test is meant to read", () => {
  assert.ok(steps.length >= 4, `found ${steps.length}`);
  assert.ok(steps.some((s) => s.id === "gate"), "the gate step");
});

for (const s of steps) {
  const name = s.name || s.id;
  const script = asReceived(s.run);

  test(`action.yml step "${name}": bash -n accepts its script`, () => {
    assert.equal(s.shell, "bash");
    const r = spawnSync("bash", ["-n"], { input: script, encoding: "utf8" });
    assert.equal(r.status, 0, r.stderr);
  });

  // A single-quoted bash word cannot contain a quote, so this match is exactly what bash passes to
  // node -e.
  const bodies = [...script.matchAll(/node -e '([^']*)'/g)].map((m) => m[1]);
  if (bodies.length) {
    test(`action.yml step "${name}": each node -e script compiles`, () => {
      for (const b of bodies) assert.doesNotThrow(() => new Script(b), b.slice(0, 80));
    });
  }
}

test("the renderer is one node -e script that reaches the BLOCKING line", () => {
  const gate = asReceived(steps.find((s) => s.id === "gate").run);
  const body = [...gate.matchAll(/node -e '([^']*)'/g)].map((m) => m[1]).find((b) => b.includes("r.controls"));
  assert.ok(body, "the renderer's script");
  assert.ok(body.includes("BLOCKING :") && body.includes("r.advisories"), "the whole renderer is inside the quotes");
});

// Run, not only parsed: the renderer prints the dependency rule's lines as the CLI does.
test("the renderer prints the dependency rule's lines, the same as the CLI", async () => {
  const { mkdtempSync, writeFileSync } = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const path = await import("node:path");
  const { dependencyLines } = await import("./validate.mjs");
  const gate = asReceived(steps.find((s) => s.id === "gate").run);
  const body = [...gate.matchAll(/node -e '([^']*)'/g)].map((m) => m[1]).find((b) => b.includes("r.controls"));
  const dependencies = {
    findings: [{ blocking: true }, { blocking: false }],
    notRead: [{ path: "Cargo.toml", ecosystem: "crates.io" }],
  };
  const result = {
    controls: [], validatorsRun: [], findings: [], advisories: [], blocking: 1,
    factory: { base: { ref: "main", sha: "0123456789abcdef" }, grants: [], allowlist: null, policy: null,
      advisories: { blocked: 0, incomplete: 0, dropped: 0 }, dependencies },
  };
  const file = path.join(mkdtempSync(path.join(tmpdir(), "wp-render-")), "result.json");
  writeFileSync(file, JSON.stringify(result));
  const r = spawnSync(process.execPath, ["-e", body, file], { encoding: "utf8" });
  assert.equal(r.status, 0, r.stderr);
  const printed = r.stdout.split("\n").filter((l) => l.startsWith("factory deps")).map((l) => l.replace(/^factory deps\s*:\s/, ""));
  assert.deepEqual(printed, dependencyLines(dependencies));
});

// The note under a could-not-run line about this machine is in the JSON, so CI prints the words the
// CLI prints; and a document from before the field (no couldNotRunAdvice) still renders its lines.
test("the renderer prints the note under a could-not-run line about this machine, the same as the CLI", async () => {
  const { mkdtempSync, writeFileSync } = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const path = await import("node:path");
  const { couldNotRunAdvice } = await import("../lib/could-not-run-classes.mjs");
  const gate = asReceived(steps.find((s) => s.id === "gate").run);
  const body = [...gate.matchAll(/node -e '([^']*)'/g)].map((m) => m[1]).find((b) => b.includes("r.controls"));
  const docker = "build_check: docker is not installed or not on PATH, so the Go build did not run.";
  const big = "source_files: 1 code file was not read by any check, because it is larger than 512 KB: server.js";
  const render = (doc) => {
    const file = path.join(mkdtempSync(path.join(tmpdir(), "wp-render-")), "result.json");
    writeFileSync(file, JSON.stringify({ controls: [], validatorsRun: [], findings: [], advisories: [], blocking: 0, ...doc }));
    const r = spawnSync(process.execPath, ["-e", body, file], { encoding: "utf8" });
    assert.equal(r.status, 0, r.stderr);
    return r.stdout.split("\n");
  };
  const lines = render({ couldNotRun: [docker, big], couldNotRunAdvice: [docker, big].map((l) => couldNotRunAdvice(l)) });
  const i = lines.indexOf(`COULD NOT RUN : ${docker}`);
  assert.ok(i >= 0, lines.join("\n"));
  assert.equal(lines[i + 1].trim(), couldNotRunAdvice(docker).note);
  const j = lines.indexOf(`COULD NOT RUN : ${big}`);
  assert.ok(j >= 0 && !/on this machine/.test(lines[j + 1] || ""), lines.join("\n"));
  const old = render({ couldNotRun: [docker] });
  assert.ok(old.includes(`COULD NOT RUN : ${docker}`), old.join("\n"));
});

// The summary table: the Action prints it with the CLI's own code, loaded from where the Action is
// installed, and writes it to the job summary as Markdown.
test("the renderer prints the summary table as the CLI does, and writes it to the job summary", async () => {
  const { mkdtempSync, writeFileSync, readFileSync: read } = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const path = await import("node:path");
  const { fileURLToPath } = await import("node:url");
  const { summaryRows, summaryLines, summaryMarkdown } = await import("../lib/summary.mjs");
  const gate = asReceived(steps.find((s) => s.id === "gate").run);
  const body = [...gate.matchAll(/node -e '([^']*)'/g)].map((m) => m[1]).find((b) => b.includes("r.controls"));
  const rows = summaryRows({ ran: ["authentication", "immutability", "tests"], failures: ["authentication: a"], advisories: ["tests: b"] });
  const dir = mkdtempSync(path.join(tmpdir(), "wp-render-"));
  const file = path.join(dir, "result.json");
  const stepSummary = path.join(dir, "summary.md");
  writeFileSync(stepSummary, "");
  writeFileSync(file, JSON.stringify({ controls: [], validatorsRun: [], findings: [{ message: "authentication: a" }], advisories: [{ message: "tests: b" }], blocking: 1, summary: rows }));
  const actionPath = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
  const r = spawnSync(process.execPath, ["-e", body, file], { encoding: "utf8", env: { ...process.env, GITHUB_ACTION_PATH: actionPath, GITHUB_STEP_SUMMARY: stepSummary } });
  assert.equal(r.status, 0, r.stderr);
  const lines = r.stdout.trimEnd().split("\n");
  const at = lines.lastIndexOf("SUMMARY");
  assert.ok(at > 0, r.stdout);
  assert.deepEqual(lines.slice(at), summaryLines(rows));
  assert.equal(read(stepSummary, "utf8"), `### wolfproof\n\n${summaryMarkdown(rows)}`);
  // A document from before the field prints no table, and nothing fails.
  writeFileSync(file, JSON.stringify({ controls: [], validatorsRun: [], findings: [], advisories: [], blocking: 0 }));
  const old = spawnSync(process.execPath, ["-e", body, file], { encoding: "utf8", env: { ...process.env, GITHUB_ACTION_PATH: actionPath } });
  assert.equal(old.status, 0, old.stderr);
  assert.doesNotMatch(old.stdout, /SUMMARY/);
});

// A file's name is the repository's text. One with a newline and two colons in it does not get to
// start a line of the log, where the runner would read a workflow command.
test("no line the renderer prints starts a workflow command, whatever a file is called", async () => {
  const { mkdtempSync, writeFileSync } = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const path = await import("node:path");
  const { dependencyLines } = await import("./validate.mjs");
  const gate = asReceived(steps.find((s) => s.id === "gate").run);
  const body = [...gate.matchAll(/node -e '([^']*)'/g)].map((m) => m[1]).find((b) => b.includes("r.controls"));
  const odd = "a\n::warning title=forged::from a file name";
  const dependencies = { findings: [], notRead: [{ path: `${odd}/Cargo.toml`, ecosystem: "crates.io" }, { path: "b\r##[error]old style/Cargo.toml", ecosystem: "crates.io" }] };
  const result = {
    controls: [], validatorsRun: [], blocking: 1, couldNotRun: [`factory: ${odd}/package.json could not be read`],
    findings: [{ message: `factory: 1 file(s) this change wrote under build — ${odd}/x.js\n  ::add-mask::indented\n##[error]the older form` }], advisories: [{ message: `about ${odd}` }],
    factory: { base: { ref: "main", sha: "0123456789abcdef" }, grants: [], allowlist: null, policy: null, notes: [`a note about ${odd}`],
      advisories: { blocked: 0, incomplete: 0, dropped: 0 }, dependencies },
  };
  const file = path.join(mkdtempSync(path.join(tmpdir(), "wp-render-")), "result.json");
  writeFileSync(file, JSON.stringify(result));
  const r = spawnSync(process.execPath, ["-e", body, file], { encoding: "utf8" });
  assert.equal(r.status, 0, r.stderr);
  const lines = r.stdout.split(/\r\n|\r|\n/);
  assert.deepEqual(lines.filter((l) => /^\s*(?:::|##\[)/.test(l)), []);
  assert.ok(lines.some((l) => l.includes("::warning title=forged::from a file name")), "the name is still printed");
  const printed = lines.filter((l) => l.startsWith("factory deps")).map((l) => l.replace(/^factory deps\s*:\s/, ""));
  assert.deepEqual(printed, ["not checked by this rule: a?::warning title=forged::from a file name/Cargo.toml (crates.io)", "not checked by this rule: b?##[error]old style/Cargo.toml (crates.io)"]);
  assert.deepEqual(printed, dependencyLines(dependencies), "the CLI prints the same two lines");
});
