import test from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "fs";
import { tmpdir } from "os";
import path from "path";

import { checkovConfigProblem, checkovConfigRefusal, checkovConfigReason, CHECKOV_CONFIG_KEYS } from "./checkov-config.mjs";

test("a configuration of settings that choose what checkov reports is passed, with or without the dashes", () => {
  for (const text of [
    "",
    "# nothing\n",
    "skip-check:\n  - CKV_AWS_1\n  - CKV_AWS_2\n",
    "--skip-check: CKV_AWS_1\ncompact: true\n",
    "check: [CKV_AWS_20]\nsoft-fail: true\nframework: [terraform]\nskip-path: [modules/legacy]\n",
    "download-external-modules: true\nevaluate-variables: true\n",
  ]) {
    assert.equal(checkovConfigProblem(text), null, text);
  }
  assert.ok(CHECKOV_CONFIG_KEYS.has("skip-check"));
  for (const k of ["external-checks-dir", "external-checks-git", "bc-api-key", "prisma-api-url", "output-file-path", "external-modules-download-path", "directory", "file", "config-file", "var-file", "ca-certificate", "repo-root-for-plan-enrichment", "create-baseline", "support", "quiet", "skip-resources-without-violations"]) {
    assert.ok(!CHECKOV_CONFIG_KEYS.has(k), k);
  }
});

test("any other setting, or a file that is not plainly a mapping of settings, is not passed", () => {
  const cases = [
    ["external-checks-dir: [checks]\n", 'it sets "external-checks-dir"'],
    ["--external-checks-git: x\nskip-check: A\n", 'it sets "--external-checks-git"'],
    ["skip-check: A\nquiet: true\n", 'it sets "quiet"'],
    ["--skip-resources-without-violations: true\n", 'it sets "--skip-resources-without-violations"'],
    ['"external\\x2dchecks-dir": [checks]\n', 'it sets "external-checks-dir"'],
    ["base: &b {external-checks-dir: [c]}\n<<: *b\n", 'it sets "base", "<<"'],
    ["skip-check: A\nskip-check: B\n", "it could not be read as YAML"],
    ["skip-check: A\n---\nexternal-checks-dir: [c]\n", "it could not be read as YAML"],
    ["skip-check: !!python/object:os.system x\n", "it could not be read as YAML"],
    ["skip-check: [unclosed\n", "it could not be read as YAML"],
    ["- skip-check\n", "it is not a mapping of settings"],
    ["just text\n", "it is not a mapping of settings"],
    ["a: 1\nb: 2\nc: 3\nd: 4\ne: 5\nf: 6\ng: 7\n", 'it sets "a", "b", "c", "d", "e", +2 more'],
  ];
  for (const [text, why] of cases) assert.equal(checkovConfigProblem(text), why, text);
});

test("the refusal names the first file checkov would read that it may not, relative to the project", () => {
  const d = realpathSync(mkdtempSync(path.join(tmpdir(), "ckv-config-")));
  try {
    const proj = path.join(d, "proj");
    const infra = path.join(proj, "infra");
    mkdirSync(infra, { recursive: true });
    assert.equal(checkovConfigRefusal([infra, proj], proj), null);

    writeFileSync(path.join(proj, ".checkov.yaml"), "skip-check: [A]\n");
    writeFileSync(path.join(proj, ".checkov.yml"), "output-file-path: /tmp/x\n");
    assert.deepEqual(checkovConfigRefusal([infra, proj], proj), { file: ".checkov.yml", why: 'it sets "output-file-path"' });

    writeFileSync(path.join(infra, ".checkov.yaml"), "bc-api-key: x\n");
    assert.deepEqual(checkovConfigRefusal([infra, proj], proj), { file: "infra/.checkov.yaml", why: 'it sets "bc-api-key"' });

    // Outside the project, the path is given whole.
    const other = path.join(d, "elsewhere");
    mkdirSync(path.join(other, ".checkov.yaml"), { recursive: true });
    assert.deepEqual(checkovConfigRefusal([other], proj), { file: path.join(other, ".checkov.yaml"), why: "it is not a regular file" });

    writeFileSync(path.join(proj, ".checkov.yml"), `skip-check: [${"A,".repeat(600_000)}A]\n`);
    rmSync(path.join(infra, ".checkov.yaml"));
    assert.deepEqual(checkovConfigRefusal([infra, proj], proj), { file: ".checkov.yml", why: "it is larger than 1048576 bytes" });

    assert.equal(
      checkovConfigReason({ file: ".checkov.yml", why: 'it sets "x"' }),
      'not started: .checkov.yml is a checkov configuration file, and it sets "x"; the gate passes checkov only the settings that choose what it reports'
    );
  } finally {
    rmSync(d, { recursive: true, force: true });
  }
});
