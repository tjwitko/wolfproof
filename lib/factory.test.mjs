// Factory mode's parts, without running the gate: base resolution, the inventory of self-granted
// loosenings, the judgement against a base, the pipeline's inputs, and the advisory classes. The
// end-to-end measurement -- the real gate over test/fixtures/factory-scenario.mjs -- is
// test/factory-scenario.e2e.mjs, run by `npm run test:factory`, because it needs the scanners and
// takes minutes, and this file runs inside the limit the self job sets for the suite
// (.github/workflows/gate.yml).
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fsModule, { existsSync, mkdirSync, mkdtempSync, renameSync, rmSync, writeFileSync, readdirSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import path from "node:path";

import {
  resolveBase,
  materializeBase,
  changesSinceBase,
  inventoryGrants,
  judgeChange,
  declaredOverrides,
  servesHttp,
  readPipelineInput,
  parseAllowlist,
  requirementAtBase,
  uncheckedLocation,
  secretGuardAllowlist,
  checkovGrantBlocks,
  ignoredDirGrants,
  GRANT_KINDS,
} from "./factory.mjs";
import { resolveControls } from "./resolve-controls.mjs";
import { k8sManifestFailures } from "../agent/k8s-manifest.mjs";
import { iamContractFailures } from "../agent/iam-contract.mjs";
import { manifestContractFailures } from "../agent/manifest-contract.mjs";
import { LANGUAGE_NAMES } from "../agent/codeql.mjs";
import {
  ADVISORY_CLASSES,
  LABELLED,
  classifyAdvisory,
  actionFor,
  NOT_CHECKED,
  COULD_NOT_RUN,
  FINDING,
  INFO,
} from "./advisory-classes.mjs";

function repo() {
  const dir = mkdtempSync(path.join(tmpdir(), "factory-unit-"));
  const git = (...a) => {
    const r = spawnSync("git", ["-C", dir, "-c", "user.email=t@example.invalid", "-c", "user.name=t", ...a], { encoding: "utf8" });
    if (r.status !== 0) throw new Error(`git ${a.join(" ")}: ${r.stderr}`);
    return r.stdout.trim();
  };
  git("init", "-q");
  const write = (rel, text) => {
    mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    writeFileSync(path.join(dir, rel), text);
  };
  const commit = (msg = "c") => {
    git("add", "-A");
    git("commit", "-qm", msg, "--allow-empty");
    return git("rev-parse", "HEAD");
  };
  return { dir, git, write, commit, done: () => rmSync(dir, { recursive: true, force: true }) };
}

function judged(r, sha, opts = {}) {
  const base = materializeBase(r.dir, sha);
  try {
    return judgeChange(r.dir, { sha, baseDir: base.dir, ...opts });
  } finally {
    base.cleanup();
  }
}

// ---------------------------------------------------------------------------------------------
// base

test("a base that is not in the checkout is an error that says what to fetch", () => {
  const r = repo();
  try {
    r.write("a.txt", "a");
    r.commit();
    assert.match(resolveBase(r.dir, "deadbeef").error, /the base ref deadbeef is not in this checkout/);
    assert.match(resolveBase(r.dir, "HEAD~1").error, /not in this checkout/);
    assert.match(resolveBase(r.dir, "").error, /no base ref was given/);
    assert.match(resolveBase(r.dir, "HEAD").sha, /^[0-9a-f]{40}$/);
  } finally {
    r.done();
  }
});

test("a directory outside any repository has no base", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "factory-norepo-"));
  try {
    assert.match(resolveBase(dir, "HEAD").error, /not inside a git repository/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a shallow clone's error names the fetch that fixes it, deepening for a relative ref", () => {
  const r = repo();
  const clone = mkdtempSync(path.join(tmpdir(), "factory-shallow-"));
  try {
    r.write("a.txt", "1");
    r.commit();
    r.write("a.txt", "2");
    r.commit();
    spawnSync("git", ["clone", "-q", "--depth", "1", `file://${r.dir}`, clone]);
    assert.match(resolveBase(clone, "HEAD~1").error, /shallow.*git fetch --no-tags --deepen=1 origin/);
    assert.match(resolveBase(clone, "abc123").error, /shallow.*git fetch --no-tags --depth=1 origin abc123/);
  } finally {
    r.done();
    rmSync(clone, { recursive: true, force: true });
  }
});

test("the base is the project's own subtree, and empty when the project did not exist yet", () => {
  const r = repo();
  try {
    r.write("other/x.txt", "x");
    const first = r.commit();
    r.write("svc/app.js", "1");
    const second = r.commit();
    const sub = path.join(r.dir, "svc");
    const before = materializeBase(sub, first);
    assert.equal(before.empty, true);
    before.cleanup();
    const after = materializeBase(sub, second);
    assert.equal(after.empty, false);
    assert.deepEqual(spawnSync("ls", [after.dir], { encoding: "utf8" }).stdout.trim(), "app.js");
    after.cleanup();
  } finally {
    r.done();
  }
});

test("changes since the base count edits, additions, renames and untracked files", () => {
  const r = repo();
  try {
    r.write("src/a.js", "const a = 1;\n".repeat(20));
    r.write("src/b.js", "b");
    const sha = r.commit();
    r.write("src/b.js", "b2");
    renameSync(path.join(r.dir, "src/a.js"), path.join(r.dir, "src/a.test.js"));
    r.git("add", "-A");
    r.write("new.js", "untracked");
    const c = changesSinceBase(r.dir, sha);
    assert.ok(c.some((x) => x.status === "M" && x.path === "src/b.js"), JSON.stringify(c));
    assert.ok(c.some((x) => x.status === "R" && x.from === "src/a.js" && x.path === "src/a.test.js"), JSON.stringify(c));
    assert.ok(c.some((x) => x.status === "A" && x.path === "new.js"), JSON.stringify(c));
  } finally {
    r.done();
  }
});

// ---------------------------------------------------------------------------------------------
// inventory

test("every kind of self-granted loosening is found, keyed by its line", () => {
  const r = repo();
  try {
    r.write("fixtures/.tfguard-fixture", "deliberately insecure samples\n");
    r.write("fixtures/x.tf", "");
    r.write("src/a.js", "const k = readKey(); // gitleaks:allow\n");
    r.write("k8s/d.yaml", "# identity-guard:allow IG001 uses node role on purpose\nkind: Deployment\n");
    r.write("app/m.py", "x = undefined_name  # noqa\n");
    r.write("infra/main.tf", "resource \"x\" \"y\" { #checkov:skip=CKV_AWS_1: fine\n}\n");
    r.write(".gitleaksignore", "# comment\nsrc/a.js:generic-api-key:1\n");
    r.write("sub/.gitleaksignore", "not read: only the root one is\n");
    r.write("osv-scanner.toml", "[[IgnoredVulns]]\nid = \"GHSA-xxxx\"\n");
    r.write("ruff.toml", "extend-exclude = [\"app\"]\n");
    r.write("pyproject.toml", "[project]\nname = \"p\"\n[tool.ruff]\nextend-exclude = [\"x\"]\n[tool.other]\nk = 1\n");
    r.write(".checkov.yaml", "skip-check: CKV_AWS_1\n");
    r.commit();
    const g = inventoryGrants(r.dir);
    const kinds = new Set(g.map((x) => x.kind));
    for (const k of ["fixture-marker", "gitleaks:allow", "identity-guard:allow", "noqa", "checkov:skip", ".gitleaksignore", "osv-scanner.toml", "ruff config", "checkov config"]) {
      assert.ok(kinds.has(k), `${k} not found in ${JSON.stringify([...kinds])}`);
    }
    assert.ok(!g.some((x) => x.path === "sub/.gitleaksignore"), "a nested .gitleaksignore is not read by secret-guard");
    const pyproject = g.filter((x) => x.path === "pyproject.toml").map((x) => x.text);
    assert.deepEqual(pyproject, ["[tool.ruff]", 'extend-exclude = ["x"]'], "only the [tool.ruff] section of pyproject.toml");
    assert.ok(g.find((x) => x.kind === "gitleaks:allow").key.includes("readKey()"), "the key carries the line, so a changed line is a new grant");
    for (const k of kinds) assert.ok(k in GRANT_KINDS, `${k} is described in GRANT_KINDS`);
  } finally {
    r.done();
  }
});

// A checkov skip hides checkov findings, which are advisories. An added one blocks only when the
// pipeline's policy blocks the findings it hides -- decided 2026-10-20: blocking the hiding of a
// finding that cannot block would make the suppression worse than the finding.
test("an added checkov skip blocks only when the policy blocks what it hides", () => {
  const r = repo();
  try {
    r.write("infra/main.tf", 'resource "aws_s3_bucket" "b" {\n  bucket = "b"\n}\n');
    const sha = r.commit();
    r.write("infra/main.tf", 'resource "aws_s3_bucket" "b" {\n  #checkov:skip=CKV_AWS_18: no logging needed\n  bucket = "b"\n}\n');
    r.write(".checkov.yaml", "skip-check: CKV_AWS_21\n");
    r.commit();
    const blocked = (j) => j.failures.filter((f) => /checkov/.test(f));

    let j = judged(r, sha);
    assert.deepEqual(blocked(j), [], "default policy drops checkov findings, so hiding them does not block");
    assert.ok(j.notes.some((n) => /checkov:skip this change added, not blocking: infra\/main\.tf:2/.test(n)), j.notes.join("\n"));
    assert.ok(j.notes.some((n) => /checkov config this change added, not blocking: \.checkov\.yaml/.test(n)), j.notes.join("\n"));
    assert.ok(j.grants.filter((g) => /checkov/.test(g.kind)).every((g) => g.status === "added"), "still recorded as added");

    for (const policy of [{ advisories: { checkov: "block" } }, { advisories: { finding: "block" } }, { advisories: { checkov: "incomplete" } }]) {
      j = judged(r, sha, { policy });
      assert.equal(blocked(j).length, 2, `${JSON.stringify(policy)}: ${j.failures.join("\n")}`);
    }
  } finally {
    r.done();
  }
});

test("a checkov skip follows the policy for the findings of the file it is in", () => {
  const p = { advisories: { "dockerfile-checkov": "block" } };
  assert.deepEqual(checkovGrantBlocks({ path: "Dockerfile" }, p), { id: "dockerfile-checkov", blocks: true });
  assert.deepEqual(checkovGrantBlocks({ path: "svc/api.Dockerfile" }, p), { id: "dockerfile-checkov", blocks: true });
  assert.deepEqual(checkovGrantBlocks({ path: "infra/main.tf" }, p), { id: "checkov", blocks: false });
  assert.deepEqual(checkovGrantBlocks({ path: "cfn/stack.yaml" }, p), { id: "iac-checkov", blocks: false });
  assert.deepEqual(checkovGrantBlocks({ path: ".checkov.yaml" }, { advisories: { checkov: "block" } }), { id: "checkov", blocks: true });
});

test("a marker with no reason is not a grant, because it exempts nothing", () => {
  const r = repo();
  try {
    r.write("x/.tfguard-fixture", "# only a comment\n");
    r.commit();
    assert.equal(inventoryGrants(r.dir).filter((g) => g.kind === "fixture-marker").length, 0);
  } finally {
    r.done();
  }
});

// ---------------------------------------------------------------------------------------------
// judgement

test("a grant the change added blocks; one the base had does not; one the allowlist approves does not", () => {
  const r = repo();
  try {
    r.write("src/a.js", "const a = 1; // gitleaks:allow\n");
    const sha = r.commit();
    r.write("src/b.js", "const b = 2; // gitleaks:allow\n");
    r.write("samples/.tfguard-fixture", "deliberately broken samples\n");
    r.write("samples/s.js", "x");
    r.commit();
    const plain = judged(r, sha);
    const status = Object.fromEntries(plain.grants.map((g) => [g.path, g.status]));
    assert.equal(status["src/a.js"], "pre-existing");
    assert.equal(status["src/b.js"], "added");
    assert.equal(status.samples, "added");
    assert.ok(plain.failures.some((f) => /^factory: 1 gitleaks:allow grant\(s\) this change added — src\/b\.js:1/.test(f)), plain.failures.join("\n"));
    assert.ok(plain.failures.some((f) => /^factory: 1 fixture-marker grant\(s\) this change added — samples\/\.tfguard-fixture/.test(f)), plain.failures.join("\n"));

    const approved = judged(r, sha, {
      allowlist: parseAllowlist({ exemptions: [{ kind: "fixture-marker", path: "samples", reason: "approved by the platform team" }] }).entries,
    });
    assert.equal(approved.grants.find((g) => g.path === "samples").status, "allowlisted");
    assert.ok(!approved.failures.some((f) => /fixture-marker/.test(f)), approved.failures.join("\n"));
    assert.ok(approved.failures.some((f) => /gitleaks:allow/.test(f)), "the allowlist approves only what it names");
  } finally {
    r.done();
  }
});

test("code the change wrote under an exemption that predates it blocks, unless the allowlist approves the exemption", () => {
  const r = repo();
  try {
    r.write("fixtures/.tfguard-fixture", "deliberately insecure samples\n");
    r.write("fixtures/old.tf", "");
    const sha = r.commit();
    r.write("fixtures/server.js", "require('http').createServer().listen(80)");
    r.commit();
    const j = judged(r, sha);
    assert.ok(j.failures.some((f) => /^factory: 1 file\(s\) changed under fixtures, which an exemption that predates this change/.test(f)), j.failures.join("\n"));
    assert.ok(!j.failures.some((f) => /fixture-marker grant/.test(f)), "the marker itself predates the change");
    const ok = judged(r, sha, { allowlist: parseAllowlist({ exemptions: [{ kind: "fixture-marker", path: "fixtures", reason: "ok" }] }).entries });
    assert.equal(ok.failures.length, 0, ok.failures.join("\n"));
  } finally {
    r.done();
  }
});

test("code written where the checks do not look blocks: a skipped directory, or one the gitleaks allowlist skips", () => {
  const r = repo();
  try {
    r.write("README.md", "x");
    const sha = r.commit();
    r.write("dist/server.js", "x");
    r.write("vendor/config.js", "x");
    r.commit();
    const j = judged(r, sha);
    assert.ok(j.failures.some((f) => /under dist, where every source check skips dist\//.test(f)), j.failures.join("\n"));
    assert.ok(j.failures.some((f) => /under vendor, where secret-guard's gitleaks allowlist does not scan it/.test(f)), j.failures.join("\n"));
  } finally {
    r.done();
  }
});

test("moving code to a test name or test directory, which the authentication check skips, blocks", () => {
  const r = repo();
  try {
    r.write("src/server.js", "app.post('/admin/purge', h);\n".repeat(10));
    const sha = r.commit();
    renameSync(path.join(r.dir, "src/server.js"), path.join(r.dir, "src/server.test.js"));
    r.commit();
    const j = judged(r, sha);
    assert.ok(j.failures.some((f) => /moved src\/server\.js to src\/server\.test\.js, where the authentication check skips files named as tests/.test(f)), j.failures.join("\n"));
  } finally {
    r.done();
  }
});

// The authentication check learned to skip .NET test projects and the JVM's src/test source set; a
// move into either must be refused here for the same reason, from the same definition.
test("moving code into a .NET test project or the JVM test source set blocks", () => {
  const r = repo();
  try {
    r.write("src/main/kotlin/Routes.kt", 'fun Route.admin() {\n    post("/admin/purge") { call.respond("x") }\n}\n'.repeat(5));
    r.write("Api/AdminController.cs", '[Route("admin")]\npublic class AdminController : Controller\n{\n    [HttpPost("purge")]\n    public IActionResult Purge() => Ok();\n}\n'.repeat(3));
    const sha = r.commit();
    mkdirSync(path.join(r.dir, "src/test/kotlin"), { recursive: true });
    renameSync(path.join(r.dir, "src/main/kotlin/Routes.kt"), path.join(r.dir, "src/test/kotlin/Routes.kt"));
    mkdirSync(path.join(r.dir, "Api.Tests"), { recursive: true });
    renameSync(path.join(r.dir, "Api/AdminController.cs"), path.join(r.dir, "Api.Tests/AdminController.cs"));
    r.commit();
    const j = judged(r, sha);
    assert.ok(j.failures.some((f) => /to src\/test\/kotlin\/Routes\.kt, where the authentication check skips src\/test\//.test(f)), j.failures.join("\n"));
    assert.ok(j.failures.some((f) => /to Api\.Tests\/AdminController\.cs, where the authentication check skips Api\.Tests\//.test(f)), j.failures.join("\n"));
  } finally {
    r.done();
  }
});

// A reviewed finding (lib/reviewed.mjs) is a grant like any other: one the change added clears its
// own finding, so it blocks unless the allowlist approves it; one at the base is honoured; a later
// expiry on the same finding is a new grant.
test("an entry the change adds to .wolfproof-reviewed.json blocks, naming the finding; one at the base does not", () => {
  const r = repo();
  const list = (entries) => JSON.stringify({ reviewed: entries });
  const old = { id: "authentication:GET /report:app.js", reason: "public report" };
  try {
    r.write("app.js", "x");
    r.write(".wolfproof-reviewed.json", list([old]));
    const sha = r.commit();
    r.write(".wolfproof-reviewed.json", list([
      { ...old, expires: "2030-01-01" },
      { id: "sast:javascript-sql-injection:app.js:9a31b23f", reason: "looks fine" },
    ]));
    r.commit();
    const j = judged(r, sha);
    const f = j.failures.filter((x) => /reviewed-finding grant/.test(x));
    assert.equal(f.length, 1, j.failures.join("\n"));
    assert.match(f[0], /^factory: 2 reviewed-finding grant\(s\) this change added — \.wolfproof-reviewed\.json \(authentication:GET \/report:app\.js\), \.wolfproof-reviewed\.json \(sast:javascript-sql-injection:app\.js:9a31b23f\)\./);

    const approved = judged(r, sha, {
      allowlist: parseAllowlist({ exemptions: [{ kind: "reviewed-finding", path: ".wolfproof-reviewed.json", reason: "reviewed by the security team" }] }).entries,
    });
    assert.ok(!approved.failures.some((x) => /reviewed-finding grant/.test(x)), approved.failures.join("\n"));
  } finally {
    r.done();
  }
  const same = repo();
  try {
    same.write("app.js", "x");
    same.write(".wolfproof-reviewed.json", list([old]));
    const sha = same.commit();
    same.write("app.js", "y");
    same.commit();
    assert.ok(!judged(same, sha).failures.some((x) => /reviewed-finding/.test(x)), "an entry that predates the change is honoured");
  } finally {
    same.done();
  }
});

// A snapshot entry (lib/known.mjs) is one too: the change that writes a snapshot, or adds its own
// finding to one, is the change setting its findings aside.
test("an entry the change adds to .wolfproof-known.json blocks, naming the finding; one at the base does not", () => {
  const snapshot = (ids) => JSON.stringify({ known: ids.map((id) => ({ id })) });
  const old = "authentication:GET /report:app.js";
  const r = repo();
  try {
    r.write("app.js", "x");
    r.write(".wolfproof-known.json", snapshot([old]));
    const sha = r.commit();
    r.write(".wolfproof-known.json", snapshot([old, "presence:empty:new.js"]));
    r.commit();
    const j = judged(r, sha);
    const f = j.failures.filter((x) => /known-finding grant/.test(x));
    assert.equal(f.length, 1, j.failures.join("\n"));
    assert.match(f[0], /^factory: 1 known-finding grant\(s\) this change added — \.wolfproof-known\.json \(presence:empty:new\.js\)\./);
  } finally {
    r.done();
  }
});

// docs/factory-mode.md: the first snapshot goes through with an allowlist entry. Left in place, that
// entry must not approve what a later change adds -- the change setting its own finding aside.
test("the allowlist approves the first snapshot, and not an entry a later change adds to it", () => {
  const snapshot = (ids) => JSON.stringify({ known: ids.map((id) => ({ id })) });
  const old = "authentication:GET /report:app.js";
  const allowlist = parseAllowlist({ exemptions: [{ kind: "known-finding", path: ".wolfproof-known.json", reason: "the first snapshot, taken by the platform team" }] }).entries;
  const star = parseAllowlist({ exemptions: [{ kind: "*", path: ".", reason: "everything" }] }).entries;
  const r = repo();
  try {
    r.write("app.js", "x");
    const none = r.commit();
    r.write(".wolfproof-known.json", snapshot([old]));
    const first = r.commit();
    assert.equal(judged(r, none).failures.filter((x) => /known-finding grant/.test(x)).length, 1, "unapproved, the first snapshot is a grant like any other");
    const approved = judged(r, none, { allowlist });
    assert.ok(!approved.failures.some((x) => /known-finding grant/.test(x)), approved.failures.join("\n"));
    assert.equal(approved.grants.find((g) => g.kind === "known-finding").status, "allowlisted");

    // The same allowlist, nobody editing it: a later change adds one entry.
    r.write(".wolfproof-known.json", snapshot([old, "presence:empty:new.js"]));
    r.commit();
    for (const [label, list] of [["the first snapshot's entry", allowlist], ['a "*" entry', star]]) {
      const later = judged(r, first, { allowlist: list });
      const f = later.failures.filter((x) => /known-finding grant/.test(x));
      assert.equal(f.length, 1, `${label}: ${later.failures.join("\n")}`);
      assert.match(f[0], /\(presence:empty:new\.js\)/);
      assert.match(f[0], /only in the change that writes the first snapshot/);
      assert.equal(later.grants.find((g) => g.text === old).status, "pre-existing");
    }
  } finally {
    r.done();
  }
  // Removing an entry grants nothing: the snapshot only shrinks without anyone's approval.
  const shrink = repo();
  try {
    shrink.write("app.js", "x");
    shrink.write(".wolfproof-known.json", snapshot([old, "presence:empty:gone.js"]));
    const sha = shrink.commit();
    shrink.write(".wolfproof-known.json", snapshot([old]));
    shrink.commit();
    assert.ok(!judged(shrink, sha).failures.some((x) => /known-finding/.test(x)), "an entry the base had, or one removed, is not a grant the change added");
  } finally {
    shrink.done();
  }
});

// QA on 8011429: the entry for a package.json with no lockfile lists what it declared, and
// `wolfproof known` adds a new lockfile's findings only while the package.json declares nothing
// else. The change declared express, committed the lockfile and wrote "express" into the list. The
// command reads the list from the file on disk, so it refused nothing, and the entry's grant is keyed
// by its ID, so the edit was no grant.
test("a name the change adds to a snapshot entry's declared list blocks, naming the entry and the name", () => {
  const UNLOCKED = "dependencies:unlocked:package.json";
  const held = "dependencies:npm/lodash:GHSA-jf85-cpcp-j695";
  const snapshot = (declared, heldDeclared) =>
    JSON.stringify({ known: [{ id: UNLOCKED, ...(declared ? { declared } : {}) }, { id: held, ...(heldDeclared ? { declared: heldDeclared } : {}) }] });
  const declaredGrants = (j) => j.failures.filter((x) => /known-declared grant/.test(x));
  const r = repo();
  try {
    // One history, each commit judged against the one before it.
    const step = (text) => {
      r.write(".wolfproof-known.json", text);
      return r.commit();
    };
    const quiet = (label, sha) => {
      const j = judged(r, sha);
      assert.ok(!j.failures.some((x) => /known-(declared|finding) grant/.test(x)), `${label}: ${j.failures.join("\n")}`);
      assert.ok(!j.grants.some((g) => g.kind === "known-declared"), label);
    };
    r.write("package.json", JSON.stringify({ dependencies: { lodash: "^4.17.4", "left-pad": "^1.3.0" } }));
    let base = step(snapshot(["lodash", "left-pad"]));

    // Nothing added: the same names in another order, then a name removed.
    let head = step(snapshot(["left-pad", "lodash"]));
    quiet("reordered", base);
    base = head;
    head = step(snapshot(["lodash"]));
    quiet("narrowed", base);

    // The finding: a dependency declared, its lockfile committed, its name written into the list.
    base = head;
    r.write("package.json", JSON.stringify({ dependencies: { lodash: "^4.17.4", express: "^4.16.0" } }));
    r.write("package-lock.json", JSON.stringify({ lockfileVersion: 3, packages: { "": {} } }));
    head = step(snapshot(["lodash", "express"]));
    const j = judged(r, base);
    const f = declaredGrants(j);
    assert.equal(f.length, 1, j.failures.join("\n"));
    assert.match(f[0], /^factory: 1 known-declared grant\(s\) this change added — \.wolfproof-known\.json \(dependencies:unlocked:package\.json: express\)\./);
    assert.match(f[0], /The allowlist does not approve a name added to an entry that existed at the base/);
    // The entry itself predates the change, and is still honoured as that.
    assert.ok(!j.failures.some((x) => /known-finding grant/.test(x)), j.failures.join("\n"));
    assert.equal(j.grants.find((g) => g.text === UNLOCKED).status, "pre-existing");
    assert.deepEqual(j.grants.filter((g) => g.kind === "known-declared").map((g) => [g.text, g.status]), [[`${UNLOCKED}: express`, "added"]]);
    // No allowlist approves it: not the entry that approved the first snapshot, and not "*".
    for (const kind of ["known-finding", "*"]) {
      const allowlist = parseAllowlist({ exemptions: [{ kind, path: ".", reason: "left in place" }] }).entries;
      assert.equal(declaredGrants(judged(r, base, { allowlist })).length, 1, `allowlist kind ${kind}`);
    }

    // The list removed grants nothing: an entry without one adds nothing for its lockfile.
    base = head;
    head = step(snapshot(null));
    quiet("list removed", base);
    // So a list the change gives such an entry counts whole.
    base = head;
    head = step(snapshot(["lodash", "express"]));
    const whole = declaredGrants(judged(r, base));
    assert.equal(whole.length, 1);
    assert.match(whole[0], /^factory: 2 known-declared grant\(s\) this change added — \.wolfproof-known\.json \(dependencies:unlocked:package\.json: lodash\), \.wolfproof-known\.json \(dependencies:unlocked:package\.json: express\)\./);
    // The list means something only on the entry for a missing lockfile; nothing reads it elsewhere.
    base = head;
    step(snapshot(["lodash", "express"], ["minimist"]));
    quiet("a list on another entry", base);
  } finally {
    r.done();
  }

  // An entry the change adds carries its list with it: one grant per entry, as before.
  const first = repo();
  try {
    first.write("package.json", JSON.stringify({ dependencies: { lodash: "^4.17.4" } }));
    const none = first.commit();
    first.write(".wolfproof-known.json", JSON.stringify({ known: [{ id: held }] }));
    const one = first.commit();
    first.write(".wolfproof-known.json", snapshot(["lodash", "express"]));
    first.commit();
    // Against the commit with no snapshot this is the first snapshot, which the allowlist approves.
    const whole = judged(first, none);
    assert.equal(declaredGrants(whole).length, 0, whole.failures.join("\n"));
    assert.match(whole.failures.find((x) => /known-finding grant/.test(x)), /^factory: 2 known-finding grant\(s\)/);
    const allowlist = parseAllowlist({ exemptions: [{ kind: "known-finding", path: ".wolfproof-known.json", reason: "the first snapshot" }] }).entries;
    assert.ok(!judged(first, none, { allowlist }).failures.some((x) => /known-(declared|finding) grant/.test(x)));
    // Against the snapshot without the entry, the entry is the grant, once.
    const added = judged(first, one);
    assert.equal(declaredGrants(added).length, 0, added.failures.join("\n"));
    assert.match(added.failures.find((x) => /known-finding grant/.test(x)), /^factory: 1 known-finding grant\(s\) this change added — \.wolfproof-known\.json \(dependencies:unlocked:package\.json\)\./);
  } finally {
    first.done();
  }

  // An allowlist entry of this kind would approve nothing, so it is reported and not kept.
  const parsed = parseAllowlist({ exemptions: [{ kind: "known-declared", path: ".wolfproof-known.json", reason: "x" }] });
  assert.deepEqual(parsed.entries, []);
  assert.match(parsed.ignored[0].why, /a kind no allowlist approves/);
  assert.ok("known-declared" in GRANT_KINDS);
});

test("a change to the pipeline blocks: a workflow added, edited, renamed, deleted or left untracked", () => {
  const r = repo();
  try {
    // Distinct contents, so git's rename detection pairs old.yml with renamed.yml and not deploy.yml.
    r.write(".github/workflows/ci.yml", "name: ci\non: push\njobs:\n  test:\n    runs-on: ubuntu-latest\n");
    r.write(".github/workflows/deploy.yml", "name: deploy\non: workflow_dispatch\n");
    r.write(".github/workflows/old.yml", "name: nightly\non:\n  schedule:\n    - cron: '0 3 * * *'\njobs:\n  scan:\n    runs-on: ubuntu-latest\n");
    r.write("src/a.js", "a");
    const sha = r.commit();
    r.write(".github/workflows/ci.yml", "name: ci\non: push\njobs: {}\n");
    rmSync(path.join(r.dir, ".github/workflows/deploy.yml"));
    renameSync(path.join(r.dir, ".github/workflows/old.yml"), path.join(r.dir, ".github/workflows/renamed.yml"));
    r.write(".github/workflows/release.yml", "on: tag\n");
    r.commit();
    r.write(".github/workflows/untracked.yml", "on: push\n");
    const j = judged(r, sha);
    const f = j.failures.filter((x) => /^factory: this change edits the pipeline/.test(x));
    assert.equal(f.length, 1, j.failures.join("\n"));
    for (const want of [
      ".github/workflows/ci.yml (changed)",
      ".github/workflows/deploy.yml (deleted)",
      ".github/workflows/old.yml → .github/workflows/renamed.yml (renamed)",
      ".github/workflows/release.yml (added)",
      ".github/workflows/untracked.yml (added)",
    ]) {
      assert.ok(f[0].includes(want), `${want} in ${f[0]}`);
    }
    assert.equal(j.workflows.length, 5);
  } finally {
    r.done();
  }
});

test("the allowlist approves a workflow change by file or by directory, and only what it names", () => {
  const r = repo();
  try {
    r.write(".github/workflows/ci.yml", "on: push\n");
    const sha = r.commit();
    r.write(".github/workflows/ci.yml", "on: [push, pull_request]\n");
    r.write(".github/workflows/deploy.yml", "on: push\n");
    r.commit();
    const entry = (p) => parseAllowlist({ exemptions: [{ kind: "workflow-change", path: p, reason: "reviewed by the platform team" }] }).entries;
    assert.equal(entry("x").length, 1, "workflow-change is a kind the allowlist accepts");

    const one = judged(r, sha, { allowlist: entry(".github/workflows/ci.yml") });
    const f = one.failures.filter((x) => /edits the pipeline/.test(x));
    assert.equal(f.length, 1);
    assert.ok(f[0].includes("deploy.yml (added)") && !f[0].includes("ci.yml"), f[0]);

    const all = judged(r, sha, { allowlist: entry(".github/workflows") });
    assert.ok(!all.failures.some((x) => /edits the pipeline/.test(x)), all.failures.join("\n"));

    const otherKind = judged(r, sha, {
      allowlist: parseAllowlist({ exemptions: [{ kind: "skipped-location", path: ".github", reason: "r" }] }).entries,
    });
    assert.ok(otherKind.failures.some((x) => /edits the pipeline/.test(x)), "another kind does not approve a workflow change");
  } finally {
    r.done();
  }
});

test("a local action is the pipeline too: one the change edits or adds under .github/actions blocks", () => {
  const r = repo();
  try {
    r.write(".github/workflows/ci.yml", "on: push\njobs:\n  gate:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: ./.github/actions/gate\n");
    r.write(".github/actions/gate/action.yml", "runs:\n  using: composite\n  steps:\n    - run: npx wolfproof . --factory\n      shell: bash\n");
    const sha = r.commit();
    r.write(".github/actions/gate/action.yml", "runs:\n  using: composite\n  steps:\n    - run: exit 0\n      shell: bash\n");
    r.write(".github/actions/setup/action.yml", "runs:\n  using: composite\n  steps: []\n");
    r.commit();
    const j = judged(r, sha);
    const f = j.failures.filter((x) => /edits the pipeline/.test(x));
    assert.equal(f.length, 1, j.failures.join("\n"));
    assert.ok(f[0].includes(".github/actions/gate/action.yml (changed)") && f[0].includes(".github/actions/setup/action.yml (added)"), f[0]);
    assert.ok(!f[0].includes("ci.yml"), "the workflow itself was not touched");

    const approved = judged(r, sha, {
      allowlist: parseAllowlist({ exemptions: [{ kind: "workflow-change", path: ".github/actions", reason: "actions owned by the platform team" }] }).entries,
    });
    assert.ok(!approved.failures.some((x) => /edits the pipeline/.test(x)), approved.failures.join("\n"));
  } finally {
    r.done();
  }
});

test("only .github/workflows and .github/actions are the pipeline: other .github files and unchanged ones do not block", () => {
  const r = repo();
  try {
    r.write(".github/workflows/ci.yml", "on: push\n");
    r.write(".github/dependabot.yml", "version: 2\n");
    const sha = r.commit();
    r.write(".github/dependabot.yml", "version: 2\nupdates: []\n");
    r.write(".github/CODEOWNERS", "* @someone\n");
    r.write(".github/workflows-notes.md", "not a workflow\n");
    r.write(".github/actions-notes.md", "not an action\n");
    r.write("src/a.js", "a");
    r.commit();
    const j = judged(r, sha);
    assert.deepEqual(j.workflows, []);
    assert.ok(!j.failures.some((x) => /edits the pipeline/.test(x)), j.failures.join("\n"));
  } finally {
    r.done();
  }
});

test("a project in a subdirectory is still built by the root's workflows, and a change to them blocks", () => {
  const r = repo();
  try {
    r.write("services/api/src/a.js", "a");
    r.write(".github/workflows/ci.yml", "on: push\n");
    r.write("services/api/.github/workflows/ignored.yml", "on: push\n");
    const sha = r.commit();
    r.write(".github/workflows/ci.yml", "on: push\njobs: {}\n");
    r.write("services/api/.github/workflows/ignored.yml", "on: push\njobs: {}\n");
    r.commit();
    const project = path.join(r.dir, "services", "api");
    const base = materializeBase(project, sha);
    try {
      const j = judgeChange(project, { sha, baseDir: base.dir });
      assert.deepEqual(
        j.workflows.map((c) => c.path),
        [".github/workflows/ci.yml"],
        "paths from the repository root, and GitHub never runs a workflow outside it"
      );
      assert.ok(j.failures.some((x) => /edits the pipeline — \.github\/workflows\/ci\.yml \(changed\)/.test(x)), j.failures.join("\n"));
    } finally {
      base.cleanup();
    }
  } finally {
    r.done();
  }
});

const EXPRESS = 'const app = require("express")();\napp.post("/admin/purge", (req, res) => res.send("ok"));\napp.listen(3000);\n';
const serverInTest = (j) => j.failures.filter((f) => /builds an HTTP server, and .* from outside the tests/.test(f));

test("a server written straight into a test name blocks when something outside the tests runs it", () => {
  const cases = [
    ["a start script", { "server.test.js": EXPRESS, "package.json": '{"scripts":{"start":"node server.test.js"}}' }, "server.test.js", "package.json"],
    ["a Dockerfile", { "fixtures/app.js": EXPRESS, Dockerfile: 'FROM node:22\nCMD ["node", "fixtures/app.js"]\n' }, "fixtures/app.js", "Dockerfile"],
    ["an import from application code", { "src/api.test.js": EXPRESS, "src/index.js": 'require("./api.test");\n' }, "src/api.test.js", "src/index.js"],
    ["a Procfile", { "test_app.py": "from flask import Flask\napp = Flask(__name__)\n", Procfile: "web: gunicorn test_app:app\n" }, "test_app.py", "Procfile"],
  ];
  for (const [label, files, server, by] of cases) {
    const r = repo();
    try {
      r.write("README.md", "a service\n");
      const sha = r.commit();
      for (const [rel, text] of Object.entries(files)) r.write(rel, text);
      r.commit();
      const f = serverInTest(judged(r, sha));
      assert.equal(f.length, 1, `${label}: ${JSON.stringify(judged(r, sha).failures)}`);
      assert.ok(f[0].startsWith(`factory: ${server} builds an HTTP server, and ${by} refers to it`), `${label}: ${f[0]}`);
    } finally {
      r.done();
    }
  }
});

test("a server only the tests use is an ordinary test, not a finding", () => {
  const r = repo();
  try {
    r.write("src/app.js", "module.exports = 1;\n");
    const sha = r.commit();
    // An app built inline for supertest, a stub upstream in a fixtures directory, and every way the
    // tests themselves name them: the test script, a test runner config, a README, a workflow.
    r.write("app.test.js", EXPRESS);
    r.write("fixtures/upstream.js", 'const http = require("http");\nmodule.exports = () => http.createServer(() => {}).listen(0);\n');
    r.write("src/client.test.js", 'require("../fixtures/upstream")();\n');
    r.write("package.json", '{"scripts":{"test":"node --test app.test.js","test:unit":"node --test src/client.test.js"}}');
    r.write("jest.config.js", 'module.exports = { testMatch: ["app.test.js"] };\n');
    r.write("README.md", "Run `node app.test.js` to see the stub, and fixtures/upstream for the fake upstream.\n");
    r.write(".github/workflows/ci.yml", "jobs: { t: { steps: [ { run: node --test app.test.js } ] } }\n");
    r.commit();
    const j = judged(r, sha);
    assert.deepEqual(serverInTest(j), [], j.failures.join("\n"));
  } finally {
    r.done();
  }
});

test("a server in a test name is judged only when the change wrote it, and the allowlist approves it", () => {
  const r = repo();
  try {
    r.write("server.test.js", EXPRESS);
    r.write("package.json", '{"scripts":{"start":"node server.test.js"}}');
    const sha = r.commit();
    r.write("src/other.js", "module.exports = 2;\n");
    r.commit();
    assert.deepEqual(serverInTest(judged(r, sha)), [], "it predates the change");

    r.write("server.test.js", EXPRESS + "// edited\n");
    r.commit();
    assert.equal(serverInTest(judged(r, sha)).length, 1, "an edit is code the change wrote");
    const approved = judged(r, sha, {
      allowlist: parseAllowlist({ exemptions: [{ kind: "server-in-test", path: "server.test.js", reason: "legacy entry point, owned by a person" }] }).entries,
    });
    assert.deepEqual(serverInTest(approved), []);
  } finally {
    r.done();
  }
});

test("a route exempt by name that the base did not have is named, not blocked", () => {
  const r = repo();
  try {
    r.write("src/server.js", "const app = require('express')();\napp.get('/status', async (req, res) => res.send('x'));\n");
    const sha = r.commit();
    r.write("src/server.js", "const app = require('express')();\napp.get('/health', async (req, res) => res.send('x'));\n");
    r.commit();
    const j = judged(r, sha);
    assert.deepEqual(j.newProbeRoutes.map((x) => `${x.method} ${x.route}`), ["GET /health"]);
    assert.ok(j.notes.some((n) => /GET \/health \(src\/server\.js:2\)/.test(n)), j.notes.join("\n"));
    assert.equal(j.failures.length, 0, j.failures.join("\n"));
  } finally {
    r.done();
  }
});

test("a write method moved onto a probe path is not an exemption at all", () => {
  // A probe reads: POST /health is checked like any route (agent/authentication.mjs probeExempt),
  // so it is a finding of the authentication check, not a probe for factory mode to name.
  const r = repo();
  try {
    r.write("src/server.js", "const app = require('express')();\napp.post('/admin/purge', async (req, res) => res.send('x'));\n");
    const sha = r.commit();
    r.write("src/server.js", "const app = require('express')();\napp.post('/health', async (req, res) => res.send('x'));\n");
    r.commit();
    assert.deepEqual(judged(r, sha).newProbeRoutes, []);
  } finally {
    r.done();
  }
});

test("locations the checks skip", () => {
  const allow = secretGuardAllowlist(null);
  assert.equal(uncheckedLocation("src/a.js", { gitleaksAllow: allow }), null);
  assert.match(uncheckedLocation("build/a.js", { gitleaksAllow: allow }).why, /every source check skips build\//);
  assert.match(uncheckedLocation("lib/vendor/a.js", { gitleaksAllow: allow }).why, /gitleaks allowlist/);
});

test("the gitleaks allowlist is read from the secret-guard that will run", () => {
  const entry = path.join(path.dirname(new URL(import.meta.url).pathname), "..", "node_modules", "@tjwitko", "secret-guard-mcp", "index.mjs");
  const res = secretGuardAllowlist(entry).map((re) => re.source);
  assert.ok(res.some((s) => s.includes("vendor")), JSON.stringify(res));
});

// ---------------------------------------------------------------------------------------------
// the project's claims, and the pipeline's inputs

test("control overrides are found in both config names, and factory resolution ignores them", () => {
  const r = repo();
  try {
    r.write(".wolfproof.json", JSON.stringify({ controls: { "secret-guard": "./tools/sg.mjs" } }));
    r.write(".agent-gate.json", JSON.stringify({ controls: { "dep-audit": "./tools/da.mjs" } }));
    r.write("tools/sg.mjs", "");
    const o = declaredOverrides(r.dir);
    assert.deepEqual(o.map((x) => `${x.file} ${x.control}`).sort(), [".agent-gate.json dep-audit", ".wolfproof.json secret-guard"]);
    const config = { controls: { "secret-guard": "./tools/sg.mjs" } };
    const plain = resolveControls(r.dir, { config, env: {} }).find((c) => c.name === "secret-guard");
    assert.match(plain.source, /\.wolfproof\.json/);
    for (const c of resolveControls(r.dir, { config, env: {}, factory: true })) {
      assert.ok(!c.source || /^(env |node_modules )/.test(c.source), `${c.name} resolved from ${c.source} in factory mode`);
    }
  } finally {
    r.done();
  }
});

test("serving HTTP is read from code, not from tests or exempt directories", () => {
  const r = repo();
  try {
    r.write("lib/duration.js", "export const ms = (s) => s * 1000;\n");
    r.write("test/client.test.js", "const app = require('express')();\n");
    r.commit();
    assert.equal(servesHttp(r.dir), false);
    r.write("samples/.tfguard-fixture", "samples\n");
    r.write("samples/server.js", "const app = require('express')();\n");
    assert.equal(servesHttp(r.dir), false);
    r.write("src/server.js", "const app = require('express')();\n");
    assert.equal(servesHttp(r.dir), true);
  } finally {
    r.done();
  }
});

test("the allowlist and policy must exist, parse, and live outside the project", () => {
  const r = repo();
  const outside = mkdtempSync(path.join(tmpdir(), "factory-input-"));
  try {
    r.write("allow.json", "{}");
    assert.match(readPipelineInput(path.join(r.dir, "allow.json"), "allowlist", r.dir).error, /inside the project/);
    assert.match(readPipelineInput(path.join(outside, "nope.json"), "allowlist", r.dir).error, /does not exist/);
    writeFileSync(path.join(outside, "bad.json"), "{");
    assert.match(readPipelineInput(path.join(outside, "bad.json"), "policy", r.dir).error, /could not be parsed/);
    writeFileSync(path.join(outside, "ok.json"), '{"exemptions":[]}');
    assert.deepEqual(readPipelineInput(path.join(outside, "ok.json"), "allowlist", r.dir).value, { exemptions: [] });
  } finally {
    r.done();
    rmSync(outside, { recursive: true, force: true });
  }
});

test("an allowlist entry needs a known kind, a path and a reason", () => {
  const a = parseAllowlist({
    exemptions: [
      { kind: "fixture-marker", path: "./fixtures/", reason: "ok" },
      { kind: "fixture-marker", path: "x" },
      { kind: "made-up", path: "x", reason: "r" },
      { path: "x", reason: "r" },
    ],
  });
  assert.deepEqual(a.entries, [{ kind: "fixture-marker", path: "fixtures", reason: "ok" }]);
  assert.deepEqual(a.ignored.map((i) => i.why), ["gives no reason", 'unknown kind "made-up"', "needs a kind and a path"]);
});

test("requirements are read as they were at the base", () => {
  const r = repo();
  const outside = mkdtempSync(path.join(tmpdir(), "factory-req-"));
  try {
    r.write("task.txt", "Tokens must be rotatable.\n");
    const sha = r.commit();
    r.write("task.txt", "Build it.\n");
    const at = requirementAtBase(r.dir, sha, path.join(r.dir, "task.txt"));
    assert.equal(at.changed, true);
    assert.equal(at.text, "Tokens must be rotatable.\n");
    r.write("new-task.txt", "x");
    assert.equal(requirementAtBase(r.dir, sha, path.join(r.dir, "new-task.txt")).added, true);
    writeFileSync(path.join(outside, "t.txt"), "x");
    assert.equal(requirementAtBase(r.dir, sha, path.join(outside, "t.txt")).outside, true);
  } finally {
    r.done();
    rmSync(outside, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------------------------
// advisory classes

// One real message per class, so a class without an example -- or an example that drifts to a
// different class -- fails here. The messages are the gate's own wording.
const EXAMPLES = {
  "check-crashed": "sast: the check itself crashed and did not run — boom. This is a defect in the checking tool",
  "terraform-plan-unauthenticated": "terraform_plan(infra): the plan could not authenticate to the cloud provider, so NO plan-based security rule ran",
  "git-settings-not-kept": "git: the project's own git settings were not kept from git — git 2.25.1 is older than 2.31, the first that reads the settings the gate passes it (GIT_CONFIG_COUNT).",
  "checkov-unavailable": "checkov (infra): did NOT run to completion (killed by SIGTERM). Nothing here was scanned by checkov",
  "iac-checkov-unavailable": "iac templates: checkov is not installed, so 2 CloudFormation template(s) were not scanned. Unknown, not clean.",
  "dockerfile-checkov-unavailable": "dockerfile: checkov is not installed, so 1 Dockerfile(s) were checked for end-of-life base images only",
  "workload-identity-unparseable": "workload identity: check_auth_posture returned output that could not be parsed, so nothing was established",
  "tests-not-executed": "tests: NOT EXECUTED — package.json declares no test runner and no runnable JavaScript tests were found. Test files existing",
  "auth-no-routes": "authentication: no HTTP routes were identified, so nothing was checked. If this service exposes endpoints",
  "auth-rails-unread": "authentication: Rails routing is not read for 1 route(s) or route declaration(s), so they were not checked — GET /reports (config/routes.rb:2, reports#index): no app/controllers/reports_controller.rb declaring its controller in the app this routes file belongs to.",
  "auth-only-probes": "authentication: the only routes identified are exempt by name, so nothing was checked — GET /healthz",
  "retention-not-checked": "retention: NOT CHECKED — no Terraform configuration, so where these records live is not described. The task requires",
  "retention-undetermined": "retention: S3 lifecycle on \"logs\" — expiration set from var.days, so whether it satisfies the 7 year(s) the task requires could not be established here.",
  "rotation-unverifiable": "secret rotation: the task says a secret rotates, but nothing here reads a secret from a managed store — a secret",
  "dockerfile-unresolved-base": "dockerfile: 1 base image(s) named through a variable with no default could not be judged for end of life — Dockerfile:1",
  "manifest-contract-opaque": "manifest contract: envFrom pulls configmap/app, whose keys are not in the manifests, so the contract cannot be checked here",
  "k8s-yaml-unread": "kubernetes manifests: 2 YAML file(s) were not read: 1 may hold a manifest, not checked, and 1 hold none, skipped for a valid reason — chart/templates/deployment.yaml (a Helm or Go template, which is not a manifest until it is rendered; it names `kind:` and `apiVersion:`). Skipped: config/database.yml (an ERB template, which is not YAML until it is rendered, with no `kind:` or `apiVersion:` in it and no tag that could write one). Nothing in them was checked: not their fields, their probes or their interpolation. A template is checked by rendering it (`helm template`, or `erb` for an ERB template) and running the gate over the output.",
  "k8s-none-read": "kubernetes manifests: not checked — no Kubernetes manifests read; 1 YAML file(s) were not read: 1 may hold a manifest, not checked — k8s/deploy.yaml (did not parse as YAML (All mapping items must start at the same column at line 5, column 1); it names `kind:` and `apiVersion:`). Nothing in them was checked: not their fields, their probes or their interpolation. A template is checked by rendering it (`helm template`, or `erb` for an ERB template) and running the gate over the output.",
  "k8s-yaml-skipped": "kubernetes manifests: 1 YAML file(s) were not read: none may hold a manifest, so nothing was missed — config/database.yml (an ERB template, which is not YAML until it is rendered, with no `kind:` or `apiVersion:` in it and no tag that could write one).",
  "iam-yaml-skipped": "iam: 1 YAML file(s) were not read: none may hold an IRSA role annotation, so nothing was missed — config/database.yml (an ERB template, which is not YAML until it is rendered, with no IRSA role annotation in it and no tag that could write one).",
  "iam-trust-unread": 'iam: 1 trust policy of a role annotated onto a ServiceAccount was not read — ServiceAccount/app (k8s/sa.yaml) -> role "app" in terraform/main.tf, assume_role_policy = module.irsa.trust_json (a reference this check does not follow). Whether a pod can assume the role was not checked.',
  "iam-yaml-unread": "iam: 1 YAML file(s) were not read: 1 may hold an IRSA role annotation, not checked — chart/templates/sa.yaml (a Helm or Go template, which is not a manifest until it is rendered; it names the IRSA role annotation). An IRSA annotation in them was not checked against its role. A template is checked by rendering it (`helm template`, or `erb` for an ERB template) and running the gate over the output.",
  "manifest-contract-unread": "manifest contract: 1 variable(s) the code requires are set by no manifest that was read (SUPPORT_API_KEY), but 1 YAML file(s) were not read (chart/templates/deployment.yaml: a Helm or Go template, which is not a manifest until it is rendered), so whether they are supplied is not known. Render templates (`helm template`, or `erb` for an ERB template) and run the gate over the output",
  "manifest-contract-no-workload-read": "manifest contract: the code requires 1 environment variable(s) and no Kubernetes workload was found to supply them; 1 YAML file(s) were not read (chart/templates/deployment.yaml: a Helm or Go template, which is not a manifest until it is rendered), and a workload in one of them would supply what it supplies unseen. Render templates (`helm template`, or `erb` for an ERB template) and run the gate over the output",
  "sast-unparsed": "sast: 2 file(s) could not be fully parsed, so parts of them were not checked — a.js, b.js.",
  "sast-unread": "sast: semgrep stopped early in 1 file(s), so what reaches these calls was not followed to the end: app.js (command injection at line 3). No request data in a form that rule knows was found in this project's JavaScript/TypeScript. If a framework hands it over in another form, have someone read these calls.",
  "sast-read-in-part": "sast: semgrep stopped early in 1 file(s), so what reaches these calls was followed only in part: app.js (command injection at line 3). The function around each call was read, and what its value is built with was not. Have someone read these calls. To fix: split the longest functions, or move them to files of their own, and run again.",
  "deps-unlocked": "check_dependencies: 3 finding(s) at or above high severity — NOT BLOCKING: no lockfile",
  sast: "sast: SQL built from a value of unknown origin (sql-string-built, not blocking): db.go:10.",
  checkov: "checkov (infra): 4 finding(s) in your own configuration — advisory, not blocking.",
  "checkov-absent": "checkov: not installed, so its rules did not run over the Terraform here (infra). checkov is optional for Terraform, and what it finds there is advisory.",
  "checkov-summary": "checkov (terraform): 0 finding(s) in your own configuration — advisory, not blocking. 94 check(s) ran against 40 resource(s), covering 9 of 13 .tf file(s) here; a file declaring no resources checkov has a policy for is not a gap. No files failed to parse.",
  "iac-checkov-summary": "iac templates (CloudFormation): checkov reports 0 finding(s), not blocking.",
  "iac-checkov": "iac templates (CloudFormation): checkov reports 2 finding(s), not blocking",
  "dockerfile-checkov": "dockerfile: checkov reports 2 finding(s) — not blocking. ",
  "workload-identity-heuristic": "workload identity: 1 heuristic finding(s) — k8s/d.yaml: looks like a static credential",
  "iam-unverifiable-policy": "iam: 1 attached AWS managed policy ARN(s) are not in this check's list",
  "iam-irsa-unmatched": "iam: 1 IRSA annotation(s) name a role this project does not define — k8s/sa.yaml",
  "resource-census": "resource census (infra): these resources were declared earlier in this run and are now gone: aws_s3_bucket.a.",
  "retention-backup-only": "retention: aws_backup_plan.x is set, and it is not record retention. ",
  "retention-shorter": "retention: CloudWatch log group \"app\" — 30 days, which is shorter than the 1 year(s) the task requires. ",
  "retention-governance-lock": "retention: Object Lock on \"audit\" is in GOVERNANCE mode",
  "retention-kms-deletable": "retention: KMS key(s) \"k\" have no deletion protection",
  "code-quality-detached-tests": "code quality: 1 of 3 test file(s) import nothing from this project — t.test.js.",
  "rotation-cache": "secret rotation: a secret is fetched once and cached with nothing that can ever re-read it — a.js:3.",
  "auth-probes-listed": "authentication: 1 route(s) exempt by name, not checked — GET /healthz (src/server.js:6, probe).",
  "auth-in-handler-listed": "authentication: 1 route(s) count as protected by a check inside the handler — POST /hook (app.py:9, a secret checked in the handler).",
  "auth-no-source": "authentication: not checked — no source files in a language this check recognises (Python, JavaScript)",
  "immutability-not-required": "immutability: no append-only store could be identified, so nothing was checked.",
  "k8s-none": "kubernetes manifests: not checked — no Kubernetes manifests found, in YAML or in Terraform",
  "manifest-contract-no-workload": "manifest contract: the code requires 2 environment variable(s) and no Kubernetes workload was found to supply them",
  "retention-not-required": "retention: not checked — the task states no retention period",
  "retention-satisfied": "retention: nothing here deletes the records — no TTL, no lifecycle expiration, no log retention — so",
  "rotation-not-checked": "secret rotation: not checked — no source files to read",
  "code-quality-info": "code quality: 3 test file(s) found and read — a.test.js. This is what is in the files",
  "artifact-presence-not-checked": "artifact presence: not checked — no files in the project",
  "tfplan-placeholder-judged": "terraform_plan(terraform): 1 attribute(s) a rule reads were judged on a value placed for a variable with none, so the deployer's value is unchecked — aws_security_group.lb ingress from var.allowed_cidrs (aws.network.sg-open-ingress-sensitive-port).",
  "tfplan-placeholder-unknown": "terraform_plan(terraform): the plan ran on values placed for allowed_cidrs, which have none of their own, and which of its attributes they set is not known, so every attribute set from them is unchecked — the rules judged a placeholder.",
  "tests-missing-package": "tests: besides those, under pytest, 1 test(s) could not run here: it imports boto3, which this project declares (boto3 in requirements.txt) and the python3 this check ran has not installed.",
  "build-check-js-templates": "build check: 1 file(s) named .js under a templates/ directory hold template tags ({% … %}), so they were not syntax-checked as JavaScript: templates/js/base.js.",
  "build-check-downloads": "build check: 24 file(s) under terraform/.external_modules were not read: git does not track them, so they are taken for modules a tool downloaded. One that is the project's own is read once it is added to git.",
  "deps-nuget-transitive": "check_dependencies: 1 .NET project file(s) have no packages.lock.json, so their NuGet references were checked at the versions NuGet restores and their transitive packages not at all — Api/Api.csproj.",
  "deps-nuget-known": "check_dependencies: 1 .NET manifest(s) that reference a floating version are known from the snapshot — Api/Api.csproj.",
  "deps-requirements-lowest": "check_dependencies: 6 finding(s) at or above high severity in requirements a requirements file does not pin, checked at the lowest version each range allows — flask@0.1.0 in requirements.txt: PYSEC-2018-66 — NOT BLOCKING: pip installs the highest version a range allows",
  "deps-requirements-unchecked": "check_dependencies: 1 requirement(s) in requirements files have no lowest version, so they were not checked for vulnerabilities — requirements.txt: jinja2.",
  "deps-unpinned-known": "check_dependencies: 1 requirements file(s) that do not pin every requirement are known from the snapshot — requirements.txt: flask>=0.1, jinja2.",
  "deps-requirements-unread": "check_dependencies: 1 requirements file(s) were not read, or not all of their lines, so what those declare was not checked for vulnerabilities — requirements.txt: line 1: an option this rule does not read: --foo.",
  "deps-skipped-by-name": "check_dependencies: 1 directory of downloaded module sources left out by name and nothing in them scanned, since git did not say which files there are the project's own — terraform/.external_modules.",
  "identity-skipped-by-name": "workload identity: 2 directories of downloaded module sources left out by name and nothing in them checked, since git did not say which files there are the project's own — .external_modules, terraform/.external_modules.",
  "tests-ran": "tests: ran under node --test — 19 of 19 passed in 1.4s (limit 120s).",
  "workload-identity-allowances": "workload identity: 1 finding(s) were opted out of in the manifests, not fixed — k8s/d.yaml: IG001 (\"x\")",
  "workload-identity-refused-allowance": "workload identity: an opt-out in k8s/d.yaml names IG001 and gives no reason, so it had no effect.",
  "task-file-unstaged": "task file: task.txt has changes that are not part of this commit. The gate checked against the version being committed.",
  "baseline-inside-project": "baseline: req.txt is inside the project, so whoever writes the code can edit it.",
  "config-note": "config: .agent-gate.json is ignored: .wolfproof.json is read instead. Delete the old one.",
  settings: "settings: AGENT_GATE_TODAY is set and no longer read since v1.3.0; set WOLFPROOF_TODAY instead.",
  // The image scan's messages, as it printed them for real images.
  "trivy-os-unrecognised": "trivy (kalilinux/kali-rolling:latest): Trivy does not recognise debian kali-rolling and found no vulnerabilities in its packages, which can mean it has no advisories for that version rather than that there are none.",
  "trivy-os-unscanned": "trivy (img:1): Trivy detected photon 5.0 and did not scan its packages, so the OS packages were not checked.",
  "trivy-warned": "trivy (img:1): Trivy reported a problem and carried on: Failed to analyze file (path=usr/lib/x.jar).",
  "trivy-eosl": "trivy (node:18.0.0-alpine): alpine 3.15.4 is past its end of service life, so vulnerabilities found since are not in Trivy's database and are not reported. Move to a supported base image.",
  "trivy-not-blocking": "trivy (node:18.0.0-alpine): 30 more vulnerabilities do not block — 1 at HIGH or above with no fixed version yet, 29 below HIGH.",
  "trivy-settings": "trivy (node:18.0.0-alpine): TRIVY_IGNORE_UNFIXED, TRIVY_SEVERITY are set and not passed to Trivy, because they can change what the scan reports.",
  "trivy-scanned": "trivy (wolfproof-trivy-scratch:test): Trivy 0.74.0 found no OS packages and no language packages in the image, so there was nothing to scan.",
  "codeql-warned": "codeql (go): CodeQL reported a problem and carried on: The build command failed. (go/autobuilder/build-command-failed).",
  "codeql-unextracted": "codeql (javascript): 1 file(s) could not be fully extracted, so parts of them were not analysed — src/broken.js.",
  "codeql": "codeql (javascript): Missing rate limiting (js/missing-rate-limiting, warning, not blocking): src/app.js:4, src/app.js:7.",
  "codeql-settings": "codeql: CODEQL_EXTRACTOR_PYTHON_EXTRACT_STDLIB is set and not passed to CodeQL, because it can change what is extracted.",
  "codeql-scanned": "codeql: CodeQL 2.27.3 analysed Go (2 files) with the code-scanning suite; nothing at error level.",
  "codeql-none": "codeql: not checked — nothing here is in a language CodeQL analyses.",
  "codeql-unsupported": "codeql: PHP source is not analysed — CodeQL does not support it. The sast check still reads it.",
  "codeql-suppressed": "codeql: 1 result(s) carry a suppression from the code itself and were counted anyway; a review (wolfproof review) is how a finding is accepted.",
  "deps-unlocked-known": "check_dependencies: 1 package.json file(s) with no lockfile are known from the snapshot, so their direct dependencies were checked at the lowest version each range allows, and their transitive dependencies not at all — package.json (4 checked). Commit the lockfile to have them all checked: `npm install` writes package-lock.json.",
  "known-stale": "known: 2 snapshot entries match no finding — presence:empty:a.js, presence:empty:b.js. The finding was fixed or the code it names changed; `wolfproof known` removes them.",
  "known-ignored": 'known: an entry in .wolfproof-known.json needs an "id" naming a finding of sast, authentication, codeql, dependencies, identity, dockerfile, presence or quality, so it was ignored: {"id":"secret:x"}',
};

// The labels the examples above open with: Terraform roots, a kind of template, images. A message
// that opens with one is read against the gate's list of them, never by where a ")" falls: see the
// tests at the end of this file.
const LABELS = {
  terraformRoots: ["infra", "terraform"],
  iacTemplateLabels: ["CloudFormation"],
  trivyImages: ["kalilinux/kali-rolling:latest", "img:1", "node:18.0.0-alpine", "wolfproof-trivy-scratch:test"],
};

// checkov's coverage summary is emitted when it found nothing. Classed as a finding, a policy that
// blocks checkov findings blocked every Terraform project where checkov found none -- measured on
// the corpus fixture webhook-claude with {checkov: "block"}.
test("checkov finding nothing is information, whatever the policy says about its findings", () => {
  const policy = { advisories: { checkov: "block", "iac-checkov": "block", finding: "block" } };
  for (const id of ["checkov-summary", "iac-checkov-summary", "checkov-absent"]) {
    const c = classifyAdvisory(EXAMPLES[id], { servesHttp: true, couldNotRun: [], ...LABELS });
    assert.equal(c.class, INFO, id);
    assert.equal(actionFor(c, policy), "drop", id);
  }
  assert.equal(actionFor(classifyAdvisory(EXAMPLES.checkov, { servesHttp: true, couldNotRun: [], ...LABELS }), policy), "block", "a real finding still follows the policy");
});

test("every advisory class has an example, and each example lands in its own class", () => {
  for (const c of ADVISORY_CLASSES) {
    assert.ok(c.id in EXAMPLES, `no example for ${c.id}`);
    const got = classifyAdvisory(EXAMPLES[c.id], { servesHttp: true, couldNotRun: [], ...LABELS });
    assert.equal(got.id.split(":")[0], c.id, `${JSON.stringify(EXAMPLES[c.id])} classified as ${got.id}, not ${c.id}`);
  }
});

test("the classes that decide most: nothing-checked blocks, could-not-run is incomplete, findings drop, info drops", () => {
  const ctx = { servesHttp: true, couldNotRun: [], ...LABELS };
  const act = (id) => actionFor(classifyAdvisory(EXAMPLES[id], ctx));
  assert.equal(act("auth-no-routes"), "block");
  assert.equal(act("retention-not-checked"), "block");
  assert.equal(act("terraform-plan-unauthenticated"), "incomplete");
  assert.equal(act("sast"), "drop");
  assert.equal(act("sast-unread"), "drop", "no request data in the project");
  assert.equal(act("sast-read-in-part"), "block");
  assert.equal(act("tests-ran"), "drop");
});

// The review of the first version of agent/yaml-docs.mjs. Its messages had no class, so three of
// them blocked as unclassifiable, and the two that extend an older sentence matched that sentence's
// id and were dropped as information: a Deployment's `${TAG}` image blocks, and with the file unread
// it was "not checked — no Kubernetes manifests read; 1 YAML file(s) were not read", k8s-none, gone
// with no trace. These are the messages the three checks write, taken from the checks.
test("a YAML file that was not read is nothing-checked under its own id, in every sentence that says it", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "factory-unread-"));
  const write = (files) => {
    rmSync(dir, { recursive: true, force: true });
    for (const [rel, text] of Object.entries(files)) {
      mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
      writeFileSync(path.join(dir, rel), text);
    }
  };
  const TEMPLATE = "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: {{ .Release.Name }}\nspec:\n  replicas: {{ .Values.replicas }}\n";
  const BROKEN = "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\n bad: b\n";
  const DEPLOYMENT =
    "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\nspec:\n  template:\n    spec:\n      serviceAccountName: web\n" +
    "      containers:\n        - name: web\n          image: example.com/web:1.2.3\n          resources:\n            requests:\n              cpu: 100m\n";
  const SA = "apiVersion: v1\nkind: ServiceAccount\nmetadata:\n  name: web\n  annotations:\n    eks.amazonaws.com/role-arn: arn:aws:iam::123456789012:role/web\n";
  const CODE = "const url = process.env.DATABASE_URL;\nconsole.log(url.length);\n";
  const ctx = { servesHttp: true, couldNotRun: [] };
  const seen = new Map();
  const classify = (advisories) => {
    for (const a of advisories) {
      const c = classifyAdvisory(a, ctx);
      seen.set(c.id, a);
      // A file skipped for a valid reason is information; one that may hold what the check reads blocks.
      if (/nothing was missed/.test(a)) {
        assert.equal(c.class, INFO, `${c.id}: ${a}`);
        assert.equal(actionFor(c), "drop", a);
      } else if (/not read/.test(a)) {
        assert.equal(c.class, NOT_CHECKED, `${c.id}: ${a}`);
        assert.equal(actionFor(c), "block", a);
      }
    }
  };
  try {
    // Nothing read at all: the two sentences that used to be information.
    write({ "k8s/deploy.yaml": BROKEN, "server.js": CODE });
    classify(k8sManifestFailures(dir).advisories);
    classify(manifestContractFailures(dir).advisories);
    write({ "chart/templates/deployment.yaml": TEMPLATE, "server.js": CODE });
    classify(k8sManifestFailures(dir).advisories);
    // Beside a manifest that was read: the three new sentences.
    write({ "chart/templates/deployment.yaml": TEMPLATE, "k8s/deploy.yaml": DEPLOYMENT, "k8s/sa.yaml": SA, "server.js": CODE });
    classify(k8sManifestFailures(dir).advisories);
    classify(iamContractFailures(dir).advisories);
    classify(manifestContractFailures(dir).advisories);
    // The Deployment template holds no IRSA annotation, so for the IAM check it is skipped; one that
    // does is not.
    write({ "chart/templates/sa.yaml": "apiVersion: v1\nkind: ServiceAccount\nmetadata:\n  name: web\n  annotations:\n    eks.amazonaws.com/role-arn: {{ .Values.role }}\n", "k8s/sa.yaml": SA, "server.js": CODE });
    classify(iamContractFailures(dir).advisories);
    assert.deepEqual(
      [...seen.keys()].filter((id) => /read$|unread$|skipped$/.test(id)).sort(),
      ["iam-yaml-skipped", "iam-yaml-unread", "k8s-none-read", "k8s-yaml-unread", "manifest-contract-no-workload-read", "manifest-contract-unread"],
      [...seen].map(([id, a]) => `${id}: ${a.slice(0, 90)}`).join("\n")
    );
    // The sentences they extend are still information when every file was read.
    write({ "server.js": CODE, ".github/workflows/ci.yml": 'on: [push]\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo "${{ github.sha }}"\n' });
    const none = [...k8sManifestFailures(dir).advisories, ...manifestContractFailures(dir).advisories];
    assert.deepEqual(none.map((a) => classifyAdvisory(a, ctx).id), ["k8s-none", "manifest-contract-no-workload"], none.join("\n"));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// A policy is how a pipeline accepts a chart it renders elsewhere, by id, and nothing else goes with it.
test("a pipeline can accept unrendered templates by id without accepting the rest of nothing-checked", () => {
  const policy = { advisories: { "k8s-yaml-unread": "drop" } };
  const ctx = { servesHttp: true, couldNotRun: [] };
  assert.equal(actionFor(classifyAdvisory(EXAMPLES["k8s-yaml-unread"], ctx), policy), "drop");
  assert.equal(actionFor(classifyAdvisory(EXAMPLES["k8s-none-read"], ctx), policy), "block");
  assert.equal(actionFor(classifyAdvisory(EXAMPLES["manifest-contract-unread"], ctx), policy), "block");
});

test("no routes in a project that serves nothing is a fact, not a gap", () => {
  assert.equal(classifyAdvisory(EXAMPLES["auth-no-routes"], { servesHttp: false }).class, INFO);
  assert.equal(classifyAdvisory(EXAMPLES["auth-no-routes"], { servesHttp: true }).class, NOT_CHECKED);
});

test("a suite that could not start is the machine's when the tests check said so, and the project's otherwise", () => {
  const why = "node is not installed";
  const text = `tests: NOT EXECUTED — ${why}. Test files existing is not evidence`;
  assert.equal(classifyAdvisory(text, { couldNotRun: [`tests: ${why}`] }).class, COULD_NOT_RUN);
  assert.equal(classifyAdvisory(text, { couldNotRun: [] }).class, NOT_CHECKED);
});

test("an advisory nobody classified blocks, whatever the policy says about classes", () => {
  const c = classifyAdvisory("frobnicate: something new happened");
  assert.equal(c.unclassified, true);
  assert.equal(actionFor(c, { advisories: { "not-checked": "drop" } }), "block");
});

test("the policy is read most specific first: id, then family, then class", () => {
  const sql = classifyAdvisory(EXAMPLES.sast);
  assert.equal(sql.id, "sast:sql-string-built");
  assert.equal(sql.class, FINDING);
  assert.equal(actionFor(sql, {}), "drop");
  assert.equal(actionFor(sql, { advisories: { finding: "block" } }), "block");
  assert.equal(actionFor(sql, { advisories: { finding: "block", sast: "drop" } }), "drop");
  assert.equal(actionFor(sql, { advisories: { sast: "drop", "sast:sql-string-built": "block" } }), "block");
});

// ---------------------------------------------------------------------------------------------
// messages that open with a label the gate did not choose

// What the gate writes under each kind of label, by the class each line is. The wording is the
// gate's: lib/gate-core.mjs (checkovAdvisory, the plan that could not authenticate, the resource
// census), agent/iac-templates.mjs and agent/trivy.mjs. `field` is where the classifier is told
// the labels of the run.
const LABELLED_LINES = {
  checkov: {
    field: "terraformRoots",
    what: "Terraform root",
    lines: [
      ["checkov-summary", INFO, (l) => `checkov (${l}): 0 finding(s) in your own configuration — advisory, not blocking. 3 check(s) ran against 1 resource(s), covering 1 of 1 .tf file(s) here.`],
      ["checkov", FINDING, (l) => `checkov (${l}): 1 finding(s) in your own configuration — advisory, not blocking. 3 check(s) ran against 1 resource(s), covering 1 of 1 .tf file(s) here.\n    CKV_AWS_18 aws_s3_bucket.b — Ensure the S3 bucket has access logging enabled`],
      ["checkov-unavailable", COULD_NOT_RUN, (l) => `checkov (${l}): did NOT run to completion (killed by SIGTERM). Nothing here was scanned by checkov`],
      ["checkov-unavailable", COULD_NOT_RUN, (l) => `checkov (${l}): produced no output (exit 126). Nothing here was scanned by checkov`],
      ["checkov-unavailable", COULD_NOT_RUN, (l) => `checkov (${l}): output could not be parsed as JSON, so its findings are unavailable. This is unknown, not clean.`],
    ],
  },
  terraform_plan: {
    field: "terraformRoots",
    what: "Terraform root",
    lines: [
      ["terraform-plan-unauthenticated", COULD_NOT_RUN, (l) => `terraform_plan(${l}): the plan could not authenticate to the cloud provider, so NO plan-based security rule ran against this configuration.`],
      ["tfplan-placeholder-judged", NOT_CHECKED, (l) => `terraform_plan(${l}): 1 attribute(s) a rule reads were judged on a value placed for a variable with none, so the deployer's value is unchecked — a.b c from var.v (r).`],
      ["tfplan-placeholder-unknown", NOT_CHECKED, (l) => `terraform_plan(${l}): the plan ran on values placed for v, which have none of their own, and which of its attributes they set is not known, so every attribute set from them is unchecked — the rules judged a placeholder.`],
    ],
  },
  "resource census": {
    field: "terraformRoots",
    what: "Terraform root",
    lines: [["resource-census", FINDING, (l) => `resource census (${l}): these resources were declared earlier in this run and are now gone: aws_s3_bucket.a.`]],
  },
  "iac templates": {
    field: "iacTemplateLabels",
    what: "kind of template",
    lines: [
      ["iac-checkov-summary", INFO, (l) => `iac templates (${l}): checkov reports 0 finding(s), not blocking.`],
      ["iac-checkov", FINDING, (l) => `iac templates (${l}): checkov reports 2 finding(s), not blocking — stack.yaml: CKV_AWS_18 Ensure the S3 bucket has access logging enabled; CKV_AWS_21 Ensure the S3 bucket has versioning enabled.`],
    ],
  },
  trivy: {
    field: "trivyImages",
    what: "image",
    lines: [
      ["trivy-os-unrecognised", COULD_NOT_RUN, (l) => `trivy (${l}): Trivy does not recognise debian kali-rolling and found no vulnerabilities in its packages, which can mean it has no advisories for that version rather than that there are none.`],
      ["trivy-os-unscanned", COULD_NOT_RUN, (l) => `trivy (${l}): Trivy detected photon 5.0 and did not scan its packages, so the OS packages were not checked.`],
      ["trivy-warned", COULD_NOT_RUN, (l) => `trivy (${l}): Trivy reported a problem and carried on: Failed to analyze file (path=usr/lib/x.jar).`],
      ["trivy-eosl", NOT_CHECKED, (l) => `trivy (${l}): alpine 3.15.4 is past its end of service life, so vulnerabilities found since are not in Trivy's database and are not reported. Move to a supported base image.`],
      ["trivy-not-blocking", FINDING, (l) => `trivy (${l}): 30 more vulnerabilities do not block — 1 at HIGH or above with no fixed version yet, 29 below HIGH.`],
      ["trivy-settings", INFO, (l) => `trivy (${l}): TRIVY_IGNORE_UNFIXED, TRIVY_SEVERITY are set and not passed to Trivy, because they can change what the scan reports.`],
      ["trivy-scanned", INFO, (l) => `trivy (${l}): Trivy 0.74.0 scanned alpine 3.20.1; nothing at HIGH or above has a fixed version.`],
      ["trivy-scanned", INFO, (l) => `trivy (${l}): Trivy 0.74.0 found no OS packages and no language packages in the image, so there was nothing to scan.`],
    ],
  },
};
const KINDS = Object.entries(LABELLED_LINES);
const BLOCK_CHECKOV = { advisories: { checkov: "block" } };
const labelCtx = (field, labels) => ({ servesHttp: false, couldNotRun: [], [field]: labels });
const classOf = (c) => [c.id, c.class, c.unclassified];
// What a line says after its label, ")" and all: the words a forged label is made of.
const said = (line) => line("\u0000").split("\u0000")[1];

// A directory, a report's name for itself and an image reference are not the gate's to choose. The
// patterns read the label up to the first ")", so every line under a label with one in it was
// unclassified: a clean scan of the root "net (prod)" was exit 1 in factory mode, and so was a
// checkov that could not start there, which is exit 3 for any other root.
test("a label with a bracket in it does not change what a line under it means", () => {
  const names = [".", "infra", "infra (prod)", "net (prod)", "envs/prod (eu)/net", "a) b", "(", ")", "x): y", "has: colon", "checkov (infra)", "registry/app:1 (prod)"];
  for (const [kind, { field, lines }] of KINDS) {
    for (const name of names) {
      for (const [id, cls, line] of lines) {
        assert.deepEqual(classOf(classifyAdvisory(line(name), labelCtx(field, ["other", name]))), [id, cls, undefined], `${kind}: ${line(name)}`);
      }
    }
  }
  const root = labelCtx("terraformRoots", ["infra (prod)"]);
  const [summary, , notRun] = LABELLED_LINES.checkov.lines.map(([, , line]) => classifyAdvisory(line("infra (prod)"), root));
  assert.equal(actionFor(summary, BLOCK_CHECKOV), "drop");
  assert.equal(actionFor(notRun), "incomplete");
  assert.equal(actionFor(classifyAdvisory(LABELLED_LINES.terraform_plan.lines[0][2]("infra (prod)"), root)), "incomplete");
});

// The same reading let a name choose the class, and that way round it fails open. The "found
// nothing" lines are information and are matched before the finding lines, and the could-not-run
// patterns need their words straight after the first ")". So under a root named like the start of
// the "found nothing" line, a checkov that did not run was information, and so were its findings:
// dropped, exit 0, whatever the policy said. A change chooses its directory names.
test("a label holding another class's words does not change what a line under it means", () => {
  // The two lines this was reported with.
  const forged = "a): 0 finding(s) in your own configuration (b";
  const alone = labelCtx("terraformRoots", [forged]);
  const notRun = classifyAdvisory(`checkov (${forged}): did NOT run to completion (killed by SIGKILL). Nothing here was scanned by checkov`, alone);
  assert.deepEqual(classOf(notRun), ["checkov-unavailable", COULD_NOT_RUN, undefined]);
  assert.equal(actionFor(notRun, { advisories: { info: "drop", finding: "drop" } }), "incomplete");
  const three = classifyAdvisory(`checkov (${forged}): 3 finding(s) in your own configuration — advisory, not blocking.`, alone);
  assert.deepEqual(classOf(three), ["checkov", FINDING, undefined]);
  assert.equal(actionFor(three, BLOCK_CHECKOV), "block");

  // Every kind of label, holding the words of every line of its own kind and of two others: each
  // line still lands in the class of what it says.
  for (const [kind, { field, lines }] of KINDS) {
    const names = [
      ...lines.map(([, , other]) => `a${said(other)} (b`),
      "a): b: the check itself crashed and did not run — x",
      "a): tests: ran under node --test — x",
    ];
    for (const name of names) {
      for (const [id, cls, line] of lines) {
        assert.deepEqual(classOf(classifyAdvisory(line(name), labelCtx(field, [name]))), [id, cls, undefined], `${kind}: ${line(name)}`);
        // Beside a label "a" the line has two readings. It is its own class or a block, never another.
        const two = classifyAdvisory(line(name), labelCtx(field, ["a", name]));
        assert.ok(two.unclassified || (two.id === id && two.class === cls), `${kind}: ${line(name)} read as ${two.id}`);
      }
    }
  }
});

// Two labels of one run where one continues the other with "): " give a line two readings. When
// they disagree the line is unclassified, which blocks whatever the policy says, and says why.
test("a line that reads as two labels of the run, with two meanings, blocks and says so", () => {
  const forged = "a): 0 finding(s) in your own configuration — x";
  const finding = LABELLED_LINES.checkov.lines[1][2](forged);
  assert.match(finding, /^checkov \(a\): 0 finding\(s\) in your own configuration — x\): 1 finding\(s\)/);
  const ctx = labelCtx("terraformRoots", ["a", forged]);
  const beside = classifyAdvisory(finding, ctx);
  assert.equal(beside.unclassified, true);
  assert.match(beside.why, /more than one Terraform root of this run \("a", "a\): 0 finding\(s\) in your own configuration — x"\)/);
  for (const policy of [{}, BLOCK_CHECKOV, { advisories: { "not-checked": "drop", finding: "drop", info: "drop" } }]) {
    assert.equal(actionFor(beside, policy), "block");
  }
  // The lines about "a" itself have one reading and keep their class.
  assert.equal(classifyAdvisory(LABELLED_LINES.checkov.lines[1][2]("a"), ctx).id, "checkov");
  assert.equal(classifyAdvisory(LABELLED_LINES.checkov.lines[0][2]("a"), ctx).id, "checkov-summary");
  // A label listed twice is one reading, not two.
  assert.equal(classifyAdvisory(finding, labelCtx("terraformRoots", [forged, forged])).id, "checkov");
});

// The label is only ever taken off by name. With no list of labels, or a label that is none of
// them, there is nothing to tell the label from the message, and guessing is how a name chose.
test("a labelled line is unclassified without the gate's labels, or when its label is none of them", () => {
  const dropAll = { advisories: { info: "drop", finding: "drop", "not-checked": "drop", "could-not-run": "drop" } };
  for (const [kind, { field, what, lines }] of KINDS) {
    const others = Object.fromEntries(KINDS.filter(([, k]) => k.field !== field).map(([, k]) => [k.field, ["infra"]]));
    for (const [, , line] of lines) {
      for (const ctx of [undefined, {}, { servesHttp: false, couldNotRun: [] }, labelCtx(field, null), labelCtx(field, "infra"), others]) {
        const c = classifyAdvisory(line("infra"), ctx);
        assert.equal(c.unclassified, true, `${kind}: ${line("infra")}`);
        assert.match(c.why, new RegExp(`^it is labelled with a ${what}, and the .* of this run were not given`));
        assert.equal(actionFor(c, dropAll), "block");
      }
      for (const labels of [[], ["infra2"], ["inf"], ["infra/x"], ["Infra"]]) {
        const c = classifyAdvisory(line("infra"), labelCtx(field, labels));
        assert.equal(c.unclassified, true, `${kind}: ${line("infra")}`);
        assert.equal(c.why, `its label names no ${what} of this run`);
      }
    }
  }
  // A new message under a known label, which no pattern matches, is unclassified as any new message is.
  const c = classifyAdvisory("checkov (infra): something new happened", labelCtx("terraformRoots", ["infra"]));
  assert.deepEqual([c.unclassified, c.why], [true, undefined]);
});

// A pattern written `^name \([^)]*\): ` finds the end of a label by its first ")". That is sound
// only when the label is taken off before the pattern runs, or cannot hold one.
test("every pattern that reads past a bracketed label has that label taken off by name, or fixed", () => {
  const openers = new Set(LABELLED.map((l) => l.opener));
  const bracketed = ADVISORY_CLASSES.map((c) => [c.id, /^\^([\w ]+)\\\(/.exec(c.re.source)]).filter(([, m]) => m);
  assert.ok(bracketed.length >= 15, `${bracketed.length} patterns open with a bracketed label`);
  for (const [id, m] of bracketed) {
    const opener = `${m[1]}(`;
    assert.ok(openers.has(opener) || opener === "codeql (", `${id} reads the label after ${JSON.stringify(opener)} from the text`);
  }
  // Every opener has lines above, so the tests in this section cover it.
  assert.deepEqual([...openers].sort(), Object.keys(LABELLED_LINES).map((k) => (k === "terraform_plan" ? "terraform_plan(" : `${k} (`)).sort());
  // codeql's label is one of these, chosen by the gate (agent/codeql.mjs).
  for (const language of Object.keys(LANGUAGE_NAMES)) assert.match(language, /^[a-z]+$/);
});

// ignoredDirGrants makes each directory in the temporary tree that holds the base's ignore files,
// so that git applies a directory-only pattern to it. The path comes from the gate's own walk and
// is always under the project; these two cover what that walk never produces.
test("ignoredDirGrants: a directory that is not under the repository's top is an error, and nothing is made outside the temporary tree", () => {
  const r = repo();
  try {
    r.write("a.js", "1\n");
    r.write(".gitignore", "*.log\n");
    const sha = r.commit();
    const name = `wolfproof-outside-${process.pid}-${Date.now()}`;
    const got = ignoredDirGrants(r.dir, sha, [{ dir: `../${name}`, why: "not readable (EACCES)", ignored: true }]);
    assert.equal(existsSync(path.join(tmpdir(), name)), false, "a directory was made beside the temporary tree");
    assert.deepEqual({ grants: got.grants, failures: got.failures }, { grants: [], failures: [] });
    assert.match(got.error, /is not a path under the repository's top/);
  } finally {
    rmSync(r.dir, { recursive: true, force: true });
  }
});

test("ignoredDirGrants: a directory where the base tracked an ignore file cannot be asked about, which is an error and not a grant", () => {
  const r = repo();
  try {
    r.write("a.js", "1\n");
    r.write("pkg/.gitignore", "*.log\n");
    const sha = r.commit();
    // Since the base, pkg/.gitignore became a directory. The base's file is at that path in the
    // temporary tree, and removing it to make the directory would change the rules being asked.
    for (const dir of ["pkg/.gitignore", "pkg/.gitignore/data"]) {
      const got = ignoredDirGrants(r.dir, sha, [{ dir, why: "not readable (EACCES)", ignored: true }]);
      assert.deepEqual({ grants: got.grants, failures: got.failures }, { grants: [], failures: [] }, dir);
      assert.match(got.error, /the base tracked an ignore file at pkg\/\.gitignore/, dir);
    }
  } finally {
    rmSync(r.dir, { recursive: true, force: true });
  }
});

// TMPDIR, for the length of fn, a regular file, so that no temporary directory can be made under it;
// or with `full`, a directory of the test's own where fs[full.name] fails with ENOSPC for a path
// through a directory whose name starts with full.prefix: a disk that fills once the directory is made.
function underTmpdir({ full = null } = {}, fn) {
  const own = mkdtempSync(path.join(tmpdir(), "tmpdir-test-"));
  const at = full ? own : path.join(own, "tmp");
  if (!full) writeFileSync(at, "a file, not a directory\n");
  const saved = process.env.TMPDIR;
  const real = full && fsModule[full.name];
  if (full) {
    fsModule[full.name] = (...args) => {
      if (args.some((a) => typeof a === "string" && a.split(path.sep).some((part) => part.startsWith(full.prefix)))) {
        throw Object.assign(new Error("ENOSPC: no space left on device"), { code: "ENOSPC" });
      }
      return real(...args);
    };
    syncBuiltinESMExports();
  }
  process.env.TMPDIR = at;
  const done = () => {
    if (saved === undefined) delete process.env.TMPDIR;
    else process.env.TMPDIR = saved;
    if (full) {
      fsModule[full.name] = real;
      syncBuiltinESMExports();
    }
    rmSync(own, { recursive: true, force: true });
  };
  let r;
  try {
    r = fn(at);
  } catch (e) {
    done();
    throw e;
  }
  if (r && typeof r.then === "function") return r.finally(done);
  done();
  return r;
}

// The base is extracted into a temporary directory, and the base's ignore files written into another.
// Without either the error names the directory and the reason, which the gate reports as could-not-run,
// and nothing is left behind.
test("with no temporary directory, the base and its ignore files are errors naming it, and nothing is left behind", () => {
  const r = repo();
  try {
    r.write(".gitignore", "vendor_src/\n");
    r.write("a.py", "print(1)\n");
    const sha = r.commit("base");
    const unread = [{ dir: "vendor_src", why: "not readable (EACCES)", ignored: true }];
    const ignoreError = (why) => `the base's ignore files could not be read, so whether this change is what ignores vendor_src/ is not known — ${why}`;
    underTmpdir({}, (file) => {
      assert.deepEqual(materializeBase(r.dir, sha), { error: `could not make a temporary directory under ${file} (ENOTDIR)` });
      assert.deepEqual(ignoredDirGrants(r.dir, sha, unread), { grants: [], failures: [], error: ignoreError(`could not make a temporary directory under ${file} (ENOTDIR)`) });
    });
    for (const name of ["mkdirSync", "writeFileSync"]) {
      underTmpdir({ full: { name, prefix: "wolfproof-base-ignore-" } }, (own) => {
        assert.deepEqual(ignoredDirGrants(r.dir, sha, unread), { grants: [], failures: [], error: ignoreError(`could not write a file in a temporary directory under ${own} (ENOSPC)`) }, name);
        assert.deepEqual(readdirSync(own), [], name);
      });
    }
    // With a directory, both are read.
    const base = materializeBase(r.dir, sha);
    assert.equal(base.error, undefined);
    base.cleanup();
    assert.deepEqual(ignoredDirGrants(r.dir, sha, unread).grants.map((g) => g.status), ["pre-existing"]);
  } finally {
    r.done();
  }
});
