import test from "node:test";
import assert from "node:assert/strict";
import fsModule, { mkdtempSync, writeFileSync, readFileSync, rmSync, mkdirSync, symlinkSync, chmodSync, readdirSync } from "fs";
import { syncBuiltinESMExports } from "module";
import { tmpdir } from "os";
import { spawnSync } from "child_process";
import path from "path";

import { fileURLToPath } from "url";
import { lowestVersion, npmDeclared, lockfileFor, scanWithoutLockfile, scanLockfiles, childSummarizer, workspaceManifests, declaredNames } from "./lockless-npm.mjs";

// dep-audit's own banding, run as the gate runs it, in a process of its own. dep-audit up to v1.0.2
// deletes the importer's environment as it loads (see childSummarizer), the test runner's variables
// too, and the gate runs whichever version a project hands it.
const DEP_AUDIT = fileURLToPath(import.meta.resolve("@tjwitko/dep-audit-mcp"));
const summarizeFindings = childSummarizer(DEP_AUDIT);

test("the lowest version a range allows, and none for a range with no lower bound or no version", () => {
  const cases = {
    "^4.17.4": "4.17.4",
    "~1.2": "1.2.0",
    "1.x": "1.0.0",
    "4": "4.0.0",
    ">=1.2.3 <2": "1.2.3",
    ">= 2.1.2 < 3.0.0": "2.1.2",
    "1.2.3 - 2.0.0": "1.2.3",
    "^1.0.0 || ^0.9.1": "0.9.1",
    ">1.2.3": "1.2.4",
    ">1.2": "1.3.0",
    "=3.1.0": "3.1.0",
    "v2.1.0": "2.1.0",
    "2.0.0-beta.3": "2.0.0-beta.3",
    // Prereleases in semver's order, not the text's: rc.9 is below rc.10, a numeric field is below
    // an alphanumeric one, and a shorter list is below the one it is a prefix of.
    "1.0.0-rc.9 || 1.0.0-rc.10": "1.0.0-rc.9",
    "1.0.0-beta.2 || 1.0.0-beta.10": "1.0.0-beta.2",
    "1.0.0-alpha || 1.0.0-alpha.1": "1.0.0-alpha",
    "1.0.0-alpha.beta || 1.0.0-alpha.1": "1.0.0-alpha.1",
    "1.0.0 || 1.0.0-rc.1": "1.0.0-rc.1",
    // `>` past a prerelease allows the release itself: the scan does not start a patch above it.
    ">1.2.3-beta": "1.2.3",
    ">1.2.3-beta <2": "1.2.3",
    "*": null,
    "": null,
    latest: null,
    "<2.0.0": null,
    "<=4.17.20": null,
    // An alternative with no lower bound leaves the range none: its lowest is not the next
    // alternative's bound. Both of these allow every version below the first bound.
    "<2.0.0 || >=3.0.0": null,
    "<1.0.0 || ^1.5.0": null,
    "^1.5.0 || <1.0.0": null,
    "^1.5.0 || *": null,
    "git+https://github.com/a/b.git": null,
    "file:../local": null,
    "workspace:*": null,
    "github:user/repo": null,
  };
  for (const [range, want] of Object.entries(cases)) assert.equal(lowestVersion(range), want, range);
});

test("a manifest's direct dependencies, an alias read as the package it names, peers left out", () => {
  const text = JSON.stringify({
    dependencies: { express: "^4.17.1", lodash4: "npm:lodash@^4.17.4", mine: "file:../mine" },
    devDependencies: { jest: "~29.0", express: "9" },
    peerDependencies: { react: "^18" },
  });
  assert.deepEqual(npmDeclared(text), [
    { name: "express", range: "^4.17.1", version: "4.17.1" },
    { name: "lodash", range: "^4.17.4", version: "4.17.4", alias: "lodash4" },
    { name: "mine", range: "file:../mine", version: null },
    { name: "jest", range: "~29.0", version: "29.0.0" },
  ]);
  assert.equal(npmDeclared("{ not json"), null);
  const lock = lockfileFor([{ name: "@hapi/hoek", version: "8.0.0" }]);
  assert.equal(lock.lockfileVersion, 3);
  assert.deepEqual(lock.packages["node_modules/@hapi/hoek"], { version: "8.0.0" });
});

// An alias and a direct dependency on the same package are two entries in the lockfile, as npm
// writes them, so both versions are scanned; written under one key, the last declared won and the
// other version was never scanned.
test("an alias and a direct dependency on the same package are both in the lockfile, at their own versions", () => {
  const deps = npmDeclared(JSON.stringify({ dependencies: { "old-lodash": "npm:lodash@^4.17.4", lodash: "^4.17.21" } }));
  const lock = lockfileFor(deps.filter((d) => d.version));
  assert.deepEqual(lock.packages, {
    "": { name: "wolfproof-lockless", version: "0.0.0", dependencies: { "old-lodash": "npm:lodash@4.17.4", lodash: "4.17.21" } },
    "node_modules/old-lodash": { name: "lodash", version: "4.17.4" },
    "node_modules/lodash": { version: "4.17.21" },
  });
});

// A root lockfile holds its members' packages, so `wolfproof known` needs the members' manifests to
// tell their direct dependencies from the lockfile's transitive ones. Paths and `*` globs resolve;
// anything else is reported rather than guessed at.
test("a workspace's member manifests, from `workspaces` and pnpm-workspace.yaml, with patterns it cannot resolve named", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "workspaces-"));
  const write = (rel, text) => {
    mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    writeFileSync(path.join(dir, rel), text);
  };
  try {
    write("packages/a/package.json", "{}");
    write("packages/b/package.json", "{}");
    write("packages/.hidden/package.json", "{}");
    write("packages/no-manifest/README.md", "");
    write("tools/cli/package.json", "{}");
    write("web/package.json", "{}");
    write("package.json", JSON.stringify({ workspaces: ["packages/*", "web", "./tools/cli/", "missing", "!packages/b"] }));
    const none = { unresolved: [], unknown: [] };
    assert.deepEqual(workspaceManifests(dir), {
      manifests: ["packages/a/package.json", "packages/b/package.json", "tools/cli/package.json", "web/package.json"],
      ...none,
    });
    // yarn's form, a `**` glob, and pnpm's file, read together.
    write("package.json", JSON.stringify({ workspaces: { packages: ["packages/**", "web"] } }));
    write("pnpm-workspace.yaml", "# members\npackages:\n  - 'tools/*'\n  - \"apps/{x,y}\"\nother:\n  - packages/a\n");
    assert.deepEqual(workspaceManifests(dir), {
      manifests: ["tools/cli/package.json", "web/package.json"],
      unresolved: ["packages/**", "apps/{x,y}"],
      unknown: [],
    });
    // pnpm's `packages` in the forms a line scanner misses: a flow-style list, and block entries not
    // indented under the key. Both are the file as written by hand or by pnpm, and both named the
    // members; reading "no members" from either added the members' findings for the root.
    write("package.json", JSON.stringify({ dependencies: { lodash: "^4" } }));
    write("pnpm-workspace.yaml", 'packages: ["packages/*"]\n');
    assert.deepEqual(workspaceManifests(dir), { manifests: ["packages/a/package.json", "packages/b/package.json"], ...none });
    write("pnpm-workspace.yaml", "packages:\n- packages/*\n- web\n");
    assert.deepEqual(workspaceManifests(dir), { manifests: ["packages/a/package.json", "packages/b/package.json", "web/package.json"], ...none });
    // A file that names members in a form that is not read leaves them unknown, never "none".
    write("pnpm-workspace.yaml", "packages: [\n");
    assert.deepEqual(workspaceManifests(dir), { manifests: [], unresolved: [], unknown: ["pnpm-workspace.yaml could not be parsed"] });
    write("pnpm-workspace.yaml", "packages: packages/*\n");
    assert.deepEqual(workspaceManifests(dir), { manifests: [], unresolved: [], unknown: ["pnpm-workspace.yaml has no `packages` list"] });
    write("pnpm-workspace.yaml", "onlyBuiltDependencies: [esbuild]\n");
    assert.deepEqual(workspaceManifests(dir), { manifests: [], unresolved: [], unknown: ["pnpm-workspace.yaml has no `packages` list"] });
    write("package.json", JSON.stringify({ workspaces: "packages/*" }));
    assert.deepEqual(workspaceManifests(dir), {
      manifests: [],
      unresolved: [],
      unknown: ["package.json's `workspaces` is not a list of patterns", "pnpm-workspace.yaml has no `packages` list"],
    });
    // The root itself is never a member, and no workspace field means no members.
    write("package.json", JSON.stringify({ workspaces: ["."] }));
    rmSync(path.join(dir, "pnpm-workspace.yaml"));
    assert.deepEqual(workspaceManifests(dir), { manifests: [], ...none });
    write("package.json", JSON.stringify({ dependencies: { lodash: "^4" } }));
    assert.deepEqual(workspaceManifests(dir), { manifests: [], ...none });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// wolfproof-qa's clean-history pass, at be41569: two ways the members were guessed at rather than
// refused, so the root lockfile's findings in a member's direct dependencies were added through the
// root's entry. An extglob read as a literal directory name matched nothing; a directory a pattern
// walks that could not be listed, or a member that could not be looked at, read as no member there.
test("a workspace's members are unknown, never none, when a pattern is an extglob or a member cannot be read", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "workspaces-"));
  const write = (rel, text) => {
    mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    writeFileSync(path.join(dir, rel), text);
  };
  const ws = (workspaces) => {
    write("package.json", JSON.stringify({ workspaces }));
    return workspaceManifests(dir);
  };
  try {
    write("packages/web/package.json", "{}");
    write("packages/@scope/api/package.json", "{}");
    write("web/package.json", "{}");
    // Every extglob form is unresolved, a leading `!(` included: it is an extglob, not an exclusion.
    for (const p of ["packages/@(web|api)", "packages/!(legacy)", "packages/+(web)", "packages/?(web)", "packages/*(web)", "!(legacy)", "packages/we\\b"]) {
      assert.deepEqual(ws([p]), { manifests: [], unresolved: [p], unknown: [] }, p);
    }
    // What is not an extglob reads as before: a scope directory is a name, and `!` is an exclusion.
    assert.deepEqual(ws(["packages/@scope/*", "web", "!packages/web"]), {
      manifests: ["packages/@scope/api/package.json", "web/package.json"],
      unresolved: [],
      unknown: [],
    });
    // A member reached through a symbolic link counts.
    mkdirSync(path.join(dir, "linked"));
    write("elsewhere/cli/package.json", "{}");
    symlinkSync(path.join(dir, "elsewhere/cli"), path.join(dir, "linked/cli"));
    assert.deepEqual(ws(["linked/*"]), { manifests: ["linked/cli/package.json"], unresolved: [], unknown: [] });

    // The unreadable forms need permissions to mean something, which root ignores.
    if (process.getuid?.() === 0) return;
    const chmodded = (target, mode, workspaces) => {
      chmodSync(path.join(dir, target), mode);
      try {
        return ws(workspaces);
      } finally {
        chmodSync(path.join(dir, target), 0o755);
      }
    };
    // A directory a `*` lists that cannot be listed.
    assert.deepEqual(chmodded("packages", 0o311, ["packages/*"]), {
      manifests: [],
      unresolved: [],
      unknown: ["workspace directory packages could not be read (EACCES)"],
    });
    // A member that can be listed and not looked into, under `*` and named literally.
    for (const p of ["packages/*", "packages/web"]) {
      assert.deepEqual(chmodded("packages/web", 0o000, [p]), {
        manifests: [],
        unresolved: [],
        unknown: ["workspace member packages/web could not be read (EACCES)"],
      }, p);
    }
    assert.deepEqual(chmodded("packages", 0o644, ["packages/web"]).unknown, ["workspace member packages/web could not be read (EACCES)"]);
    // A directory that is not there, or a file where a directory is expected, is no member.
    write("notdir", "");
    assert.deepEqual(ws(["missing/*", "notdir/*", "packages/none"]), { manifests: [], unresolved: [], unknown: [] });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// osv-scanner, answering from a table of advisories rather than the network: what it would report
// for each -L lockfile it is given, read from that lockfile.
const ADVISORIES = {
  "lodash@4.17.4": [{ id: "GHSA-jf85-cpcp-j695", score: "9.1", fixed: "4.17.12" }, { id: "GHSA-29mw-wpgm-hmr9", score: "5.3", fixed: "4.17.21" }],
  "lodash@4.17.20": [{ id: "GHSA-35jh-r3h4-6jhm", score: "7.2", fixed: "4.17.21" }],
  "@hapi/hoek@8.0.0": [{ id: "GHSA-c429-5p7v-vgjp", score: "8.1", fixed: "8.5.1" }],
};
function fakeOsv(calls = []) {
  return (bin, args) => {
    calls.push(args);
    const locks = args.flatMap((a, i) => (args[i - 1] === "-L" ? [a] : []));
    const results = locks.map((lock) => {
      const packages = Object.entries(JSON.parse(readFileSync(lock, "utf8")).packages)
        .filter(([k]) => k.startsWith("node_modules/"))
        // As osv-scanner 2.4.0 reads an entry: by its `name` when it has one (an alias), else its key.
        .map(([k, v]) => ({ name: v.name || k.slice("node_modules/".length), version: v.version }))
        .filter((p) => ADVISORIES[`${p.name}@${p.version}`])
        .map((p) => {
          const adv = ADVISORIES[`${p.name}@${p.version}`];
          return {
            package: { name: p.name, version: p.version, ecosystem: "npm" },
            vulnerabilities: adv.map((a) => ({ id: a.id, summary: a.id, affected: [{ package: { name: p.name }, ranges: [{ events: [{ introduced: "0" }, { fixed: a.fixed }] }] }] })),
            groups: adv.map((a) => ({ ids: [a.id], max_severity: a.score })),
          };
        });
      return { source: { path: lock, type: "lockfile" }, packages };
    });
    return { status: results.some((r) => r.packages.length) ? 1 : 0, stdout: JSON.stringify({ results }), stderr: "" };
  };
}

test("each package.json is scanned at its lowest versions, in one osv-scanner run, high and above kept", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "lockless-"));
  try {
    mkdirSync(path.join(dir, "web"));
    writeFileSync(path.join(dir, "package.json"), JSON.stringify({ dependencies: { lodash: "^4.17.4", left: "latest", split: "<2.0.0 || >=3.0.0" } }));
    writeFileSync(path.join(dir, "aliased.json"), JSON.stringify({ dependencies: { lodash: "^4.17.20", "old-lodash": "npm:lodash@^4.17.4" } }));
    writeFileSync(path.join(dir, "web/package.json"), JSON.stringify({ dependencies: { "@hapi/hoek": "~8.0.0" } }));
    writeFileSync(path.join(dir, "empty.json"), JSON.stringify({ dependencies: { only: "*" } }));
    const calls = [];
    const r = scanWithoutLockfile(dir, ["package.json", "web/package.json", "empty.json", "aliased.json"], { summarize: summarizeFindings, run: fakeOsv(calls) });
    assert.equal(calls.length, 1);
    assert.deepEqual(
      r.scanned.map((s) => [s.manifest, s.checked, s.unresolved, s.findings.map((f) => `${f.package}@${f.version}:${f.id}:${f.fixedVersion}`).sort()]),
      [
        // `split` allows every 1.x, so it is not scanned at 3.0.0: it is listed as not checked.
        ["package.json", 1, ["left@latest", "split@<2.0.0 || >=3.0.0"], ["lodash@4.17.4:GHSA-jf85-cpcp-j695:4.17.12"]],
        ["web/package.json", 1, [], ["@hapi/hoek@8.0.0:GHSA-c429-5p7v-vgjp:8.5.1"]],
        ["empty.json", 0, ["only@*"], []],
        // The alias and the direct dependency are both scanned, each at its own lowest version.
        ["aliased.json", 2, [], ["lodash@4.17.20:GHSA-35jh-r3h4-6jhm:4.17.21", "lodash@4.17.4:GHSA-jf85-cpcp-j695:4.17.12"]],
      ]
    );
    // A scanner that fails is an error, never an empty result.
    const failed = scanWithoutLockfile(dir, ["package.json"], { summarize: summarizeFindings, run: () => ({ status: 127, stdout: "", stderr: "network unreachable" }) });
    assert.match(failed.error, /^osv-scanner did not scan them \(exit 127\): network unreachable$/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// The pinned dep-audit (v1.0.3 on) no longer clears the environment on import, so the test below
// would pass in-process too. A project can still hand the gate v1.0.2 or older, which does: this
// stand-in deletes every variable but PATH, HOME and SCAN_ROOT as it loads, as those versions did.
test("a dep-audit that clears the environment as it loads clears only its own process's", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "old-dep-audit-"));
  process.env.WOLFPROOF_LOCKLESS_SENTINEL = "kept";
  try {
    const entry = path.join(dir, "index.mjs");
    writeFileSync(
      entry,
      'for (const k of Object.keys(process.env)) if (!["PATH", "HOME", "SCAN_ROOT"].includes(k)) delete process.env[k];\n' +
        'export function summarizeFindings(r) { return [{ id: "banded", left: Object.keys(process.env).sort().join(",") }]; }\n'
    );
    const before = Object.keys(process.env).sort();
    const banded = childSummarizer(entry)({ results: [] });
    // It ran, and cleared its own environment...
    assert.equal(banded[0].id, "banded");
    assert.ok(!banded[0].left.includes("WOLFPROOF_LOCKLESS_SENTINEL"), banded[0].left);
    // ...and not this one.
    assert.deepEqual(Object.keys(process.env).sort(), before);
    assert.equal(process.env.WOLFPROOF_LOCKLESS_SENTINEL, "kept");
  } finally {
    delete process.env.WOLFPROOF_LOCKLESS_SENTINEL;
    rmSync(dir, { recursive: true, force: true });
  }
});

test("dep-audit's bands come from a process of its own, and this one keeps its environment", () => {
  process.env.WOLFPROOF_LOCKLESS_SENTINEL = "kept";
  try {
    // Names only: a failing assertion prints both sides, and an environment holds credentials.
    const before = Object.keys(process.env).sort();
    const result = (lock) => ({
      source: { path: lock },
      packages: [{ package: { name: "lodash", version: "4.17.4", ecosystem: "npm" }, vulnerabilities: [{ id: "GHSA-jf85-cpcp-j695", affected: [] }], groups: [{ ids: ["GHSA-jf85-cpcp-j695"], max_severity: "9.1" }] }],
    });
    const calls = [];
    const run = (bin, args, opts) => {
      calls.push(bin);
      return bin === "osv-scanner" ? { status: 1, stdout: JSON.stringify({ results: [result("/a/package-lock.json"), result("/b/package-lock.json")] }), stderr: "" } : spawnSync(bin, args, opts);
    };
    const r = scanLockfiles(["/a/package-lock.json", "/b/package-lock.json"], { summarize: childSummarizer(DEP_AUDIT, { run }), run });
    assert.deepEqual(r.findings.map((f) => f.map((x) => x.id)), [["GHSA-jf85-cpcp-j695"], ["GHSA-jf85-cpcp-j695"]]);
    // One osv-scanner run and one dep-audit process for both lockfiles.
    assert.deepEqual(calls, ["osv-scanner", process.execPath]);
    assert.deepEqual(Object.keys(process.env).sort(), before);

    // A dep-audit that cannot be run is an error, never findings banded some other way.
    const broken = scanLockfiles(["/a/package-lock.json"], { summarize: childSummarizer(path.join(tmpdir(), "no-such-dep-audit.mjs")), run });
    assert.match(broken.error, /^dep-audit's severity bands could not be read \(exit 1\): /);
  } finally {
    delete process.env.WOLFPROOF_LOCKLESS_SENTINEL;
  }
});

// The reviewer's report on v1.16.2, item 1: a package.json that was not JSON came back as "0 checked",
// which the gate counted as read, so it judged the dependency family over it and `wolfproof known`
// removed the entries its earlier scan had produced.
test("a package.json that is not JSON, or cannot be read, is returned as unread, not as nothing checked", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "lockless-"));
  try {
    writeFileSync(path.join(dir, "package.json"), "{");
    writeFileSync(path.join(dir, "ok.json"), JSON.stringify({ dependencies: { lodash: "^4.17.4" }, peerDependencies: { react: ">=16" } }));
    const calls = [];
    const r = scanWithoutLockfile(dir, ["package.json", "missing/package.json", "ok.json"], { summarize: summarizeFindings, run: fakeOsv(calls) });
    assert.deepEqual(
      r.scanned.map((s) => [s.manifest, s.checked, s.declared, s.unread]),
      [
        ["package.json", 0, [], "could not be parsed as JSON"],
        ["missing/package.json", 0, [], "could not be read (ENOENT)"],
        // Peers are not scanned (the host installs them) but are recorded as declared, for the
        // lockfile committed later: npm 7+ writes them to it.
        ["ok.json", 1, ["lodash", "react"], undefined],
      ]
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("declaredNames counts peerDependencies only when asked", () => {
  const text = JSON.stringify({ dependencies: { lodash: "^4" }, peerDependencies: { react: ">=16" } });
  assert.deepEqual(declaredNames(text), ["lodash"]);
  assert.deepEqual(declaredNames(text, { peers: true }), ["lodash", "react"]);
  assert.equal(declaredNames("{", { peers: true }), null);
});

// An advisory with no severity score is not shown to be below the threshold. dep-audit bands it
// "unknown", and the scan returned only the bands at or above the threshold, so a Go or npm advisory
// with no CVSS was in no list. It is returned at any threshold now, marked, as dep-audit returns it.
test("an advisory with no severity score is returned at any threshold, marked unscored", () => {
  const result = {
    source: { path: "/a/package-lock.json" },
    packages: [{
      package: { name: "lodash", version: "4.17.4", ecosystem: "npm" },
      vulnerabilities: [{ id: "GHSA-scored", affected: [] }, { id: "GHSA-noscore", affected: [] }, { id: "GHSA-low", affected: [] }],
      groups: [{ ids: ["GHSA-scored"], max_severity: "9.1" }, { ids: ["GHSA-noscore"], max_severity: "" }, { ids: ["GHSA-low"], max_severity: "2.0" }],
    }],
  };
  const run = (bin, args, opts) => (bin === "osv-scanner" ? { status: 1, stdout: JSON.stringify({ results: [result] }), stderr: "" } : spawnSync(bin, args, opts));
  for (const threshold of ["high", "critical"]) {
    const r = scanLockfiles(["/a/package-lock.json"], { summarize: childSummarizer(DEP_AUDIT, { run }), threshold, run });
    assert.deepEqual(r.findings[0].map((f) => [f.id, f.unscored === true]), [["GHSA-scored", false], ["GHSA-noscore", true]], threshold);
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

// A temporary directory for the lockfiles that cannot be made, or written in, is an error naming it,
// for the gate to report as a scan that did not happen; osv-scanner is not run, and nothing is left.
test("with no temporary directory for the lockfiles, the scan is an error naming it, and nothing is left behind", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "lockless-"));
  try {
    writeFileSync(path.join(dir, "package.json"), JSON.stringify({ dependencies: { lodash: "^4.17.4" } }));
    const calls = [];
    const scan = () => scanWithoutLockfile(dir, ["package.json"], { summarize: summarizeFindings, run: fakeOsv(calls) });
    underTmpdir({}, (file) => assert.deepEqual(scan(), { error: `could not make a temporary directory under ${file} (ENOTDIR)`, tempDir: true }));
    for (const name of ["mkdirSync", "writeFileSync"]) {
      underTmpdir({ full: { name, prefix: "wolfproof-lockless-" } }, (own) => {
        assert.deepEqual(scan(), { error: `could not write a file in a temporary directory under ${own} (ENOSPC)`, tempDir: true }, name);
        assert.deepEqual(readdirSync(own), [], name);
      });
    }
    assert.equal(calls.length, 0, "osv-scanner is not run");
    assert.equal(scan().scanned.length, 1, "with a directory, it scans");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
