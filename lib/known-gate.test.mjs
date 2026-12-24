// Known findings through the whole check run (lib/gate-core.mjs validateProject): what a snapshot
// sets aside, what it never can, and every entry that did nothing. docs/candidate-rules.md #36.
import test from "node:test";
import assert from "node:assert/strict";
import fsModule, { mkdtempSync, mkdirSync, writeFileSync, readFileSync, rmSync, realpathSync, chmodSync } from "fs";
import { syncBuiltinESMExports } from "module";
import { tmpdir } from "os";
import path from "path";

import { validateProject } from "./gate-core.mjs";
import { KNOWN_FILE } from "./known.mjs";
import { REVIEW_FILE } from "./reviewed.mjs";
import { coverageLine } from "../agent/coverage.mjs";
import { fileURLToPath } from "url";

// dep-audit's entry, as the CLI's registry names it: the gate runs its banding in a process of its
// own (agent/lockless-npm.mjs childSummarizer). Never imported here: dep-audit up to v1.0.2 deletes
// the importer's environment as it loads.
const DEP_AUDIT = fileURLToPath(import.meta.resolve("@tjwitko/dep-audit-mcp"));

async function project(files, fn) {
  const dir = realpathSync(mkdtempSync(path.join(tmpdir(), "known-gate-")));
  for (const [rel, contents] of Object.entries(files)) {
    mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    writeFileSync(path.join(dir, rel), contents);
  }
  try {
    return await fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

// The temporary project is not a repository, so the uncommitted-work check reports that; it is not
// what these tests are about.
const findings = (r) => r.failures.filter((f) => !f.startsWith("uncommitted work:"));

// The two controls whose findings have IDs, returning what they return, about this directory.
function controls(dir, { vulns = [], identity = [], secrets = 0, lockless = false, depResult = null, runOsv = osv } = {}) {
  const tool = (out) => ({ server: { call: async () => JSON.stringify(out(dir)) } });
  // With `lockless`, dep-audit's own severity bands and an osv-scanner answering from ADVISORIES, so
  // a package.json with no lockfile is scanned (agent/lockless-npm.mjs) without the network.
  // `depResult` replaces the lockfile scan's result; `runOsv` the osv-scanner.
  const deps = { ...tool(depResult || ((d) => ({ directory: d, findings: vulns }))), ...(lockless ? { entry: DEP_AUDIT, runOsv } : {}) };
  return new Map([
    ["check_dependencies", deps],
    ["check_auth_posture", tool((d) => ({ root: d, findings: identity }))],
    [
      "scan_path",
      tool((d) => ({
        target: d,
        clean: secrets === 0,
        summary: { total: secrets },
        findings: Array.from({ length: secrets }, (_, i) => ({ rule: "generic-api-key", file: `${d}/conf.py`, startLine: i + 1 })),
      })),
    ],
  ]);
}

// osv-scanner, answering for each -L lockfile from this table instead of the network.
const ADVISORIES = { "lodash@4.17.4": ["GHSA-jf85-cpcp-j695", "9.1"], "minimist@1.2.0": ["GHSA-xvch-5gv4-984h", "9.8"], "qs@6.5.2": ["GHSA-hrpp-h998-j3pp", "7.5"] };
function osv(bin, args) {
  const locks = args.flatMap((a, i) => (args[i - 1] === "-L" ? [a] : []));
  const results = locks.map((lock) => ({
    source: { path: lock },
    packages: Object.entries(JSON.parse(readFileSync(lock, "utf8")).packages)
      .filter(([k, v]) => k.startsWith("node_modules/") && ADVISORIES[`${k.slice(13)}@${v.version}`])
      .map(([k, v]) => {
        const [id, score] = ADVISORIES[`${k.slice(13)}@${v.version}`];
        return { package: { name: k.slice(13), version: v.version, ecosystem: "npm" }, vulnerabilities: [{ id, summary: id }], groups: [{ ids: [id], max_severity: score }] };
      }),
  }));
  return { status: 1, stdout: JSON.stringify({ results }), stderr: "" };
}

const APP = [
  "import os",
  "from flask import Flask, request",
  "app = Flask(__name__)",
  "",
  '@app.route("/items", methods=["POST"])',
  "def add_item():",
  '    token = request.headers.get("X-Token")',
  '    if token == os.environ["API_TOKEN"]:',
  '        return "ok"',
  '    return "no", 403',
  "",
].join("\n");

const VULN = { package: "lodash", version: "4.17.4", ecosystem: "npm", id: "GHSA-jf85-cpcp-j695", summary: "Prototype pollution", cvssScore: 9.1, fixedVersion: "4.17.12" };
const DB = { ruleId: "auth.db-password", category: "database", severity: "high", file: "db.py", line: 2, heuristic: false, message: "a database connection is authenticating with a password" };

const FILES = {
  "app.py": APP,
  // Assembled at runtime: this file's own source is scanned by the gate's commit hook, and the
  // finding is the fake control's (DB above), not identity-guard reading this line.
  "db.py": "import psycopg2\nconn = psycopg2.connect(" + "pass" + "word=os.environ['PW'])\n",
  "empty.js": "",
  Dockerfile: 'FROM node:14\nCMD ["node", "x.js"]\n',
  "package.json": '{"dependencies": {"lodash": "4.17.4"}}\n',
  "package-lock.json": '{"lockfileVersion": 3, "packages": {}}\n',
};

test("a snapshot of every finding sets aside each family it can hold; a secret still blocks", async () => {
  await project(FILES, async (dir) => {
    const r = await validateProject(dir, controls(dir, { vulns: [VULN], identity: [DB], secrets: 1 }), "", { known: { every: true } });
    // Only the secret is left: it is never snapshotted.
    assert.deepEqual(findings(r).map((f) => f.split(/[:\n]/)[0]), ["scan_path"], findings(r).join("\n"));
    const ids = r.known.map((k) => k.id).sort();
    assert.deepEqual(ids.map((id) => id.replace(/:[0-9a-f]{8}$/, ":<hash>")), [
      "authentication:ROUTE /items:app.py",
      "authentication:timing:app.py:<hash>",
      "dependencies:npm/lodash:GHSA-jf85-cpcp-j695",
      "dockerfile:Dockerfile:-:node:node",
      "identity:auth.db-password:db.py:<hash>",
      "presence:empty:empty.js",
    ]);
    // Every one is in the records, marked known, with where it is.
    const rec = new Map(r.records.map((x) => [x.id, x]));
    for (const id of ids) assert.equal(rec.get(id)?.known, true, id);
    assert.deepEqual([rec.get(ids.find((i) => i.startsWith("identity:"))).file, rec.get(ids.find((i) => i.startsWith("identity:"))).line], ["db.py", 2]);
    assert.deepEqual([rec.get("authentication:ROUTE /items:app.py").file, rec.get("authentication:ROUTE /items:app.py").line], ["app.py", 5]);
  });
});

test("with the snapshot written, nothing it holds blocks; a new finding does, and is the one record not known", async () => {
  await project(FILES, async (dir) => {
    const first = await validateProject(dir, controls(dir, { vulns: [VULN], identity: [DB] }), "", { known: { every: true } });
    writeFileSync(path.join(dir, KNOWN_FILE), JSON.stringify({ known: first.known.map(({ id, where }) => ({ id, where })) }));
    const clean = await validateProject(dir, controls(dir, { vulns: [VULN], identity: [DB] }), "");
    assert.deepEqual(findings(clean), []);
    assert.equal(clean.known.length, first.known.length);
    assert.ok(clean.known.every((k) => k.source === KNOWN_FILE));
    assert.deepEqual(clean.advisories.filter((a) => /^known: /.test(a)), []);

    // One new route, one new vulnerability in a package already flagged, one new identity finding.
    writeFileSync(path.join(dir, "app.py"), `${APP}\n@app.route("/admin/delete", methods=["POST"])\ndef delete_all():\n    return "deleted"\n`);
    const VULN2 = { ...VULN, id: "GHSA-4xc9-xhrj-v574" };
    const DB2 = { ...DB, file: "app.py", line: 13 };
    const r = await validateProject(dir, controls(dir, { vulns: [VULN, VULN2], identity: [DB, DB2] }), "");
    const fresh = r.records.filter((x) => !x.known);
    assert.deepEqual(fresh.map((x) => x.id.replace(/:[0-9a-f]{8}$/, ":<hash>")).sort(), [
      "authentication:ROUTE /admin/delete:app.py",
      "dependencies:npm/lodash:GHSA-4xc9-xhrj-v574",
      "identity:auth.db-password:app.py:<hash>",
    ]);
    assert.deepEqual(fresh.find((x) => x.id.startsWith("authentication:")).line, 12);
    assert.equal(findings(r).length, 3, findings(r).join("\n"));
    assert.match(r.failures.join("\n"), /ROUTE \/admin\/delete \(app\.py:12\)\. 1 more is open and known from the snapshot\./);
    assert.match(r.failures.join("\n"), /^check_dependencies: npm\/lodash@4\.17\.4: 1 advisory — GHSA-4xc9-xhrj-v574[^\n]*\n1 finding\(s\) at or above high severity \(1 more set aside, listed separately\), in 1 package\(s\)/m);
    assert.doesNotMatch(r.failures.find((f) => f.startsWith("check_dependencies")), /GHSA-jf85-cpcp-j695/);
  });
});

test("an upgrade that leaves the advisory open is the same finding; an edit above a flagged line keeps its ID", async () => {
  await project(FILES, async (dir) => {
    const first = await validateProject(dir, controls(dir, { vulns: [VULN], identity: [DB] }), "", { known: { every: true } });
    writeFileSync(path.join(dir, KNOWN_FILE), JSON.stringify({ known: first.known.map(({ id }) => ({ id })) }));
    writeFileSync(path.join(dir, "app.py"), `# a comment added at the top\n\n${APP}`);
    writeFileSync(path.join(dir, "db.py"), `# moved down a line\n${FILES["db.py"]}`);
    writeFileSync(path.join(dir, "Dockerfile"), `# syntax=docker/dockerfile:1\nFROM node:14.21\nCMD ["node", "x.js"]\n`);
    const r = await validateProject(dir, controls(dir, { vulns: [{ ...VULN, version: "4.17.5" }], identity: [{ ...DB, line: 3 }] }), "");
    assert.deepEqual(findings(r), []);
    assert.deepEqual(r.records.filter((x) => !x.known), []);
  });
});

// The reported case: a snapshot (or a review) of one loose signature comparison held every later
// one in the same language, because the ID was the language's. Exit 0 with a second comparison.
const HOOK = (n) =>
  [
    "import hashlib, hmac, os",
    "from fastapi import FastAPI, Header, HTTPException, Request",
    "app = FastAPI()",
    `SECRET = os.environ["HOOK_SECRET_${n.toUpperCase()}"]`,
    "",
    `def verify_${n}(body, sig):`,
    "    expected_signature = hmac.new(SECRET.encode(), body, hashlib.sha256).hexdigest()",
    "    return expected_signature == sig",
    "",
    `@app.post("/verify_${n}")`,
    `async def receive_${n}(request: Request, x_signature: str = Header(None)):`,
    `    if not verify_${n}(await request.body(), x_signature):`,
    "        raise HTTPException(status_code=401)",
    '    return {"ok": True}',
    "",
  ].join("\n");

test("a loose signature comparison is held by its own line: one added later blocks, through the snapshot or a review", async () => {
  for (const via of ["snapshot", "review"]) {
    await project({ "src/a.py": HOOK("a") }, async (dir) => {
      const first = await validateProject(dir, controls(dir), "", { known: { every: true } });
      const ids = first.known.map((k) => k.id).filter((id) => id.startsWith("authentication:signature:"));
      assert.equal(ids.length, 1, first.known.map((k) => k.id).join(", "));
      if (via === "snapshot") writeFileSync(path.join(dir, KNOWN_FILE), JSON.stringify({ known: first.known.map(({ id }) => ({ id })) }));
      else writeFileSync(path.join(dir, REVIEW_FILE), JSON.stringify({ reviewed: [{ id: ids[0], reason: "accepted for the test" }] }));
      assert.deepEqual(findings(await validateProject(dir, controls(dir), "")), [], via);

      writeFileSync(path.join(dir, "src/b.py"), HOOK("b"));
      const r = await validateProject(dir, controls(dir), "");
      assert.equal(findings(r).length, 1, `${via}: ${findings(r).join("\n")}`);
      assert.match(findings(r)[0], /^authentication: a request signature is verified with an ordinary equality comparison rather than a constant-time one \(src\/b\.py:8\)\./, via);
      const fresh = r.records.filter((x) => !x.known && !x.reviewed);
      assert.deepEqual(fresh.map((x) => [x.id.replace(/:[0-9a-f]{8}$/, ":<hash>"), x.file, x.line]), [["authentication:signature:src/b.py:<hash>", "src/b.py", 8]], via);
    });
  }
});

test("an entry matching nothing is reported only for a check that ran; an entry naming no family is ignored", async () => {
  const known = {
    known: [
      { id: "presence:empty:gone.js" },
      { id: "dependencies:npm/left-pad:GHSA-0000-0000-0000" },
      { id: "secret:conf.py:abcd1234" },
      { id: "authentication:ROUTE /items:app.py" },
    ],
  };
  await project({ "app.py": APP, [KNOWN_FILE]: JSON.stringify(known) }, async (dir) => {
    // No dependency control: its entry cannot be judged, so it is not stale.
    const r = await validateProject(dir, new Map(), "");
    const notes = r.advisories.filter((a) => /^known: /.test(a));
    assert.equal(notes.length, 2, notes.join("\n"));
    assert.match(notes[0], /^known: 1 snapshot entry matches no finding — presence:empty:gone\.js\./);
    assert.match(notes[1], /^known: an entry in \.wolfproof-known\.json needs an "id" naming a finding of .* so it was ignored: \{"id":"secret:conf\.py:abcd1234"\}/);
    assert.deepEqual(r.staleKnown.map((e) => e.id), ["presence:empty:gone.js"]);
  });
});

// An entry naming a file under a directory no check could list is not judged: its check ran, but
// not over that file, so "matches nothing" would only mean the file was not looked at.
test("an entry for a file under a directory that cannot be listed is not stale; the run could not run", { skip: process.getuid?.() === 0 && "root reads every directory" }, async () => {
  const known = { known: [{ id: "presence:empty:gone.js" }, { id: "presence:empty:lib/secret/held.js" }] };
  await project({ "app.py": APP, "lib/secret/held.js": "", [KNOWN_FILE]: JSON.stringify(known) }, async (dir) => {
    chmodSync(path.join(dir, "lib"), 0o644);
    try {
      const r = await validateProject(dir, new Map(), "");
      assert.deepEqual(r.staleKnown.map((e) => e.id), ["presence:empty:gone.js"]);
      assert.ok(r.couldNotRun.some((x) => /^source_files: 1 directory could not be listed, .*lib\/secret\//.test(x)), r.couldNotRun.join("\n"));
    } finally {
      chmodSync(path.join(dir, "lib"), 0o755);
    }
  });
});

test("a review wins over the snapshot's entry for the same finding", async () => {
  await project(
    {
      "app.py": APP,
      [KNOWN_FILE]: JSON.stringify({ known: [{ id: "authentication:ROUTE /items:app.py" }] }),
      [REVIEW_FILE]: JSON.stringify({ reviewed: [{ id: "authentication:ROUTE /items:app.py", reason: "public by design" }] }),
    },
    async (dir) => {
      const r = await validateProject(dir, new Map(), "");
      assert.deepEqual(r.reviewed.map((x) => x.id), ["authentication:ROUTE /items:app.py"]);
      assert.deepEqual(r.known.map((x) => x.id), []);
      assert.equal(r.records.find((x) => x.id === "authentication:ROUTE /items:app.py").reviewed, true);
    }
  );
});

test("a package.json with no lockfile is scanned at its lowest versions; held, it is an advisory, and a new vulnerable dependency blocks", async () => {
  await project({ "package.json": JSON.stringify({ dependencies: { lodash: "^4.17.4", express: "^4.18.0" } }) }, async (dir) => {
    // Names only: a failing assertion prints both sides, and an environment holds credentials.
    const env = Object.keys(process.env).sort();
    const r = await validateProject(dir, controls(dir, { lockless: true }), "");
    // The scan used dep-audit's bands without taking the gate's environment with it: importing
    // dep-audit up to v1.0.2 in-process deletes every variable but PATH, HOME and SCAN_ROOT,
    // WOLFPROOF_TODAY too, and a project can still hand the gate one of those versions.
    assert.deepEqual(Object.keys(process.env).sort(), env);
    const deps = findings(r).filter((f) => f.startsWith("check_dependencies"));
    assert.equal(deps.length, 2, deps.join("\n"));
    assert.match(deps[0], /^check_dependencies: 1 package\.json file\(s\) declare dependencies and have no lockfile, so their direct dependencies were checked at the lowest version each range allows, and their transitive dependencies not at all:\n  - package\.json \(2 checked\)/);
    assert.match(deps[1], /^check_dependencies: npm\/lodash@4\.17\.4 in package\.json, no lockfile: 1 advisory — GHSA-jf85-cpcp-j695 \(CVSS 9\.1\)\. [^\n]*\n1 finding\(s\) at or above high severity in the direct dependencies of a package\.json with no lockfile, checked at the lowest version each range allows, in 1 package\(s\)/);
    assert.deepEqual(r.records.map((x) => [x.id, x.file]), [
      ["dependencies:unlocked:package.json", "package.json"],
      ["dependencies:npm/lodash:GHSA-jf85-cpcp-j695", "package.json"],
    ]);

    const first = await validateProject(dir, controls(dir, { lockless: true }), "", { known: { every: true } });
    // The entry records what the package.json declared, for the lockfile committed for it later.
    assert.deepEqual(first.known.find((k) => k.id === "dependencies:unlocked:package.json").declared, ["express", "lodash"]);
    writeFileSync(path.join(dir, KNOWN_FILE), JSON.stringify({ known: first.known.map(({ id }) => ({ id })) }));
    const held = await validateProject(dir, controls(dir, { lockless: true }), "");
    assert.deepEqual(findings(held).filter((f) => f.startsWith("check_dependencies")), []);
    // Not silence: the gap is said on every run.
    assert.match(held.advisories.join("\n"), /^check_dependencies: 1 package\.json file\(s\) with no lockfile are known from the snapshot, so their direct dependencies were checked at the lowest version each range allows, and their transitive dependencies not at all — package\.json \(2 checked\)\./m);

    writeFileSync(path.join(dir, "package.json"), JSON.stringify({ dependencies: { lodash: "^4.17.4", express: "^4.18.0", minimist: "^1.2.0" } }));
    const added = await validateProject(dir, controls(dir, { lockless: true }), "");
    assert.equal(findings(added).length, 1, findings(added).join("\n"));
    assert.match(findings(added)[0], /^check_dependencies: npm\/minimist@1\.2\.0 in package\.json, no lockfile: 1 advisory — GHSA-xvch-5gv4-984h[^\n]*\n1 finding\(s\) at or above high severity .*\(1 more set aside, listed separately\), in 1 package\(s\)/);
    assert.deepEqual(added.records.filter((x) => !x.known).map((x) => x.id), ["dependencies:npm/minimist:GHSA-xvch-5gv4-984h"]);
  });
});

test("a manifest only a lockfile makes readable is never snapshotted: Gradle, or npm when dep-audit cannot band severities", async () => {
  await project({ "build.gradle": "dependencies {\n  implementation 'org.example:lib:1.0'\n}\n" }, async (dir) => {
    const r = await validateProject(dir, controls(dir, { lockless: true }), "", { known: { every: true } });
    assert.match(r.failures.join("\n"), /^check_dependencies: 1 manifest\(s\) declare dependencies that no scanner read/m);
    assert.deepEqual(r.known, []);
  });
  await project({ "package.json": '{"dependencies": {"lodash": "4.17.4"}}\n' }, async (dir) => {
    const r = await validateProject(dir, controls(dir), "", { known: { every: true } });
    assert.match(r.failures.join("\n"), /^check_dependencies: 1 manifest\(s\) declare dependencies that no scanner read/m);
    assert.deepEqual(r.known, []);
  });
});

test("a lockfile committed for a package.json the snapshot held as having none is scanned alone, for the snapshot command", async () => {
  await project(
    {
      "package.json": JSON.stringify({ dependencies: { lodash: "^4.17.4" } }),
      "package-lock.json": JSON.stringify({ lockfileVersion: 3, packages: { "": {}, "node_modules/lodash": { version: "4.17.4" }, "node_modules/minimist": { version: "1.2.0" } } }),
    },
    async (dir) => {
      const entries = [{ id: "dependencies:unlocked:package.json", kind: "known", source: "k", declared: ["lodash"] }];
      const relock = (list) => ({ known: { pipeline: { entries: list, ignored: [] }, ignoreProject: true, relock: true } });
      const r = await validateProject(dir, controls(dir, { lockless: true }), "", relock(entries));
      assert.deepEqual(r.staleKnown.map((e) => e.id), ["dependencies:unlocked:package.json"]);
      // Only the transitive package: lodash is declared directly, so the scan without a lockfile
      // already saw it.
      assert.deepEqual(r.relocked, [{ manifest: "package.json", ids: ["dependencies:npm/minimist:GHSA-xvch-5gv4-984h"] }]);
      // An entry that does not record what was declared (written by hand) adds nothing.
      const bare = await validateProject(dir, controls(dir, { lockless: true }), "", relock([{ ...entries[0], declared: undefined }]));
      assert.equal(bare.relocked[0].refused, "its snapshot entry does not record what it declared");
      // Only for the command: an ordinary run does not scan the lockfile a second time.
      const plain = await validateProject(dir, controls(dir, { lockless: true }), "", { known: { pipeline: { entries, ignored: [] } } });
      assert.deepEqual(plain.relocked, []);
    }
  );
});

// The review of #36, probe C: minimist declared in the same change that commits the lockfile. Adding
// its finding would make \`wolfproof known\` a mute button after a red build.
test("a lockfile committed with a dependency the snapshot's entry does not list adds nothing", async () => {
  await project(
    {
      "package.json": JSON.stringify({ dependencies: { lodash: "^4.17.4", minimist: "^1.2.0" } }),
      "package-lock.json": JSON.stringify({ lockfileVersion: 3, packages: { "": {}, "node_modules/lodash": { version: "4.17.4" }, "node_modules/minimist": { version: "1.2.0" } } }),
    },
    async (dir) => {
      const entries = [
        { id: "dependencies:unlocked:package.json", kind: "known", source: "k", declared: ["lodash"] },
        { id: "dependencies:npm/lodash:GHSA-jf85-cpcp-j695", kind: "known", source: "k" },
      ];
      const r = await validateProject(dir, controls(dir, { lockless: true }), "", { known: { pipeline: { entries, ignored: [] }, ignoreProject: true, relock: true } });
      assert.deepEqual(r.relocked, [
        {
          manifest: "package.json",
          ids: [],
          refused: "it now declares 1 package its snapshot entry does not list: minimist",
        },
      ]);
    }
  );
});

// QA on 8011429. The list is read from the snapshot the command is given. In the project's own file
// the change can write the new name in, and the refusal goes. That is the default mode's snapshot
// being a record and not a control: the same hand could have written the finding's entry. What
// refuses the edit is factory mode, where a name added to an entry that was at the base is a grant
// (lib/factory.test.mjs), or a snapshot kept outside the project, which the change cannot write to.
test("the declared list is the snapshot's own: a name written into it by hand lifts the refusal", async () => {
  await project(
    {
      "package.json": JSON.stringify({ dependencies: { lodash: "^4.17.4", express: "^4.16.0" } }),
      "package-lock.json": JSON.stringify({
        lockfileVersion: 3,
        packages: { "": {}, "node_modules/lodash": { version: "4.17.4" }, "node_modules/express": { version: "4.16.0" }, "node_modules/qs": { version: "6.5.2" } },
      }),
    },
    async (dir) => {
      const relock = (declared) =>
        validateProject(dir, controls(dir, { lockless: true }), "", {
          known: { pipeline: { entries: [{ id: "dependencies:unlocked:package.json", kind: "known", source: "k", declared }], ignored: [] }, ignoreProject: true, relock: true },
        });
      const qs = "dependencies:npm/qs:GHSA-hrpp-h998-j3pp";
      // As the snapshot recorded it: express is the change's, so qs under it is not added.
      assert.deepEqual((await relock(["lodash"])).relocked, [
        { manifest: "package.json", ids: [qs], refused: "it now declares 1 package its snapshot entry does not list: express" },
      ]);
      // With the name written in, nothing here can tell the list was edited.
      assert.deepEqual((await relock(["lodash", "express"])).relocked, [{ manifest: "package.json", ids: [qs] }]);
    }
  );
});

// wolfproof-qa's probe: a lockfile committed at the workspace root covers web/package.json (the
// no-lockfile check climbs to it), so the member's entry is stale; the relock step looked only in
// web/, found nothing, and the entry was removed with nothing added and nothing said. The root
// lockfile holds every member's packages, so its findings are not added in one member's place:
// the entry is kept and the reason given.
test("a lockfile committed at the workspace root keeps a member's entry, with the reason", async () => {
  await project(
    {
      "package.json": JSON.stringify({ name: "root", workspaces: ["web"] }),
      "web/package.json": JSON.stringify({ name: "web", dependencies: { lodash: "^4.17.4" } }),
      "package-lock.json": JSON.stringify({
        lockfileVersion: 3,
        packages: { "": { workspaces: ["web"] }, web: { dependencies: { lodash: "^4.17.4" } }, "node_modules/web": { link: true }, "node_modules/lodash": { version: "4.17.4" }, "node_modules/minimist": { version: "1.2.0" } },
      }),
    },
    async (dir) => {
      const entries = [{ id: "dependencies:unlocked:web/package.json", kind: "known", source: "k", declared: ["lodash"] }];
      const r = await validateProject(dir, controls(dir, { lockless: true }), "", { known: { pipeline: { entries, ignored: [] }, ignoreProject: true, relock: true } });
      assert.deepEqual(r.staleKnown.map((e) => e.id), ["dependencies:unlocked:web/package.json"]);
      assert.deepEqual(r.relocked, [
        {
          manifest: "web/package.json",
          ids: [],
          refused: "its lockfile is package-lock.json, at the workspace root, which holds every member's packages and the root's, and the findings that are this member's cannot be told apart",
          workspace: true,
        },
      ]);
    }
  );
});

// The root's side of the same gap: a root package.json with its own held entry, whose lockfile
// holds its members' packages too. The members' direct dependencies were scanned without a
// lockfile exactly as the root's were, so a finding one has at its locked version is not the
// lockfile's to add: only the packages nothing in the workspace declares directly are.
test("a lockfile committed at a workspace root adds, for the root's entry, only what no member declares directly", async () => {
  const QS = "dependencies:npm/qs:GHSA-hrpp-h998-j3pp";
  const MINIMIST = "dependencies:npm/minimist:GHSA-xvch-5gv4-984h";
  const lock = JSON.stringify({
    lockfileVersion: 3,
    packages: {
      "": { workspaces: ["packages/*"], dependencies: { lodash: "^4.17.4" } },
      "packages/web": { dependencies: { minimist: "^1.2.0" } },
      "node_modules/web": { link: true },
      "node_modules/lodash": { version: "4.17.4" },
      "node_modules/minimist": { version: "1.2.0" },
      "node_modules/qs": { version: "6.5.2" },
    },
  });
  const root = (workspaces) => JSON.stringify({ name: "root", workspaces, dependencies: { lodash: "^4.17.4" } });
  const entries = [
    { id: "dependencies:unlocked:package.json", kind: "known", source: "k", declared: ["lodash"] },
    { id: "dependencies:unlocked:packages/web/package.json", kind: "known", source: "k", declared: ["minimist"] },
  ];
  const relock = { known: { pipeline: { entries, ignored: [] }, ignoreProject: true, relock: true } };
  // What the lockfile scan finds in the committed lockfile.
  const vulns = [
    { ecosystem: "npm", package: "minimist", version: "1.2.0", id: "GHSA-xvch-5gv4-984h", severity: "critical" },
    { ecosystem: "npm", package: "qs", version: "6.5.2", id: "GHSA-hrpp-h998-j3pp", severity: "high" },
  ];
  await project(
    {
      "package.json": root(["packages/*"]),
      "packages/web/package.json": JSON.stringify({ name: "web", dependencies: { minimist: "^1.2.0" } }),
      "package-lock.json": lock,
    },
    async (dir) => {
      const r = await validateProject(dir, controls(dir, { lockless: true, vulns }), "", relock);
      assert.deepEqual(r.staleKnown.map((e) => e.id).sort(), ["dependencies:unlocked:package.json", "dependencies:unlocked:packages/web/package.json"]);
      // qs, which nothing declares, is added; minimist, the member's direct dependency, blocks.
      assert.deepEqual(r.relocked.find((x) => x.manifest === "package.json"), { manifest: "package.json", ids: [QS] });
      assert.equal(r.relocked.find((x) => x.manifest === "packages/web/package.json").workspace, true);
      assert.deepEqual(r.records.filter((x) => x.blocking && !x.known).map((x) => x.id).sort(), [MINIMIST, QS]);
    }
  );
  // A pattern this cannot resolve leaves the members unknown, so the lockfile is refused and the
  // entry kept, rather than the members' findings added on a guess.
  await project(
    {
      "package.json": root(["packages/**"]),
      "packages/web/package.json": JSON.stringify({ name: "web", dependencies: { minimist: "^1.2.0" } }),
      "package-lock.json": lock,
    },
    async (dir) => {
      const r = await validateProject(dir, controls(dir, { lockless: true }), "", relock);
      assert.deepEqual(r.relocked.find((x) => x.manifest === "package.json"), {
        manifest: "package.json",
        ids: [QS, MINIMIST],
        refused: "its workspaces pattern `packages/**` could not be resolved, so what its members declare directly is not known",
        workspace: true,
      });
    }
  );
  // An extglob is not a directory name. Read as one, `packages/@(web|api)` and `packages/!(legacy)`
  // matched nothing, so the member's minimist was added for the root (wolfproof-qa, at be41569).
  for (const pattern of ["packages/@(web|api)", "packages/!(legacy)"]) {
    await project(
      {
        "package.json": root([pattern]),
        "packages/web/package.json": JSON.stringify({ name: "web", dependencies: { minimist: "^1.2.0" } }),
        "package-lock.json": lock,
      },
      async (dir) => {
        const r = await validateProject(dir, controls(dir, { lockless: true, vulns }), "", relock);
        assert.deepEqual(r.relocked.find((x) => x.manifest === "package.json"), {
          manifest: "package.json",
          ids: [QS, MINIMIST],
          refused: `its workspaces pattern \`${pattern}\` could not be resolved, so what its members declare directly is not known`,
          workspace: true,
        });
      }
    );
  }
  // A member that cannot be looked into read as no member there, so the same. `packages` can be
  // listed and not entered; the build check's walk passes over it, and the scan is a stand-in here.
  if (process.getuid?.() !== 0) {
    for (const pattern of ["packages/*", "packages/web"]) {
      await project(
        {
          "package.json": root([pattern]),
          "packages/web/package.json": JSON.stringify({ name: "web", dependencies: { minimist: "^1.2.0" } }),
          "package-lock.json": lock,
        },
        async (dir) => {
          chmodSync(path.join(dir, "packages"), 0o644);
          try {
            const r = await validateProject(dir, controls(dir, { lockless: true, vulns }), "", relock);
            assert.deepEqual(r.relocked.find((x) => x.manifest === "package.json"), {
              manifest: "package.json",
              ids: [QS, MINIMIST],
              refused: "its workspace member packages/web could not be read (EACCES), so what its members declare directly is not known",
              workspace: true,
            });
          } finally {
            chmodSync(path.join(dir, "packages"), 0o755);
          }
        }
      );
    }
  }
  // The members named only by pnpm-workspace.yaml, in the flow form the first reader missed: the
  // member's minimist counts as direct here too. (The lockfile's format is beside the point; the
  // same one serves.)
  await project(
    {
      "package.json": root(undefined),
      "pnpm-workspace.yaml": 'packages: ["packages/*"]\n',
      "packages/web/package.json": JSON.stringify({ name: "web", dependencies: { minimist: "^1.2.0" } }),
      "package-lock.json": lock,
    },
    async (dir) => {
      const r = await validateProject(dir, controls(dir, { lockless: true, vulns }), "", relock);
      assert.deepEqual(r.relocked.find((x) => x.manifest === "package.json"), { manifest: "package.json", ids: [QS] });
      assert.deepEqual(r.records.filter((x) => x.blocking && !x.known).map((x) => x.id).sort(), [MINIMIST, QS]);
    }
  );
  // A pnpm-workspace.yaml that does not parse names members in a form that was not read: unknown,
  // so refused, never "no members".
  await project(
    {
      "package.json": root(undefined),
      "pnpm-workspace.yaml": "packages: [\n",
      "packages/web/package.json": JSON.stringify({ name: "web", dependencies: { minimist: "^1.2.0" } }),
      "package-lock.json": lock,
    },
    async (dir) => {
      const r = await validateProject(dir, controls(dir, { lockless: true }), "", relock);
      assert.deepEqual(r.relocked.find((x) => x.manifest === "package.json"), {
        manifest: "package.json",
        ids: [QS, MINIMIST],
        refused: "its pnpm-workspace.yaml could not be parsed, so what its members declare directly is not known",
        workspace: true,
      });
    }
  );
});

// The review of PR #8. A member's names went into the set of direct dependencies and were compared
// with nothing, so express declared in packages/web in the same change as the root lockfile had qs,
// which it brings, added through the root's entry: the refusal read only the root's package.json.
// Each member is now held to its own entry's list before the root's entry adds anything.
test("a workspace member is held to its own entry's list before the root lockfile adds anything", async () => {
  const QS = "dependencies:npm/qs:GHSA-hrpp-h998-j3pp";
  const pkgs = (...names) => Object.fromEntries(names.map((n) => [n, "*"]));
  const files = ({ root = ["lodash"], web = ["minimist"], api = null } = {}) => ({
    "package.json": JSON.stringify({ name: "root", workspaces: ["packages/*"], dependencies: pkgs(...root) }),
    "packages/web/package.json": JSON.stringify({ name: "web", dependencies: pkgs(...web) }),
    ...(api ? { "packages/api/package.json": JSON.stringify({ name: "api", ...api }) } : {}),
    "package-lock.json": JSON.stringify({
      lockfileVersion: 3,
      packages: { "": {}, "node_modules/lodash": { version: "4.17.4" }, "node_modules/minimist": { version: "1.2.0" }, "node_modules/express": { version: "4.16.0" }, "node_modules/qs": { version: "6.5.2" } },
    }),
  });
  const ROOT = { id: "dependencies:unlocked:package.json", kind: "known", source: "k", declared: ["lodash"] };
  const WEB = { id: "dependencies:unlocked:packages/web/package.json", kind: "known", source: "k", declared: ["minimist"] };
  const rootOf = async (tree, entries) =>
    project(files(tree), async (dir) => {
      const r = await validateProject(dir, controls(dir, { lockless: true }), "", { known: { pipeline: { entries, ignored: [] }, ignoreProject: true, relock: true } });
      return r.relocked.find((x) => x.manifest === "package.json");
    });

  // Nothing declared since the snapshot, in the root or the member: qs is added, as before.
  assert.deepEqual(await rootOf({}, [ROOT, WEB]), { manifest: "package.json", ids: [QS] });
  // The reported case: express declared in the member with the lockfile.
  assert.deepEqual(await rootOf({ web: ["minimist", "express"] }, [ROOT, WEB]), {
    manifest: "package.json",
    ids: [QS],
    refused: "its workspace member packages/web/package.json now declares 1 package its snapshot entry does not list: express",
    member: true,
  });
  // The same with a member the snapshot never held: nothing records what it declared then.
  assert.deepEqual(await rootOf({ web: ["minimist", "express"] }, [ROOT]), {
    manifest: "package.json",
    ids: [QS],
    refused: "its workspace member packages/web/package.json declares 2 packages and the snapshot has no entry for it: express, minimist",
    member: true,
  });
  // A member's entry written by hand, with no list.
  assert.deepEqual(await rootOf({}, [ROOT, { ...WEB, declared: undefined }]), {
    manifest: "package.json",
    ids: [QS],
    refused: "the snapshot entry for its workspace member packages/web/package.json does not record what it declared",
    member: true,
  });
  // A peerDependency is a declared package for a member as it is for the root.
  assert.deepEqual(await rootOf({ api: { peerDependencies: pkgs("express") } }, [ROOT, WEB]), {
    manifest: "package.json",
    ids: [QS],
    refused: "its workspace member packages/api/package.json declares 1 package and the snapshot has no entry for it: express",
    member: true,
  });
  // A member that declares nothing never had an entry, and needs none.
  assert.deepEqual(await rootOf({ api: { scripts: { test: "node --test" } } }, [ROOT, WEB]), { manifest: "package.json", ids: [QS] });
  // The root and a member both: every reason is given, the root's first.
  assert.deepEqual(await rootOf({ root: ["lodash", "express"], web: ["minimist", "qs"] }, [ROOT, WEB]), {
    manifest: "package.json",
    ids: [],
    refused:
      "it now declares 1 package its snapshot entry does not list: express; " +
      "its workspace member packages/web/package.json now declares 1 package its snapshot entry does not list: qs",
    member: true,
  });
  // The root alone: its own message, and no `member`, as before.
  assert.deepEqual(await rootOf({ root: ["lodash", "express"] }, [ROOT, WEB]), {
    manifest: "package.json",
    ids: [QS],
    refused: "it now declares 1 package its snapshot entry does not list: express",
  });

  // The member's own entry says which root entry needs it, when the snapshot holds one.
  await project(files({ web: ["minimist", "express"] }), async (dir) => {
    const r = await validateProject(dir, controls(dir, { lockless: true }), "", { known: { pipeline: { entries: [ROOT, WEB], ignored: [] }, ignoreProject: true, relock: true } });
    const web = r.relocked.find((x) => x.manifest === "packages/web/package.json");
    assert.equal(web.workspace, true);
    assert.equal(web.root, "package.json");
  });
});

// The second review of #36, probe D: the names match, but the same change lowers lodash's range to a
// vulnerable version. lodash is declared directly, so the scan without a lockfile saw it at the old
// range's lower bound; a finding it did not have then is the change's own and blocks. The lockfile's
// transitive packages, which nothing saw, are still added.
test("a lockfile committed with a direct dependency's range lowered adds only its transitive findings", async () => {
  const LODASH = "dependencies:npm/lodash:GHSA-jf85-cpcp-j695";
  const MINIMIST = "dependencies:npm/minimist:GHSA-xvch-5gv4-984h";
  await project(
    {
      "package.json": JSON.stringify({ dependencies: { lodash: "4.17.4" } }),
      "package-lock.json": JSON.stringify({ lockfileVersion: 3, packages: { "": {}, "node_modules/lodash": { version: "4.17.4" }, "node_modules/minimist": { version: "1.2.0" } } }),
    },
    async (dir) => {
      const vulns = [
        { ecosystem: "npm", package: "lodash", version: "4.17.4", id: "GHSA-jf85-cpcp-j695", severity: "critical" },
        { ecosystem: "npm", package: "minimist", version: "1.2.0", id: "GHSA-xvch-5gv4-984h", severity: "critical" },
      ];
      // The snapshot was taken at "^4.17.21": lodash had no finding, so its only entry is the missing lockfile.
      const entries = [{ id: "dependencies:unlocked:package.json", kind: "known", source: "k", declared: ["lodash"] }];
      const r = await validateProject(dir, controls(dir, { lockless: true, vulns }), "", { known: { pipeline: { entries, ignored: [] }, ignoreProject: true, relock: true } });
      assert.deepEqual(r.relocked, [{ manifest: "package.json", ids: [MINIMIST] }]);
      assert.deepEqual(r.staleKnown.map((e) => e.id), ["dependencies:unlocked:package.json"]);
      assert.deepEqual(r.records.filter((x) => x.blocking && !x.known).map((x) => x.id).sort(), [LODASH, MINIMIST]);
    }
  );
});

// The second review of #36, probe E: the lockfile scan fails. Every manifest it covered is refused, so
// \`wolfproof known\` keeps the entry and says why, instead of removing it with nothing added.
test("a lockfile scan that fails refuses the lockfile, so the entry is kept for another run", async () => {
  await project(
    {
      "package.json": JSON.stringify({ dependencies: { lodash: "^4.17.4" } }),
      "package-lock.json": JSON.stringify({ lockfileVersion: 3, packages: { "": {}, "node_modules/lodash": { version: "4.17.4" }, "node_modules/minimist": { version: "1.2.0" } } }),
    },
    async (dir) => {
      const entries = [{ id: "dependencies:unlocked:package.json", kind: "known", source: "k", declared: ["lodash"] }];
      const broken = () => ({ status: 127, stdout: "", stderr: "osv-scanner: not found" });
      const r = await validateProject(dir, controls(dir, { lockless: true, runOsv: broken }), "", { known: { pipeline: { entries, ignored: [] }, ignoreProject: true, relock: true } });
      assert.deepEqual(r.relocked, [
        { manifest: "package.json", ids: [], refused: "the scan of its lockfile failed: osv-scanner did not scan them (exit 127): osv-scanner: not found", scanFailed: true },
      ]);
    }
  );
});

// The review of #36, probes A and B: dependency IDs come from two scans, and one failing must not make
// the other's entries look stale -- \`wolfproof known\` would remove them for good.
test("a dependency entry is stale only when every scan that could produce its ID ran to the end", async () => {
  const LODASH = "dependencies:npm/lodash:GHSA-jf85-cpcp-j695";
  const lodash = { ecosystem: "npm", package: "lodash", version: "4.17.4", id: "GHSA-jf85-cpcp-j695", severity: "critical" };
  const files = (extra = {}) => ({
    "api/package.json": JSON.stringify({ dependencies: { lodash: "4.17.4" } }),
    "api/package-lock.json": JSON.stringify({ lockfileVersion: 3, packages: { "": {}, "node_modules/lodash": { version: "4.17.4" } } }),
    "web/package.json": JSON.stringify({ dependencies: { express: "^4.18.0" } }),
    [KNOWN_FILE]: JSON.stringify({ known: [{ id: LODASH }, { id: "dependencies:unlocked:web/package.json" }] }),
    ...extra,
  });
  const stale = (r) => r.staleKnown.map((e) => e.id);
  await project(files(), async (dir) => {
    const ok = await validateProject(dir, controls(dir, { lockless: true, vulns: [lodash] }), "");
    assert.deepEqual(stale(ok), []);
    // A: the lockfile scan names no directory, so it is not a scan of this project.
    const a = await validateProject(dir, controls(dir, { lockless: true, depResult: () => ({ findings: [] }) }), "");
    assert.match(a.couldNotRun.join("\n"), /No dependency was checked/);
    assert.deepEqual(stale(a), []);
    // B: the lockfile scan works and osv-scanner fails on the package.json with no lockfile.
    const b = await validateProject(dir, controls(dir, { lockless: true, vulns: [lodash], runOsv: () => ({ status: 127, stdout: "", stderr: "osv-scanner: not found" }) }), "");
    assert.match(findings(b).join("\n"), /no scanner read/);
    assert.deepEqual(stale(b), []);
    // Both scans working: lodash fixed in the lockfile is stale.
    const fixed = await validateProject(dir, controls(dir, { lockless: true }), "");
    assert.deepEqual(stale(fixed), [LODASH]);
  });
  // Both scans working: a package.json that has a lockfile now is stale.
  await project(files({ "web/package-lock.json": JSON.stringify({ lockfileVersion: 3, packages: { "": {} } }) }), async (dir) => {
    const r = await validateProject(dir, controls(dir, { lockless: true, vulns: [lodash] }), "");
    assert.deepEqual(stale(r), ["dependencies:unlocked:web/package.json"]);
  });
  // A manifest no scanner read keeps its ecosystem's entries, and only its ecosystem's.
  await project(
    files({ "web/package-lock.json": "{}", "svc/build.gradle": "dependencies {\n  implementation 'org.example:lib:1.0'\n}\n", [KNOWN_FILE]: JSON.stringify({ known: [{ id: LODASH }, { id: "dependencies:Maven/org.example:lib:CVE-2020-0001" }] }) }),
    async (dir) => {
      const r = await validateProject(dir, controls(dir, { lockless: true }), "");
      assert.deepEqual(stale(r), [LODASH]);
    }
  );
});

test("each credential compared unsafely has its own ID, so a snapshot of the first does not hide the next", async () => {
  const two = `${APP}\ndef admin():\n    password = request.form["password"]\n    if password == os.environ["ADMIN_PASSWORD"]:\n        return "ok"\n`;
  await project({ "app.py": APP }, async (dir) => {
    const first = await validateProject(dir, new Map(), "", { known: { every: true } });
    writeFileSync(path.join(dir, KNOWN_FILE), JSON.stringify({ known: first.known.map(({ id }) => ({ id })) }));
    writeFileSync(path.join(dir, "app.py"), two);
    const r = await validateProject(dir, new Map(), "");
    const timing = r.failures.filter((f) => /compared with an ordinary equality operator/.test(f));
    assert.equal(timing.length, 1, r.failures.join("\n"));
    assert.match(timing[0], /^authentication: the credential `password` is compared with an ordinary equality operator rather than a constant-time one \(app\.py:14\)/);
  });
});

// The reviewer's report on v1.16.2, three findings of one shape: a part the gate depends on fails
// or cannot read its input, the code reads that as "nothing there", and a snapshot entry is judged
// stale or a finding dropped. Each test below is one of them, reproduced before it was fixed.

// Item 1: a package.json that is not JSON was scanned as "0 checked", which counted as read, so the
// dependency family was judged over it and the entries its earlier scan had produced were stale.
test("a package.json that does not parse is unscanned, named with the reason, and its held entries are kept", async () => {
  const held = [
    { id: "dependencies:npm/lodash:GHSA-jf85-cpcp-j695", where: "web/package.json" },
    { id: "dependencies:unlocked:web/package.json", where: "web/package.json" },
  ];
  await project({ "web/package.json": "{", [KNOWN_FILE]: JSON.stringify({ known: held }) }, async (dir) => {
    const r = await validateProject(dir, controls(dir, { lockless: true }), "");
    const deps = findings(r).filter((f) => f.startsWith("check_dependencies"));
    assert.equal(deps.length, 1, deps.join("\n"));
    assert.match(deps[0], /^check_dependencies: 1 manifest\(s\) declare dependencies that no scanner read/);
    assert.match(deps[0], /\n  - web\/package\.json \(npm\): could not be parsed as JSON, so what it declares is not known — fix the manifest, then `npm install`/);
    assert.doesNotMatch(r.advisories.join("\n"), /0 checked|matches no finding/);
    // Not judged: neither entry is stale, and neither is set aside, since nothing was found to set aside.
    assert.deepEqual(r.staleKnown, []);
    assert.deepEqual(r.known, []);
    assert.deepEqual(r.couldNotRun, []);
  });
});

// Item 2: a Dockerfile that could not be read was skipped as one with no FROM. Its end-of-life
// finding left the run with could-not-run empty, and its entries matched nothing.
test("a Dockerfile that cannot be read is could-not-run, and its held entries are not judged", { skip: process.getuid?.() === 0 && "root reads every file" }, async () => {
  const entry = { id: "dockerfile:Dockerfile:-:node:node" };
  await project({ Dockerfile: 'FROM node:14\nCMD ["node"]\n', [KNOWN_FILE]: JSON.stringify({ known: [entry] }) }, async (dir) => {
    chmodSync(path.join(dir, "Dockerfile"), 0o000);
    const r = await validateProject(dir, new Map(), "");
    chmodSync(path.join(dir, "Dockerfile"), 0o644);
    assert.deepEqual(
      r.couldNotRun.filter((c) => c.startsWith("dockerfile:")),
      ["dockerfile: Dockerfile could not be read (EACCES), so its base images were not checked for end of life"]
    );
    assert.deepEqual(r.staleKnown, []);
    assert.deepEqual(r.unreadFiles, ["Dockerfile"]);
    assert.deepEqual(findings(r).filter((f) => f.startsWith("dockerfile:")), []);
    // Readable, the same entry sets the finding aside.
    const readable = await validateProject(dir, new Map(), "");
    assert.deepEqual(readable.known.map((k) => k.id), [entry.id]);
    assert.deepEqual(readable.couldNotRun.filter((c) => c.startsWith("dockerfile:")), []);
  });
});

// Item 3: npm 7 and later install peerDependencies and write them to the lockfile. A peer added in
// the change that commits the lockfile is the change's own, not a transitive package to add.
test("a peerDependency added with the lockfile is a declared package, not a transitive one to add", async () => {
  const lock = JSON.stringify({ lockfileVersion: 3, packages: { "": {}, "node_modules/lodash": { version: "4.17.4" }, "node_modules/minimist": { version: "1.2.0" } } });
  await project({ "package.json": JSON.stringify({ dependencies: { lodash: "^4.17.4" }, peerDependencies: { minimist: "^1.2.0" } }), "package-lock.json": lock }, async (dir) => {
    const entries = [{ id: "dependencies:unlocked:package.json", kind: "known", source: "k", declared: ["lodash"] }];
    const r = await validateProject(dir, controls(dir, { lockless: true }), "", { known: { pipeline: { entries, ignored: [] }, ignoreProject: true, relock: true } });
    assert.deepEqual(r.relocked, [{ manifest: "package.json", ids: [], refused: "it now declares 1 package its snapshot entry does not list: minimist" }]);
  });
  // The entry written for a package.json with peers lists them, so a peer declared when the snapshot
  // was taken is not read as new at relock -- and it is still not scanned without a lockfile.
  await project({ "package.json": JSON.stringify({ dependencies: { lodash: "^4.17.4" }, peerDependencies: { minimist: "^1.2.0" } }) }, async (dir) => {
    const r = await validateProject(dir, controls(dir, { lockless: true }), "", { known: { every: true } });
    assert.deepEqual(r.known.find((k) => k.id === "dependencies:unlocked:package.json").declared, ["lodash", "minimist"]);
    assert.match(r.advisories.join("\n"), /package\.json \(1 checked\)/);
    writeFileSync(path.join(dir, "package-lock.json"), lock);
    const entries = r.known.filter((k) => k.id.startsWith("dependencies:unlocked:")).map((k) => ({ ...k, kind: "known", source: "k" }));
    const relock = await validateProject(dir, controls(dir, { lockless: true }), "", { known: { pipeline: { entries, ignored: [] }, ignoreProject: true, relock: true } });
    // minimist is direct now, so its finding is the lockfile scan's to block, not this step's to
    // add: nothing is left to add. (The lockfile scan here is a stub that finds nothing.)
    assert.deepEqual(relock.relocked, [{ manifest: "package.json", ids: [] }]);
  });
});

// The shape found in the audit beside the report: a 545 KB server.js with two open admin routes was
// skipped by every check that reads routes, four of them said the project had no source files, and
// the gate passed. The first fix named the file above the verdict and still exited 0. Now a code
// file the checks skipped is could-not-run, as the unreadable Dockerfile is, and an entry naming it
// is not judged.
const sourceFilesEntry = (r) => r.couldNotRun.filter((c) => c.startsWith("source_files: "));
// 600 KB of comment in few, long lines: sixty thousand short ones take semgrep half a minute.
const padding = (comment) => `${comment} ${"x".repeat(4000)}\n`.repeat(150);

test("a code file over the size limit is could-not-run, and the entries naming it are not judged", async () => {
  await project({ "app.py": APP }, async (dir) => {
    const small = await validateProject(dir, new Map(), "", { known: { every: true } });
    const ids = small.known.map((k) => k.id).filter((id) => id.startsWith("authentication:"));
    assert.ok(ids.length > 0, "the small file has authentication findings to hold");
    assert.deepEqual(small.coverage.skipped, []);
    assert.deepEqual(sourceFilesEntry(small), []);
    writeFileSync(path.join(dir, KNOWN_FILE), JSON.stringify({ known: ids.map((id) => ({ id })) }));
    writeFileSync(path.join(dir, "app.py"), APP + "\n" + padding("#"));
    const r = await validateProject(dir, new Map(), "");
    assert.deepEqual(r.coverage.skipped.map((s) => [s.file, s.why, s.code]), [["app.py", "over the 512 KB limit", true]]);
    assert.deepEqual(r.unreadFiles, ["app.py"]);
    const entry = sourceFilesEntry(r);
    assert.equal(entry.length, 1);
    assert.match(entry[0], /^source_files: 1 code file\(s\) were not read by the checks that read their language: app\.py \(\d+ KB, over the 512 KB limit; within injection's 1 MB\)\./);
    // Said once: the entry is the report, and the line above the verdict does not repeat it.
    assert.equal(coverageLine(r.coverage), null);
    assert.deepEqual(r.staleKnown, []);
    assert.deepEqual(r.known, []);
  });
});

// The review's repro: the only source file is a 600 KB server.js with an open DELETE /admin route.
// Under the limit the route blocks; over it no check that reads routes saw the file, and the run
// said nothing blocking. It is not a pass.
const OPEN_ADMIN = [
  'const express = require("express");',
  "const app = express();",
  'app.delete("/admin/users/:id", (req, res) => {',
  "  users.remove(req.params.id);",
  "  res.sendStatus(204);",
  "});",
  "app.listen(3000);",
  "",
].join("\n");

test("an open route in a source file over the limit is not a pass: the run could not check it", async () => {
  await project({ "server.js": OPEN_ADMIN }, async (dir) => {
    const small = await validateProject(dir, new Map(), "");
    assert.ok(small.failures.some((f) => /^authentication: /.test(f) && /DELETE \/admin\/users/.test(f)), small.failures.join("\n"));
    assert.deepEqual(sourceFilesEntry(small), []);
    writeFileSync(path.join(dir, "server.js"), OPEN_ADMIN + padding("//"));
    const r = await validateProject(dir, new Map(), "");
    assert.ok(!r.failures.some((f) => /^authentication: /.test(f)), "no check read the route");
    const entry = sourceFilesEntry(r);
    assert.equal(entry.length, 1);
    assert.match(entry[0], /server\.js \(\d+ KB, over the 512 KB limit; within injection's 1 MB\)/);
    assert.match(entry[0], /Authentication, code quality, immutability, retention, secret rotation, the manifest contract and the test check stop at 512 KB/);
  });
});

// Data and configuration over the limit stay a line above the verdict, and a lockfile the
// dependency scanner reads is not named at all: a 624 KB pnpm-lock.yaml was "code the verdict says
// nothing about" on every run.
test("a data file over the limit is a line and not could-not-run; a lockfile is neither", async () => {
  const big = "# padding padding padding\n".repeat(24000);
  await project({ "app.py": APP, "db/seed.sql": "-- seed\n" + big.replaceAll("#", "--"), "deploy/values.yaml": big, "pnpm-lock.yaml": "lockfileVersion: '9.0'\n" + big }, async (dir) => {
    const r = await validateProject(dir, new Map(), "");
    assert.deepEqual(r.coverage.skipped.map((s) => [s.file, s.code]), [["db/seed.sql", false], ["deploy/values.yaml", false]]);
    assert.deepEqual(sourceFilesEntry(r), []);
    assert.match(coverageLine(r.coverage), /^2 file\(s\) of a kind the checks read were not read: db\/seed\.sql \(\d+ KB, over the 512 KB limit\), deploy\/values\.yaml \(\d+ KB, over the 512 KB limit\)\./);
    assert.doesNotMatch(coverageLine(r.coverage), /pnpm-lock/);
  });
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

// A scan that did not happen for want of a temporary directory is could-not-run, and judges nothing:
// an entry it would have found is not stale, and `wolfproof known` keeps it. What the manifests declare
// is read without the scan, so an entry for a requirements file that does not pin is still judged.
test("with no temporary directory, a package.json with no lockfile is could-not-run, and its held entries are kept", async () => {
  const held = [{ id: "dependencies:npm/lodash:GHSA-jf85-cpcp-j695" }, { id: "dependencies:unlocked:package.json" }];
  await project({ "package.json": JSON.stringify({ dependencies: { lodash: "^4.17.21" } }), [KNOWN_FILE]: JSON.stringify({ known: held }) }, async (dir) => {
    const stale = (r) => r.staleKnown.map((e) => e.id);
    // With a directory: lodash 4.17.21 has no finding, so its entry is stale.
    const ok = await validateProject(dir, controls(dir, { lockless: true }), "");
    assert.deepEqual(stale(ok), ["dependencies:npm/lodash:GHSA-jf85-cpcp-j695"]);
    assert.deepEqual(ok.couldNotRun.filter((c) => c.startsWith("check_dependencies")), []);
    await underTmpdir({}, async (file) => {
      const r = await validateProject(dir, controls(dir, { lockless: true }), "");
      assert.deepEqual(r.couldNotRun.filter((c) => c.startsWith("check_dependencies")), [
        `check_dependencies: 1 package.json file(s) with no lockfile were not scanned at the lowest version each range allows — could not make a temporary directory under ${file} (ENOTDIR): package.json.`,
      ]);
      // The manifest is still named as one no scanner read.
      assert.match(findings(r).join("\n"), /^check_dependencies: 1 manifest\(s\) declare dependencies that no scanner read/m);
      assert.deepEqual(stale(r), []);
    });
  });
});

test("with no temporary directory, the requirements scan is could-not-run, its PyPI entries are kept, and an unpinned file is still judged", async () => {
  const held = [{ id: "dependencies:PyPI/flask:GHSA-m2qf-hxjv-5gpq" }, { id: "dependencies:unpinned:requirements.txt" }];
  const runOsv = (bin, args) => ({ status: 0, stdout: JSON.stringify({ results: args.flatMap((a, i) => (args[i - 1] === "-L" ? [{ source: { path: a }, packages: [] }] : [])) }), stderr: "" });
  await project({ "requirements.txt": "flask>=2.3.2\n", [KNOWN_FILE]: JSON.stringify({ known: held }) }, async (dir) => {
    const stale = (r) => r.staleKnown.map((e) => e.id);
    // With a directory: nothing is found for flask, so its entry is stale; the file still does not pin.
    const ok = await validateProject(dir, controls(dir, { lockless: true, runOsv }), "");
    assert.deepEqual(stale(ok), ["dependencies:PyPI/flask:GHSA-m2qf-hxjv-5gpq"]);
    assert.deepEqual(ok.known.map((k) => k.id), ["dependencies:unpinned:requirements.txt"]);
    await underTmpdir({}, async (file) => {
      const r = await validateProject(dir, controls(dir, { lockless: true, runOsv }), "");
      assert.deepEqual(r.couldNotRun.filter((c) => c.startsWith("check_dependencies")), [
        `check_dependencies: the requirements a requirements file does not pin could not be checked at their lowest versions — could not make a temporary directory under ${file} (ENOTDIR).`,
      ]);
      assert.deepEqual(stale(r), []);
      assert.deepEqual(r.known.map((k) => k.id), ["dependencies:unpinned:requirements.txt"]);
    });
  });
});
