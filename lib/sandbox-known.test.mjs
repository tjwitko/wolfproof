// The sandbox image's Python lock files and the snapshot that holds their known advisories
// (docs/sandbox.md, "Known advisories in the image's Python packages"), through the whole check run:
// what the snapshot holds does not block, and any other advisory in those files does.
import test from "node:test";
import assert from "node:assert/strict";
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync } from "fs";
import { tmpdir } from "os";
import path from "path";
import { fileURLToPath } from "url";

import { validateProject } from "./gate-core.mjs";
import { KNOWN_FILE } from "./known.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const LOCKS = path.join(ROOT, "sandbox", "requirements");
// dep-audit's entry: the gate bands the requirements scan's severities in a process of its own.
const DEP_AUDIT = fileURLToPath(import.meta.resolve("@tjwitko/dep-audit-mcp"));

// What the repository's snapshot holds, by package: the advisory IDs of each.
const SNAPSHOT = JSON.parse(readFileSync(path.join(ROOT, KNOWN_FILE), "utf8")).known;
const HELD = new Map();
for (const { id } of SNAPSHOT) {
  const m = /^dependencies:PyPI\/([^:]+):(.+)$/.exec(id);
  if (m) HELD.set(m[1], [...(HELD.get(m[1]) || []), m[2]]);
}

// osv-scanner, answering for each -L file from `table` (package -> advisory IDs) at the version it pins.
const osvFrom = (table) => (bin, args) => {
  const locks = args.flatMap((a, i) => (args[i - 1] === "-L" ? [a] : []));
  const results = locks.map((lock) => ({
    source: { path: lock },
    packages: readFileSync(lock, "utf8")
      .split("\n")
      .map((l) => /^([^=\s]+)==(\S+)$/.exec(l))
      .filter((m) => m && table[m[1]])
      .map(([, name, version]) => ({
        package: { name, version, ecosystem: "PyPI" },
        vulnerabilities: table[name].map((id) => ({ id, summary: id })),
        groups: table[name].map((id) => ({ ids: [id], max_severity: "7.5" })),
      })),
  }));
  return { status: 1, stdout: JSON.stringify({ results }), stderr: "" };
};

const controls = (dir, table) => {
  const tool = (out) => ({ server: { call: async () => JSON.stringify(out) } });
  return new Map([
    ["check_dependencies", { ...tool({ directory: dir, findings: [] }), entry: DEP_AUDIT, runOsv: osvFrom(table) }],
    ["check_auth_posture", tool({ root: dir, findings: [] })],
    ["scan_path", tool({ target: dir, clean: true, summary: { total: 0 }, findings: [] })],
  ]);
};

// The lock files and the snapshot, as the repository has them, in a project of their own.
async function withLocks(fn) {
  const dir = realpathSync(mkdtempSync(path.join(tmpdir(), "sandbox-known-")));
  try {
    mkdirSync(path.join(dir, "sandbox", "requirements"), { recursive: true });
    for (const f of readdirSync(LOCKS)) copyFileSync(path.join(LOCKS, f), path.join(dir, "sandbox", "requirements", f));
    copyFileSync(path.join(ROOT, KNOWN_FILE), path.join(dir, KNOWN_FILE));
    return await fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

const depFailures = (r) => r.failures.filter((f) => f.startsWith("check_dependencies"));

test("the snapshot holds the three packages' advisories in the image's lock files, and nothing else", () => {
  assert.deepEqual([...HELD.keys()].sort(), ["ecdsa", "mcp", "orjson"]);
  assert.equal(HELD.size ? SNAPSHOT.length : -1, [...HELD.values()].flat().length, "every entry is one of theirs");
  // Each is a pin in one of the image's lock files.
  const pinned = readdirSync(LOCKS).flatMap((f) => [...readFileSync(path.join(LOCKS, f), "utf8").matchAll(/^([a-z0-9._-]+)==/gim)].map((m) => m[1].toLowerCase()));
  for (const name of HELD.keys()) assert.ok(pinned.includes(name), name);
});

test("what the snapshot holds does not block; a fourth advisory, on a held package or another, does", async () => {
  await withLocks(async (dir) => {
    const held = Object.fromEntries(HELD);
    const r = await validateProject(dir, controls(dir, held), "");
    assert.deepEqual(depFailures(r), [], depFailures(r).join("\n"));
    assert.deepEqual(r.known.map((k) => k.id).sort(), SNAPSHOT.map((k) => k.id).sort());

    const more = { ...held, orjson: [...held.orjson, "GHSA-aaaa-bbbb-cccc"], pydantic: ["GHSA-dddd-eeee-ffff"] };
    const r2 = await validateProject(dir, controls(dir, more), "");
    // One record per lock file the package is pinned in: pydantic is in more than one.
    assert.deepEqual([...new Set(r2.records.filter((x) => !x.known).map((x) => x.id))].sort(), ["dependencies:PyPI/orjson:GHSA-aaaa-bbbb-cccc", "dependencies:PyPI/pydantic:GHSA-dddd-eeee-ffff"]);
    const lines = depFailures(r2).join("\n");
    assert.match(lines, /PyPI\/orjson@[^ ]+ in sandbox\/requirements\/checkov\.txt: 1 advisory — GHSA-aaaa-bbbb-cccc/);
    assert.match(lines, /PyPI\/pydantic@[^ ]+ in sandbox\/requirements\/checkov\.txt, sandbox\/requirements\/semgrep\.txt: 1 advisory — GHSA-dddd-eeee-ffff/);
    assert.match(lines, /2 finding\(s\) at or above high severity in requirements files osv-scanner does not read, which pin them with == \(10 more set aside, listed separately\)/);
    for (const id of [...HELD.values()].flat()) assert.ok(!lines.includes(id), `${id} is held`);
  });
});
