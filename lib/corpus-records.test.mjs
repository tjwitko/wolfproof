// The comparison behind the CI job that shows `wolfproof sandbox` gives the gate's verdicts.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "fs";
import { spawnSync } from "child_process";
import { tmpdir } from "os";
import path from "path";
import { fileURLToPath } from "url";

import { compareRecords, differences, recordOf } from "./corpus-records.mjs";

const COMPARE = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "corpus", "compare-records.mjs");
const rec = (exitCode, counts = {}, couldNotRun = []) => ({ exitCode, counts, couldNotRun });

test("a record: the exit, the counts in order, the could-not-run lines with the scratch path as <fixture>", () => {
  const r = recordOf(
    { exitCode: 3, couldNotRun: ["z: /tmp/corpus-x/app/a.go did not build", "a: no network"], advisories: ["tests: 3 of 3 passed in 41s"] },
    { "sast:b": 2, "auth:a": 1 },
    "/tmp/corpus-x/app"
  );
  assert.deepEqual(r, { exitCode: 3, counts: { "auth:a": 1, "sast:b": 2 }, couldNotRun: ["a: no network", "z: <fixture>/a.go did not build"] });
  assert.equal(JSON.stringify(Object.keys(r.counts)), '["auth:a","sast:b"]');
});

test("differences: exit, each count, each could-not-run line gone or new", () => {
  assert.deepEqual(differences(rec(1, { a: 1 }, ["x"]), rec(1, { a: 1 }, ["x"])), []);
  assert.deepEqual(
    differences(rec(1, { a: 2, b: 1 }, ["gone"]), rec(3, { a: 1, c: 4 }, ["new"])),
    ["exit 1 -> 3", "finding a 2 -> 1", "finding b 1 -> 0", "finding c 0 -> 4", "could not run - gone", "could not run + new"]
  );
});

test("compareRecords: a listed difference passes; an unlisted one, a listed one not seen, and a missing fixture do not", () => {
  const a = { fixtures: { one: rec(1, { a: 1 }), two: rec(0), three: rec(1) } };
  const b = { fixtures: { one: rec(3, { a: 1 }, ["dependencies: not checked"]), two: rec(0), four: rec(0) } };
  const r = compareRecords(a, b, {
    one: ["exit 1 -> 3", "could not run + dependencies: not checked"],
    two: ["exit 0 -> 3"],
    gone: ["exit 1 -> 0"],
  });
  assert.deepEqual(r.unexpected, []);
  assert.deepEqual(r.stale, ["two: exit 0 -> 3", "gone: no such fixture"]);
  assert.deepEqual(r.missing, ["four", "three"]);
  const plain = compareRecords(a, b);
  assert.deepEqual(plain.unexpected, ["one: exit 1 -> 3", "one: could not run + dependencies: not checked"]);
});

test("the command: 0 when the records agree but for what is listed, 1 when not, 3 on a missing fixture, 2 on usage", () => {
  const d = mkdtempSync(path.join(tmpdir(), "compare-records-"));
  try {
    const put = (name, v) => { writeFileSync(path.join(d, name), JSON.stringify(v)); return path.join(d, name); };
    const outside = put("a.json", { fixtures: { one: rec(1, { a: 1 }), two: rec(0) } });
    const inside = put("b.json", { fixtures: { one: rec(3, { a: 1 }), two: rec(0) } });
    const short = put("c.json", { fixtures: { one: rec(1, { a: 1 }) } });
    const expected = put("e.json", { full: { fixtures: { one: ["exit 1 -> 3"] } }, none: { fixtures: {} } });
    const run = (...args) => spawnSync(process.execPath, [COMPARE, ...args], { encoding: "utf8" });
    assert.equal(run(outside, outside).status, 0);
    const ok = run(outside, inside, `--expected=${expected}`, "--key=full");
    assert.equal(ok.status, 0, ok.stdout);
    assert.match(ok.stdout, /agree on all 2 fixtures, apart from the 1 expected difference/);
    const no = run(outside, inside, `--expected=${expected}`, "--key=none");
    assert.equal(no.status, 1);
    assert.match(no.stdout, /^DIFFERS   one: exit 1 -> 3$/m);
    const stale = run(outside, outside, `--expected=${expected}`, "--key=full");
    assert.equal(stale.status, 1);
    assert.match(stale.stdout, /^NOT SEEN  one: exit 1 -> 3/m);
    assert.equal(run(outside, short).status, 3);
    assert.equal(run(outside, inside, `--expected=${expected}`, "--key=lookups").status, 3);
    assert.equal(run(outside, path.join(d, "nope.json")).status, 3);
    assert.equal(run(outside).status, 2);
    assert.equal(run(outside, inside, `--expected=${expected}`).status, 2);
    assert.equal(run(outside, inside, "--expect=x").status, 2);
  } finally {
    rmSync(d, { recursive: true, force: true });
  }
});
