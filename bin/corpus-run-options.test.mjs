// corpus/run.mjs's --sandbox and --record, without running a fixture: the options are checked before
// anything is unpacked, and the record is written however the run ends.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync } from "fs";
import { spawnSync } from "child_process";
import { tmpdir } from "os";
import path from "path";
import { fileURLToPath } from "url";

const RUN = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "corpus", "run.mjs");
const run = (args, env = {}) => spawnSync(process.execPath, [RUN, ...args], { encoding: "utf8", env: { ...process.env, ...env }, timeout: 120_000 });

test("--sandbox takes none or full, and not with --update; --record takes a file", () => {
  for (const [args, said] of [
    [["--sandbox=lookups"], /--sandbox is none or full, not "lookups"/],
    [["--sandbox=none", "--update"], /cannot be used with --sandbox/],
    [["--record="], /--record takes a file/],
  ]) {
    const r = run(args);
    assert.equal(r.status, 2, args.join(" "));
    assert.match(r.stderr, said);
    assert.doesNotMatch(r.stdout, /deliverables/, "nothing ran");
  }
});

test("--record is written when the run does not finish: no fixtures here, exit 3, and an empty record", () => {
  const d = mkdtempSync(path.join(tmpdir(), "corpus-record-"));
  try {
    const record = path.join(d, "record.json");
    const r = run([`--record=${record}`, "--sandbox=full"], { CORPUS_FIXTURES: d });
    assert.equal(r.status, 3, r.stdout);
    assert.match(r.stdout, /THE CORPUS DID NOT RUN/);
    assert.deepEqual(JSON.parse(readFileSync(record, "utf8")), { sandbox: "full", fixtures: {} });
  } finally {
    rmSync(d, { recursive: true, force: true });
  }
});
