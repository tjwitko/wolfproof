// The summary table through the real CLI: printed last, in the JSON row for row, and adding up to
// the lists above it. Only node and git are on PATH, so the scanners this machine lacks are named
// as could-not-run on this machine, as on a machine set up without them.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync, symlinkSync } from "fs";
import { spawnSync } from "child_process";
import { tmpdir } from "os";
import path from "path";
import { fileURLToPath } from "url";
import { summaryLines, CHECK_NAMES } from "../lib/summary.mjs";

const CLI = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "validate.mjs");

function project(files, fn) {
  const d = mkdtempSync(path.join(tmpdir(), "summary-"));
  const bin = path.join(d, "bin");
  mkdirSync(bin);
  mkdirSync(path.join(d, "proj"));
  const gitPath = spawnSync("sh", ["-c", "command -v git"], { encoding: "utf8" }).stdout.trim();
  if (gitPath) symlinkSync(gitPath, path.join(bin, "git"));
  symlinkSync(process.execPath, path.join(bin, "node"));
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(path.dirname(path.join(d, "proj", rel)), { recursive: true });
    writeFileSync(path.join(d, "proj", rel), text);
  }
  const git = (...a) => {
    const r = spawnSync("git", ["-C", path.join(d, "proj"), "-c", "user.email=t@example.invalid", "-c", "user.name=t", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", ...a], { encoding: "utf8" });
    assert.equal(r.status, 0, r.stderr);
  };
  git("init", "-q", "-b", "main");
  git("add", "-A");
  git("commit", "-qm", "x");
  const { CI: _ci, GITHUB_ACTIONS: _gha, ...base } = process.env;
  const cli = (...args) => {
    const r = spawnSync(process.execPath, [CLI, path.join(d, "proj"), ...args], { encoding: "utf8", env: { ...base, PATH: `${bin}:/usr/bin:/bin` }, timeout: 180_000 });
    return { code: r.status, stdout: r.stdout || "", stderr: r.stderr || "" };
  };
  try {
    fn(cli);
  } finally {
    rmSync(d, { recursive: true, force: true });
  }
}

// An admin route open to anyone, so authentication blocks.
const OPEN_ROUTE = {
  "package.json": JSON.stringify({ name: "svc", version: "1.0.0", dependencies: { express: "4.21.2" } }),
  "server.js":
    "const express = require('express');\nconst app = express();\n" +
    "app.delete('/admin/users/:id', (req, res) => { db.remove(req.params.id); res.json({ ok: true }); });\n" +
    "app.listen(3000);\n",
};

test("the CLI ends with a summary table that adds up to the lines above it, and the JSON has its rows", () => {
  project(OPEN_ROUTE, (cli) => {
    const json = cli("--json");
    const doc = JSON.parse(json.stdout);
    const rows = doc.summary;
    assert.ok(rows.length > 5, JSON.stringify(rows));
    const sum = (k) => rows.reduce((n, r) => n + r[k], 0);
    assert.equal(sum("blocking"), doc.findings.length);
    assert.equal(sum("advisory"), doc.advisories.length);
    assert.equal(sum("couldNotRun"), doc.couldNotRun.length);
    // Every row is a check the table has a name for: no line fell to a label nobody named.
    for (const r of rows) assert.ok(CHECK_NAMES[r.check], `${r.check}: ${r.detail}`);
    const by = Object.fromEntries(rows.map((r) => [r.check, r]));
    assert.equal(by.authentication.result, "BLOCKING");
    assert.match(by.authentication.detail, /^1 blocking/);
    // gitleaks is not on PATH: the secret scan could not run, and that is this machine's.
    assert.equal(by.scan_path.result, "COULD NOT RUN");
    assert.match(by.scan_path.detail, /on this machine/);
    assert.equal(rows[0].result, "BLOCKING");

    const text = cli();
    assert.equal(text.code, json.code);
    const at = text.stdout.lastIndexOf("\nSUMMARY\n");
    assert.ok(at > text.stdout.lastIndexOf("\nBLOCKING        :"), text.stdout.slice(-3000));
    const printed = text.stdout.slice(at + 1).trimEnd().split("\n");
    assert.deepEqual(printed, summaryLines(rows));
  });
});
