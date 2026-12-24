import test from "node:test";
import assert from "node:assert/strict";
import fsModule, { mkdtempSync, readdirSync, rmSync, writeFileSync } from "fs";
import { syncBuiltinESMExports } from "module";
import { tmpdir } from "os";
import path from "path";

import { makeTempDir, tempWriteError, TempDirError } from "./temp-dir.mjs";

// TMPDIR for the length of fn: `under(own)` names the directory, inside a directory of the test's own.
const withTmpdir = (under, fn) => {
  const own = mkdtempSync(path.join(tmpdir(), "temp-dir-test-"));
  const saved = process.env.TMPDIR;
  const dir = under(own);
  process.env.TMPDIR = dir;
  try {
    return fn(dir, own);
  } finally {
    if (saved === undefined) delete process.env.TMPDIR;
    else process.env.TMPDIR = saved;
    rmSync(own, { recursive: true, force: true });
  }
};
const aFile = (own) => {
  const file = path.join(own, "tmp");
  writeFileSync(file, "a file, not a directory\n");
  return file;
};

test("a directory is made under TMPDIR, and resolved when asked", () => {
  withTmpdir((own) => own, (dir) => {
    const made = makeTempDir("wolfproof-x-");
    assert.equal(path.dirname(made), dir);
    assert.match(path.basename(made), /^wolfproof-x-\w{6}$/);
    assert.equal(path.dirname(makeTempDir("wolfproof-y-", { resolve: true })), fsModule.realpathSync(dir));
  });
});

test("with TMPDIR a file, the error names the directory and the reason", () => {
  withTmpdir(aFile, (file) => {
    assert.throws(() => makeTempDir("wolfproof-x-"), (e) => e instanceof TempDirError && e.message === `could not make a temporary directory under ${file} (ENOTDIR)`);
  });
});

test("a directory made and not resolved is named, and removed", () => {
  withTmpdir((own) => own, (dir) => {
    const real = fsModule.realpathSync;
    fsModule.realpathSync = (p, ...rest) => {
      if (path.basename(String(p)).startsWith("wolfproof-x-")) throw Object.assign(new Error("EIO: i/o error"), { code: "EIO" });
      return real(p, ...rest);
    };
    syncBuiltinESMExports();
    try {
      assert.throws(
        () => makeTempDir("wolfproof-x-", { resolve: true }),
        (e) => e instanceof TempDirError && new RegExp(`^could not resolve the temporary directory ${dir.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}/wolfproof-x-\\w{6} \\(EIO\\)$`).test(e.message)
      );
    } finally {
      fsModule.realpathSync = real;
      syncBuiltinESMExports();
    }
    assert.deepEqual(readdirSync(dir), []);
  });
});

test("a write that failed in a directory is named by the directory it is under", () => {
  const e = tempWriteError("/var/tmp/wolfproof-x-abc123", Object.assign(new Error("ENOSPC: no space left on device"), { code: "ENOSPC" }));
  assert.ok(e instanceof TempDirError);
  assert.equal(e.message, "could not write a file in a temporary directory under /var/tmp (ENOSPC)");
  assert.equal(tempWriteError("/var/tmp/x", new Error("odd")).message, "could not write a file in a temporary directory under /var/tmp (odd)");
});
