// A temporary directory a check needs and cannot have.
//
// TMPDIR set to a file, to a directory the gate cannot write to, or to a full disk: each check that
// works in a temporary directory once let the error through, and the whole gate stopped with
// "the gate itself failed", taking every other check's report with it. A TempDirError names the
// directory and the error, for the check to say what it did not check; the run is could-not-run
// (exit 3) and the other checks still report.
import { mkdtempSync, realpathSync, rmSync } from "fs";
import { tmpdir } from "os";
import path from "path";

export class TempDirError extends Error {}

// The error's code, or its text on one line.
const reason = (e) => e?.code || String(e?.message || e).replace(/\s+/g, " ").trim();

/**
 * A new directory under TMPDIR named `<prefix>XXXXXX`, by its real path when `resolve` is set. A
 * TempDirError when it cannot be made, or resolved; one that was made and not resolved is removed.
 */
export function makeTempDir(prefix, { resolve = false } = {}) {
  const under = tmpdir();
  let dir;
  try {
    dir = mkdtempSync(path.join(under, prefix));
  } catch (e) {
    throw new TempDirError(`could not make a temporary directory under ${under} (${reason(e)})`);
  }
  if (!resolve) return dir;
  try {
    return realpathSync(dir);
  } catch (e) {
    rmSync(dir, { recursive: true, force: true });
    throw new TempDirError(`could not resolve the temporary directory ${dir} (${reason(e)})`);
  }
}

/** The TempDirError for a file or directory that could not be made inside `dir`, one makeTempDir made. */
export function tempWriteError(dir, e) {
  return new TempDirError(`could not write a file in a temporary directory under ${path.dirname(dir)} (${reason(e)})`);
}
