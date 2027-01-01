// What a tool downloaded into the project, under .external_modules/ and .terraform/.
//
// Checkov's --download-external-modules writes module sources to <dir>/.external_modules/, and
// `terraform init` to .terraform/modules/. A module ships its own scripts and examples, so a syntax
// or lint error in terraform-aws-lambda's package.py was reported as the project's. Skipping the
// directory by name alone would leave out a file the project commits there, and say nothing. So git
// decides: a file it tracks is the project's own, and the rest is downloaded.
import { existsSync, readdirSync } from "fs";
import { spawnSync } from "child_process";
import { gitEnv } from "../lib/git-guard.mjs";
import path from "path";

export const DOWNLOAD_DIRS = [".external_modules", ".terraform"];
const NOT_ENTERED = new Set(["node_modules", ".git", ".venv", "__pycache__"]);

// A hook running the gate sets the first six for its own repository; the rest change how the patterns
// below are read (with GIT_LITERAL_PATHSPECS=1 they match nothing, and every file would be a download).
const GIT_ENV = [
  "GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_PREFIX", "GIT_COMMON_DIR", "GIT_NAMESPACE",
  "GIT_LITERAL_PATHSPECS", "GIT_GLOB_PATHSPECS", "GIT_NOGLOB_PATHSPECS", "GIT_ICASE_PATHSPECS",
];

/**
 * A path as it is compared. A file's name on disk can differ from the one git lists and be the same
 * file: macOS finds a name in another case or Unicode form (A.py committed and a.py on disk, an "é"
 * composed in git and decomposed on disk), and git status is clean. Two names that fold together on a
 * system that tells them apart are both read, which is the safe direction.
 */
export const foldPath = (p) => p.normalize("NFD").toUpperCase().toLowerCase().normalize("NFC");

/** Whether `dir` or a directory above it holds a `.git`. */
export function inRepository(dir) {
  for (let d = path.resolve(dir); ; d = path.dirname(d)) {
    if (existsSync(path.join(d, ".git"))) return true;
    if (path.dirname(d) === d) return false;
  }
}

/**
 * The absolute paths git tracks under a download directory in `projectDir`, folded (foldPath). An empty set outside a
 * repository: there the directories are skipped by name. Null when there is a repository and git
 * could not answer (a directory another user owns, no git on PATH), and then nothing is skipped.
 */
export function trackedDownloads(projectDir) {
  // A submodule is declared in the project's own commit: --recurse-submodules lists the files in one
  // that is checked out, and lists the directory alone for one that is not.
  const env = { ...process.env };
  for (const k of GIT_ENV) delete env[k];
  const specs = DOWNLOAD_DIRS.flatMap((d) => [`:(glob,icase)${d}/**`, `:(glob,icase)**/${d}/**`]);
  const r = spawnSync("git", ["-C", projectDir, "ls-files", "--recurse-submodules", "-z", "--", ...specs], { encoding: "utf8", env: gitEnv(projectDir, env), timeout: 30_000, maxBuffer: 64 * 1024 * 1024 });
  if (r.error || r.status !== 0) return inRepository(projectDir) ? null : new Set();
  return new Set(r.stdout.split("\0").filter(Boolean).map((f) => foldPath(path.join(projectDir, f))));
}

/**
 * The downloaded paths: a directory git tracks nothing in ("dir"), or a single file beside ones it
 * tracks ("file"). A submodule that is not checked out is tracked as its directory, and all of it is
 * the project's own.
 */
export function downloadedPaths(projectDir) {
  const out = new Map();
  const found = [];
  const find = (dir) => {
    for (const e of list(dir)) {
      if (!e.isDirectory() || NOT_ENTERED.has(e.name)) continue;
      const full = path.join(dir, e.name);
      if (DOWNLOAD_DIRS.includes(e.name)) found.push(full);
      else find(full);
    }
  };
  find(projectDir);
  if (!found.length) return out;
  const tracked = trackedDownloads(projectDir);
  if (tracked === null) return out;
  const holding = new Set();
  for (const f of tracked) for (let d = path.dirname(f); !holding.has(d) && path.dirname(d) !== d; d = path.dirname(d)) holding.add(d);
  const split = (dir) => {
    if (tracked.has(foldPath(dir))) return;
    if (!holding.has(foldPath(dir))) {
      out.set(dir, "dir");
      return;
    }
    for (const e of list(dir)) {
      if (e.name === ".git") continue; // a submodule's own
      const full = path.join(dir, e.name);
      if (e.isDirectory()) split(full);
      else if (!tracked.has(foldPath(full))) out.set(full, "file");
    }
  };
  for (const dir of found) split(dir);
  return out;
}

function list(dir) {
  try {
    return readdirSync(dir, { withFileTypes: true });
  } catch {
    return []; // the caller's own walk names a directory it could not list
  }
}

/**
 * ruff's arguments that leave those paths out of its own walk. Glob characters are escaped, so a
 * directory named `*` does not take its tracked neighbours with it. ruff splits the option at a
 * comma and has no escape for one, so a path holding one is left in, and read.
 */
export function ruffExcludes(paths) {
  return [...paths]
    .filter(([p, kind]) => !p.includes(",") && (kind === "dir" || /\.(?:pyi?|pyw|ipynb)$/.test(p)))
    .flatMap(([p]) => ["--extend-exclude", p.replace(/[\\*?[\]{}]/g, "\\$&")]);
}

/**
 * The advisory that names what build_check left out as downloaded, or null: the files it would
 * otherwise have read, which are Python, JavaScript and Go under .external_modules/, and Python under
 * .terraform/, whose other files no version read. A file the author has written there and not yet
 * added to git is among them, so it is named and not passed in silence.
 */
export function downloadedLine(projectDir) {
  let files = 0;
  const dirs = new Set();
  const count = (full, top, kind) => {
    if (kind === "dir") {
      for (const e of list(full)) if (!NOT_ENTERED.has(e.name)) count(path.join(full, e.name), top, e.isDirectory() ? "dir" : "file");
      return;
    }
    if (!(top.endsWith(".terraform") ? /\.py$/ : /\.(?:py|[mc]?js|go)$/).test(full)) return;
    files++;
    dirs.add(top);
  };
  for (const [full, kind] of downloadedPaths(projectDir)) {
    const parts = path.relative(projectDir, full).split(path.sep);
    const top = parts.slice(0, parts.findIndex((x) => DOWNLOAD_DIRS.includes(x)) + 1).join("/");
    count(full, top, kind);
  }
  if (!files) return null;
  const named = [...dirs].sort();
  const where = `${named.slice(0, 5).join(", ")}${named.length > 5 ? `, +${named.length - 5} more` : ""}`;
  return inRepository(projectDir)
    ? `build check: ${files} file(s) under ${where} were not read: git does not track them, so they are taken for modules a tool downloaded. One that is the project's own is read once it is added to git.`
    : `build check: ${files} file(s) under ${where} were not read: this is not a git repository, so modules a tool downloaded cannot be told from the project's own files.`;
}
