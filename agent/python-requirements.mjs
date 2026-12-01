// A project's Python manifests, found and read once for every check that needs them: the tests
// check, to tell a package this machine lacks from the project's own failure
// (agent/python-missing.mjs), and the dependency check, for the requirements files osv-scanner reads
// only where they pin. What each file declares is read by lib/factory-deps.mjs, the dependency
// rule's reader, so all three agree on what a requirement is.
import { readdirSync, readFileSync, statSync } from "fs";
import path from "path";

import { SKIP_DIRS } from "./skip-dirs.mjs";

const MAX_BYTES = 512 * 1024;

/** A requirements file by its name: requirements*.txt or *.in, or any .txt or .in under requirements/. */
export function isRequirementsFile(rel) {
  const base = path.posix.basename(rel);
  return /\.(?:txt|in)$/.test(base) && (/requirements/i.test(base) || rel.split("/").slice(0, -1).includes("requirements"));
}

const MANIFEST = (rel) => {
  const base = path.posix.basename(rel);
  return base === "pyproject.toml" || base === "Pipfile" || base === "setup.cfg" || isRequirementsFile(rel);
};

/**
 * The tree's Python manifests (pyproject.toml, Pipfile, setup.cfg and requirements files), as paths
 * relative to `projectDir`; `links`, those that are symbolic links, which are not among them; and the
 * top-level module names the project provides itself: every `<name>.py`, and every directory holding
 * Python. Directories in SKIP_DIRS, and hidden ones, are not walked.
 */
export function pythonFiles(projectDir) {
  const manifests = [];
  const links = [];
  const own = new Set();
  const walk = (dir) => {
    let entries;
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch {
      return false;
    }
    let hasPython = false;
    for (const e of entries) {
      const full = path.join(dir, e.name);
      if (e.isDirectory()) {
        if (SKIP_DIRS.has(e.name) || e.name.startsWith(".")) continue;
        if (walk(full)) own.add(e.name);
      } else if (e.isFile()) {
        if (e.name.endsWith(".py")) {
          hasPython = true;
          own.add(e.name.slice(0, -3));
        }
        const rel = path.relative(projectDir, full).split(path.sep).join("/");
        if (MANIFEST(rel)) manifests.push(rel);
      } else if (e.isSymbolicLink()) {
        const rel = path.relative(projectDir, full).split(path.sep).join("/");
        if (MANIFEST(rel)) links.push(rel);
      }
    }
    return hasPython;
  };
  walk(projectDir);
  return { manifests: manifests.sort(), links: links.sort(), own };
}

/** A file of the project as text, or { unread: why }: the shape lib/factory-deps.mjs reads. */
export function readProjectFile(projectDir, rel) {
  try {
    const full = path.join(projectDir, rel);
    if (statSync(full).size > MAX_BYTES) return { unread: "it is larger than this check reads" };
    return readFileSync(full, "utf8");
  } catch {
    return { unread: "it could not be read" };
  }
}
