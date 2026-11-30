// A requirements.txt's ranged and unversioned requirements, checked or named.
//
// osv-scanner reads a requirements*.txt, but matches only what it pins: `flask==0.1` and
// `jinja2===2.4.1` are scanned, while `flask>=0.1` and a bare `jinja2` are read as packages with no
// version and checked against nothing, and nothing said so. A package.json with no lockfile was
// already scanned at the lowest version each range allows (agent/lockless-npm.mjs), and its ranges
// with no lowest version named. This does the same for a requirements file:
//
//   - A ranged requirement is checked at the lowest version its range allows: `flask>=0.1` and
//     `flask~=0.1` as 0.1, `flask==0.1.*` as 0.1, `flask>0.1` as 0.1.1. A pin in a constraints file
//     the requirements file names with `-c` is the version checked, since that is what installs.
//   - A requirement with no lowest version is named: no version at all (`jinja2`), no lower bound
//     (`flask<2`), and a URL, a path, a VCS reference or an editable install, printed without a
//     URL's user, password, token or query.
//   - A pinned requirement is left to osv-scanner, which already reads it.
//
// Every requirements*.txt in the tree is read (agent/python-requirements.mjs finds them), and every
// file one names with `-r`; lines are read by the dependency rule's reader (lib/factory-deps.mjs), so
// environment markers and extras are read as it reads them, and a line it does not read makes the
// file one this did not read, named with the reason. Direct requirements only, as for npm: what a
// package requires in turn is not named anywhere a requirements file can be read.
import { mkdtempSync, mkdirSync, writeFileSync, rmSync, realpathSync, readdirSync } from "fs";
import { spawnSync } from "child_process";
import { tmpdir } from "os";
import path from "path";

import { parseRequirements, normalName, withoutCredentials } from "../lib/factory-deps.mjs";
import { pythonFiles, readProjectFile } from "./python-requirements.mjs";
import { scanLockfiles } from "./lockless-npm.mjs";

// A PEP 440 release, with what may follow it: 1.4, 2.0.0rc1, 1.0.post2, 3.dev0.
const RELEASE = /^v?(\d+(?:\.\d+)*)((?:a|b|rc|c)\d*)?(\.post\d+)?(\.dev\d*)?$/i;

const nums = (v) => RELEASE.exec(v)[1].split(".").map(Number);
function compare(a, b) {
  const [x, y] = [nums(a), nums(b)];
  for (let i = 0; i < Math.max(x.length, y.length); i++) if ((x[i] ?? 0) !== (y[i] ?? 0)) return (x[i] ?? 0) - (y[i] ?? 0);
  return 0;
}

/**
 * The lowest version a requirement's specifiers allow: { version }, { pinned } when it names exactly
 * one version osv-scanner reads, or { none } when it has no lowest version. Specifiers as written
 * after the name, extras and marker: `>=0.1,<2`, `~=1.4`, `==1.4.*`.
 */
export function lowestPep440(spec) {
  const s = String(spec ?? "").trim().replace(/^\(|\)$/g, "").trim();
  if (!s) return { none: "no version" };
  let low = null;
  for (const clause of s.split(",").map((c) => c.trim()).filter(Boolean)) {
    const m = /^(===|==|~=|!=|>=|<=|>|<)\s*(\S+)$/.exec(clause);
    if (!m) return { none: "a version this check does not read" };
    const [, op, raw] = m;
    if (op === "===") return { pinned: raw };
    const wild = raw.endsWith(".*");
    const v = wild ? raw.slice(0, -2) : raw;
    if (!RELEASE.test(v)) return { none: "a version this check does not read" };
    if (op === "==" && !wild) return { pinned: v };
    let l = null;
    if (op === ">=" || op === "~=" || (op === "==" && wild)) l = v;
    // `>0`, as `>=0` below, is any version there is.
    else if (op === ">" && nums(v).some((x) => x > 0)) {
      // The next release past it: one more in its last place, as npm's `>` is read.
      const n = nums(v);
      while (n.length < 3) n.push(0);
      n[n.length - 1] += 1;
      l = n.join(".");
    }
    if (l && (!low || compare(l, low) > 0)) low = l;
  }
  // `>=0` allows every version, and 0 is not one that installs.
  return low && nums(low).some((x) => x > 0) ? { version: low } : { none: "no lower bound" };
}

/** The specifiers of a requirement line: what follows its name and extras, before a marker. */
const specifiers = (spec) => {
  const m = /^\s*[A-Za-z0-9][A-Za-z0-9._-]*\s*(?:\[[^\]]*\])?\s*([^;]*)/.exec(spec);
  return m ? m[1].trim() : "";
};

function realpathOf(p) {
  try {
    return realpathSync(p);
  } catch {
    return null;
  }
}

/**
 * Every requirements file to read: each requirements*.txt in the tree, and each file one of them
 * names with `-r`. Returns [{ manifest, checked: [{ name, version, constrained }], unresolved:
 * [text], pinned, unpinned: [text], unread? }], `pinned` the number osv-scanner reads itself and
 * `unpinned` every requirement that is not pinned (by `==`, `===` or a `-c` pin) and installs from
 * an index or a VCS ref that moves.
 */
export function requirementsToCheck(projectDir) {
  const roots = pythonFiles(projectDir).manifests.filter((m) => m.endsWith(".txt") && /requirements/i.test(m));
  const parsed = new Map();
  const parse = (rel) => {
    if (!parsed.has(rel)) {
      const text = readProjectFile(projectDir, rel);
      const p = typeof text === "string" ? parseRequirements(text, rel) : { error: text.unread };
      // What is wrong with a line is said with the line, and -r and -c can name any file here (`-r .env`):
      // of one that is not a requirements file by its name, only that it was not read as one.
      if (p.error && typeof text === "string" && !roots.includes(rel)) p.error = `${/^line \d+/.exec(p.error)?.[0] ?? "a line of it"} is not one this rule reads`;
      parsed.set(rel, p);
    }
    return parsed.get(rel);
  };
  // `-r` and `-c` paths are relative to the file that names them, and must stay inside the project.
  const isUrl = (p) => /^[a-z][a-z0-9+.-]*:\/\//i.test(p);
  const target = (from, p) => {
    const rel = path.posix.normalize(path.posix.join(path.posix.dirname(from), p));
    return isUrl(p) || rel.startsWith("../") || path.posix.isAbsolute(p) ? null : rel;
  };
  // A link out of the project is outside it, as its path would be: what is wrong with a line of a file
  // is printed with the line, and a link can name any file of the machine's.
  const root = realpathOf(projectDir);
  const within = (t) => {
    const real = realpathOf(path.join(projectDir, t));
    return real === null ? null : root !== null && (real === root || real.startsWith(root + path.sep));
  };
  // Nor is a file that is not one of requirements by its name: what it holds is printed as requirements
  // (`-r .env`).
  const ofRequirements = (t) => /\.(?:txt|in|pip)$/i.test(t);
  const inProject = (from, p) => {
    const t = target(from, p);
    return t && within(t) && ofRequirements(t) ? t : null;
  };
  // What a file names with -r or -c and this did not read, once each, a URL without its credentials.
  const notRead = new Map();
  const leaveOut = (from, inc, why) => {
    const t = target(from, inc.path);
    const key = `${inc.type}\0${from}\0${inc.path}`;
    const reason = why ?? (isUrl(inc.path) ? "a URL, which is not read" : !t || within(t) === false ? "outside the project" : within(t) === null ? "not found" : "not read: it is not a .txt, .in or .pip file");
    if (!notRead.has(key)) notRead.set(key, { manifest: t ?? withoutCredentials(inc.path), checked: [], unresolved: [], pinned: 0, unpinned: [], unread: `named by ${from} with ${inc.type === "constraint" ? "-c" : "-r"}, and ${reason}` });
  };
  // The pins a file's constraints make, followed through the constraints files they name.
  const constraintPins = (rel, pins = new Map(), visited = new Set()) => {
    const r = parse(rel);
    for (const inc of r.includes || []) {
      if (inc.type !== "constraint") continue;
      const c = inProject(rel, inc.path);
      if (!c) leaveOut(rel, inc);
      if (!c || visited.has(c)) continue;
      visited.add(c);
      const cr = parse(c);
      // Its pins are not known, so what it constrains is checked at the range's lowest version.
      if (cr.error) leaveOut(rel, inc, cr.error);
      for (const d of cr.deps || []) {
        const low = d.source?.type === "registry" ? lowestPep440(specifiers(d.spec)) : {};
        if (low.pinned) pins.set(normalName("PyPI", d.name), low.pinned);
      }
      constraintPins(c, pins, visited);
    }
    return pins;
  };
  // The files one `pip install -r <root>` reads: the root and what it names with -r, and what those do.
  const closure = (root) => {
    const files = [root];
    for (let i = 0; i < files.length; i++) {
      for (const inc of parse(files[i]).includes || []) {
        if (inc.type !== "requirement") continue;
        const t = inProject(files[i], inc.path);
        if (!t) leaveOut(files[i], inc);
        else if (!files.includes(t)) files.push(t);
      }
    }
    return files;
  };
  // pip applies a constraint to the whole install, whichever file names it, so a file is read once for
  // each install that reads it: on its own when it is one of the roots, and under each root that names
  // it. A name one of those pins and another does not is checked at both.
  const order = [];
  const installs = new Map();
  for (const root of roots) {
    const files = closure(root);
    const pins = new Map(files.flatMap((f) => [...constraintPins(f)]));
    for (const f of files) {
      if (!installs.has(f)) {
        installs.set(f, []);
        order.push(f);
      }
      installs.get(f).push(pins);
    }
  }
  const out = [];
  for (const manifest of order) {
    const r = parse(manifest);
    if (r.error) {
      out.push({ manifest, checked: [], unresolved: [], pinned: 0, unpinned: [], unread: r.error });
      continue;
    }
    const entry = { manifest, checked: [], unresolved: [], pinned: 0, unpinned: [] };
    for (const d of r.deps) {
      if (d.editable || d.source?.type !== "registry") {
        const shown = withoutCredentials(`${d.editable ? "-e " : ""}${d.spec.replace(/\s+/g, " ")}`);
        entry.unresolved.push(shown);
        // A VCS reference to a branch, or to no ref, installs whatever it points at that day, editable or
        // not. A path, an editable one included, and an archive URL are a fixed thing, or the project's own.
        if (d.source?.type === "git" && d.anything) entry.unpinned.push(shown);
        continue;
      }
      const key = normalName("PyPI", d.name);
      const low = lowestPep440(specifiers(d.spec));
      if (low.pinned) {
        entry.pinned++;
        continue;
      }
      const shown = withoutCredentials(d.spec.replace(/\s*;.*$/, "").replace(/\s+/g, ""));
      for (const pins of installs.get(manifest)) {
        const one = pins.has(key) ? { name: d.name, version: pins.get(key), constrained: true } : low.version ? { name: d.name, version: low.version, constrained: false } : null;
        if (one && !entry.checked.some((c) => c.name === one.name && c.version === one.version && c.constrained === one.constrained)) entry.checked.push(one);
        else if (!one && !entry.unresolved.includes(shown)) entry.unresolved.push(shown);
      }
      // Pinned only by `==` or `===`, or by a -c pin in every install that reads the file: anything else
      // installs the highest version the range allows on the day it is installed.
      if (installs.get(manifest).some((pins) => !pins.has(key))) entry.unpinned.push(shown);
    }
    out.push(entry);
  }
  return [...out, ...notRead.values()];
}

/**
 * Check each requirements file's ranged requirements at their lowest versions, with osv-scanner and
 * dep-audit's severity bands (`summarize`, as lockless-npm's scan takes it). Returns { error } when
 * osv-scanner could not run, or { scanned: requirementsToCheck's entries, each with `findings` at or
 * above `threshold` }.
 */
export function scanUnpinnedRequirements(projectDir, { summarize, threshold = "high", run = spawnSync } = {}) {
  const scanned = requirementsToCheck(projectDir).map((e) => ({ ...e, findings: [] }));
  const toScan = scanned.filter((s) => s.checked.length);
  if (!toScan.length) return { scanned };
  const work = mkdtempSync(path.join(tmpdir(), "wolfproof-lockless-pip-"));
  try {
    const locks = toScan.map((s, i) => {
      const dir = path.join(work, String(i));
      mkdirSync(dir);
      const file = path.join(dir, "requirements.txt");
      writeFileSync(file, s.checked.map((c) => `${c.name}==${c.version}\n`).join(""));
      return file;
    });
    const r = scanLockfiles(locks, { summarize, threshold, run });
    // What the files declare is known without the scan, so it is returned with the error.
    if (r.error) return { error: r.error, scanned };
    toScan.forEach((s, i) => (s.findings = r.findings[i]));
    return { scanned };
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
}

// Lockfiles a requirements file's directory may hold, which pin what installs there whatever the
// requirements file says: those the no-lockfile check already accepts for Python.
const PY_LOCKS = /^(?:poetry\.lock|uv\.lock|pdm\.lock|Pipfile\.lock|pylock(?:\.[^/]+)?\.toml)$/;

/**
 * The requirements files that do not pin every requirement and have no Python lockfile beside them:
 * [{ manifest, unpinned }]. pip installs the highest version a range allows, so such a file installs
 * different code from one week to the next, as a package.json with no lockfile does.
 */
export function unpinnedRequirementsFiles(projectDir, entries) {
  const locked = (dir) => {
    try {
      return readdirSync(path.join(projectDir, dir)).some((n) => PY_LOCKS.test(n));
    } catch {
      return false;
    }
  };
  return entries.filter((e) => !e.unread && e.unpinned.length && !locked(path.posix.dirname(e.manifest))).map((e) => ({ manifest: e.manifest, unpinned: e.unpinned }));
}
