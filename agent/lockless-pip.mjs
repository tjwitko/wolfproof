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
import { mkdtempSync, mkdirSync, writeFileSync, rmSync, existsSync } from "fs";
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
    else if (op === ">") {
      // The next release past it: one more in its last place, as npm's `>` is read.
      const n = nums(v);
      while (n.length < 3) n.push(0);
      n[n.length - 1] += 1;
      l = n.join(".");
    }
    if (l && (!low || compare(l, low) > 0)) low = l;
  }
  return low ? { version: low } : { none: "no lower bound" };
}

/** The specifiers of a requirement line: what follows its name and extras, before a marker. */
const specifiers = (spec) => {
  const m = /^\s*[A-Za-z0-9][A-Za-z0-9._-]*\s*(?:\[[^\]]*\])?\s*([^;]*)/.exec(spec);
  return m ? m[1].trim() : "";
};

/**
 * Every requirements file to read: each requirements*.txt in the tree, and each file one of them
 * names with `-r`. Returns [{ manifest, checked: [{ name, version, constrained }], unresolved:
 * [text], pinned, unread? }], `pinned` the number osv-scanner reads itself.
 */
export function requirementsToCheck(projectDir) {
  const queue = pythonFiles(projectDir).manifests.filter((m) => m.endsWith(".txt") && /requirements/i.test(m));
  const seen = new Set(queue);
  const out = [];
  const parsed = new Map();
  const parse = (rel) => {
    if (!parsed.has(rel)) {
      const text = readProjectFile(projectDir, rel);
      parsed.set(rel, typeof text === "string" ? parseRequirements(text, rel) : { error: text.unread });
    }
    return parsed.get(rel);
  };
  // `-r` and `-c` paths are relative to the file that names them, and must stay inside the project.
  const target = (from, p) => {
    const rel = path.posix.normalize(path.posix.join(path.posix.dirname(from), p));
    return rel.startsWith("../") || path.posix.isAbsolute(p) ? null : rel;
  };
  // The pins a file's constraints make, followed through the constraints files they name.
  const constraintPins = (rel, pins = new Map(), visited = new Set()) => {
    const r = parse(rel);
    for (const inc of r.includes || []) {
      if (inc.type !== "constraint") continue;
      const c = target(rel, inc.path);
      if (!c || visited.has(c) || !existsSync(path.join(projectDir, c))) continue;
      visited.add(c);
      const cr = parse(c);
      for (const d of cr.deps || []) {
        const low = d.source?.type === "registry" ? lowestPep440(specifiers(d.spec)) : {};
        if (low.pinned) pins.set(normalName("PyPI", d.name), low.pinned);
      }
      constraintPins(c, pins, visited);
    }
    return pins;
  };
  for (let i = 0; i < queue.length; i++) {
    const manifest = queue[i];
    const r = parse(manifest);
    if (r.error) {
      out.push({ manifest, checked: [], unresolved: [], pinned: 0, unread: r.error });
      continue;
    }
    for (const inc of r.includes) {
      if (inc.type !== "requirement") continue;
      const t = target(manifest, inc.path);
      if (t && seen.has(t)) continue;
      if (!t || !existsSync(path.join(projectDir, t))) {
        out.push({ manifest: inc.path, checked: [], unresolved: [], pinned: 0, unread: `named by ${manifest} with -r, and ${t ? "not found" : "outside the project"}` });
        continue;
      }
      seen.add(t);
      queue.push(t);
    }
    const pins = constraintPins(manifest);
    const entry = { manifest, checked: [], unresolved: [], pinned: 0 };
    for (const d of r.deps) {
      if (d.editable || d.source?.type !== "registry") {
        entry.unresolved.push(withoutCredentials(`${d.editable ? "-e " : ""}${d.spec.replace(/\s+/g, " ")}`));
        continue;
      }
      const key = normalName("PyPI", d.name);
      const low = lowestPep440(specifiers(d.spec));
      if (low.pinned) {
        entry.pinned++;
        continue;
      }
      if (pins.has(key)) entry.checked.push({ name: d.name, version: pins.get(key), constrained: true });
      else if (low.version) entry.checked.push({ name: d.name, version: low.version, constrained: false });
      else entry.unresolved.push(withoutCredentials(d.spec.replace(/\s*;.*$/, "").replace(/\s+/g, "")));
    }
    out.push(entry);
  }
  return out;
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
    if (r.error) return { error: r.error };
    toScan.forEach((s, i) => (s.findings = r.findings[i]));
    return { scanned };
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
}
