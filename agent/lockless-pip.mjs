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
//     (`flask<2`), and a URL, a VCS reference, or a path that is not a directory of the project, printed
//     without a URL's user, password, token or query. One whose version this does not read is named
//     alone: what follows the name may not be a version. A directory of the project (`-e .`) is its
//     own code, and what that requires is in its own manifest.
//   - A pinned requirement is left to osv-scanner, which already reads it; but where osv-scanner does
//     not read the file (it looks for `requirements` in a .txt file's own name, and follows no link), or
//     the form, it is checked here at its pin.
//
// Every requirements*.txt in the tree is read (agent/python-requirements.mjs finds them), a link to one
// in the project, and every file one names with `-r`; lines are read by the dependency rule's reader
// (lib/factory-deps.mjs), so environment markers and extras are read as it reads them, and a line it does
// not read is named by its number, with nothing of it, and the rest are judged. Direct requirements
// only, as for npm: what a package requires in turn is not named anywhere a requirements file can be read,
// and the versions osv-scanner resolves for it are not ones an install takes.
import { mkdirSync, writeFileSync, rmSync, realpathSync, readdirSync, readFileSync, statSync } from "fs";
import { spawnSync } from "child_process";
import path from "path";

import { parseRequirements, normalName, withoutCredentials } from "../lib/factory-deps.mjs";
import { pythonFiles, readProjectFile } from "./python-requirements.mjs";
import { scanLockfiles } from "./lockless-npm.mjs";
import { makeTempDir, tempWriteError, TempDirError } from "../lib/temp-dir.mjs";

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
 * one version, or { none } when it has no lowest version, with `unparsed` when a part of it is not one
 * this reads. Specifiers as written after the name, extras and marker: `>=0.1,<2`, `~=1.4`, `==1.4.*`. An
 * `==` with no `*` in it, and no variable of the environment's, is a pin whatever follows.
 */
export function lowestPep440(spec) {
  const s = String(spec ?? "").trim().replace(/^\(|\)$/g, "").trim();
  if (!s) return { none: "no version" };
  const clauses = s.split(",").map((c) => /^(===|==|~=|!=|>=|<=|>|<)\s*(\S+)$/.exec(c.trim()) ?? c.trim()).filter(Boolean);
  const pin = clauses.find((m) => Array.isArray(m) && /^===?$/.test(m[1]) && !/[*$]/.test(m[2]));
  if (pin) return { pinned: pin[2] };
  let low = null;
  for (const m of clauses) {
    if (!Array.isArray(m)) return { none: "a version this check does not read", unparsed: true };
    const [, op, raw] = m;
    const wild = raw.endsWith(".*");
    const v = wild ? raw.slice(0, -2) : raw;
    if (op === "===" || !RELEASE.test(v)) return { none: "a version this check does not read", unparsed: true };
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

/** A version as PEP 440 compares it, so that `1.0`, `1.0.0` and `v1` are one, and `1.0-rc1` and `1.0rc1`. */
export function sameVersion(a, b) {
  const plain = (v) => {
    const m = /^v?(?:(\d+)!)?(\d+(?:\.\d+)*)(.*)$/.exec(String(v).trim().toLowerCase());
    if (!m) return String(v).trim().toLowerCase();
    const rest = m[3].replace(/^[-_.]?(alpha|beta|preview|pre|c)(?=[-_.]?\d|$)/, (all, w) => ({ alpha: "a", beta: "b" })[w] ?? "rc").replace(/[-_.]/g, "");
    return `${Number(m[1] ?? 0)}!${m[2].split(".").map(Number).join(".").replace(/(?:\.0)+$/, "")}${rest}`;
  };
  return plain(a) === plain(b);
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

// osv-scanner reads a .txt file with this in its own name.
const OSV_READS = (rel) => path.posix.basename(rel).includes("requirements");
// The text of a requirement that is printed: longer, and only its name is.
const MAX_SHOWN = 300;

/** Whether a line is a path: an editable one, one that starts as one, one word with a "/", or to an archive. */
function isPathLine(line) {
  const at = line.indexOf(";");
  const t = (at < 0 ? line : line.slice(0, at)).trim();
  return /^(?:-e\s|(?:\.{0,2}|~[^\s/]*)\/)/.test(t) || (t.includes("/") && !/\s/.test(t)) || /\.(?:whl|zip|tgz|tbz|txz|tlz|tar(?:\.(?:gz|bz2|xz|lz|lzma))?)$/i.test(t);
}

/**
 * Whether a file read line by line is something else than requirements: prose, whose one-word lines are
 * names by the look of them. pip takes no such file. Where nothing in it can only be a requirement's, two
 * lines of prose are enough, or as many as there are names; otherwise it is mostly prose.
 */
function isProse({ deps, includes, indexes, unread }, isThere) {
  // Not an option, or a requirement with a part this does not read (an option of its own, a variable, a
  // path): pip may read those. By the line as written, since an option is taken off before.
  const prose = unread.filter((u) => u.text !== undefined && !/[=<>~!]=|[@[$\\]|--|:\/\//.test(u.line) && !isPathLine(u.line) && !isThere(u.text)).length;
  const bare = deps.filter((d) => !d.editable && d.source?.type === "registry" && /^[A-Za-z0-9._-]+$/.test(d.spec.trim())).length;
  const sure = deps.length - bare + includes.length + indexes.length;
  return prose > 0 && (sure === 0 ? prose > 1 || prose >= bare : prose > sure + bare);
}

/** What a requirement that is not one of the registry's is printed as: where it is, without its credentials. */
function shownLocation(d) {
  const s = d.spec.trim();
  const named = /^([A-Za-z0-9][A-Za-z0-9._-]*)\s?(?:\[[^\]]*\])?\s?@\s?(\S+)/.exec(s);
  const text = named ? `${named[1]} @ ${named[2]}` : (/^\S+/.exec(s)?.[0] ?? "");
  return `${d.editable ? "-e " : ""}${text.length > MAX_SHOWN ? `${d.name} (a URL or a path)` : withoutCredentials(text)}`;
}

/**
 * Every requirements file to read: each requirements*.txt in the tree, a link to one, and each file one of
 * them names with `-r`. Returns [{ manifest, checked: [{ name, version, constrained }], pins: [{ name,
 * version }], exact: [{ name, version }], unresolved: [text], pinned, unpinned: [{ name, shown }], unread? }], `pinned` the number of pins, `pins`
 * those osv-scanner does not read, `exact` every requirement pinned by `==` or `===` (extras and a marker
 * included), `unpinned` every requirement that is not pinned (by `==`, `===` or a `-c`
 * pin) and installs from an index or a VCS ref that moves, and `unread` why the file, or which of its
 * lines, was not read.
 */
export function requirementsToCheck(projectDir) {
  const found = pythonFiles(projectDir);
  const named = (m) => m.endsWith(".txt") && /requirements/i.test(m);
  const root = realpathOf(projectDir);
  // A link out of the project is outside it, as its path would be.
  const realOf = (full) => {
    const real = realpathOf(full);
    return real === null || root === null ? null : real === root ? "." : real.startsWith(root + path.sep) ? real.slice(root.length + 1).split(path.sep).join("/") : false;
  };
  const within = (t) => {
    const real = realOf(path.join(projectDir, t));
    return real === null ? null : real !== false;
  };
  // Nor is a file that is not one of requirements by its name, or a link to one that is not: what it
  // holds is printed as requirements (`-r .env`).
  const ofRequirements = (t) => /\.(?:txt|in|pip)$/i.test(t);
  const parsed = new Map();
  const parse = (rel) => {
    if (!parsed.has(rel)) {
      const text = readProjectFile(projectDir, rel);
      const p = typeof text === "string" ? parseRequirements(text.replace(/^\uFEFF/, ""), rel, { each: true }) : { error: text.unread };
      if (p.unread) {
        // A directory of the project's is its own code, however it is written (`.[dev]`, `-e lib`).
        p.unread = p.unread.filter((u) => u.text === undefined || !/^\S+(?: ?;.*)?$/.test(u.text) || !isOwnCode(rel, { spec: u.text }));
        if ((found.manifests.includes(rel) || found.links.includes(rel)) && isProse(p, (text) => isPath(rel, text))) parsed.set(rel, { error: linesOf(p.unread, rel) });
      }
      if (!parsed.has(rel)) parsed.set(rel, p);
    }
    return parsed.get(rel);
  };
  // What is wrong with a line is said with the line of a requirements file by its own name, and with
  // its number alone of one that -r, -c or a link names.
  const linesOf = (unread, rel) =>
    `${unread.slice(0, 3).map((u) => (found.manifests.includes(rel) ? `${u.at}: ${u.why}` : `${u.at} is not one this rule reads`)).join("; ")}${unread.length > 3 ? `; +${unread.length - 3} more` : ""}`;
  /** Whether a text with a "/" is something in the project, as pip reads a path. */
  const isPath = (manifest, text) => {
    const t = text.split(";", 1)[0].trim();
    return t.length <= MAX_SHOWN && t.includes("/") && [path.join(projectDir, path.posix.dirname(manifest), t), path.join(projectDir, t)].some((full) => Boolean(realOf(full)));
  };
  /** Whether a requirement is a directory of the project's, its own code: `-e .`, `./lib`, `file:lib[extra]`. */
  const isOwnCode = (manifest, d) => {
    const s = /^[A-Za-z0-9][A-Za-z0-9._-]*\s?(?:\[[^\]]*\])?\s?@\s?(\S+)/.exec(d.spec)?.[1] ?? (/^\S+/.exec(d.spec.trim())?.[0] ?? "");
    if (!s || s.length > MAX_SHOWN || /^[a-z][a-z0-9+.-]*:\/\//i.test(s.replace(/^file:\/\//i, "")) || /^(?:git|hg|svn|bzr)\+/i.test(s)) return false;
    const raw = s.replace(/^file:(?:\/\/)?/i, "").replace(/[#?].*$/, "").replace(/\[[^\]]*\]$/, "");
    if (!raw || raw.startsWith("~") || raw.includes("$")) return false;
    // pip reads it from where it runs: the project's root, or the file's own directory.
    const from = path.isAbsolute(raw) ? [raw] : [path.join(projectDir, path.posix.dirname(manifest), raw), path.join(projectDir, raw)];
    return from.some((full) => {
      try {
        const real = realOf(full);
        return real !== null && real !== false && statSync(full).isDirectory();
      } catch {
        return false;
      }
    });
  };
  // `-r` and `-c` paths are relative to the file that names them, and must stay inside the project.
  const isUrl = (p) => /^[a-z][a-z0-9+.-]*:\/\//i.test(p);
  const target = (from, p) => {
    const rel = path.posix.normalize(path.posix.join(path.posix.dirname(from), p));
    return isUrl(p) || rel.startsWith("../") || path.posix.isAbsolute(p) ? null : rel;
  };
  const isRead = (t) => {
    const real = realOf(path.join(projectDir, t));
    return Boolean(real) && ofRequirements(t) && ofRequirements(real);
  };
  // What a file names with -r or -c and this did not read, once each, a URL without its credentials.
  const notRead = new Map();
  const leaveOut = (from, inc, why) => {
    const t = target(from, inc.path);
    const key = `${inc.type}\0${from}\0${inc.path}`;
    const not = t && ofRequirements(t) ? "not read: it is a link to a file that is not a .txt, .in or .pip file" : "not read: it is not a .txt, .in or .pip file";
    const reason = why ?? (isUrl(inc.path) ? "a URL, which is not read" : !t || within(t) === false ? "outside the project" : within(t) === null ? "not found" : not);
    if (!notRead.has(key)) notRead.set(key, { manifest: t ?? withoutCredentials(inc.path), checked: [], pins: [], unresolved: [], pinned: 0, unpinned: [], unread: `named by ${from} with ${inc.type === "constraint" ? "-c" : "-r"}, and ${reason}` });
  };
  // What a file names, worked out once: the files of each kind that are read.
  const names = new Map();
  const includesOf = (rel) => {
    if (!names.has(rel)) {
      const out = { requirement: new Set(), constraint: new Set() };
      for (const inc of parse(rel).includes || []) {
        const t = target(rel, inc.path);
        if (!t || !isRead(t)) {
          leaveOut(rel, inc);
          continue;
        }
        out[inc.type].add(t);
        // The pins of one, or of its lines, that was not read are not known, so what it constrains is
        // checked at the range's lowest version.
        const c = inc.type === "constraint" ? parse(t) : {};
        if (c.error) leaveOut(rel, inc, c.error);
        else if (c.unread?.length) leaveOut(rel, inc, linesOf(c.unread, t));
      }
      names.set(rel, out);
    }
    return names.get(rel);
  };
  // The pins a constraints file makes.
  const made = new Map();
  const pinsIn = (rel) => {
    if (!made.has(rel)) {
      const pins = [];
      for (const d of parse(rel).deps || []) {
        const low = d.source?.type === "registry" ? lowestPep440(specifiers(d.spec)) : {};
        if (low.pinned) pins.push([normalName("PyPI", d.name), low.pinned]);
      }
      made.set(rel, pins);
    }
    return made.get(rel);
  };
  // The files `from` names by a kind of option, and what those do, each once.
  const reach = (from, kind) => {
    const files = new Set(from);
    for (const f of files) for (const t of includesOf(f)[kind]) files.add(t);
    return files;
  };
  // A link in the project is read under its own name, unless what it leads to is read under its own and
  // names no other file.
  const roots = found.manifests.filter(named);
  const links = [];
  for (const l of found.links.filter(named)) {
    const real = realOf(path.join(projectDir, l));
    const why = real === null ? "a link to nothing" : real === false ? "a link out of the project, which is not read" : !ofRequirements(real) ? "a link to a file that is not a .txt, .in or .pip file, which is not read" : null;
    if (why) notRead.set(`link\0${l}`, { manifest: l, checked: [], pins: [], unresolved: [], pinned: 0, unpinned: [], unread: why });
    else if (!roots.includes(real) || parse(real).includes?.length) links.push(l);
  }
  // pip applies a constraint to the whole install, whichever file names it, so a file is read once for
  // each install that reads it: on its own when it is one of the roots, and under each root that names
  // it. A name one of those pins and another does not is checked at both.
  const order = [];
  const installs = new Map();
  const known = new Map();
  for (const r of [...roots, ...links].sort()) {
    const files = reach([r], "requirement");
    const constraints = reach(files, "constraint");
    const list = [...constraints].filter((c) => !files.has(c) || [...files].some((f) => includesOf(f).constraint.has(c))).flatMap(pinsIn);
    const key = JSON.stringify(list);
    if (!known.has(key)) known.set(key, new Map(list));
    for (const f of files) {
      if (!installs.has(f)) {
        installs.set(f, new Set());
        order.push(f);
      }
      installs.get(f).add(known.get(key));
    }
  }
  const out = [];
  for (const manifest of order) {
    const r = parse(manifest);
    if (r.error) {
      out.push({ manifest, checked: [], pins: [], unresolved: [], pinned: 0, unpinned: [], unread: r.error });
      continue;
    }
    const entry = { manifest, checked: [], pins: [], exact: [], unresolved: [], pinned: 0, unpinned: [], ...(r.unread.length ? { unread: linesOf(r.unread, manifest) } : {}) };
    const listed = new Set();
    const once = (list, key, value) => {
      if (listed.has(key)) return;
      listed.add(key);
      list.push(value);
    };
    const osvReads = OSV_READS(manifest) && !links.includes(manifest);
    for (const d of r.deps) {
      if (d.editable || d.source?.type !== "registry") {
        if (isOwnCode(manifest, d)) continue;
        const shown = shownLocation(d);
        entry.unresolved.push(shown);
        // A VCS reference to a branch, or to no ref, installs whatever it points at that day, editable or
        // not. A path, an editable one included, and an archive URL are a fixed thing.
        if (d.source?.type === "git" && d.anything) entry.unpinned.push({ name: d.name ?? null, shown });
        continue;
      }
      const key = normalName("PyPI", d.name);
      const spec = specifiers(d.spec);
      const low = lowestPep440(spec);
      if (low.pinned) {
        entry.pinned++;
        once(entry.exact, `e\0${key}\0${low.pinned}`, { name: d.name, version: low.pinned });
        if (!osvReads || spec.startsWith("(")) once(entry.pins, `p\0${key}\0${low.pinned}`, { name: d.name, version: low.pinned });
        continue;
      }
      // What follows the name is printed where all of it is a version's.
      const whole = `${d.name}${low.unparsed ? "" : `${/^[^\s\[]+\s?(\[[^\]]*\])?/.exec(d.spec)?.[1] ?? ""}${spec}`.replace(/\s/g, "")}`;
      const text = whole.length > MAX_SHOWN ? d.name : whole;
      for (const pins of installs.get(manifest)) {
        const one = pins.has(key) ? { name: d.name, version: pins.get(key), constrained: true } : low.version ? { name: d.name, version: low.version, constrained: false } : null;
        if (one) once(entry.checked, `c\0${key}\0${one.version}\0${one.constrained}`, one);
        else once(entry.unresolved, `u\0${text}`, text);
      }
      // Pinned only by `==` or `===`, or by a -c pin in every install that reads the file: anything else
      // installs the highest version the range allows on the day it is installed.
      if ([...installs.get(manifest)].some((pins) => !pins.has(key))) entry.unpinned.push({ name: d.name, shown: text });
    }
    out.push(entry);
  }
  return [...out, ...notRead.values()];
}

/**
 * Whether a finding is in a package a requirements file pins to exactly the version the finding is at:
 * that is the version pip installs for it, lockfile or not. `entries` are requirementsToCheck's.
 */
export function exactlyPinned(entries, f) {
  if (f?.ecosystem !== "PyPI" || f.package == null || f.version == null) return false;
  const key = normalName("PyPI", String(f.package));
  return (entries || []).some((e) => (e.exact ?? []).some((p) => normalName("PyPI", p.name) === key && sameVersion(p.version, f.version)));
}

/**
 * Check each requirements file's ranged requirements at their lowest versions, and the pins osv-scanner
 * does not read, with osv-scanner and dep-audit's severity bands (`summarize`, as lockless-npm's scan
 * takes it). Returns { error, scanned } when osv-scanner could not run, or the temporary directory the
 * requirements are written to could not be made or written (lib/temp-dir.mjs), `scanned` without findings; or { scanned: requirementsToCheck's entries,
 * each with `findings` at or above `threshold` in what it lists as `checked`, and `pinFindings` in `pins` }.
 * osv-scanner resolves what those require as well, at versions no install takes: none of that is one.
 */
export function scanUnpinnedRequirements(projectDir, { summarize, threshold = "high", run = spawnSync } = {}) {
  const scanned = requirementsToCheck(projectDir).map((e) => ({ ...e, findings: [], pinFindings: [] }));
  const toScan = scanned.filter((s) => s.checked.length || s.pins.length);
  if (!toScan.length) return { scanned };
  // What the files declare is known without the scan, so it is returned with each error.
  let work;
  try {
    work = makeTempDir("wolfproof-lockless-pip-");
  } catch (e) {
    if (!(e instanceof TempDirError)) throw e;
    return { error: e.message, scanned };
  }
  try {
    let locks;
    try {
      locks = toScan.map((s, i) => {
        const dir = path.join(work, String(i));
        mkdirSync(dir);
        const file = path.join(dir, "requirements.txt");
        writeFileSync(file, [...s.checked, ...s.pins].map((c) => `${c.name}==${c.version}\n`).join(""));
        return file;
      });
    } catch (e) {
      return { error: tempWriteError(work, e).message, scanned };
    }
    const r = scanLockfiles(locks, { summarize, threshold, run });
    if (r.error) return { error: r.error, scanned };
    const among = (list, f) => list.some((c) => normalName("PyPI", c.name) === normalName("PyPI", String(f.package)) && sameVersion(c.version, f.version));
    toScan.forEach((s, i) => {
      s.findings = r.findings[i].filter((f) => among(s.checked, f));
      s.pinFindings = r.findings[i].filter((f) => !among(s.checked, f) && among(s.pins, f));
    });
    return { scanned };
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
}

// Lockfiles a requirements file's directory may hold, which pin what installs there where the project
// installs from them: those the no-lockfile check already accepts for Python, each with the manifest its tool
// reads, without which nothing installs from it. pip installs from a pylock.toml. Where both are there, which
// of the lockfile and the requirements file an install takes (a Dockerfile's, a CI step's) is not read.
const PY_LOCKS = [
  [/^(?:poetry|uv|pdm)\.lock$/, "pyproject.toml"],
  [/^Pipfile\.lock$/, "Pipfile"],
  [/^pylock(?:\.[^/]+)?\.toml$/, null],
];
const MAX_LOCK = 64 * 1024 * 1024;

/** The packages a Python lockfile holds, by the name PyPI has them under: none for one that cannot be read. */
function lockedNames(full) {
  const names = new Set();
  const add = (n) => names.add(normalName("PyPI", n));
  try {
    if (statSync(full).size > MAX_LOCK) return names;
    const text = readFileSync(full, "utf8");
    if (path.basename(full) === "Pipfile.lock") {
      const lock = JSON.parse(text);
      for (const d of [lock.default, lock.develop]) if (d && typeof d === "object" && !Array.isArray(d)) Object.keys(d).forEach(add);
      return names;
    }
    // Each package's own table, up to the next: what it requires has names of its own. The project itself,
    // which uv lists among them, locks nothing.
    for (const t of text.split(/^[ \t]*\[\[[ \t]*packages?[ \t]*\]\][ \t]*(?:#.*)?\r?$/m).slice(1)) {
      const own = t.split(/^[ \t]*\[/m, 1)[0];
      const name = /^name[ \t]*=[ \t]*(["'])([^"'\n]+)\1/m.exec(own);
      if (name && !/^source[ \t]*=[ \t]*\{[ \t]*(?:virtual|editable)[ \t]*=/m.test(own)) add(name[2]);
    }
  } catch {
    /* not one this can read: it holds nothing */
  }
  return names;
}

/**
 * The requirements files that do not pin every requirement and have no Python lockfile beside them, with
 * its manifest, that holds the rest: [{ manifest, unpinned: [text] }], the requirements no one lockfile's names cover (the
 * one that covers the most). pip installs the highest version a range allows, so such a file installs different
 * code from one week to the next, as a package.json with no lockfile does. A file with lines that were
 * not read is judged by the rest of them.
 */
export function unpinnedRequirementsFiles(projectDir, entries) {
  const known = new Map();
  const locksIn = (dir) => {
    if (!known.has(dir)) {
      let names = [];
      try {
        const there = readdirSync(path.join(projectDir, dir));
        const isFile = (n) => there.includes(n) && statSync(path.join(projectDir, dir, n), { throwIfNoEntry: false })?.isFile();
        names = there.filter((n) => PY_LOCKS.some(([lock, manifest]) => lock.test(n) && (manifest === null || isFile(manifest)))).sort();
      } catch {
        /* no lockfile this can see */
      }
      known.set(dir, names.map((n) => lockedNames(path.join(projectDir, dir, n))));
    }
    return known.get(dir);
  };
  return entries
    .filter((e) => e.unpinned.length)
    .map((e) => {
      let left = e.unpinned;
      for (const held of locksIn(path.posix.dirname(e.manifest))) {
        const rest = e.unpinned.filter((u) => u.name === null || !held.has(normalName("PyPI", u.name)));
        if (rest.length < left.length) left = rest;
      }
      return { manifest: e.manifest, unpinned: left.map((u) => u.shown) };
    })
    .filter((e) => e.unpinned.length);
}
