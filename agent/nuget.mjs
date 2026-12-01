// .NET's NuGet references, read and checked.
//
// osv-scanner 2.4.0 reads a .csproj, .fsproj or .vbproj's PackageReference, a packages.config and a
// packages.lock.json. It does not read central package management: with a Directory.Packages.props
// the references carry no version, and it finds no package in either file. So what is checked here:
//
//   - A project file's references, at the version NuGet restores. NuGet takes the lowest version a
//     reference allows, so `Version="12.0.3"` and `[12.0.3, )` restore 12.0.3 every time, and
//     `[1.0, 2.0)` restores 1.0: each is checked at that version.
//   - What a project restores is set in more places than its own file: the nearest Directory.Build.props,
//     Directory.Build.targets and Directory.Packages.props, its .user file, and what any of these
//     imports. MSBuild is not followed through them in its order. A name, a version or a `$(Property)`
//     that more than one place sets is checked at every value found, with two exceptions, so that this
//     does not stop what is right: a property's default (`Condition="'$(V)' == ''"`) where an
//     unconditional value is set, and of two `Include`s of a name in a file the first, which NuGet takes.
//   - A name or a version that does not come to plain text is named as not read.
//   - A floating version (`*`, `1.*`, `1.2.*-*`) or a range with no lower bound (`(, 2.0)`) restores
//     whatever is newest on the day: it is named, not checked.
//   - A reference in a file projects share (a .props, a .targets, one that is imported, under any name) is
//     that file's.
//   - A packages.lock.json is scanned as it is, transitive packages included. It covers a project's
//     reference where what it requested is what the project asks for, in the project's frameworks: NuGet
//     restores anew where they differ. Without one, the transitive packages are not checked, and that is
//     named.
//
// The references are written to a packages.config per file, in a directory of its own, and osv-scanner
// scans those and the lockfiles in one run, with dep-audit's severity bands, so each finding is known to
// the file it came from. Nothing from the project is run.
import { readdirSync, readFileSync, statSync, realpathSync, mkdtempSync, mkdirSync, writeFileSync, rmSync, existsSync } from "fs";
import { spawnSync } from "child_process";
import { tmpdir } from "os";
import path from "path";

import { SKIP_DIRS } from "./skip-dirs.mjs";
import { isDeclaredFixture } from "./fixture-markers.mjs";
import { ignoredByGit } from "./coverage.mjs";
import { scanLockfiles } from "./lockless-npm.mjs";
import { parseXml, digest, configPackages } from "./nuget-xml.mjs";

export { parseXml };

const MAX_BYTES = 512 * 1024;
// A lockfile lists every package a project has.
const MAX_LOCK_BYTES = 32 * 1024 * 1024;
export const PROJECT_FILE = /\.(?:cs|fs|vb)proj$/i;
const NAMED_LOCK = /^packages\..+\.lock\.json$/i;
// Where a build or a tool puts its output: skipped where git ignores it, and read where the project
// keeps a file of its own there. build/ holds a solution's own .props and .targets.
const OUTPUT = new Set(["bin", "obj", "dist", "venv"]);
const TOOLS = new Set([".nuget", ".vs"]);

/** Every .NET manifest in the tree, as paths relative to `projectDir`, by kind; `all` is every file's path, and `outside` the manifests that are links out of it. */
export function nugetFiles(projectDir) {
  const out = { projects: [], packagesConfig: [], central: [], buildProps: [], msbuild: [], locks: [], paket: [], outside: [], all: [] };
  let root = null;
  const walk = (dir) => {
    let entries;
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const e of entries) {
      const full = path.join(dir, e.name);
      const rel = path.relative(projectDir, full).split(path.sep).join("/");
      const name = e.name.toLowerCase();
      if (e.isDirectory()) {
        if (TOOLS.has(name) || isDeclaredFixture(full)) continue;
        if (OUTPUT.has(name) ? ignoredByGit(projectDir, rel) : SKIP_DIRS.has(e.name) && e.name !== "build") continue;
        walk(full);
        continue;
      }
      const kind = PROJECT_FILE.test(name)
        ? "projects"
        : name === "packages.config"
          ? "packagesConfig"
          : name === "directory.packages.props"
            ? "central"
            : name === "directory.build.props" || name === "directory.build.targets"
              ? "buildProps"
              : /\.(?:props|targets)$/.test(name)
                ? "msbuild"
                : name === "packages.lock.json" || NAMED_LOCK.test(name)
                  ? "locks"
                  : name === "paket.lock" || name === "paket.dependencies"
                    ? "paket"
                    : null;
      if (e.isSymbolicLink()) {
        try {
          if (!statSync(full).isFile()) continue;
          root ??= realpathSync(projectDir);
          if (!realpathSync(full).startsWith(root + path.sep)) {
            if (kind) out.outside.push(rel);
            continue;
          }
        } catch {
          continue;
        }
      } else if (!e.isFile()) continue;
      out.all.push(rel);
      if (kind) out[kind].push(rel);
    }
  };
  walk(projectDir);
  for (const k of Object.keys(out)) out[k].sort();
  return out;
}

/** Whether the tree has a .NET manifest, for whether the dependency check applies. */
export const hasNugetManifest = (files) => ["projects", "packagesConfig", "central", "locks", "paket", "outside"].some((k) => files[k].length > 0);

function read(projectDir, rel, max = MAX_BYTES) {
  try {
    const full = path.join(projectDir, rel);
    if (statSync(full).size > max) return null;
    const bytes = readFileSync(full);
    if (bytes[0] === 0xff && bytes[1] === 0xfe) return bytes.subarray(2).toString("utf16le");
    if (bytes[0] === 0xfe && bytes[1] === 0xff) return bytes.subarray(2, bytes.length - (bytes.length % 2)).swap16().toString("utf16le");
    return bytes.toString("utf8").replace(/^﻿/, "");
  } catch {
    return null;
  }
}

// A path from the project's root, in a text this has rewritten.
const ROOT = "\u0001/";
// More values than this for one text are not followed.
const MAX_VALUES = 20;
const MAX_REACH = 500;

const unescapeMsbuild = (t) => (t.includes("%") ? t.replace(/%([0-9a-f]{2})/gi, (_, x) => String.fromCharCode(parseInt(x, 16))) : t);
const plainName = (n) => /^[\p{L}\p{N}_]+(?:[.-][\p{L}\p{N}_]+)*$/u.test(n);

/** Whether `text` is what a pattern of `*` and `?` may mean. A `*` goes over "/" too: too many files rather than too few. */
function globMatches(pattern, text) {
  const p = pattern.toLowerCase();
  const t = text.toLowerCase();
  let i = 0;
  let star = -1;
  let from = 0;
  for (let j = 0; j < t.length; ) {
    if (p[i] === "*") {
      star = i++;
      from = j;
    } else if (i < p.length && (p[i] === "?" || p[i] === t[j])) {
      i++;
      j++;
    } else if (star >= 0) {
      i = star + 1;
      j = ++from;
    } else return false;
  }
  while (p[i] === "*") i++;
  return i === p.length;
}
const dirOf = (rel) => path.posix.dirname(rel);

/** The directories from `dir` up to the root. */
function up(dir) {
  const out = [];
  for (let d = dir; ; d = path.posix.dirname(d)) {
    out.push(d);
    if (d === "." || d === "" || d === "/") return out;
  }
}

/** Resolves `$(Property)`s by `env`, a name to the texts it may have, or `elsewhere` for one it has not. Each property is resolved once. */
function resolver(env, elsewhere) {
  const done = new Map();
  const property = (name, depth) => {
    if (done.has(name)) return done.get(name);
    const texts = env.get(name) ?? elsewhere.get(name);
    if (!texts || depth > 100) return { values: [], unset: !texts, other: Boolean(texts) };
    // Itself, through others or not: what it comes to is not followed.
    done.set(name, { values: [], unset: false, other: true });
    const r = { values: [], unset: false, other: false };
    for (const t of texts) {
      const one = expand(t, depth + 1);
      for (const v of one.values) if (!r.values.includes(v)) r.values.push(v);
      r.unset ||= one.unset;
      r.other ||= one.other;
      if (r.values.length > MAX_VALUES) {
        r.other = true;
        break;
      }
    }
    done.set(name, r);
    return r;
  };
  const expand = (text, depth = 0) => {
    if (!text.includes("$(")) return { values: [text], unset: false, other: false };
    const r = { values: [""], unset: false, other: false };
    let from = 0;
    const add = (tails) => {
      const next = [];
      for (const v of r.values) for (const t of tails) if (next.length <= MAX_VALUES && !next.includes(v + t)) next.push(v + t);
      if (next.length > MAX_VALUES || next.some((v) => v.length > 1000)) {
        r.other = true;
        r.values = [];
      } else r.values = next;
    };
    for (const m of text.matchAll(/\$\(\s*([\w.-]+)\s*\)/g)) {
      add([text.slice(from, m.index)]);
      const p = property(m[1].toLowerCase(), depth);
      r.unset ||= p.unset;
      r.other ||= p.other;
      add(p.values);
      from = m.index + m[0].length;
    }
    add([text.slice(from)]);
    const left = r.values.filter((v) => v.includes("$("));
    if (left.length) {
      r.other = true;
      r.values = r.values.filter((v) => !v.includes("$("));
    }
    return r;
  };
  return (text) => expand(text);
}

/** A version without what does not change which it is: `012.0.3.0+abc` is `12.0.3`. */
function plainVersion(v) {
  const m = /^(\d+(?:\.\d+)*)(-[0-9A-Za-z.-]+)?(?:\+.*)?$/.exec(v);
  if (!m) return v;
  const parts = m[1].split(".").map((p) => p.replace(/^0+(?=\d)/, ""));
  if (parts.length === 4 && parts[3] === "0") parts.pop();
  return parts.join(".") + (m[2] ?? "");
}

/** The same for every way to write one: `1.0` and `1.0.0` too. */
function versionKey(v) {
  const p = plainVersion(v).toLowerCase();
  const m = /^(\d+(?:\.\d+)*)(.*)$/.exec(p);
  if (!m) return p;
  const parts = m[1].split(".");
  while (parts.length < 3) parts.push("0");
  return parts.join(".") + m[2];
}

const BARE = /^\d+(?:\.\d+){0,3}(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;

/** A version as written, in its parts: { open, low, high, close, range } or null. */
function parts(s) {
  const open = s[0];
  if (open !== "[" && open !== "(") return { open: "[", low: s, high: "", close: ")", range: false };
  const close = s[s.length - 1];
  if (s.length < 2 || (close !== "]" && close !== ")")) return null;
  const inner = s.slice(1, -1).split(",").map((x) => x.trim());
  if (inner.length > 2) return null;
  return { open, low: inner[0], high: inner.length === 1 ? inner[0] : inner[1], close, range: true };
}

/**
 * The version NuGet restores for a version as written: { version } for a fixed version or a range
 * with a lower bound, { floating } for one that takes the newest, or { unread } for one this does
 * not read.
 */
export function nugetVersion(v) {
  const s = String(v ?? "").trim();
  if (!s) return { unread: "no version" };
  const shown = s.length > 60 ? `${s.slice(0, 60)}…` : s;
  const p = parts(s);
  if (!p) return { unread: `a version this does not read (${shown})` };
  if (s.includes("*")) return { floating: shown };
  if (!p.low && p.range) return { floating: shown };
  if (!BARE.test(p.low)) return { unread: `a version this does not read (${shown})` };
  // `(1.0, )` excludes 1.0 itself; the lowest it allows is not a version this can name.
  if (p.open === "(") return { unread: `an exclusive lower bound (${shown})` };
  return { version: plainVersion(p.low) };
}

/** What a version asks for, the same for every way to write it, as a lockfile's `requested` is compared. */
function askKey(v) {
  const p = parts(String(v ?? "").trim());
  if (!p) return null;
  return `${p.open}${versionKey(p.low)},${versionKey(p.high)}${p.close}`;
}

/** A packages.lock.json: { sections: [{ key, direct: Map(name to what it asked for) }], packages: [name@version] }, or null. */
function parseLock(text) {
  try {
    const out = { sections: [], packages: [] };
    const doc = JSON.parse(text);
    if (!doc.dependencies || typeof doc.dependencies !== "object") return null;
    for (const [key, deps] of Object.entries(doc.dependencies)) {
      const direct = new Map();
      for (const [name, d] of Object.entries(deps ?? {})) {
        if (typeof d?.resolved === "string") out.packages.push(packageKey(name, d.resolved));
        if (/^direct$/i.test(d?.type ?? "") && typeof d.requested === "string" && typeof d.resolved === "string") direct.set(name.toLowerCase(), askKey(d.requested));
      }
      out.sections.push({ key: key.toLowerCase().replace(/\s+/g, ""), direct });
    }
    return out;
  } catch {
    return null;
  }
}

/** How a package at a version is known, across what reports it. */
export const packageKey = (name, version) => `${String(name).toLowerCase()}@${versionKey(String(version))}`;

/** A lockfile's section name for a target framework, or null for one this does not know. */
function sectionOf(tfm) {
  const t = tfm.toLowerCase();
  let m;
  if ((m = /^net(\d+\.\d+)(-[a-z]+)?[\d.]*$/.exec(t)) && Number(m[1]) >= 5) return `net${m[1]}${m[2] ?? ""}`;
  if ((m = /^netstandard(\d\.\d)$/.exec(t))) return `.netstandard,version=v${m[1]}`;
  if ((m = /^netcoreapp(\d\.\d)$/.exec(t))) return `.netcoreapp,version=v${m[1]}`;
  if ((m = /^net(\d)(\d)(\d)?$/.exec(t))) return `.netframework,version=v${m[1]}.${m[2]}${m[3] ? `.${m[3]}` : ""}`;
  return null;
}

/**
 * What each .NET manifest references, at the version NuGet restores: [{ manifest, refs: [{ name,
 * version, written, covered? }], floating: [text], unread: [text], lock, lockless, error? }]. `lock` is
 * the lockfile the project uses, `covered` a reference it holds, and `lockless` whether a project the
 * manifest is for has none. A lockfile under another name is added to `files.locks`.
 */
export function nugetReferences(projectDir, files = nugetFiles(projectDir)) {
  const known = new Set(files.all);
  const byLower = new Map(files.all.map((f) => [f.toLowerCase(), f]));
  const byBase = new Map();
  for (const f of files.all) {
    const b = path.posix.basename(f).toLowerCase();
    if (!byBase.has(b)) byBase.set(b, []);
    byBase.get(b).push(f);
  }
  let realRoot = null;
  /** The file of this path in the project, whatever directory it is in: its path, "outside" or null. */
  const fileAt = (rel) => {
    if (known.has(rel)) return rel;
    if (byLower.has(rel.toLowerCase())) return byLower.get(rel.toLowerCase());
    try {
      const full = path.join(projectDir, rel);
      if (!statSync(full).isFile()) return null;
      realRoot ??= realpathSync(projectDir);
      if (rel.startsWith("../") || !realpathSync(full).startsWith(realRoot + path.sep)) return "outside";
      return rel;
    } catch {
      return null;
    }
  };

  const parsed = new Map();
  /** A file's digest, with what MSBuild's own properties for the file it reads come to: { d, error, mentions }. */
  const file = (rel) => {
    if (!parsed.has(rel)) {
      const text = read(projectDir, rel);
      if (text === null) parsed.set(rel, { d: null, error: "it could not be read", mentions: true });
      else {
        const { root, error } = parseXml(text);
        const dir = dirOf(rel);
        const here = `${ROOT}${dir === "." ? "" : `${dir}/`}`;
        const base = path.posix.basename(rel);
        const at = (t) => (/\$\(\s*msbuildthisfile/i.test(t) ? t.replace(/\$\(\s*MSBuildThisFileDirectory\s*\)/gi, () => here).replace(/\$\(\s*MSBuildThisFileFullPath\s*\)/gi, () => `${ROOT}${rel}`).replace(/\$\(\s*MSBuildThisFile\s*\)/gi, () => base) : t);
        parsed.set(rel, { d: error ? null : digest(root, at), error, mentions: /Package(?:Reference|Version)/i.test(text) });
      }
    }
    return parsed.get(rel);
  };

  /** The nearest file of this name in `dir` or above it. */
  const atOrAbove = (list) => {
    const at = new Map();
    for (const f of list) {
      const k = `${dirOf(f)}\n${path.posix.basename(f).toLowerCase()}`;
      at.set(k, f);
    }
    return (dir, name) => {
      for (const d of up(dir)) if (at.has(`${d}\n${name}`)) return at.get(`${d}\n${name}`);
      return null;
    };
  };
  const nearestOf = atOrAbove([...files.buildProps, ...files.central]);

  // What any .props or .targets sets, for a property nothing in a project's reach does.
  const elsewhere = new Map();
  for (const f of [...files.msbuild, ...files.buildProps]) {
    for (const p of file(f).d?.props ?? []) {
      if (!elsewhere.has(p.name)) elsewhere.set(p.name, []);
      if (!elsewhere.get(p.name).includes(p.value)) elsewhere.get(p.name).push(p.value);
    }
  }

  /** The files an import's text names: { found: [path], literal, outside: [path] }. */
  const imports = (text, from, resolve) => {
    const found = [];
    const outside = [];
    let literal = true;
    const dir = dirOf(from);
    for (const part of text.split(";").map((x) => x.trim()).filter(Boolean)) {
      const above = /GetPathOfFileAbove\(([^,()]*)/i.exec(part);
      if (above) {
        const name = unescapeMsbuild(above[1].replace(/['"]/g, "").trim()).toLowerCase();
        const dirs = new Set(up(dir));
        for (const f of byBase.get(name) ?? []) if (f !== from && dirs.has(dirOf(f))) found.push(f);
        literal = false;
        continue;
      }
      const r = resolve(part);
      if (r.values.length > 1 || r.unset || r.other) literal = false;
      for (const value of r.values) {
        const v = unescapeMsbuild(value).replace(/\\/g, "/");
        const rooted = v.startsWith(ROOT);
        if (!rooted && (/^(?:\/|[a-z]:)/i.test(v) || v.includes("\u0001"))) continue;
        const p = path.posix.normalize(rooted ? v.slice(ROOT.length) : path.posix.join(dir, v));
        if (/[*?]/.test(p)) {
          // `**/` may be no directory at all.
          const g = p.replaceAll("**/", "*");
          found.push(...files.all.filter((f) => f !== from && globMatches(g, f)));
          continue;
        }
        const at = fileAt(p);
        if (at === "outside") outside.push(p);
        else if (at && at !== from) found.push(at);
      }
      // A part nothing in the project sets: what is left is the end of a path, and any file of it may be meant.
      if (r.unset || r.other) {
        const end = unescapeMsbuild(part.slice(part.lastIndexOf(")") + 1)).replace(/\\/g, "/").split("../").pop().replace(/^[./]+/, "").toLowerCase();
        if (end && !/[*?]/.test(end)) for (const f of byBase.get(path.posix.basename(end)) ?? []) if (f !== from && (f.toLowerCase() === end || f.toLowerCase().endsWith(`/${end}`))) found.push(f);
      }
    }
    return { found, literal, outside };
  };

  // Where a property names a file MSBuild imports.
  const IMPORTING = /^(?:directorybuildpropspath|directorybuildtargetspath|directorypackagespropspath|custom(?:before|after)\w+)$/;

  /** What a project restores by: { files: Map(path to whether it is conditional), env, resolve, outside }. */
  const reachOf = (project, isProject) => {
    const dir = dirOf(project);
    const user = byLower.get(`${project.toLowerCase()}.user`);
    const start = [nearestOf(dir, "directory.build.props"), nearestOf(dir, "directory.packages.props"), project, isProject ? user : null, nearestOf(dir, "directory.build.targets")].filter(Boolean);
    const at = new Map(start.map((f) => [f, false]));
    const outside = new Set();
    const bad = new Set();
    let env;
    let resolve;
    const settle = () => {
      const all = new Map();
      for (const [f, conditional] of at) {
        for (const p of file(f).d?.props ?? []) {
          if (!all.has(p.name)) all.set(p.name, []);
          all.get(p.name).push({ ...p, conditional: conditional || p.conditional });
        }
      }
      env = new Map();
      env.set("msbuildprojectdirectory", [`${ROOT}${dir === "." ? "" : dir}`]);
      env.set("msbuildprojectname", [path.posix.basename(project).replace(/\.[^.]*$/, "")]);
      for (const [name, ps] of all) {
        // Set whatever happens, to something: a default is not taken.
        const set = ps.some((p) => !p.conditional && !p.isDefault && p.value !== "" && !p.value.includes("$("));
        env.set(name, [...new Set(ps.filter((p) => !(set && p.isDefault)).map((p) => p.value))]);
      }
      resolve = resolver(env, elsewhere);
      // A file MSBuild imports by itself may be turned off.
      for (const name of ["directorybuildprops", "directorybuildtargets", "directorypackagesprops"]) {
        if (!all.has(`import${name}`)) continue;
        const f = nearestOf(dir, name.replace(/(props|targets)$/, ".$1").replace("directory", "directory."));
        if (f && f !== project) at.set(f, true);
      }
      return all;
    };
    for (let pass = 0; pass < 6; pass++) {
      const before = at.size;
      const all = settle();
      const queue = [...at].map(([f, c]) => [f, c]);
      const seen = new Set();
      const take = (text, from, conditional) => {
        const r = imports(text, from, resolve);
        for (const o of r.outside) outside.add(o);
        for (const f of r.found) {
          if (at.size >= MAX_REACH && !at.has(f)) {
            bad.add("it imports more files than this check follows");
            continue;
          }
          const c = conditional || !r.literal;
          if (!at.has(f) || (at.get(f) && !c && !start.includes(f))) {
            at.set(f, c);
            queue.push([f, c]);
          }
        }
      };
      for (const [name, ps] of all) if (IMPORTING.test(name)) for (const p of ps) take(p.value, project, true);
      for (let i = 0; i < queue.length; i++) {
        const [f, c] = queue[i];
        if (seen.has(`${f}\n${c}`)) continue;
        seen.add(`${f}\n${c}`);
        for (const im of file(f).d?.imports ?? []) take(im.project, f, c || im.conditional);
      }
      if (at.size === before) break;
    }
    settle();
    return { files: at, env, resolve, outside: [...outside], bad: [...bad] };
  };

  const locks = new Map();
  const lockOf = (rel) => {
    if (!locks.has(rel)) locks.set(rel, parseLock(read(projectDir, rel, MAX_LOCK_BYTES) ?? ""));
    return locks.get(rel);
  };
  /** The lockfile NuGet uses for a project: { rel, sections } or null. */
  const lockFor = (project, reach) => {
    const dir = dirOf(project);
    const join = (p) => (dir === "." ? p : `${dir}/${p}`);
    let rel = null;
    const named = reach.env.get("nugetlockfilepath");
    if (named) {
      const r = reach.resolve("$(NuGetLockFilePath)");
      if (r.values.length !== 1 || r.unset || r.other) return null;
      const v = unescapeMsbuild(r.values[0]).replace(/\\/g, "/");
      if (!v) return null;
      const at = fileAt(path.posix.normalize(v.startsWith(ROOT) ? v.slice(ROOT.length) : join(v)));
      if (!at || at === "outside") return null;
      rel = at;
      if (!files.locks.includes(rel)) files.locks.push(rel);
    } else {
      const name = path.posix.basename(project).replace(/\.[^.]*$/, "").replace(/ /g, "_");
      rel = [join(`packages.${name}.lock.json`), join("packages.lock.json")].map((p) => byLower.get(p.toLowerCase())).find((p) => p && files.locks.includes(p)) ?? null;
    }
    const lock = rel === null ? null : lockOf(rel);
    return lock ? { rel, sections: lock.sections } : null;
  };

  const entries = new Map();
  const entryOf = (manifest) => {
    if (!entries.has(manifest)) entries.set(manifest, { manifest, refs: [], floating: [], unread: [], lock: null, lockless: false, seen: new Set() });
    return entries.get(manifest);
  };
  const say = (entry, kind, text) => {
    if (!entry.seen.has(`${kind}\n${text}`)) {
      entry.seen.add(`${kind}\n${text}`);
      entry[kind].push(text);
    }
  };
  const used = new Set();

  // A project to its lockfile and its frameworks.
  const uses = new Map();

  /** The lockfile sections of the frameworks a project builds for, or null where one is not known. */
  const frameworksOf = (reach) => {
    const tf = ["targetframework", "targetframeworks"].filter((t) => reach.env.has(t)).map((t) => reach.resolve(`$(${t})`));
    const all = tf.flatMap((r) => r.values.flatMap((v) => v.split(";").map((x) => x.trim()).filter(Boolean))).map(sectionOf);
    return all.length && !tf.some((r) => r.unset || r.other) && !all.includes(null) ? [...new Set(all)] : null;
  };

  /** Which of a reference's candidates a lockfile holds, as it was asked for. */
  const covering = ({ lock, frameworks }, id, candidates, conditional) => {
    if (!lock) return () => false;
    const asks = new Set(candidates.filter((c) => c.value !== undefined).map((c) => askKey(c.value)));
    const any = candidates.some((c) => c.open);
    const sections = (fw) => lock.sections.filter((s) => s.key === fw || (fw.includes("-") && s.key.startsWith(fw)));
    const relevant = frameworks ? frameworks.map(sections) : [lock.sections];
    const holds = (s) => s.direct.has(id) && (any || asks.has(s.direct.get(id)));
    const ok = conditional || !frameworks ? relevant.some((ss) => ss.some(holds)) : relevant.every((ss) => ss.some(holds));
    if (!ok) return () => false;
    const held = new Set(relevant.flat().map((s) => s.direct.get(id)).filter((k) => k !== undefined));
    return (c) => (c.open ? held.size > 0 : c.value !== undefined && held.has(askKey(c.value)));
  };

  /** Every reference a project restores, given to the manifest each is written in. */
  const judge = (project, isProject) => {
    const reach = reachOf(project, isProject);
    const { resolve } = reach;
    const own = isProject ? entryOf(project) : null;
    if (own) {
      for (const o of reach.outside) say(own, "unread", `it imports ${o}, which is outside the project`);
      for (const b of reach.bad) say(own, "unread", b);
    }
    if (isProject) for (const f of reach.files.keys()) used.add(f);

    // The names a text lists: { names, all: every reference, globs, unread: [text] }.
    const namesOf = (text) => {
      const out = { names: [], all: false, globs: [], unread: [] };
      const r = resolve(text);
      if (r.unset || r.other) out.unread.push(text);
      for (const v of r.values) {
        for (const one of v.split(";").map((x) => unescapeMsbuild(x).trim()).filter(Boolean)) {
          if (/^@\(\s*(?:PackageReference|PackageVersion)\s*\)$/i.test(one)) out.all = true;
          else if (plainName(one)) out.names.push(one);
          else if (/[*?]/.test(one) && plainName(one.replace(/[*?]/g, "x"))) out.globs.push(one);
          else out.unread.push(one);
        }
      }
      return out;
    };

    const refs = new Map();
    // What an item changes by name: [{ texts, conditional }] for a name, by glob and for all.
    const changes = () => ({ byName: new Map(), globs: [], all: [] });
    const put = (c, n, texts) => {
      for (const name of n.names) {
        const id = name.toLowerCase();
        if (!c.byName.has(id)) c.byName.set(id, []);
        c.byName.get(id).push(...texts);
      }
      for (const g of n.globs) c.globs.push([g, texts]);
      if (n.all) c.all.push(...texts);
    };
    const get = (c, id) => {
      const out = new Map();
      const add = (texts) => {
        for (const t of texts) if (out.size <= MAX_VALUES) out.set(`${t.file ?? ""}\n${t.text}`, t);
      };
      add(c.byName.get(id) ?? []);
      for (const [g, texts] of c.globs) if (out.size <= MAX_VALUES && globMatches(g, id)) add(texts);
      add(c.all);
      return [...out.values()];
    };
    const updates = changes();
    const centrals = changes();
    let defaults = [];
    const takeCentral = (f, it) => {
      const text = it.include ?? it.update;
      if (text === null || it.kind !== "packageversion") return;
      const n = namesOf(text);
      for (const u of n.unread) say(entryOf(f), "unread", `${show(u)}: a name this does not resolve, of a PackageVersion`);
      put(centrals, n, (it.versions.length ? it.versions : it.overrides).map((v) => ({ text: v.text, file: f })));
    };
    for (const [f, conditionalFile] of reach.files) {
      const { d } = file(f);
      if (!d) continue;
      defaults.push(...d.defaults.map((v) => v.text));
      for (const it of d.items) {
        if (it.kind === "packageversion") {
          takeCentral(f, it);
          continue;
        }
        const conditional = conditionalFile || it.conditional;
        const texts = [...it.versions, ...it.overrides];
        if (it.include !== null) {
          const n = namesOf(it.include);
          for (const u of n.unread) say(entryOf(f), "unread", `${show(u)}: a name this does not resolve`);
          for (const name of n.names) {
            const key = `${f}\n${name.toLowerCase()}`;
            if (!refs.has(key)) refs.set(key, { file: f, name, includes: [] });
            const ref = refs.get(key);
            // NuGet takes the first.
            if (!ref.includes.some((x) => !x.conditional)) ref.includes.push({ conditional, versions: it.versions, overrides: it.overrides });
          }
          if (n.globs.length || n.all) say(entryOf(f), "unread", `${show(it.include)}: a name this does not resolve`);
        } else if (it.update !== null) {
          if (!texts.length) continue;
          const n = namesOf(it.update);
          for (const u of n.unread) say(entryOf(f), "unread", `${show(u)}: a name this does not resolve, whose version is changed`);
          put(updates, n, texts.map((v) => ({ text: v.text, file: null })));
        } else if (it.remove !== null && !conditional) {
          for (const name of namesOf(it.remove).names) refs.delete(`${f}\n${name.toLowerCase()}`);
        }
      }
    }
    // A Directory.Packages.props further up, for a name none in reach has.
    const farther = up(dirOf(project)).flatMap((d) => files.central.filter((f) => dirOf(f) === d && !reach.files.has(f)));
    const fartherOf = (id) => {
      for (const f of farther) {
        const c = changes();
        for (const it of file(f).d?.items ?? []) if (it.kind === "packageversion" && (it.include ?? it.update) !== null) put(c, namesOf(it.include ?? it.update), it.versions.map((v) => ({ text: v.text, file: f })));
        const got = get(c, id);
        if (got.length) return got;
      }
      return [];
    };

    // Its lockfile and the frameworks it builds for, or those of each project a shared file may be for.
    if (isProject) uses.set(project, { lock: lockFor(project, reach), frameworks: frameworksOf(reach) });
    if (own) own.lock = uses.get(project).lock?.rel ?? null;
    const dir = dirOf(project);
    const users = isProject ? [project] : files.projects.filter((p) => files.msbuild.includes(project) || dir === "." || p.startsWith(`${dir}/`));
    const held = users.length ? users.map((p) => uses.get(p)) : [{ lock: null, frameworks: null }];

    for (const ref of refs.values()) {
      const id = ref.name.toLowerCase();
      const entry = entryOf(ref.file);
      if (held.some((h) => !h.lock)) entry.lockless = true;
      const texts = [];
      let settled = false;
      for (const inc of ref.includes) {
        const override = inc.overrides.some((v) => !v.conditional);
        for (const v of override ? inc.overrides : [...inc.versions, ...inc.overrides]) texts.push({ text: v.text, file: null });
        // A reference with a version of its own takes none from a central one.
        if (inc.versions.length || override) settled = true;
      }
      texts.push(...get(updates, id));
      if (!settled) {
        const central = get(centrals, id);
        texts.push(...(central.length ? central : fartherOf(id)));
        texts.push(...defaults.map((text) => ({ text, file: null })));
      }
      const conditional = ref.includes.every((x) => x.conditional);
      const candidates = [];
      if (texts.length > MAX_VALUES) candidates.push({ open: false, text: "more versions than this check follows", where: "" });
      for (const t of texts.slice(0, MAX_VALUES)) {
        const where = t.file && t.file !== ref.file ? ` (from ${t.file})` : "";
        const r = resolve(t.text);
        for (const value of r.values) candidates.push({ value: unescapeMsbuild(value).trim(), where });
        // What nothing in the project sets comes from the SDK or the command line: a lockfile is then what is known of it.
        if (r.unset || r.other) candidates.push({ open: !r.other, where, text: t.text });
      }
      const central = [...reach.files.keys()].filter((f) => files.central.includes(f)).concat(farther);
      if (!texts.length) candidates.push({ open: true, text: "", none: true, where: "" });
      const by = held.map((h) => covering(h, id, candidates, conditional));
      const covered = (c) => by.every((covers) => covers(c));
      for (const c of candidates) {
        if (covered(c)) {
          if (!entry.seen.has(`covered\n${id}`)) {
            entry.seen.add(`covered\n${id}`);
            entry.refs.push({ name: ref.name, version: null, written: "", covered: true });
          }
          continue;
        }
        if (c.none) say(entry, "unread", `${ref.name}: no version, and ${central.length ? `${central[0]} names none for it` : "no Directory.Packages.props above it"}`);
        else if (c.value === undefined) say(entry, "unread", `${ref.name} ${show(c.text)}${c.where}: a property this does not resolve`);
        else {
          const v = nugetVersion(c.value);
          if (v.version) {
            const key = `ref\n${id}\n${v.version}`;
            if (entry.seen.has(key)) continue;
            entry.seen.add(key);
            entry.refs.push({ name: ref.name, version: v.version, written: `${c.value}${c.where}` });
          } else if (v.floating) say(entry, "floating", `${ref.name} ${v.floating}${c.where}`);
          else say(entry, "unread", `${ref.name} ${show(c.value)}${c.where}: ${v.unread}`);
        }
      }
    }
    return reach;
  };

  const show = (t) => {
    const s = String(t).replaceAll(ROOT, "").replace(/[\u0000-\u001f]/g, " ");
    return s.length > 60 ? `${s.slice(0, 60)}…` : s;
  };

  for (const p of files.projects) entryOf(p);
  for (const p of files.projects) judge(p, true);
  // A file no project's reach has is read on its own: what imports it may be out of reach, or not written yet.
  for (const f of [...files.buildProps, ...files.central, ...files.msbuild]) if (!used.has(f)) judge(f, false);
  for (const f of [...files.projects, ...files.central, ...files.buildProps, ...files.msbuild, ...used]) {
    const { error, mentions } = file(f);
    if (error && (files.projects.includes(f) || files.central.includes(f) || used.has(f) || mentions)) entryOf(f).error = error;
  }
  const rank = (m) => [files.projects, files.buildProps, files.central, files.msbuild].findIndex((l) => l.includes(m));
  const order = new Map([...entries.keys()].map((m) => [m, rank(m) < 0 ? 9 : rank(m)]));
  const out = [...entries.values()]
    .filter((e) => files.projects.includes(e.manifest) || e.error || e.refs.length || e.floating.length || e.unread.length)
    .sort((a, b) => order.get(a.manifest) - order.get(b.manifest) || (a.manifest < b.manifest ? -1 : 1));
  for (const e of out) delete e.seen;

  for (const manifest of files.packagesConfig) {
    const text = read(projectDir, manifest);
    const { root, error } = text === null ? { root: null, error: "it could not be read" } : parseXml(text);
    const entry = { manifest, refs: [], floating: [], unread: [], lock: null, lockless: false };
    out.push(error ? { ...entry, error } : entry);
    if (error) continue;
    for (const { id, version } of configPackages(root)) {
      const v = nugetVersion(version);
      if (!plainName(id)) entry.unread.push(`${show(id)}: a name this does not read`);
      else if (v.version) entry.refs.push({ name: id, version: v.version, written: version });
      else entry.unread.push(`${id} ${version ?? ""}: ${v.unread || "a version this check does not read"}`.trim());
    }
  }
  const none = { refs: [], floating: [], unread: [], lock: null, lockless: false };
  for (const manifest of files.paket) out.push({ manifest, ...none, error: "it is Paket's, which this check does not read" });
  for (const manifest of files.outside) out.push({ manifest, ...none, error: "it is a link out of the project, which this check does not follow" });
  files.locks.sort();
  // A lockfile osv-scanner does not know by its name is read here first.
  for (const l of files.locks) if (!/^packages\.lock\.json$/i.test(path.posix.basename(l)) && !lockOf(l)) out.push({ manifest: l, ...none, error: "it is not a lockfile this check can read" });
  return out;
}

const xmlEscape = (s) => String(s).replace(/&/g, "&amp;").replace(/"/g, "&quot;").replace(/</g, "&lt;");

/**
 * Scan every .NET manifest: each file's references not covered by a lockfile, at the versions NuGet
 * restores, and each lockfile as it is. Returns { error } when osv-scanner could not run, or { files,
 * scanned: nugetReferences' entries with `findings`, locks: [{ lock, findings }], judged: the packages
 * that were scanned, by packageKey }, findings at or above `threshold`.
 */
export function scanNuget(projectDir, { summarize, threshold = "high", run = spawnSync, files = nugetFiles(projectDir) } = {}) {
  const scanned = nugetReferences(projectDir, files).map((e) => ({ ...e, findings: [] }));
  const standard = (l) => path.posix.basename(l) === "packages.lock.json";
  const unreadable = new Set(scanned.filter((s) => s.error).map((s) => s.manifest));
  const locks = files.locks.filter((l) => !unreadable.has(l)).map((lock) => ({ lock, findings: [] }));
  // A lockfile covers what it holds; a reference that is not in it is checked on its own.
  const direct = scanned.filter((s) => s.refs.some((x) => !x.covered));
  const judged = new Set(direct.flatMap((s) => s.refs.filter((x) => !x.covered).map((x) => packageKey(x.name, x.version))));
  for (const { lock } of locks) for (const p of parseLock(read(projectDir, lock, MAX_LOCK_BYTES) ?? "")?.packages ?? []) judged.add(p);
  if (!direct.length && !locks.length) return { files, scanned, locks, judged };
  const work = mkdtempSync(path.join(tmpdir(), "wolfproof-nuget-"));
  try {
    let n = 0;
    const put = (name, text) => {
      const dir = path.join(work, String(n++));
      mkdirSync(dir);
      writeFileSync(path.join(dir, name), text);
      return path.join(dir, name);
    };
    const paths = direct.map((s) => put("packages.config", `<?xml version="1.0" encoding="utf-8"?>\n<packages>\n${s.refs.filter((x) => !x.covered).map((r) => `  <package id="${xmlEscape(r.name)}" version="${xmlEscape(r.version)}" />`).join("\n")}\n</packages>\n`));
    // osv-scanner knows a lockfile by its name.
    const lockPaths = locks.map((l) => (standard(l.lock) ? path.join(projectDir, l.lock) : put("packages.lock.json", read(projectDir, l.lock, MAX_LOCK_BYTES) ?? "")));
    const r = scanLockfiles([...paths, ...lockPaths].filter((p) => existsSync(p)), { summarize, threshold, run });
    if (r.error) return { error: r.error, files, scanned, locks };
    direct.forEach((s, i) => (s.findings = r.findings[i]));
    locks.forEach((l, i) => (l.findings = r.findings[direct.length + i]));
    return { files, scanned, locks, judged };
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
}
