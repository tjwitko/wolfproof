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
//     does not stop what is right: a property's default (`Condition="'$(V)' == ''"`) where an item reads it
//     and an unconditional value is set, and of two `Include`s of a name in a file the first, which NuGet
//     takes. A property that may have no value where it is read is empty there as well.
//   - A name or a version that does not come to plain text is named as not read.
//   - A floating version (`*`, `1.*`, `1.2.*-*`) or a range with no lower bound (`(, 2.0)`) restores
//     whatever is newest on the day: it is named, not checked.
//   - A reference in a file projects share (a .props, a .targets, one that is imported, under any name) is
//     that file's.
//   - A packages.lock.json is scanned as it is, transitive packages included. It covers a project's
//     references only where its frameworks and direct entries are exactly the project's, and it has an entry
//     for each project this one references, through others too, with that project's packages: NuGet drops
//     all of it and restores anew where they differ. A reference to one version that it resolved to another is
//     checked as written too. Without one, the transitive packages are not checked, and that is named.
//   - What a target runs is not read.
//
// The references are written to a packages.config per file, in a directory of its own, and osv-scanner
// scans those and the lockfiles in one run, with dep-audit's severity bands, so each finding is known to
// the file it came from. Nothing from the project is run.
import { readdirSync, readFileSync, statSync, realpathSync, mkdirSync, writeFileSync, rmSync, existsSync } from "fs";
import { spawnSync } from "child_process";
import path from "path";

import { SKIP_DIRS } from "./skip-dirs.mjs";
import { isDeclaredFixture } from "./fixture-markers.mjs";
import { ignoredByGit } from "./coverage.mjs";
import { scanLockfiles } from "./lockless-npm.mjs";
import { makeTempDir, tempWriteError, TempDirError } from "../lib/temp-dir.mjs";
import { parseXml, digest, configPackages } from "./nuget-xml.mjs";

export { parseXml };

const MAX_BYTES = 512 * 1024;
// A lockfile lists every package a project has.
const MAX_LOCK_BYTES = 32 * 1024 * 1024;
export const PROJECT_FILE = /\.(?:cs|fs|vb)proj$/i;
const NAMED_LOCK = /^packages\..+\.lock\.json$/i;
// Where a build or a tool puts its output: skipped where git ignores it, and read where the project
// keeps a file of its own there. build/ holds a solution's own .props and .targets.
const OUTPUT = new Set(["bin", "obj", "dist", "venv", ".nuget", ".vs"]);
// What MSBuild reads its command line from.
const RESPONSE = new Set(["directory.build.rsp", "msbuild.rsp"]);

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
        if (isDeclaredFixture(full)) continue;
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
const MAX_SECTIONS = 200;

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
const baseOf = (text) => unescapeMsbuild(text).replace(/\\/g, "/").trim().split("/").pop().toLowerCase();

/** The directories from `dir` up to the root. */
function up(dir) {
  const out = [];
  for (let d = dir; ; d = path.posix.dirname(d)) {
    out.push(d);
    if (d === "." || d === "" || d === "/") return out;
  }
}

// Nor more that stand only where a property is empty.
const MAX_SOFT = 40;
const SIMPLE = /\$\(\s*([A-Za-z_][\w-]*)\s*\)/g;

/** Adds a text to those a text may come to, `soft` where only an empty property makes it that. False where there are too many. */
function addTo(values, text, soft) {
  if (values.has(text)) {
    if (!soft) values.set(text, false);
    return true;
  }
  values.set(text, soft);
  if (text.length > 1000) return false;
  if (values.size <= MAX_VALUES) return true;
  let hard = 0;
  for (const s of values.values()) if (!s) hard++;
  return hard <= MAX_VALUES && values.size - hard <= MAX_SOFT;
}

/**
 * Resolves `$(Property)`s by `lookup`, a name to { all, items, sure } or null: the { text, pos } it may have,
 * those of them an item reads, and the place from which it is set whatever happens; or by `elsewhere` for
 * one it has not. resolve(text, pos, item) is { values: Map(text to soft), unset, other }, for a text read at
 * `pos`: a property that may have no value yet there is empty as well, which is `soft`. raw(text) is what it
 * comes to with what is not resolved left as written, or null where that is too much. Each property is
 * resolved once.
 */
function resolver(lookup, elsewhere) {
  const done = new Map();
  const textsOf = (name) => lookup(name) ?? (elsewhere.has(name) ? { all: elsewhere.get(name), items: elsewhere.get(name), sure: Infinity } : null);
  const property = (name, item, depth) => {
    const key = `${item}\n${name}`;
    if (done.has(key)) return done.get(key);
    const s = textsOf(name);
    if (!s || depth > 100) return { values: new Map(), unset: !s, other: Boolean(s) };
    // Itself, through others or not: what it comes to is not followed.
    done.set(key, { values: new Map(), unset: false, other: true });
    const r = { values: new Map(), unset: false, other: false };
    for (const t of item ? s.items : s.all) {
      const one = expand(t.text, t.pos, false, depth + 1);
      r.unset ||= one.unset;
      r.other ||= one.other;
      let fits = true;
      for (const [v, soft] of one.values) if (fits) fits = addTo(r.values, v, soft);
      if (!fits) {
        r.other = true;
        break;
      }
    }
    done.set(key, r);
    return r;
  };
  const expand = (text, pos, item, depth) => {
    if (!text.includes("$(")) return { values: new Map([[text, false]]), unset: false, other: false };
    const r = { values: new Map([["", false]]), unset: false, other: false };
    let from = 0;
    const add = (tails) => {
      const next = new Map();
      let fits = true;
      for (const [v, a] of r.values) for (const [t, b] of tails) if (fits) fits = addTo(next, v + t, a || b);
      if (!fits) r.other = true;
      r.values = fits ? next : new Map();
    };
    for (const m of text.matchAll(SIMPLE)) {
      add([[text.slice(from, m.index), false]]);
      const name = m[1].toLowerCase();
      const p = property(name, item, depth);
      r.unset ||= p.unset;
      r.other ||= p.other;
      const s = textsOf(name);
      add(s && !(s.sure < pos) && p.values.get("") === undefined ? [...p.values, ["", true]] : [...p.values]);
      from = m.index + m[0].length;
    }
    add([[text.slice(from), false]]);
    for (const v of [...r.values.keys()]) {
      if (!v.includes("$(")) continue;
      r.other = true;
      r.values.delete(v);
    }
    return r;
  };
  const written = new Map();
  const raw = (text) => {
    let out = [""];
    let from = 0;
    const add = (tails) => {
      const next = new Set();
      for (const v of out) for (const t of tails ?? []) if (next.size <= MAX_VALUES) next.add(v + t);
      out = tails === null || next.size > MAX_VALUES || [...next].some((v) => v.length > 4000) ? null : [...next];
    };
    for (const m of text.matchAll(SIMPLE)) {
      if (out === null) return null;
      add([text.slice(from, m.index)]);
      const name = m[1].toLowerCase();
      if (!written.has(name)) {
        written.set(name, [m[0]]);
        const s = textsOf(name);
        if (s) {
          const all = new Set();
          let fits = true;
          for (const t of s.all) {
            const one = fits ? raw(t.text) : null;
            if (one === null || all.size > MAX_VALUES) fits = false;
            else for (const v of one) all.add(v);
          }
          written.set(name, fits ? [...all] : null);
        }
      }
      if (out !== null) add(written.get(name));
      from = m.index + m[0].length;
    }
    if (out !== null) add([text.slice(from)]);
    return out;
  };
  return { resolve: (text, pos = Infinity, item = true) => expand(text, pos, item, 0), raw };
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

const LOCK_TYPES = new Set(["direct", "transitive", "project", "centraltransitive"]);

/**
 * A packages.lock.json: { valid, sections: [{ key, rid, direct, central, resolved, projects }], packages: [name@version] },
 * or null. `direct` is a name to what it asked for, `projects` a project's name to what it has as its packages, `central` the same for what a central version decides, and
 * `resolved` a name to its version. One that is not `valid` NuGet drops (measured: dotnet restore 10.0.402).
 */
function parseLock(text) {
  try {
    const doc = JSON.parse(text);
    if (!doc.dependencies || typeof doc.dependencies !== "object") return null;
    const out = { valid: [0, 1, 2].includes(Number(doc.version ?? 0)), sections: [], packages: [] };
    const seen = new Set();
    for (const [written, deps] of Object.entries(doc.dependencies)) {
      const [key, rid = null] = written.toLowerCase().replace(/\s+/g, "").split("/");
      const s = { key, rid, direct: new Map(), central: new Map(), resolved: new Map(), projects: new Map() };
      const names = new Set();
      for (const [name, d] of Object.entries(deps ?? {})) {
        const id = name.toLowerCase();
        const type = String(d?.type ?? "").toLowerCase();
        if (names.has(id) || !LOCK_TYPES.has(type)) out.valid = false;
        names.add(id);
        if (typeof d?.resolved === "string") {
          out.packages.push(packageKey(name, d.resolved));
          s.resolved.set(id, d.resolved);
        }
        if (type === "project") s.projects.set(id, new Map(Object.entries(d.dependencies ?? {}).map(([n, v]) => [n.toLowerCase(), askKey(v)])));
        if (type === "direct" || type === "centraltransitive") {
          if (typeof d.requested !== "string" || typeof d.resolved !== "string") out.valid = false;
          else (type === "direct" ? s.direct : s.central).set(id, askKey(d.requested));
        }
      }
      if (seen.has(`${key}/${rid}`)) out.valid = false;
      seen.add(`${key}/${rid}`);
      out.sections.push(s);
    }
    return out;
  } catch {
    return null;
  }
}

/** How a package at a version is known, across what reports it. */
export const packageKey = (name, version) => `${String(name).toLowerCase()}@${versionKey(String(version))}`;

/** Whether a lockfile's section, by its key, is a target framework's. */
function isSectionOf(key, tfm) {
  const t = tfm.toLowerCase();
  let m;
  if (key.length > 200 || t.length > 200) return false;
  if ((m = /^net(\d+\.\d+)(-[a-z]+)?([\d.]*)$/.exec(t)) && Number(m[1]) >= 5) {
    const base = `net${m[1]}${m[2] ?? ""}`;
    if (!m[2]) return key === base && !m[3];
    const plain = (v) => v.replace(/(?:\.0)+$/, "");
    const rest = key.startsWith(base) ? key.slice(base.length) : "x";
    return /^[\d.]*$/.test(rest) && (!m[3] || plain(rest) === plain(m[3]));
  }
  if ((m = /^netstandard(\d\.\d)$/.exec(t))) return key === `.netstandard,version=v${m[1]}`;
  if ((m = /^netcoreapp(\d\.\d)$/.exec(t))) return key === `.netcoreapp,version=v${m[1]}`;
  if ((m = /^net(\d)(\d)(\d)?$/.exec(t))) return key === `.netframework,version=v${m[1]}.${m[2]}${m[3] ? `.${m[3]}` : ""}`;
  return false;
}

/** The version a text asks for where it is one version and what is after it: `1.0`, `[1.0]` and `[1.0, )`; or null. */
function oneVersion(v) {
  const p = parts(String(v ?? "").trim());
  if (!p || p.open !== "[" || !BARE.test(p.low)) return null;
  return p.high === "" || (p.close === "]" && versionKey(p.high) === versionKey(p.low)) ? p.low : null;
}

const REFERENCES = new Map([["packagereference", "PackageReference"], ["globalpackagereference", "GlobalPackageReference"], ["packageversion", "PackageVersion"]]);
const PATH_FUNCTIONS = new Set(["combine", "normalizepath", "normalizedirectory", "getfullpath", "ensuretrailingslash", "getpathoffileabove", "getdirectorynameoffileabove", "getdirectoryname", "escape", "unescape"]);
const SDK_FUNCTION = /^get(?:vsinstallroot|msbuildextensionspath|msbuildsdkspath|toolsdirectory(?:32|64)|currenttoolsdirectory|programfiles32)$/;
// The SDK's own directories.
const SDK_PROPERTY = /^(?:msbuild(?:userextensionspath|extensionspath(?:32|64)?|toolspath(?:32|64)?|binpath|sdkspath|frameworktoolspath(?:32|64)?)|vstoolspath|vsinstallroot|nugetpackageroot|netcoreroot|netcoretargetingpackroot|programfiles(?:32)?)$/;
// Where a property names a file MSBuild imports.
const IMPORTING = /^(?:directorybuild(?:props|targets)path|directorypackagespropspath|custom(?:before|after)\w+|(?:before|after)microsoftnetsdk\w+|languagetargets|alternatecommonprops|beforetargetframeworkinferencetargets|nugetrestoretargets)$/;

// What a restore goes by without any file of the project's reading it: versions, paths to what MSBuild imports,
// central management, the lockfile, the frameworks, and what makes the SDK add a reference.
const GOES_BY = /version|^(?:import|msbuild|nuget|restore|directory|custom|before|after|manage|central|targetframework|targetplatform|runtimeidentifier|publish|disableimplicit|automaticallyuse|enable(?:trim|aot|singlefile|package|central)|is(?:trimmable|aotcompatible)|packageid$|assemblyname$|packagetargetfallback|assettargetfallback|selfcontained|baseintermediateoutputpath|languagetargets|alternatecommonprops|disabletransitive|usemaui$|usewpf$|usewindowsforms$)/;
const NOT_A_PACKAGE = /^(?:lang|assembly|file|informational|assemblyinformational)version$/;

/** The properties a response file's lines set on MSBuild's command line: [{ name, value }], or null where a name is not one. */
function propertiesSet(lines) {
  const out = [];
  for (const line of lines) {
    if (!/(?:^|\s)(?:--?|\/)(?:p|property|rp|restoreproperty):/i.test(line)) continue;
    // Its quotes are gone, so what one holds is read as the rest is.
    for (const t of line.split(/[\s;,]+/)) {
      const s = /^(?:--?|\/)(?:p|property|rp|restoreproperty):(.*)$/i.exec(t)?.[1];
      if (s === undefined && (/^[-\/@]/.test(t) || !t.includes("="))) continue;
      const [, name, value] = /^([^=]*)=?(.*)$/s.exec(s ?? t);
      if (name === "" && value === "") continue;
      if (!/^[A-Za-z_][\w.-]*$/.test(name)) return null;
      out.push({ name, value });
    }
  }
  return out;
}

/** The text a path function's result ends with, where all that is not known is before it: its last argument, or what is after it; or null. */
function literalEnd(text) {
  const at = text.lastIndexOf(")") + 1;
  const tail = unescapeMsbuild(text.slice(at)).replace(/\\/g, "/").trim();
  if (tail) return /[*?]/.test(tail) || !baseOf(tail) ? null : tail;
  const args = argumentsOf(text);
  const last = args?.at(-1);
  return last === undefined || /[$()*?\u0001]/.test(last) || !baseOf(last) ? null : `/${unescapeMsbuild(last).replace(/\\/g, "/")}`;
}

/** The arguments of a Combine, a NormalizePath or a GetFullPath that is all of a text, without their quotes, or null. */
function argumentsOf(text) {
  const m = /^\s*\$\(\[[^\]]+\]::(?:combine|normalizepath|getfullpath)\((.*)\)\)\s*$/is.exec(text);
  if (!m) return null;
  const out = [""];
  let quote = null;
  let depth = 0;
  for (const c of m[1]) {
    if (quote) quote = c === quote ? null : quote;
    else if (/['"`]/.test(c)) quote = c;
    else if (c === "(") depth++;
    else if (c === ")") depth--;
    if (depth < 0) return null;
    if (c === "," && !quote && depth === 0) out.push("");
    else out[out.length - 1] += c;
  }
  if (quote || depth) return null;
  return out.map((a) => {
    const t = a.trim();
    const q = /^(['"`])(.*)\1$/s.exec(t);
    return q ? q[2] : t;
  });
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
  let suffixes = null;
  /** Whether a property's text may be a file's path: one in the project ends so. */
  const mayBeFile = (text) =>
    text.length <= 1000 &&
    text.split(";").some((part) => {
      if (/\$\((?!\s*[A-Za-z_][\w-]*\s*\))/.test(part)) return part.split(/[\s'"`(),]+/).some((t) => byBase.has(baseOf(t)));
      const tail = part.slice(part.lastIndexOf(")") + 1);
      const base = baseOf(tail);
      if (!part.includes("$(") || /[\\/]/.test(tail)) return byBase.has(base);
      // Two properties, or a property and the end of a name.
      if (!base) return part.split("$(").length > 2;
      suffixes ??= new Set([...byBase.keys()].flatMap((n) => [...n].map((_, i) => n.slice(i))));
      return suffixes.has(base);
    });
  /** A file's digest, with what MSBuild's own properties for the file it reads come to: { d, error, mentions, isProject, byName, files: its properties that may name a file }. */
  const file = (rel) => {
    if (!parsed.has(rel)) {
      const text = read(projectDir, rel);
      if (text === null) parsed.set(rel, { d: null, error: "it could not be read", mentions: true, isProject: false, byName: new Map(), files: [] });
      else {
        const { root, error } = parseXml(text);
        const dir = dirOf(rel);
        const here = `${ROOT}${dir === "." ? "" : `${dir}/`}`;
        const base = path.posix.basename(rel);
        const at = (t) => (/\$\(\s*msbuildthisfile/i.test(t) ? t.replace(/\$\(\s*MSBuildThisFileDirectory\s*\)/gi, () => here).replace(/\$\(\s*MSBuildThisFileFullPath\s*\)/gi, () => `${ROOT}${rel}`).replace(/\$\(\s*MSBuildThisFile\s*\)/gi, () => base) : t);
        const d = error ? null : digest(root, at);
        const byName = new Map();
        for (const p of d?.props ?? []) {
          if (!byName.has(p.name)) byName.set(p.name, []);
          byName.get(p.name).push(p);
        }
        parsed.set(rel, { d, error, mentions: /Package(?:Reference|Version)/i.test(text), isProject: root.children.some((c) => c.name === "project"), byName, files: (d?.props ?? []).filter((p) => mayBeFile(p.value)) });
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
      if (!elsewhere.has(p.name)) elsewhere.set(p.name, new Map());
      elsewhere.get(p.name).set(p.value, { text: p.value, pos: -1 });
    }
  }
  for (const [name, texts] of elsewhere) elsewhere.set(name, [...texts.values()]);

  const globbed = new Map();
  /** The project's files a pattern means. */
  const globFiles = (pattern) => {
    if (!globbed.has(pattern)) globbed.set(pattern, files.all.filter((f) => globMatches(pattern, f)));
    return globbed.get(pattern);
  };
  /** The project's files a text that is not a path names: one it quotes, or whose name it ends with. */
  const mentioned = (text, from) => {
    const out = new Set();
    const asPath = (t) => unescapeMsbuild(t).replace(/\\/g, "/").replaceAll(ROOT, "").split("../").pop().replace(/^[./]+/, "").toLowerCase();
    for (const token of text.split(/[\s'"`(),]+/)) {
      const t = asPath(token);
      if (!t || t.includes("$")) continue;
      if (/[*?]/.test(t)) for (const f of globFiles(`*${t.replaceAll("**/", "*")}`)) out.add(f);
      for (const f of byBase.get(path.posix.basename(t)) ?? []) if (f.toLowerCase() === t || f.toLowerCase().endsWith(`/${t}`)) out.add(f);
    }
    // After what a function comes to, the end of a name.
    const tail = unescapeMsbuild(text.slice(text.lastIndexOf(")") + 1)).replace(/\\/g, "/").trim().toLowerCase();
    if (tail && !/^\//.test(tail)) for (const f of files.all) if (f.toLowerCase().endsWith(tail)) out.add(f);
    out.delete(from);
    return [...out];
  };
  /** What is written, GetPathOfFileAbove(name, directory) and no more: the files it may be, or null for another text. */
  const fileAbove = (text, from) => {
    const m = /^\s*\$\(\[MSBuild\]::GetPathOfFileAbove\(([^,()]*)([,)])/i.exec(text);
    if (!m) return null;
    const unquote = (t) => unescapeMsbuild(t.replace(/['"`]/g, "").trim()).replace(/\\/g, "/");
    const name = unquote(m[1]).toLowerCase();
    const rest = text.slice(m[0].length).trim();
    if (name.includes("$") || name.includes("/") || (m[2] === ")" ? rest !== ")" : !rest.endsWith("))") || rest.slice(0, -2).includes("$"))) return null;
    const start = m[2] === ")" ? "" : unquote(rest.slice(0, -2));
    const at = start.startsWith(ROOT) ? path.posix.normalize(`./${start.slice(ROOT.length)}`) : path.posix.join(dirOf(from), start);
    const dirs = new Set(up(at.replace(/(?<=.)\/$/, "")));
    return (byBase.get(name) ?? []).filter((f) => f !== from && dirs.has(dirOf(f)));
  };
  /** Whether a text that is not resolved is the SDK's own path. */
  const ofSdk = (text) => {
    const functions = [...text.matchAll(/(?:\]::|\.)([A-Za-z]\w*)\(/g)].map((m) => m[1].toLowerCase());
    const names = [...text.matchAll(SIMPLE)].map((m) => m[1].toLowerCase());
    const sdk = names.filter((n) => SDK_PROPERTY.test(n)).length === names.length && functions.every((f) => PATH_FUNCTIONS.has(f) || SDK_FUNCTION.test(f));
    return sdk && !text.includes("\u0001") && names.length + functions.filter((f) => SDK_FUNCTION.test(f)).length > 0;
  };

  /** Whether what a path function comes to is in the project or not: its path where every part of it is written, or null. */
  const writtenPath = (text, dir) => {
    const args = argumentsOf(text);
    if (!args?.length || args.some((a) => a.includes("$"))) return null;
    let p = `${ROOT}${dir === "." ? "" : dir}`;
    for (const a of args.map((x) => unescapeMsbuild(x).replace(/\\/g, "/"))) p = a.startsWith(ROOT) ? a : /^(?:\/|[a-z]:)/i.test(a) ? null : p === null ? null : `${p}/${a}`;
    return p === null ? null : path.posix.normalize(p.slice(ROOT.length)).replace(/^\/+/, "");
  };
  /** The files an import's text names, read at `pos`: { found: [path], literal, outside: [path], unresolved }. */
  const imports = (text, from, reader, pos, conditional = false) => {
    const found = [];
    const outside = [];
    let literal = true;
    let unresolved = false;
    const dir = dirOf(from);
    for (const part of text.split(";").map((x) => x.trim()).filter(Boolean)) {
      const r = reader.resolve(part, pos, false);
      if (r.values.size > 1 || r.unset || r.other) literal = false;
      for (const value of r.values.keys()) {
        const v = unescapeMsbuild(value).replace(/\\/g, "/");
        const rooted = v.startsWith(ROOT);
        if (!v || (!rooted && (/^(?:\/|[a-z]:)/i.test(v) || v.includes("\u0001")))) continue;
        const p = path.posix.normalize(rooted ? v.slice(ROOT.length) : path.posix.join(dir, v));
        if (/[*?]/.test(p)) {
          // `**/` may be no directory at all.
          const g = p.replaceAll("**/", "*");
          found.push(...globFiles(g).filter((f) => f !== from));
          continue;
        }
        const at = fileAt(p);
        if (at === "outside") outside.push(p);
        else if (at && at !== from) found.push(at);
      }
      if (!r.unset && !r.other) continue;
      const texts = reader.raw(part);
      if (texts === null) unresolved = true;
      for (const t of (texts ?? []).filter((x) => x.includes("$("))) {
        if (t.replace(SIMPLE, "").includes("$(")) {
          const above = fileAbove(t, from);
          const some = above ?? mentioned(t, from);
          found.push(...some);
          // What a function makes of text may be another name than the ones in it.
          const paths = [...t.matchAll(/(?:\]::|\.)([A-Za-z]\w*)\(/g)].every((m) => PATH_FUNCTIONS.has(m[1].toLowerCase()));
          // An optional file that is not there, by its name.
          const end = paths && conditional ? literalEnd(t) : null;
          const absent = end !== null && (end.includes("/") ? !byBase.has(baseOf(end)) : !files.all.some((f) => f.toLowerCase().endsWith(end.toLowerCase())));
          const at = absent ? writtenPath(t, dir) : null;
          const there = at === null ? null : fileAt(at);
          if (there === "outside") outside.push(at);
          else if (there) found.push(there);
          if (above === null && (!some.length || !paths) && !absent && !ofSdk(t)) unresolved = true;
          continue;
        }
        // A part nothing in the project sets: what is left is the end of a path, and any file of it may be meant.
        const end = unescapeMsbuild(t.slice(t.lastIndexOf(")") + 1)).replace(/\\/g, "/").split("../").pop().replace(/^[./]+/, "").toLowerCase();
        if (end && !/[*?]/.test(end)) for (const f of byBase.get(path.posix.basename(end)) ?? []) if (f !== from && (f.toLowerCase() === end || f.toLowerCase().endsWith(`/${end}`))) found.push(f);
      }
    }
    return { found, literal, outside, unresolved };
  };

  /** What a project restores by: { files: Map(path to whether it is conditional), lookup, resolve, outside, bad, unresolved }. */
  const reachOf = (project, isProject) => {
    const dir = dirOf(project);
    const user = byLower.get(`${project.toLowerCase()}.user`);
    const start = [nearestOf(dir, "directory.build.props"), nearestOf(dir, "directory.packages.props"), project, isProject ? user : null, nearestOf(dir, "directory.build.targets")].filter(Boolean);
    const outside = new Set();
    const bad = new Set();
    let unresolved = new Map();
    let at = new Map(start.map((f) => [f, false]));
    // An import to the files it names, and from these where each file is evaluated: a place for each of its `seq`.
    let taken = new Map();
    let place = new Map();
    const set = new Map();
    const builtin = new Map(
      [["msbuildprojectdirectory", `${ROOT}${dir === "." ? "" : dir}`], ["msbuildprojectname", path.posix.basename(project).replace(/\.[^.]*$/, "")]].map(([name, text]) => {
        const texts = [{ text, pos: -1 }];
        return [name, { all: texts, items: texts, sure: -2, set: [] }];
      })
    );
    const posOf = (f, seq) => {
      const p = place.get(f);
      if (!p) return Infinity;
      let pos = p.base + seq;
      for (const [s, grown] of p.shifts) if (s < seq) pos += grown;
      return pos;
    };
    const lookup = (name) => {
      if (builtin.has(name)) return builtin.get(name);
      if (!set.has(name)) {
        const all = [];
        for (const [f, conditional] of at) for (const p of file(f).byName.get(name) ?? []) all.push({ text: p.value, pos: p.late ? Infinity : posOf(f, p.seq), conditional: conditional || p.conditional, isDefault: p.isDefault, sure: p.sure && !conditional });
        if (!all.length) set.set(name, null);
        else {
          // Set whatever happens, to something, and by nothing that may be empty: a default is not taken.
          const something = all.some((p) => !p.conditional && !p.isDefault && p.text !== "" && !p.text.includes("$("));
          const nothing = all.some((p) => !p.isDefault && p.text.replace(SIMPLE, "") === "");
          set.set(name, { all, items: something && !nothing ? all.filter((p) => !p.isDefault) : all, sure: Math.min(...all.filter((p) => p.sure).map((p) => p.pos), Infinity), set: all });
        }
      }
      return set.get(name);
    };
    const settle = () => {
      set.clear();
      place = new Map();
      let n = 0;
      const lay = (f) => {
        // MSBuild imports a file once.
        if (place.has(f)) return;
        const p = { base: n, shifts: [] };
        place.set(f, p);
        let seq = 0;
        for (const im of file(f).d?.imports ?? []) {
          n += im.seq + 1 - seq;
          seq = im.seq + 1;
          const before = n;
          for (const t of taken.get(im) ?? []) lay(t);
          if (n > before) p.shifts.push([im.seq, n - before]);
        }
        n += (file(f).d?.count ?? 0) - seq;
      };
      start.forEach(lay);
      return resolver(lookup, elsewhere);
    };
    let reader = settle();
    for (let pass = 0; pass < 8; pass++) {
      const next = new Map(start.map((f) => [f, false]));
      const nextTaken = new Map();
      unresolved = new Map();
      // A file MSBuild imports by itself may be turned off.
      for (const name of ["directorybuildprops", "directorybuildtargets", "directorypackagesprops"]) {
        if (!lookup(`import${name}`)) continue;
        const f = nearestOf(dir, name.replace(/(props|targets)$/, ".$1").replace("directory", "directory."));
        if (f && f !== project) next.set(f, true);
      }
      const queue = [...next];
      const seen = new Set();
      const reach = (f, conditional) => {
        if (next.size >= MAX_REACH && !next.has(f)) {
          bad.add("it imports more files than this check follows");
          return;
        }
        if (!next.has(f) || (next.get(f) && !conditional && !start.includes(f))) {
          next.set(f, conditional);
          queue.push([f, conditional]);
        }
      };
      for (let i = 0; i < queue.length; i++) {
        const [f, c] = queue[i];
        if (seen.has(`${f}\n${c}`)) continue;
        seen.add(`${f}\n${c}`);
        for (const im of file(f).d?.imports ?? []) {
          const x = imports(im.project, f, reader, posOf(f, im.seq), im.conditional);
          nextTaken.set(im, x.found);
          for (const o of x.outside) outside.add(o);
          if (x.unresolved) unresolved.set(`${f}\n${im.project}`, [f, im.project]);
          for (const t of x.found) reach(t, c || im.conditional || !x.literal);
        }
        // A property may name a file the SDK imports.
        for (const p of file(f).files) {
          const x = imports(p.value, project, reader, p.late ? Infinity : posOf(f, p.seq));
          if (IMPORTING.test(p.name)) for (const o of x.outside) outside.add(o);
          for (const t of x.found) if (file(t).isProject) reach(t, true);
        }
      }
      for (const f of at.keys()) if (!next.has(f)) next.set(f, true);
      const same = next.size === at.size && [...next].every(([f, c]) => at.get(f) === c) && [...nextTaken].every(([im, l]) => String(taken.get(im)) === String(l));
      at = next;
      taken = nextTaken;
      reader = settle();
      if (same) break;
    }
    return { files: at, lookup, resolve: reader.resolve, outside: [...outside], bad: [...bad], unresolved: [...unresolved.values()] };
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
    if (reach.lookup("nugetlockfilepath")) {
      const r = reach.resolve("$(NuGetLockFilePath)");
      if (r.values.size !== 1 || r.unset || r.other) return null;
      const v = unescapeMsbuild([...r.values.keys()][0]).replace(/\\/g, "/");
      if (!v) return null;
      const at = fileAt(path.posix.normalize(v.startsWith(ROOT) ? v.slice(ROOT.length) : join(v)));
      if (!at || at === "outside") return null;
      rel = at;
      if (!files.locks.includes(rel)) files.locks.push(rel);
    } else {
      const name = path.posix.basename(project).replace(/\.[^.]*$/, "").replace(/ /g, "_");
      // NuGet on Linux knows it by this name only.
      rel = [join(`packages.${name}.lock.json`), join("packages.lock.json")].find((p) => files.locks.includes(p)) ?? null;
    }
    const lock = rel === null ? null : lockOf(rel);
    return lock ? { rel, ...lock } : null;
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

  // A project to its lockfile and what it restores.
  const uses = new Map();

  /** The target frameworks a project builds for, "any" where nothing in its reach says, or null where that is not certain. */
  const frameworksOf = (reach) => {
    const of = (name) => {
      const s = reach.lookup(name);
      if (!s) return { texts: new Set(), unset: true, other: false };
      const last = Math.max(...s.set.filter((p) => p.sure && !p.isDefault).map((p) => p.pos), -1);
      const out = { texts: new Set(), unset: false, other: false };
      for (const p of s.set.filter((x) => x.pos >= last)) {
        const v = reach.resolve(p.text, p.pos, false);
        out.unset ||= v.unset;
        out.other ||= v.other;
        for (const t of v.values.keys()) out.texts.add([...new Set(t.toLowerCase().split(";").map((x) => x.trim()).filter(Boolean))].sort().join(";"));
      }
      if (last < 0 && !s.set.some((p) => p.sure)) out.texts.add("");
      return out;
    };
    // TargetFrameworks is taken wherever it is set.
    const many = of("targetframeworks");
    const some = many.other || many.texts.size ? many : of("targetframework");
    const texts = [...some.texts];
    if (some.other || (many.unset && many.texts.size)) return null;
    if (some.unset) return texts.filter(Boolean).length ? null : "any";
    return texts.length === 1 && texts[0] ? texts[0].split(";") : null;
  };
  /** The runtime identifiers a project may name, and those it names for certain. */
  const ridsOf = (reach) => {
    const out = { may: new Set(), sure: new Set(), any: false };
    for (const name of ["runtimeidentifier", "runtimeidentifiers"]) {
      if (!reach.lookup(name)) continue;
      const v = reach.resolve(`$(${name})`);
      if (v.unset || v.other) out.any = true;
      for (const t of v.values.keys()) for (const x of t.toLowerCase().split(";").map((y) => y.trim()).filter(Boolean)) (v.values.size === 1 && !v.unset && !v.other ? [out.may, out.sure] : [out.may]).forEach((l) => l.add(x));
    }
    return out;
  };
  /** Whether a reference of a lockfile's is one the SDK adds by itself to a project like this one. */
  const impliedBy = (project, reach) => {
    const is = (name, want) => {
      const s = reach.lookup(name);
      return Boolean(s) && s.set.every((p) => p.text.toLowerCase() === want);
    };
    const unset = (name, off) => !reach.lookup(name) || is(name, off);
    const trims = ["publishtrimmed", "publishaot", "istrimmable", "isaotcompatible", "enabletrimanalyzer", "enableaotanalyzer", "enablesinglefileanalyzer", "publishsinglefile"].some((n) => reach.lookup(n));
    const sdk = file(project).d?.sdk ?? "";
    const wasm = /blazorwebassembly|sdk\.webassembly/.test(sdk);
    return {
      wasm,
      adds: (id, key) =>
        id === "netstandard.library" ? /^\.netstandard,version=v(?:1\.|2\.0$)/.test(key) && unset("disableimplicitframeworkreferences", "false")
        : /^microsoft\.(?:netcore|aspnetcore)\.(?:app|all)$/.test(id) ? /^\.netcoreapp,version=v[12]\./.test(key) && unset("disableimplicitframeworkreferences", "false")
        : id === "microsoft.netframework.referenceassemblies" ? key.startsWith(".netframework,") && unset("automaticallyusereferenceassemblypackages", "true")
        : id === "fsharp.core" ? /\.fsproj$/i.test(project) && unset("disableimplicitfsharpcorereference", "false")
        : id === "microsoft.net.illink.tasks" ? trims || wasm
        : id === "microsoft.dotnet.ilcompiler" ? Boolean(reach.lookup("publishaot"))
        : id === "microsoft.net.sdk.webassembly.pack" ? wasm
        : false,
    };
  };

  /** What a lockfile knows a project by, or null where that is not certain. */
  const nameOf = (project, reach) => {
    const names = new Set();
    for (const prop of ["packageid", "assemblyname"]) {
      const s = reach.lookup(prop);
      if (!s) continue;
      const v = reach.resolve(`$(${prop})`);
      if (v.unset || v.other) return null;
      for (const t of v.values.keys()) if (t.trim()) names.add(unescapeMsbuild(t).trim().toLowerCase());
      if (s.sure !== Infinity && ![...v.values.keys()].some((t) => !t.trim())) return names.size === 1 ? [...names][0] : null;
    }
    names.add(path.posix.basename(project).replace(/\.[^.]*$/, "").toLowerCase());
    return names.size === 1 ? [...names][0] : null;
  };
  const isAll = (texts, want) => texts.length > 0 && texts.every((t) => !t.conditional && unescapeMsbuild(t.text).trim().toLowerCase() === want);
  /** The projects one references, as NuGet restores them: Map(path to { conditional, hidden: from what references this one }), or null where that is not certain. */
  const projectsOf = (project, reach) => {
    const dir = dirOf(project);
    const found = new Map();
    // What else sets it: then none is certain.
    const changed = (what) => [...reach.files.keys()].some((f) => file(f).d?.projects.some((it) => it.include === null && it.remove === null && it[what].length));
    const outputs = changed("output");
    const assets = changed("assets");
    for (const [f, conditionalFile] of reach.files) {
      for (const it of file(f).d?.projects ?? []) {
        const text = it.include ?? it.remove;
        if (text === null || (it.include === null && (it.conditional || conditionalFile))) continue;
        const v = resolvedPaths(text, dir, reach);
        if (it.include === null) {
          if (v?.length === 1) found.delete(`${f}\n${v[0]}`);
          continue;
        }
        if (!outputs && isAll(it.output, "false")) continue;
        if (v === null) return null;
        for (const p of v) {
          const key = `${f}\n${p}`;
          // NuGet restores what it has an SDK for: not a C++ project.
          if (p === project || (!PROJECT_FILE.test(p) && !file(p).d?.sdk)) continue;
          const was = found.get(key);
          const conditional = conditionalFile || it.conditional;
          found.set(key, { path: p, conditional: conditional && (was?.conditional ?? true), hidden: !assets && isAll(it.assets, "all") && (was?.hidden ?? true) });
        }
      }
    }
    const out = new Map();
    for (const { path: p, conditional, hidden } of found.values()) {
      const was = out.get(p);
      out.set(p, { conditional: conditional && (was?.conditional ?? true), hidden: hidden && (was?.hidden ?? true) });
    }
    return out;
  };
  /** The files a project's item names that are there, or null where one is not known or not in the project. */
  const resolvedPaths = (text, dir, reach) => {
    const r = reach.resolve(text);
    if (r.unset || r.other) return null;
    const out = new Set();
    for (const value of r.values.keys()) {
      for (const one of value.split(";").map((x) => unescapeMsbuild(x).replace(/\\/g, "/").trim()).filter(Boolean)) {
        const rooted = one.startsWith(ROOT);
        if (one.includes("@(") || (!rooted && (/^(?:\/|[a-z]:)/i.test(one) || one.includes("\u0001")))) return null;
        const p = path.posix.normalize(rooted ? one.slice(ROOT.length) : path.posix.join(dir, one));
        if (/[*?]/.test(p)) {
          if (p.startsWith("../")) return null;
          for (const f of globFiles(p.replaceAll("**/", "*"))) out.add(f);
          continue;
        }
        const at = fileAt(p);
        if (at === "outside") return null;
        if (at) out.add(at);
      }
    }
    return [...out];
  };
  /** Every project one references, through others too: Map(path to whether it is conditional), or null where that is not certain. */
  const closureOf = (use) => {
    const out = new Map();
    const queue = [[use, false, true]];
    for (let i = 0; i < queue.length; i++) {
      const [u, over, direct] = queue[i];
      if (!u?.projects) return null;
      for (const [p, x] of u.projects) {
        const conditional = over || x.conditional;
        if ((x.hidden && !direct) || out.get(p) === false || (out.get(p) === true && conditional)) continue;
        out.set(p, conditional);
        if (out.size > MAX_REACH) return null;
        queue.push([uses.get(p), conditional, false]);
      }
    }
    return out;
  };
  const judged = new Map();
  /** Whether a lockfile's sections have the projects this one references, each with its packages: more of either does not matter. */
  const hasProjects = (use, sections) => {
    use.closure ??= { of: closureOf(use) };
    if (use.closure.of === null) return false;
    if (!judged.has(use.lock.sections)) judged.set(use.lock.sections, new Map());
    const known = judged.get(use.lock.sections);
    const has = (p, conditional) => {
      const other = uses.get(p);
      if (!other || other.unsure || other.name === null) return false;
      const holding = sections.filter((s) => s.projects.has(other.name));
      if (conditional ? !holding.length : holding.length !== sections.length) return false;
      const of = holding.map((s) => s.projects.get(other.name));
      const held = (id, x) => (x.conditional ? of.some((h) => h.has(id)) : of.every((h) => h.has(id)));
      for (const [id, x] of other.refs) {
        if (x.hidden) continue;
        if (x.other || !held(id, x)) return false;
        for (const ask of x.asks) if (!of.some((h) => h.get(id) === ask)) return false;
        if (!x.open && !of.every((h) => !h.has(id) || x.asks.has(h.get(id)))) return false;
      }
      for (const [q, x] of other.projects) if (!x.hidden && (uses.get(q)?.name == null || !held(uses.get(q).name, x))) return false;
      return true;
    };
    for (const [p, conditional] of use.closure.of) {
      const key = `${conditional}\n${p}`;
      if (!known.has(key)) known.set(key, has(p, conditional));
      if (!known.get(key)) return false;
    }
    return true;
  };

  /**
   * Whether NuGet takes a project's lockfile as it is: it has the project's frameworks, in them the references
   * the project has as it asks for them, no more and no fewer, and the projects it references as they are.
   * Where it has not, NuGet drops all of it and restores anew. `more` are references as if the project had them too.
   */
  const exact = (use, more = null) => {
    if (!more && use.exact !== undefined) return use.exact;
    const judgeLock = () => {
      const { lock, frameworks, rids, implied, refs, central, unsure } = use;
      if (!lock?.valid || unsure || frameworks === null) return false;
      const sections = lock.sections.filter((s) => s.rid === null);
      if (lock.sections.length > MAX_SECTIONS) return false;
      if (frameworks !== "any" && !(sections.length === frameworks.length && frameworks.every((f) => sections.some((s) => isSectionOf(s.key, f))) && sections.every((s) => frameworks.some((f) => isSectionOf(s.key, f))))) return false;
      const locked = new Set(lock.sections.map((s) => s.rid).filter((x) => x !== null));
      if ([...locked].some((x) => !rids.any && !rids.may.has(x) && !(implied.wasm && x === "browser-wasm")) || [...rids.sure].some((x) => !locked.has(x))) return false;
      const of = (id) => [refs.get(id), more?.get(id)].filter(Boolean);
      for (const s of sections) {
        for (const [id, ask] of s.direct) {
          const asked = of(id);
          if (asked.length ? !asked.some((x) => x.open || x.asks.has(ask)) : !implied.adds(id, s.key)) return false;
        }
        for (const [id, ask] of s.central) if (!central(id).has(ask)) return false;
      }
      for (const [id, x] of [...refs, ...(more ?? [])]) {
        if (x.other || !(x.conditional ? sections.some((s) => s.direct.has(id)) : sections.every((s) => s.direct.has(id)))) return false;
        for (const ask of x.asks) if (!sections.some((s) => s.direct.get(id) === ask)) return false;
      }
      return hasProjects(use, sections);
    };
    const is = judgeLock();
    if (!more) use.exact = is;
    return is;
  };

  /** Which of a reference's candidates a project's lockfile holds. */
  const covering = (use, id, more) => {
    if (!use.lock || !exact(use, more)) return () => false;
    const held = new Set(use.lock.sections.map((s) => s.direct.get(id)).filter((k) => k !== undefined));
    return (c) => (c.open ? held.size > 0 : c.value !== undefined && held.has(askKey(c.value)));
  };

  /** Every reference a project restores, and how to give each to the manifest it is written in, once every project is read. */
  const judge = (project, isProject) => {
    const reach = reachOf(project, isProject);
    const { resolve } = reach;
    const own = isProject ? entryOf(project) : null;
    if (own) {
      for (const o of reach.outside) say(own, "unread", `it imports ${o}, which is outside the project`);
      for (const b of reach.bad) say(own, "unread", b);
    }
    for (const [f, text] of reach.unresolved) say(entryOf(f), "unread", `${show(text)}: an import this does not resolve`);
    if (isProject) for (const f of reach.files.keys()) used.add(f);
    let unsure = false;

    // The names a text lists: { names, all: every reference, globs, unread: [text], one: whether it comes to one value, soft: the names only an empty property makes }.
    const namesOf = (text) => {
      const out = { names: [], all: false, globs: [], unread: [], one: false, soft: new Set() };
      const r = resolve(text);
      if (r.unset || r.other) out.unread.push(text);
      out.one = r.values.size === 1 && !out.unread.length;
      for (const [v, soft] of r.values) {
        for (const one of v.split(";").map((x) => unescapeMsbuild(x).trim()).filter(Boolean)) {
          if (/^@\(\s*(?:PackageReference|PackageVersion)\s*\)$/i.test(one)) out.all = true;
          else if (plainName(one)) {
            if (soft && !out.names.includes(one)) out.soft.add(one);
            if (!soft) out.soft.delete(one);
            out.names.push(one);
          } else if (/[*?]/.test(one) && plainName(one.replace(/[*?]/g, "x"))) out.globs.push(one);
          else if (!soft) out.unread.push(one);
        }
      }
      unsure ||= out.unread.length > 0;
      return out;
    };
    const ALL = { names: [], all: true, globs: [], unread: [], one: true, soft: new Set() };
    /** Whether a text may come to nothing. */
    const mayBeEmpty = (text) => [...resolve(text).values.keys()].some((v) => !v.trim());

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
    // Whose PrivateAssets something else sets.
    const shown = changes();
    let defaults = [];
    const takeCentral = (f, it) => {
      const text = it.include ?? it.update;
      if (text === null && it.remove !== null) return;
      const n = text === null ? ALL : namesOf(text);
      for (const u of n.unread) say(entryOf(f), "unread", `${show(u)}: a name this does not resolve, of a PackageVersion`);
      put(centrals, n, (it.versions.length ? it.versions : it.overrides).map((v) => ({ text: v.text, file: f })));
    };
    for (const [f, conditionalFile] of reach.files) {
      const { d } = file(f);
      if (!d) continue;
      defaults.push(...d.defaults.map((v) => v.text));
      // What a target's task gives.
      for (const o of d.outputs) {
        const v = resolve(o.item ?? o.property);
        const kind = [...v.values.keys()].map((x) => x.trim().toLowerCase()).find((x) => REFERENCES.has(x));
        if (o.item !== undefined && kind) say(entryOf(f), "unread", `a target's task adds a ${REFERENCES.get(kind)}, which this does not read`);
        else if (o.property !== undefined || v.unset || v.other) say(entryOf(f), "unread", `${show(o.item ?? o.property)}: what a target's task sets, by a name this does not resolve`);
        else continue;
        unsure = true;
      }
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
            const maybe = conditional || n.soft.has(name);
            // NuGet takes the first.
            if (!ref.includes.some((x) => !x.conditional)) ref.includes.push({ conditional: maybe, versions: it.versions, overrides: it.overrides, hidden: it.kind === "globalpackagereference" || isAll(it.assets, "all") });
          }
          if (n.globs.length || n.all) {
            say(entryOf(f), "unread", `${show(it.include)}: a name this does not resolve`);
            unsure = true;
          }
        } else if (it.update !== null || it.remove === null) {
          if (it.assets.length) put(shown, it.update === null ? ALL : namesOf(it.update), [{ text: "", file: null }]);
          if (!texts.length) continue;
          // With neither, in a target, it is of every reference.
          const n = it.update === null ? ALL : namesOf(it.update);
          for (const u of n.unread) say(entryOf(f), "unread", `${show(u)}: a name this does not resolve, whose version is changed`);
          put(updates, n, texts.map((v) => ({ text: v.text, file: null })));
        } else if (!conditional) {
          const n = namesOf(it.remove);
          if (n.one) for (const name of n.names) refs.delete(`${f}\n${name.toLowerCase()}`);
        }
      }
    }
    // A Directory.Packages.props further up, for a name none in reach has.
    const farther = up(dirOf(project)).flatMap((d) => files.central.filter((f) => dirOf(f) === d && !reach.files.has(f)));
    const fartherChanges = new Map();
    const fartherOf = (id) => {
      for (const f of farther) {
        if (!fartherChanges.has(f)) {
          const c = changes();
          for (const it of file(f).d?.items ?? []) if (it.kind === "packageversion" && (it.include ?? it.update) !== null) put(c, namesOf(it.include ?? it.update), it.versions.map((v) => ({ text: v.text, file: f })));
          fartherChanges.set(f, c);
        }
        const got = get(fartherChanges.get(f), id);
        if (got.length) return got;
      }
      return [];
    };

    const central = [...reach.files.keys()].filter((f) => files.central.includes(f)).concat(farther);
    const asked = [];
    const merged = new Map();
    for (const ref of refs.values()) {
      const id = ref.name.toLowerCase();
      const texts = [];
      let settled = ref.includes.length > 0;
      for (const inc of ref.includes) {
        const certain = (l) => l.some((v) => !v.conditional && !mayBeEmpty(v.text));
        const override = certain(inc.overrides);
        for (const v of override ? inc.overrides : [...inc.versions, ...inc.overrides]) texts.push({ text: v.text, file: null });
        // A reference with a version of its own takes none from a central one.
        if (!override && !certain(inc.versions)) settled = false;
      }
      const updated = get(updates, id);
      texts.push(...updated);
      let fallback = 0;
      if (!settled || updated.some((t) => mayBeEmpty(t.text))) {
        const from = get(centrals, id);
        const more = [...(from.length ? from : fartherOf(id)), ...defaults.map((text) => ({ text, file: null }))];
        fallback = more.length;
        texts.push(...more);
      }
      const candidates = [];
      if (texts.length > MAX_VALUES) candidates.push({ open: false, text: "more versions than this check follows", where: "" });
      const empty = [];
      for (const t of texts.slice(0, MAX_VALUES)) {
        const where = t.file && t.file !== ref.file ? ` (from ${t.file})` : "";
        const v = resolve(t.text);
        for (const [text, soft] of v.values) {
          const value = unescapeMsbuild(text).trim();
          const is = nugetVersion(value);
          // With a property empty it is not a version, so the property is not.
          if (soft && !is.version && !is.floating) continue;
          (value ? candidates : empty).push({ value, where });
        }
        // What nothing in the project sets comes from the SDK or the command line: a lockfile is then what is known of it.
        if (v.unset || v.other) candidates.push({ open: !v.other, where, text: t.text });
      }
      // One written empty takes what it falls back to.
      if (!fallback) candidates.push(...empty);
      if (!candidates.length) candidates.push({ open: true, text: "", none: true, where: "" });
      const conditional = ref.includes.every((x) => x.conditional);
      asked.push({ ref, id, candidates });
      const m = merged.get(id) ?? { conditional: true, hidden: !get(shown, id).length, asks: new Set(), open: false, other: false };
      merged.set(id, m);
      m.conditional &&= conditional;
      m.hidden &&= ref.includes.every((x) => x.hidden);
      for (const c of candidates) {
        const ask = c.value ? askKey(c.value) : null;
        if (ask !== null) m.asks.add(ask);
        else if (c.open && !c.none) m.open = true;
        else m.other = true;
      }
    }

    // Its lockfile and what it restores, or those of each project a shared file may be for.
    const centralAsks = (id) => new Set(get(centrals, id).flatMap((t) => [...resolve(t.text).values.keys()].map((v) => askKey(unescapeMsbuild(v)))));
    if (isProject) uses.set(project, { lock: lockFor(project, reach), frameworks: frameworksOf(reach), rids: ridsOf(reach), implied: impliedBy(project, reach), refs: merged, central: centralAsks, unsure, name: nameOf(project, reach), projects: projectsOf(project, reach) });
    if (own) own.lock = uses.get(project).lock?.rel ?? null;
    const dir = dirOf(project);
    const users = isProject ? [project] : files.projects.filter((p) => files.msbuild.includes(project) || dir === "." || p.startsWith(`${dir}/`));
    const give = () => {
      const held = users.length ? users.map((p) => uses.get(p)) : [{ lock: null }];

      for (const { ref, id, candidates } of asked) {
        const entry = entryOf(ref.file);
        if (held.some((h) => !h.lock)) entry.lockless = true;
        const by = held.map((h) => covering(h, id, isProject ? null : merged));
        for (const c of candidates) {
          if (by.every((covers) => covers(c))) {
            if (!entry.seen.has(`covered\n${id}`)) {
              entry.seen.add(`covered\n${id}`);
              entry.refs.push({ name: ref.name, version: null, written: "", covered: true });
            }
            // One version, and the lockfile has another: it is checked as written too, since what else makes NuGet drop a lockfile is not read.
            const one = c.value === undefined ? null : oneVersion(c.value);
            if (one === null || held.every((h) => h.lock.sections.every((s) => s.direct.get(id) !== askKey(c.value) || versionKey(s.resolved.get(id)) === versionKey(one)))) continue;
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
    };
    return { reach, give };
  };

  const show = (t) => {
    const s = String(t).replaceAll(ROOT, "").replace(/[\u0000-\u001f]/g, " ");
    return s.length > 60 ? `${s.slice(0, 60)}…` : s;
  };

  for (const p of files.projects) entryOf(p);
  const reaches = new Map();
  const gives = [];
  for (const p of files.projects) {
    const { reach, give } = judge(p, true);
    reaches.set(p, reach.files);
    gives.push(give);
  }
  for (const give of gives) give();
  // A file no project's reach has is read on its own: what imports it may be out of reach, or not written yet.
  for (const f of [...files.buildProps, ...files.central, ...files.msbuild]) if (!used.has(f)) judge(f, false).give();
  for (const f of [...files.projects, ...files.central, ...files.buildProps, ...files.msbuild, ...used]) {
    const { error, mentions } = file(f);
    if (error && (files.projects.includes(f) || files.central.includes(f) || used.has(f) || mentions)) entryOf(f).error = error;
  }
  // What MSBuild's command line sets is over what every file does.
  for (const f of [...RESPONSE].flatMap((n) => byBase.get(n) ?? [])) {
    const d = dirOf(f);
    const under = files.projects.filter((p) => d === "." || p.startsWith(`${d}/`));
    if (!under.length) continue;
    const lines = (read(projectDir, f) ?? "@").split(/\r?\n/).map((l) => l.replace(/["']/g, "").trim()).filter((l) => l && !l.startsWith("#"));
    const words = lines.flatMap((l) => l.split(/\s+/));
    const set = propertiesSet(lines);
    const isRead = (name) => under.some((p) => [...reaches.get(p).keys()].some((x) => file(x).d?.reads.has(name)));
    const named = set?.filter(({ name, value }) => (GOES_BY.test(name.toLowerCase()) && !NOT_A_PACKAGE.test(name.toLowerCase())) || mayBeFile(value) || isRead(name.toLowerCase())).map((x) => x.name);
    if (set === null) say(entryOf(f), "unread", "it sets a property for every project under it, by a name this does not read");
    else if (named.length) say(entryOf(f), "unread", `it sets ${show(named.join(", "))} for every project under it, over what their files set`);
    if (words.some((w) => w.startsWith("@"))) say(entryOf(f), "unread", "it takes MSBuild's options from another file");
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
  for (const l of files.locks) if (path.posix.basename(l) !== "packages.lock.json" && !lockOf(l)) out.push({ manifest: l, ...none, error: "it is not a lockfile this check can read" });
  return out;
}

const xmlEscape = (s) => String(s).replace(/&/g, "&amp;").replace(/"/g, "&quot;").replace(/</g, "&lt;");

/**
 * Scan every .NET manifest: each file's references not covered by a lockfile, at the versions NuGet
 * restores, and each lockfile as it is. Returns { error } when osv-scanner could not run, or the
 * temporary directory the references are written to could not be made or written (lib/temp-dir.mjs), or { files,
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
  let work;
  try {
    work = makeTempDir("wolfproof-nuget-");
  } catch (e) {
    if (!(e instanceof TempDirError)) throw e;
    return { error: e.message, files, scanned, locks };
  }
  try {
    let n = 0;
    const put = (name, text) => {
      const dir = path.join(work, String(n++));
      mkdirSync(dir);
      writeFileSync(path.join(dir, name), text);
      return path.join(dir, name);
    };
    let paths, lockPaths;
    try {
      paths = direct.map((s) => put("packages.config", `<?xml version="1.0" encoding="utf-8"?>\n<packages>\n${s.refs.filter((x) => !x.covered).map((r) => `  <package id="${xmlEscape(r.name)}" version="${xmlEscape(r.version)}" />`).join("\n")}\n</packages>\n`));
      // osv-scanner knows a lockfile by its name.
      lockPaths = locks.map((l) => (standard(l.lock) ? path.join(projectDir, l.lock) : put("packages.lock.json", read(projectDir, l.lock, MAX_LOCK_BYTES) ?? "")));
    } catch (e) {
      return { error: tempWriteError(work, e).message, files, scanned, locks };
    }
    // Each finding goes back to its file by where it is in this list, so none is left out of it.
    const gone = locks.filter((l, i) => !existsSync(lockPaths[i])).map((l) => l.lock);
    if (gone.length) return { error: `${gone.length === 1 ? "a lockfile" : "lockfiles"} found in the project ${gone.length === 1 ? "was" : "were"} gone when it was to be scanned: ${gone.slice(0, 5).join(", ")}`, files, scanned, locks };
    const r = scanLockfiles([...paths, ...lockPaths], { summarize, threshold, run });
    if (r.error) return { error: r.error, files, scanned, locks };
    direct.forEach((s, i) => (s.findings = r.findings[i]));
    locks.forEach((l, i) => (l.findings = r.findings[direct.length + i]));
    return { files, scanned, locks, judged };
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
}
