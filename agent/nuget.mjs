// .NET's NuGet references, read and checked.
//
// osv-scanner 2.4.0 reads a .csproj, .fsproj or .vbproj's PackageReference, a packages.config and a
// packages.lock.json. It does not read central package management: with a Directory.Packages.props
// the references carry no version, and it finds no package in either file. So what is checked here:
//
//   - A project file's references, at the version NuGet restores. NuGet takes the lowest version a
//     reference allows, so `Version="12.0.3"` and `[12.0.3, )` restore 12.0.3 every time, and
//     `[1.0, 2.0)` restores 1.0: each is checked at that version. A reference with no version is
//     given the one the nearest Directory.Packages.props names for it (a VersionOverride wins), and
//     `$(Property)` the value a PropertyGroup in the project file or a Directory.Build.props above it
//     sets.
//   - A floating version (`*`, `1.*`, `1.2.*-*`) or a range with no lower bound (`(, 2.0)`) restores
//     whatever is newest on the day: it is named, not checked.
//   - A reference whose version this cannot resolve is named as not read.
//   - A packages.lock.json is scanned as it is, transitive packages included, and covers the project
//     file beside it. Without one, the transitive packages are not checked, and that is named.
//
// The references are written to a packages.config per project file, in a directory of its own, and
// osv-scanner scans those and the lockfiles in one run, with dep-audit's severity bands, so each
// finding is known to the file it came from. Nothing from the project is run.
import { readdirSync, readFileSync, statSync, mkdtempSync, mkdirSync, writeFileSync, rmSync, existsSync } from "fs";
import { spawnSync } from "child_process";
import { tmpdir } from "os";
import path from "path";

import { SKIP_DIRS } from "./skip-dirs.mjs";
import { scanLockfiles } from "./lockless-npm.mjs";

const MAX_BYTES = 512 * 1024;
export const PROJECT_FILE = /\.(?:cs|fs|vb)proj$/;
// bin/ and obj/ are a build's output: obj/project.assets.json and generated props live there.
const NUGET_SKIP = new Set(["bin", "obj"]);

/** Every .NET manifest in the tree, as paths relative to `projectDir`, by kind. */
export function nugetFiles(projectDir) {
  const out = { projects: [], packagesConfig: [], central: [], buildProps: [], locks: [] };
  const walk = (dir) => {
    let entries;
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const e of entries) {
      const full = path.join(dir, e.name);
      if (e.isDirectory()) {
        if (!SKIP_DIRS.has(e.name) && !NUGET_SKIP.has(e.name) && !e.name.startsWith(".")) walk(full);
        continue;
      }
      if (!e.isFile()) continue;
      const rel = path.relative(projectDir, full).split(path.sep).join("/");
      if (PROJECT_FILE.test(e.name)) out.projects.push(rel);
      else if (e.name.toLowerCase() === "packages.config") out.packagesConfig.push(rel);
      else if (e.name === "Directory.Packages.props") out.central.push(rel);
      else if (e.name === "Directory.Build.props") out.buildProps.push(rel);
      else if (e.name === "packages.lock.json") out.locks.push(rel);
    }
  };
  walk(projectDir);
  for (const k of Object.keys(out)) out[k].sort();
  return out;
}

const read = (projectDir, rel) => {
  try {
    const full = path.join(projectDir, rel);
    if (statSync(full).size > MAX_BYTES) return null;
    return readFileSync(full, "utf8");
  } catch {
    return null;
  }
};

const uncommentXml = (text) => text.replace(/<!--[\s\S]*?-->/g, "");
const attr = (tag, name) => new RegExp(`\\b${name}\\s*=\\s*"([^"]*)"`, "i").exec(tag)?.[1] ?? null;

/** Each `<Tag Include="…" …/>` or `<Tag Include="…">…</Tag>`: { include, attrs, body }. */
function items(text, tag) {
  const out = [];
  const re = new RegExp(`<${tag}\\b([^>]*?)(?:/>|>([\\s\\S]*?)</${tag}\\s*>)`, "gi");
  for (const m of uncommentXml(text).matchAll(re)) {
    const include = attr(m[1], "Include") ?? attr(m[1], "Update");
    if (include) out.push({ include, attrs: m[1], body: m[2] || "", update: !attr(m[1], "Include") });
  }
  return out;
}

/** A child element's text, `<Version>1.0</Version>`, or an attribute of the same name. */
const field = (it, name) => attr(it.attrs, name) ?? new RegExp(`<${name}>\\s*([^<]*?)\\s*</${name}>`, "i").exec(it.body)?.[1] ?? null;

/** Properties a PropertyGroup sets: <Name>value</Name>. */
function properties(text) {
  const props = new Map();
  for (const g of uncommentXml(text || "").matchAll(/<PropertyGroup\b[^>]*>([\s\S]*?)<\/PropertyGroup>/gi)) {
    for (const p of g[1].matchAll(/<([A-Za-z_][\w.-]*)\b[^>]*>\s*([^<]*?)\s*<\/\1>/g)) props.set(p[1], p[2]);
  }
  return props;
}

/** The nearest file named `name` in `dir` or a directory above it, inside the project. */
function nearest(projectDir, dir, list) {
  for (let d = dir; ; d = path.posix.dirname(d)) {
    const hit = list.find((f) => path.posix.dirname(f) === d);
    if (hit) return hit;
    if (d === "." || d === "" || d === "/") return null;
  }
}

/**
 * The version NuGet restores for a version as written: { version } for a fixed version or a range
 * with a lower bound, { floating } for one that takes the newest, or { unread } for one this does
 * not read.
 */
export function nugetVersion(v) {
  const s = String(v ?? "").trim();
  if (!s) return { unread: "no version" };
  if (s.includes("*")) return { floating: s };
  const bare = /^\d+(?:\.\d+){0,3}(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;
  if (bare.test(s)) return { version: s };
  const range = /^([[(])\s*([^,\])]*?)\s*(?:,\s*([^\])]*?)\s*)?([\])])$/.exec(s);
  if (!range) return { unread: `a version this does not read (${s})` };
  const [, open, low] = range;
  if (!low) return { floating: s };
  if (!bare.test(low)) return { unread: `a version this does not read (${s})` };
  // `(1.0, )` excludes 1.0 itself; the lowest it allows is not a version this can name.
  if (open === "(") return { unread: `an exclusive lower bound (${s})` };
  return { version: low };
}

/**
 * What each project file and packages.config references, at the version NuGet restores:
 * [{ manifest, refs: [{ name, version, written }], floating: [text], unread: [text], lock, error? }],
 * `lock` the packages.lock.json beside it, which covers it.
 */
export function nugetReferences(projectDir, files = nugetFiles(projectDir)) {
  const out = [];
  const lockIn = (dir) => files.locks.find((l) => path.posix.dirname(l) === dir) ?? null;
  for (const manifest of files.projects) {
    const text = read(projectDir, manifest);
    const dir = path.posix.dirname(manifest);
    const entry = { manifest, refs: [], floating: [], unread: [], lock: lockIn(dir) };
    out.push(entry);
    if (text === null) {
      entry.error = "it could not be read";
      continue;
    }
    const buildProps = nearest(projectDir, dir, files.buildProps);
    const props = new Map([...properties(buildProps ? read(projectDir, buildProps) : ""), ...properties(text)]);
    const centralFile = nearest(projectDir, dir, files.central);
    const centralText = centralFile ? read(projectDir, centralFile) : null;
    const central = new Map((centralText ? items(centralText, "PackageVersion") : []).map((it) => [it.include.toLowerCase(), field(it, "Version")]));
    const resolve = (v) => (v ? v.replace(/\$\(([\w.-]+)\)/g, (all, p) => (props.has(p) ? props.get(p) : all)) : v);
    for (const it of items(text, "PackageReference")) {
      if (it.update) continue;
      let written = field(it, "VersionOverride") ?? field(it, "Version");
      let where = "";
      if (written === null) {
        written = central.get(it.include.toLowerCase()) ?? null;
        where = centralFile ? ` (from ${centralFile})` : "";
        if (written === null) {
          entry.unread.push(`${it.include}: no version, and ${centralFile ? `${centralFile} names none for it` : "no Directory.Packages.props above it"}`);
          continue;
        }
      }
      const resolved = resolve(written);
      if (/\$\(/.test(resolved)) {
        entry.unread.push(`${it.include} ${written}${where}: a property this does not resolve`);
        continue;
      }
      const v = nugetVersion(resolved);
      if (v.version) entry.refs.push({ name: it.include, version: v.version, written: `${resolved}${where}` });
      else if (v.floating) entry.floating.push(`${it.include} ${v.floating}${where}`);
      else entry.unread.push(`${it.include} ${resolved}${where}: ${v.unread}`);
    }
  }
  for (const manifest of files.packagesConfig) {
    const text = read(projectDir, manifest);
    const entry = { manifest, refs: [], floating: [], unread: [], lock: null };
    out.push(entry);
    if (text === null) {
      entry.error = "it could not be read";
      continue;
    }
    for (const m of uncommentXml(text).matchAll(/<package\b([^>]*?)\/?>/gi)) {
      const id = attr(m[1], "id");
      const version = attr(m[1], "version");
      if (!id) continue;
      const v = nugetVersion(version);
      if (v.version) entry.refs.push({ name: id, version: v.version, written: version });
      else entry.unread.push(`${id} ${version ?? ""}: ${v.unread || "a version this does not read"}`.trim());
    }
  }
  return out;
}

const xmlEscape = (s) => String(s).replace(/&/g, "&amp;").replace(/"/g, "&quot;").replace(/</g, "&lt;");

/**
 * Scan every .NET manifest: each project file and packages.config not covered by a lockfile, at the
 * versions NuGet restores, and each packages.lock.json as it is. Returns { error } when osv-scanner
 * could not run, or { files, scanned: nugetReferences' entries with `findings`, locks: [{ lock,
 * findings }] }, findings at or above `threshold`.
 */
export function scanNuget(projectDir, { summarize, threshold = "high", run = spawnSync } = {}) {
  const files = nugetFiles(projectDir);
  const scanned = nugetReferences(projectDir, files).map((e) => ({ ...e, findings: [] }));
  const locks = files.locks.map((lock) => ({ lock, findings: [] }));
  const direct = scanned.filter((s) => !s.lock && s.refs.length);
  if (!direct.length && !locks.length) return { files, scanned, locks };
  const work = mkdtempSync(path.join(tmpdir(), "wolfproof-nuget-"));
  try {
    const paths = direct.map((s, i) => {
      const dir = path.join(work, String(i));
      mkdirSync(dir);
      const file = path.join(dir, "packages.config");
      writeFileSync(file, `<?xml version="1.0" encoding="utf-8"?>\n<packages>\n${s.refs.map((r) => `  <package id="${xmlEscape(r.name)}" version="${xmlEscape(r.version)}" />`).join("\n")}\n</packages>\n`);
      return file;
    });
    const all = [...paths, ...locks.map((l) => path.join(projectDir, l.lock))].filter((p) => existsSync(p));
    const r = scanLockfiles(all, { summarize, threshold, run });
    if (r.error) return { error: r.error, files, scanned, locks };
    direct.forEach((s, i) => (s.findings = r.findings[i]));
    locks.forEach((l, i) => (l.findings = r.findings[direct.length + i]));
    return { files, scanned, locks };
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
}
