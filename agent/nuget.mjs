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
//   - A reference MSBuild may take at one of several versions, by a condition, is checked at each. One in
//     a .props or .targets file (Directory.Build.props, one that is imported), and a
//     GlobalPackageReference, is that file's.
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
import { isDeclaredFixture } from "./fixture-markers.mjs";
import { scanLockfiles } from "./lockless-npm.mjs";

const MAX_BYTES = 512 * 1024;
export const PROJECT_FILE = /\.(?:cs|fs|vb)proj$/i;
// bin/ and obj/ are a build's output: obj/project.assets.json and generated props live there. .nuget/ and
// .vs/ hold what tools put there.
const NUGET_SKIP = new Set(["bin", "obj", ".nuget", ".vs"]);

/** Whether a file of this name is a .NET manifest. */
export const isNugetManifest = (name) => PROJECT_FILE.test(name) || /^(?:packages\.config|directory\.packages\.props|packages\.lock\.json|paket\.lock|paket\.dependencies)$/i.test(name);

/** Every .NET manifest in the tree, as paths relative to `projectDir`, by kind. */
export function nugetFiles(projectDir) {
  const out = { projects: [], packagesConfig: [], central: [], buildProps: [], msbuild: [], locks: [], paket: [] };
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
        // build/ holds a solution's own .props and .targets.
        if ((!SKIP_DIRS.has(e.name) || e.name === "build") && !NUGET_SKIP.has(e.name.toLowerCase()) && !isDeclaredFixture(full)) walk(full);
        continue;
      }
      if (!e.isFile()) continue;
      const rel = path.relative(projectDir, full).split(path.sep).join("/");
      const name = e.name.toLowerCase();
      if (PROJECT_FILE.test(e.name)) out.projects.push(rel);
      else if (name === "packages.config") out.packagesConfig.push(rel);
      else if (name === "directory.packages.props") out.central.push(rel);
      else if (name === "directory.build.props" || name === "directory.build.targets") out.buildProps.push(rel);
      else if (/\.(?:props|targets)$/.test(name)) out.msbuild.push(rel);
      else if (name === "packages.lock.json") out.locks.push(rel);
      else if (name === "paket.lock" || name === "paket.dependencies") out.paket.push(rel);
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
    const bytes = readFileSync(full);
    return bytes[0] === 0xff && bytes[1] === 0xfe ? bytes.subarray(2).toString("utf16le") : bytes.toString("utf8").replace(/^\uFEFF/, "");
  } catch {
    return null;
  }
};

const ENTITIES = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'" };
const decode = (t) => t.replace(/&(?:#(\d{1,7})|#x([0-9a-f]{1,6})|(\w{2,4}));/gi, (all, d, x, n) => {
  const code = d ? Number(d) : x ? parseInt(x, 16) : null;
  return code !== null ? (code <= 0x10ffff ? String.fromCodePoint(code) : all) : (ENTITIES[n] ?? all);
});

/**
 * The elements of an XML text, read once from front to back: { root, error }, each element { name,
 * attrs, children, text }, its name and its attributes' in lower case, as MSBuild reads them.
 */
export function parseXml(text) {
  const root = { name: "", attrs: new Map(), children: [], text: "" };
  const open = [root];
  let i = 0;
  const top = () => open[open.length - 1];
  while (i < text.length) {
    const lt = text.indexOf("<", i);
    if (lt < 0) {
      top().text += decode(text.slice(i));
      break;
    }
    if (lt > i) top().text += decode(text.slice(i, lt));
    if (text.startsWith("<!--", lt)) {
      const end = text.indexOf("-->", lt + 4);
      if (end < 0) return { root, error: "a comment in it is not closed" };
      i = end + 3;
    } else if (text.startsWith("<![CDATA[", lt)) {
      const end = text.indexOf("]]>", lt + 9);
      if (end < 0) return { root, error: "a CDATA section in it is not closed" };
      top().text += text.slice(lt + 9, end);
      i = end + 3;
    } else if (text[lt + 1] === "?" || text[lt + 1] === "!") {
      const end = text.indexOf(">", lt);
      if (end < 0) return { root, error: "a tag in it is not closed" };
      i = end + 1;
    } else {
      // To the ">" outside its quotes.
      let end = lt + 1;
      let quote = null;
      for (; end < text.length; end++) {
        const c = text[end];
        if (quote) quote = c === quote ? null : quote;
        else if (c === '"' || c === "'") quote = c;
        else if (c === ">") break;
      }
      if (end >= text.length) return { root, error: "a tag in it is not closed" };
      const body = text.slice(lt + 1, end);
      i = end + 1;
      if (body[0] === "/") {
        const name = body.slice(1).trim().toLowerCase().replace(/^.*:/, "");
        if (open.length < 2 || top().name !== name) return { root, error: `its </${name.slice(0, 40)}> closes nothing` };
        open.pop();
        continue;
      }
      const name = (/^[^\s/]+/.exec(body)?.[0] ?? "").toLowerCase().replace(/^.*:/, "");
      const attrs = new Map();
      for (const m of body.matchAll(/([\w:.-]+)\s*=\s*(?:"([^"]*)"|'([^']*)')/g)) attrs.set(m[1].toLowerCase(), decode(m[2] ?? m[3]));
      const el = { name, attrs, children: [], text: "" };
      top().children.push(el);
      if (!body.endsWith("/")) open.push(el);
      if (open.length > 200) return { root, error: "it nests too deeply to read" };
    }
  }
  return open.length > 1 ? { root, error: `its <${top().name.slice(0, 40)}> is not closed` } : { root, error: null };
}

/** Every element under `el` named `name`, with whether a condition is over it: [{ el, conditional }]. */
function under(el, name, conditional = false) {
  return el.children.flatMap((c) => {
    const cond = conditional || c.attrs.has("condition") || c.name === "when" || c.name === "otherwise";
    return [...(c.name === name ? [{ el: c, conditional: cond }] : []), ...under(c, name, cond)];
  });
}

/** An attribute of an element, or a child element's text. */
const field = (el, name) => {
  const v = el.attrs.get(name) ?? el.children.find((c) => c.name === name)?.text;
  return v === undefined ? null : v.trim();
};

/** The items of a kind, one for each name it lists: [{ id, update, el, conditional }]. */
const itemsOf = (root, kind) =>
  under(root, kind).flatMap(({ el, conditional }) => {
    const include = el.attrs.get("include");
    const listed = include ?? el.attrs.get("update");
    return (listed ?? "").split(";").map((x) => x.trim()).filter(Boolean).map((id) => ({ id, update: include === undefined, el, conditional }));
  });

/** Adds a value to a name's: alone where nothing conditions it, and beside the rest where something does. */
function give(values, name, value, conditional) {
  if (!conditional || !values.has(name)) values.set(name, conditional ? [...(values.get(name) ?? []), value] : [value]);
  else if (!values.get(name).includes(value)) values.get(name).push(value);
}

/** The properties a file's PropertyGroups set, over `values`: a name in lower case to the values it may have. */
function properties(root, values = new Map()) {
  for (const { el, conditional } of under(root, "propertygroup")) {
    for (const p of el.children) give(values, p.name, p.text.trim(), conditional || p.attrs.has("condition"));
  }
  return values;
}

// More values than this for one version are not followed.
const MAX_VALUES = 20;

/** `written` with its `$(Property)`s resolved, each value it may have: [{ value }], or one { unresolved }. */
function resolve(written, props, depth = 0) {
  const m = /\$\(([\w.-]+)\)/.exec(written);
  if (!m) return /\$\(|@\(/.test(written) ? [{ unresolved: true }] : [{ value: written }];
  const values = props.get(m[1].toLowerCase());
  if (!values || depth > 8) return [{ unresolved: true }];
  const out = values.slice(0, MAX_VALUES).flatMap((v) => resolve(written.slice(0, m.index) + v + written.slice(m.index + m[0].length), props, depth + 1));
  return out.slice(0, MAX_VALUES);
}

/** The files of `list` in `dir` and the directories above it, the nearest first. */
function above(dir, list) {
  const out = [];
  for (let d = dir; ; d = path.posix.dirname(d)) {
    out.push(...list.filter((f) => path.posix.dirname(f) === d));
    if (d === "." || d === "" || d === "/") return out;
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

/** The package names a packages.lock.json holds, in lower case, or null when it cannot be read. */
function lockNames(text) {
  try {
    const names = new Set();
    for (const deps of Object.values(JSON.parse(text).dependencies ?? {})) for (const n of Object.keys(deps ?? {})) names.add(n.toLowerCase());
    return names;
  } catch {
    return null;
  }
}

/**
 * What each .NET manifest references, at the version NuGet restores: [{ manifest, refs: [{ name,
 * version, written }], floating: [text], unread: [text], lock, error? }], `lock` the
 * packages.lock.json beside it, which covers the references it holds (`covered`), whatever they are
 * written as, and `lockless` whether a project it is for has none.
 */
export function nugetReferences(projectDir, files = nugetFiles(projectDir)) {
  const out = [];
  const parsed = new Map();
  const xml = (rel) => {
    if (!parsed.has(rel)) {
      const text = read(projectDir, rel);
      parsed.set(rel, text === null ? { root: null, error: "it could not be read" } : parseXml(text));
    }
    return parsed.get(rel);
  };
  const locks = new Map();
  const lockedNames = (lock) => {
    if (lock === null) return null;
    if (!locks.has(lock)) locks.set(lock, lockNames(read(projectDir, lock) ?? ""));
    return locks.get(lock);
  };
  const lockIn = (dir) => files.locks.find((l) => path.posix.dirname(l) === dir) ?? null;
  // What an imported file sets, for a property nothing nearer does.
  const imported = new Map();
  for (const f of files.msbuild) if (xml(f).root) for (const [k, vs] of properties(xml(f).root)) for (const v of vs) give(imported, k, v, true);
  for (const manifest of [...files.projects, ...files.buildProps, ...files.central, ...files.msbuild]) {
    const isProject = files.projects.includes(manifest);
    const isCentral = files.central.includes(manifest);
    const { root, error } = xml(manifest);
    const dir = path.posix.dirname(manifest);
    const entry = { manifest, refs: [], floating: [], unread: [], lock: isProject ? lockIn(dir) : null };
    if (error) {
      // A .props or .targets that mentions no package is not one's manifest.
      if (isProject || isCentral || /PackageReference/i.test(read(projectDir, manifest) ?? "PackageReference")) out.push({ ...entry, error });
      continue;
    }
    const items = isCentral ? itemsOf(root, "globalpackagereference") : [...itemsOf(root, "packagereference"), ...itemsOf(root, "globalpackagereference")];
    if (!isProject && !items.some((it) => !it.update)) continue;
    out.push(entry);
    const centrals = above(dir, files.central).filter((f) => xml(f).root);
    // The farthest first, so that a nearer file's value is the one that stands.
    const props = new Map(imported);
    for (const f of [...above(dir, files.buildProps).reverse(), ...centrals.slice().reverse(), manifest]) if (xml(f).root) properties(xml(f).root, props);
    const centralOf = (id) => {
      for (const f of centrals) {
        const versions = new Map();
        for (const it of itemsOf(xml(f).root, "packageversion")) if (it.id.toLowerCase() === id) give(versions, id, field(it.el, "version") ?? "", it.conditional);
        if (versions.size) return { versions: versions.get(id), file: f };
      }
      return null;
    };
    // Each reference's versions as written: its own, then what an Update changes them to.
    const written = new Map();
    for (const it of items) {
      const id = it.id.toLowerCase();
      const version = field(it.el, "versionoverride") ?? field(it.el, "version");
      if (it.update && !written.has(id) && version === null) continue;
      if (!written.has(id)) written.set(id, { name: it.id, versions: new Map(), include: false });
      const w = written.get(id);
      if (!it.update) w.include = true;
      if (version !== null) give(w.versions, id, version, it.conditional);
    }
    // What a .targets file above changes: it is imported after the project's own.
    if (isProject) {
      for (const f of above(dir, files.buildProps).reverse()) {
        if (!/\.targets$/i.test(f) || !xml(f).root) continue;
        for (const it of itemsOf(xml(f).root, "packagereference")) {
          const w = written.get(it.id.toLowerCase());
          const version = field(it.el, "version");
          if (it.update && w && version !== null) give(w.versions, it.id.toLowerCase(), version, it.conditional);
        }
      }
    }
    // A project's own lockfile; for a file projects share, the lockfiles of every project it is for.
    const users = isProject ? [manifest] : files.projects.filter((f) => files.msbuild.includes(manifest) || dir === "." || f.startsWith(`${dir}/`));
    // Whether a project it is for has no lockfile: what it references is checked, and what that
    // references is not.
    entry.lockless = !users.length || users.some((f) => lockIn(path.posix.dirname(f)) === null);
    const held = users.length ? users.map((f) => lockedNames(lockIn(path.posix.dirname(f)))) : [null];
    for (const [id, w] of written) {
      if (!w.include) continue;
      let versions = w.versions.get(id);
      let where = "";
      if (!versions) {
        const c = centralOf(id);
        if (!c) {
          entry.unread.push(`${w.name}: no version, and ${centrals.length ? `${centrals[0]} names none for it` : "no Directory.Packages.props above it"}`);
          continue;
        }
        versions = c.versions;
        where = ` (from ${c.file})`;
      }
      // Held by the lockfile, whatever it is written as.
      if (held.every((names) => names?.has(id))) {
        entry.refs.push({ name: w.name, version: null, written: "", covered: true });
        continue;
      }
      for (const one of versions) {
        for (const x of resolve(one, props)) {
          if (x.unresolved) {
            entry.unread.push(`${w.name} ${one}${where}: a property this does not resolve`);
            continue;
          }
          const v = nugetVersion(x.value);
          const ref = { name: w.name, version: v.version, written: `${x.value}${where}` };
          if (v.version && !entry.refs.some((y) => y.name === ref.name && y.version === ref.version)) entry.refs.push(ref);
          else if (v.floating) entry.floating.push(`${w.name} ${v.floating}${where}`);
          else if (!v.version) entry.unread.push(`${w.name} ${x.value}${where}: ${v.unread}`);
        }
      }
    }
  }
  for (const manifest of files.packagesConfig) {
    const { root, error } = xml(manifest);
    const entry = { manifest, refs: [], floating: [], unread: [], lock: null };
    out.push(error ? { ...entry, error } : entry);
    if (error) continue;
    for (const { el } of under(root, "package")) {
      const id = el.attrs.get("id")?.trim();
      const version = el.attrs.get("version")?.trim() ?? null;
      if (!id) continue;
      const v = nugetVersion(version);
      if (v.version) entry.refs.push({ name: id, version: v.version, written: version });
      else entry.unread.push(`${id} ${version ?? ""}: ${v.unread || "a version this check does not read"}`.trim());
    }
  }
  for (const manifest of files.paket) out.push({ manifest, refs: [], floating: [], unread: [], lock: null, error: "it is Paket's, which this check does not read" });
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
  // A lockfile covers what it holds; a reference that is not in it is checked on its own.
  const direct = scanned.filter((s) => s.refs.some((x) => !x.covered));
  if (!direct.length && !locks.length) return { files, scanned, locks };
  const work = mkdtempSync(path.join(tmpdir(), "wolfproof-nuget-"));
  try {
    const paths = direct.map((s, i) => {
      const dir = path.join(work, String(i));
      mkdirSync(dir);
      const file = path.join(dir, "packages.config");
      writeFileSync(file, `<?xml version="1.0" encoding="utf-8"?>\n<packages>\n${s.refs.filter((x) => !x.covered).map((r) => `  <package id="${xmlEscape(r.name)}" version="${xmlEscape(r.version)}" />`).join("\n")}\n</packages>\n`);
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
