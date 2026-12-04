// The module versions a go.mod fixes, so that a finding in one blocks without a go.sum.
//
// With no lockfile in the project, a dependency finding is an advisory, on the grounds that
// osv-scanner resolves what a manifest requires to versions no install produces. A go.mod is not
// such a manifest. From `go 1.17` on, go.mod lists every module the build needs (module graph
// pruning), indirect ones marked `// indirect`, at the version minimal version selection picks, and
// the go command refuses to build from it otherwise. So its require versions are what builds, and a
// finding at one of them is authoritative. Below 1.17 go.mod does not list the whole build list, and
// stays as it was: an advisory, unless a go.sum is there.
//
// A `replace` directive changes what builds: the module it replaces is not built at its required
// version, so that version is not counted, and the replacement is, when it names a module version. A
// replacement by a directory is the project's own code and fixes nothing. osv-scanner applies the
// replacement the same way, so a finding at the replaced version can only come from another go.mod. Each go.mod, nested ones
// included, is read on its own `go` line and counts for its own requires.
import { readdirSync, readFileSync } from "fs";
import path from "path";

import { SKIP_DIRS } from "./skip-dirs.mjs";

const MAX_GOMOD = 4 * 1024 * 1024;

/** A version as Go and osv-scanner write it, so that `v0.3.0` and `0.3.0` are one. */
const plain = (v) => String(v).trim().replace(/^v/, "").replace(/\+incompatible$/, "");

/** Whether a `go` line's version is 1.17 or later. */
export function prunedGoLine(v) {
  const m = /^(\d+)\.(\d+)/.exec(String(v ?? ""));
  return Boolean(m) && (Number(m[1]) > 1 || (Number(m[1]) === 1 && Number(m[2]) >= 17));
}

/**
 * A go.mod's text read into { go, requires: [{ module, version }], replaces: [{ module, version }],
 * replaced: [{ module, version }] }: `replaces` what a replace builds instead, `replaced` what it
 * replaces, `version` null where it replaces every version.
 */
export function parseGoMod(text) {
  const out = { go: null, requires: [], replaces: [], replaced: [] };
  const lines = String(text).replace(/\/\*[\s\S]*?\*\//g, "").split(/\r?\n/);
  let block = null;
  const strip = (l) => l.replace(/\/\/.*$/, "").trim();
  const unquote = (s) => s.replace(/^"(.*)"$/, "$1").replace(/^`(.*)`$/, "$1");
  const add = (verb, rest) => {
    const t = rest.split(/\s+/).filter(Boolean).map(unquote);
    if (verb === "require" && t.length >= 2) out.requires.push({ module: t[0], version: t[1] });
    if (verb === "replace") {
      const at = t.indexOf("=>");
      if (at < 1) return;
      out.replaced.push({ module: t[0], version: at >= 2 ? t[1] : null });
      const to = t.slice(at + 1);
      // `old [v] => new v`: a module version. `old [v] => ./dir`: a directory, which fixes no version.
      if (to.length >= 2) out.replaces.push({ module: to[0], version: to[1] });
    }
  };
  for (const raw of lines) {
    const l = strip(raw);
    if (!l) continue;
    if (block) {
      if (l === ")") block = null;
      else add(block, l);
      continue;
    }
    const m = /^(go|require|replace|exclude|retract|module|toolchain|godebug|tool|ignore)\b\s*(.*)$/.exec(l);
    if (!m) continue;
    const [, verb, rest] = m;
    if (verb === "go") out.go = rest.trim() || null;
    else if (rest === "(") block = verb;
    else add(verb, rest);
  }
  return out;
}

/**
 * Every go.mod in the project with a `go` line of 1.17 or later, and what it fixes:
 * [{ manifest, versions: [{ module, version }] }]. One that cannot be read fixes nothing.
 */
export function goModPins(projectDir, { skip = new Set() } = {}) {
  const out = [];
  const walk = (dir) => {
    let entries;
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const e of entries) {
      if (SKIP_DIRS.has(e.name)) continue;
      // The go command ignores a testdata directory: a go.mod there is a test's fixture, not a module
      // the project builds.
      if (e.name === "testdata" && e.isDirectory()) continue;
      const full = path.join(dir, e.name);
      if (skip.has(full)) continue;
      if (e.isDirectory()) walk(full);
      else if (e.name === "go.mod" && e.isFile()) {
        let text;
        try {
          const buf = readFileSync(full);
          if (buf.length > MAX_GOMOD) continue;
          text = buf.toString("utf8");
        } catch {
          continue;
        }
        const mod = parseGoMod(text);
        if (!prunedGoLine(mod.go)) continue;
        const built = mod.requires.filter((r) => !mod.replaced.some((x) => x.module === r.module && (x.version === null || plain(x.version) === plain(r.version))));
        out.push({ manifest: path.relative(projectDir, full).split(path.sep).join("/"), versions: [...built, ...mod.replaces] });
      }
    }
  };
  walk(projectDir);
  return out;
}

/** Whether a finding is in a module some go.mod (go 1.17 or later) fixes at the version it is at. */
export function goModPinned(pins, f) {
  if (f?.ecosystem !== "Go" || f.package == null || f.version == null) return false;
  const name = String(f.package);
  const version = plain(f.version);
  return (pins || []).some((p) => p.versions.some((v) => v.module === name && plain(v.version) === version));
}
