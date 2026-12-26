#!/usr/bin/env node
// Asks PyPI whether each advisory held in .wolfproof-known.json still has to be.
//
//   node scripts/check-held-advisories.mjs
//
// The snapshot holds advisories in the sandbox image's Python packages that no pin can avoid
// (docs/sandbox.md, "Known advisories in the image's Python packages"). Held, they no longer block,
// so nothing would say that a fix had become possible. The sandbox workflow runs this weekly.
//
// Exit 0: every reason still stands. 1: one does not, and what to do about it. 3: one could not be
// checked, which is not the same as standing.
import { readFileSync, readdirSync } from "fs";
import path from "path";
import { fileURLToPath } from "url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

// Why each held package is at the version it is pinned at. `newest`: that is its newest release.
// `requiredBy`: the newest release of that package requires exactly that version.
export const REASONS = {
  ecdsa: { newest: true },
  mcp: { requiredBy: "semgrep" },
  orjson: { newest: true },
};

const TO_DO =
  'Read docs/sandbox.md, "Known advisories in the image\'s Python packages": move the pin if a fixed version can now be ' +
  "used, and run `wolfproof known .` again. If the advisories stay, correct the reason there and in scripts/check-held-advisories.mjs.";

// PyPI's own rule for when two names are one.
const normal = (name) => name.toLowerCase().replace(/[-_.]+/g, "-");

/** The packages whose advisories the snapshot holds, each once. Any other entry is itself, whole, so that it has no reason. */
export function heldPackages(snapshot) {
  const names = snapshot.known.map(({ id }) => {
    const m = /^dependencies:PyPI\/([^:]+):/.exec(id);
    return m ? normal(m[1]) : String(id);
  });
  return [...new Set(names)].sort();
}

/** Every version each package is pinned at in the lock files: name -> versions. */
export function pinnedVersions(locks) {
  const pins = new Map();
  for (const text of locks) {
    for (const [, name, version] of text.matchAll(/^([A-Za-z0-9._-]+)==([^\s;\\]+)/gm)) {
      pins.set(normal(name), new Set([...(pins.get(normal(name)) || []), version]));
    }
  }
  return pins;
}

/** What `requires` (PyPI's requires_dist) asks of `name`: "==1.29.0", or "" for any version. */
export function requirementsOn(requires, name) {
  return requires.flatMap((line) => {
    const m = /^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*([^;]*)/.exec(line);
    return m && normal(m[1]) === normal(name) ? [m[2].replace(/[\s()]/g, "")] : [];
  });
}

/**
 * Checks each held package's reason: { stands, gone, unchecked }, a line for each. `project(name)`
 * gives PyPI's JSON for a project, and throws when it could not be had.
 */
export async function checkHeld({ held, pins, project, reasons = REASONS }) {
  const result = { stands: [], gone: [], unchecked: [] };
  const info = async (name) => {
    const doc = await project(name);
    const i = doc?.info;
    if (typeof i?.version !== "string" || !i.version || typeof i.name !== "string" || normal(i.name) !== normal(name)) {
      throw new Error(`what PyPI gave for ${name} names no release of it`);
    }
    return i;
  };
  for (const name of held) {
    const reason = Object.hasOwn(reasons, name) ? reasons[name] : null;
    const versions = [...(pins.get(name) || [])];
    if (!reason) {
      result.gone.push(`${name}: advisories are held, and nothing here says why they have to be`);
      continue;
    }
    if (versions.length !== 1) {
      result.gone.push(`${name}: advisories are held, and the lock files pin ${versions.length ? `${versions.length} versions of it (${versions.join(", ")})` : "no version of it"}`);
      continue;
    }
    const [pin] = versions;
    try {
      if (reason.newest) {
        const { version } = await info(name);
        if (version === pin) result.stands.push(`${name} ${pin}: still the newest release`);
        else result.gone.push(`${name}: pinned at ${pin} as the newest release, and the newest is now ${version}`);
      } else {
        const by = reason.requiredBy;
        const { version, requires_dist: requires } = await info(by);
        // null is a release PyPI has no requirements for, which is not one that requires nothing.
        if (!Array.isArray(requires)) throw new Error(`PyPI does not say what ${by} ${version} requires`);
        const asks = requirementsOn(requires, name);
        if (asks.length && asks.every((a) => a === `==${pin}`)) result.stands.push(`${name} ${pin}: the newest ${by} (${version}) still requires exactly it`);
        else result.gone.push(`${name}: pinned at ${pin} because ${by} requires exactly that, and the newest ${by} (${version}) ${asks.length ? `requires ${name}${asks.join(`, ${name}`)}` : `does not require ${name}`}`);
      }
    } catch (e) {
      result.unchecked.push(`${name}: ${e.message}`);
    }
  }
  return result;
}

/** A project's JSON from PyPI, asked for up to three times. */
export async function fromPyPI(name, { get = fetch, waitMs = 5000 } = {}) {
  const url = `https://pypi.org/pypi/${encodeURIComponent(name)}/json`;
  for (let i = 1; ; i++) {
    try {
      const r = await get(url, { signal: AbortSignal.timeout(30_000) });
      if (!r.ok) throw new Error(`PyPI answered ${r.status}`);
      return await r.json();
    } catch (e) {
      if (i === 3) throw new Error(`${url} could not be read (${e.cause?.code || e.message})`);
      await new Promise((resolve) => setTimeout(resolve, waitMs));
    }
  }
}

/** Prints the result and returns the exit code. */
export function report({ stands, gone, unchecked }, say = console.log) {
  for (const l of stands) say(`stands: ${l}`);
  for (const l of gone) say(`NO LONGER STANDS: ${l}`);
  for (const l of unchecked) say(`COULD NOT CHECK: ${l}`);
  if (gone.length) say(TO_DO);
  if (unchecked.length) say("What could not be checked may or may not still stand: run this again.");
  if (!stands.length && !gone.length && !unchecked.length) say("No advisories are held, so there is nothing to check.");
  return gone.length ? 1 : unchecked.length ? 3 : 0;
}

/** Reads the repository at `root`, asks, and returns the exit code. */
export async function main({ root = ROOT, project = fromPyPI, say = console.log } = {}) {
  let held, pins;
  try {
    held = heldPackages(JSON.parse(readFileSync(path.join(root, ".wolfproof-known.json"), "utf8")));
    const locks = path.join(root, "sandbox", "requirements");
    pins = pinnedVersions(readdirSync(locks).filter((f) => f.endsWith(".txt")).map((f) => readFileSync(path.join(locks, f), "utf8")));
  } catch (e) {
    say(`COULD NOT CHECK: ${e.message}`);
    return 3;
  }
  return report(await checkHeld({ held, pins, project }), say);
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) process.exitCode = await main();
