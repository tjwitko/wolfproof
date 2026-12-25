// The settings the gate lets checkov take from a configuration file in the project.
//
// checkov reads .checkov.yaml or .checkov.yml from the directory it scans, from the directory it is
// started in, and from the home directory. A project's file is how it skips a check (factory mode
// counts that as a grant, lib/factory.mjs), and the gate keeps honouring it. But checkov takes every
// one of its options from that file, and the gate passes only those that choose what checkov reports
// and how. Before each checkov run the gate reads the project's files that checkov would read; one
// that sets anything else, or that the gate cannot read as checkov would, means checkov is not
// started for that scan, and the scan's line says why. The home directory's file is the user's own.

import { readFileSync, statSync } from "fs";
import path from "path";
import { parseAllDocuments } from "yaml";

export const CHECKOV_CONFIG_NAMES = [".checkov.yaml", ".checkov.yml"];

// configargparse, which checkov reads its file with, takes a key with or without the leading "--".
// Not quiet or skip-resources-without-violations: they take out of the JSON the passed checks, the
// files that did not parse and the resources with no finding, which the gate reads to say what was
// covered (checkovAdvisory in lib/gate-core.mjs).
export const CHECKOV_CONFIG_KEYS = new Set([
  "check", "skip-check", "skip-path", "framework", "skip-framework", "soft-fail", "soft-fail-on",
  "hard-fail-on", "compact", "evaluate-variables", "summary-position", "mask", "skip-cve-package", "output", "download-external-modules",
  "no-fail-on-crash", "output-bc-ids", "skip-download", "include-all-checkov-policies",
  "block-list-secret-scan", "secrets-scan-file-type", "enable-secret-scan-all-files",
  "output-baseline-as-skipped",
]);

const MAX_BYTES = 1024 * 1024;

/** Why one file is not passed to checkov, or null when it may be. */
export function checkovConfigProblem(text) {
  let doc;
  try {
    // merge: false, so a merge key is a key of its own and not one this list holds. A warning (a tag
    // this parser does not know) is as unreadable as an error: checkov would read it its own way.
    // One document at most: this parser's parseDocument would read the first of several and say nothing.
    const docs = parseAllDocuments(text, { merge: false, uniqueKeys: true, logLevel: "silent" });
    if (!Array.isArray(docs) || docs.length > 1) return "it could not be read as YAML";
    if (docs.length === 0) return null;
    const [parsed] = docs;
    if (parsed.errors.length || parsed.warnings.length) return "it could not be read as YAML";
    doc = parsed.toJS({ maxAliasCount: 100 });
  } catch {
    return "it could not be read as YAML";
  }
  if (doc === null || doc === undefined) return null;
  if (typeof doc !== "object" || Array.isArray(doc)) return "it is not a mapping of settings";
  const other = Object.keys(doc).filter((k) => !CHECKOV_CONFIG_KEYS.has(k.replace(/^--/, "")));
  if (other.length) return `it sets ${other.slice(0, 5).map((k) => JSON.stringify(k)).join(", ")}${other.length > 5 ? `, +${other.length - 5} more` : ""}`;
  return null;
}

/**
 * The first of the project's checkov configuration files, in `dirs`, that the gate does not pass to
 * checkov: { file, why }, file relative to `projectDir` where it is inside it. Null when there is none.
 * Each directory checkov would read one from is passed: the one it scans, if any, and the one it is
 * started in.
 */
export function checkovConfigRefusal(dirs, projectDir) {
  const seen = new Set();
  for (const dir of dirs) {
    for (const name of CHECKOV_CONFIG_NAMES) {
      const file = path.resolve(dir, name);
      if (seen.has(file)) continue;
      seen.add(file);
      let st;
      try {
        st = statSync(file);
      } catch (e) {
        if (e.code === "ENOENT" || e.code === "ENOTDIR") continue;
        return { file: shown(file, projectDir), why: `it could not be read (${e.code})` };
      }
      if (!st.isFile()) return { file: shown(file, projectDir), why: "it is not a regular file" };
      if (st.size > MAX_BYTES) return { file: shown(file, projectDir), why: `it is larger than ${MAX_BYTES} bytes` };
      let text;
      try {
        text = readFileSync(file, "utf8");
      } catch (e) {
        return { file: shown(file, projectDir), why: `it could not be read (${e.code})` };
      }
      const why = checkovConfigProblem(text);
      if (why) return { file: shown(file, projectDir), why };
    }
  }
  return null;
}

function shown(file, projectDir) {
  const rel = path.relative(path.resolve(projectDir), file);
  return rel && !rel.startsWith("..") && !path.isAbsolute(rel) ? rel : file;
}

/** The reason, as the scan's line gives it. */
export function checkovConfigReason({ file, why }) {
  return `not started: ${file} is a checkov configuration file, and ${why}; the gate passes checkov only the settings that choose what it reports`;
}
