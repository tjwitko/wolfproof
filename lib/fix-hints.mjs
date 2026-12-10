// The dependency and secret scans' blocking lines, written out whole: one per package, and one per
// file, every finding named. Nothing here changes what blocks or the exit code.
import path from "path";


// A package's name and versions, a file's name and a rule's come from the repository or are matched
// to it: a control character, or a character that ends a line, does not get to start one here.
const clean = (v) => String(v).replace(/[\x00-\x1f\x7f-\x9f\u2028\u2029]/g, "?");

// A finding's files as a list: `in` is one file's name or a list of them.
const filesOf = (f) => (f.in == null ? [] : Array.isArray(f.in) ? f.in : [f.in]).map((x) => clean(x));

/**
 * One finding for each package, version and advisory, wherever it was found. osv-scanner reports a
 * package once for each lockfile that holds it, so the same advisory against the same package arrived
 * once per lockfile and was listed, and counted, that many times. The files are merged, and a package
 * any of them declares is declared.
 */
export function distinctFindings(findings) {
  const seen = new Map();
  for (const f of findings) {
    const key = [f.ecosystem, f.package, f.version, f.advisory ?? f.id].map((x) => String(x ?? "")).join("\0");
    const had = seen.get(key);
    if (!had) {
      seen.set(key, { ...f, in: filesOf(f) });
      continue;
    }
    for (const file of filesOf(f)) if (!had.in.includes(file)) had.in.push(file);
    if (f.direct === true) had.direct = true;
  }
  return [...seen.values()];
}

/**
 * A dependency scan's blocking lines: one per vulnerable package, naming every advisory against it
 * (with its score and summary), the files it was found in and the versions that fix them, so a reader
 * sees all of them and each package can be raised, and counted, on its own. The first line also says
 * the total and `after`, the scan's own advice. Nothing is cut: the lockfile scan was one line holding
 * the first 1,200 characters of dep-audit's JSON and fixed versions for fifteen packages, and the
 * other dependency lines named fifteen findings each.
 *
 * Each finding has `package`, `version`, `ecosystem` and `advisory` (or `id`), and may have
 * `summary`, `cvssScore`, `unscored`, `fixedVersion`, `direct` (true when the project declares the
 * package itself) and `in`, the file or files it was found in. A package is one line whatever files
 * it is in, and an advisory is listed once. `inSuffix` follows the list of files.
 */
export function dependencyLines(findings, { total, after = "", inSuffix = "" } = {}) {
  const distinct = distinctFindings(findings);
  const byPackage = new Map();
  for (const f of distinct) {
    const name = `${f.ecosystem ? `${clean(f.ecosystem)}/` : ""}${clean(f.package)}@${clean(f.version)}`;
    if (!byPackage.has(name)) byPackage.set(name, { name, in: [], direct: f.direct, advisories: [], fixes: new Set(), unfixed: false });
    const p = byPackage.get(name);
    for (const file of f.in) if (!p.in.includes(file)) p.in.push(file);
    if (f.direct === true) p.direct = true;
    const score = f.unscored ? "no severity score" : Number.isFinite(Number.parseFloat(f.cvssScore)) ? `CVSS ${clean(f.cvssScore)}` : "";
    const summary = f.summary && f.summary !== (f.advisory ?? f.id) ? clean(f.summary).slice(0, 120) + (String(f.summary).length > 120 ? "…" : "") : "";
    p.advisories.push(`${clean(f.advisory ?? f.id)}${score ? ` (${score})` : ""}${summary ? `: ${summary}` : ""}`);
    if (f.fixedVersion) p.fixes.add(clean(f.fixedVersion));
    else p.unfixed = true;
  }
  const lines = [...byPackage.keys()].sort().map((key) => {
    const p = byPackage.get(key);
    const fixes = [...p.fixes];
    const fix = !fixes.length
      ? "No fixed version published."
      : `Fixed in ${fixes.join(", ")}${p.unfixed ? " (one advisory has no fix published)" : ""}; raise it to ${fixes.length === 1 ? "that version" : "the latest of these"} or later.`;
    const where = `${p.in.length ? ` in ${p.in.sort().join(", ")}${inSuffix}` : ""}${p.direct === true ? ", declared by this project" : ""}`;
    return `check_dependencies: ${p.name}${where}: ${p.advisories.length} advisor${p.advisories.length === 1 ? "y" : "ies"} — ${p.advisories.join("; ")}. ${fix}`;
  });
  if (lines.length) lines[0] += `\n${total ?? `${distinct.length} finding(s)`}, in ${byPackage.size} package(s), one line per package.${after ? ` ${after}` : ""}`;
  return lines;
}

/**
 * The secret scan's blocking lines: one per file, naming every credential in it by line and rule,
 * so a reader sees all of them and each file can be fixed, and counted, on its own. The first line
 * also says the total, how many matched only a heuristic rule, and the control's remedy. Nothing is
 * cut: 153 credentials were once reported as one line holding the first 1,200 characters of the
 * control's JSON and fifteen locations, with nothing anywhere listing the rest.
 *
 * Also returns one record per credential (`secret:<rule>:<file>:<line>`), for the document's
 * `records`. The family is not one a review or the known-findings snapshot accepts: a hardcoded
 * credential keeps blocking until it is moved out, or dismissed in secret-guard's own way.
 */
export function secretFindings(parsed, projectDir) {
  const findings = Array.isArray(parsed?.findings) ? parsed.findings : [];
  const total = findings.length || Number(parsed?.summary?.total) || 0;
  const remedy = parsed?.remediation ? `\n${parsed.remediation}` : "";
  if (!findings.length) {
    return { failures: [`scan_path: ${total || "some"} hardcoded credential(s), and secret-guard did not say where.${remedy}`], records: [] };
  }
  const byFile = new Map();
  const records = [];
  for (const f of findings) {
    const file = f.file ? clean(path.relative(projectDir, path.resolve(projectDir, String(f.file))) || f.file) : "?";
    const line = Number.isInteger(Number(f.startLine)) && Number(f.startLine) > 0 ? Number(f.startLine) : null;
    const rule = clean(f.rule || "?");
    if (!byFile.has(file)) byFile.set(file, []);
    byFile.get(file).push({ line, rule, heuristic: Boolean(f.heuristic) });
    records.push({ id: `secret:${rule}:${file}${line ? `:${line}` : ""}`, check: "scan_path", file, line, blocking: true });
  }
  const failures = [...byFile.keys()].sort().map((file) => {
    const here = byFile.get(file).sort((a, b) => (a.line ?? 0) - (b.line ?? 0));
    const at = here.map((c) => `line ${c.line ?? "?"} (${c.rule}${c.heuristic ? ", heuristic" : ""})`);
    return `scan_path: ${file}: ${here.length} hardcoded credential(s) — ${at.join(", ")}.`;
  });
  const heuristic = findings.filter((f) => f.heuristic).length;
  const counted = Number(parsed?.summary?.total);
  failures[0] +=
    `\n${findings.length} hardcoded credential(s) in ${byFile.size} file(s), one line per file` +
    (heuristic ? `; ${heuristic} matched only a heuristic rule (a credential-like value, not a known key format)` : "") +
    (Number.isInteger(counted) && counted !== findings.length ? `; secret-guard's summary counts ${counted}` : "") +
    `.${remedy}`;
  records.sort((a, b) => (a.file < b.file ? -1 : a.file > b.file ? 1 : (a.line ?? 0) - (b.line ?? 0)));
  return { failures, records };
}
