// What to do about a blocking finding. The dependency scan is reported as the control returned it,
// sliced to 1,200 characters: past the first few findings the fixed versions were cut off, so the
// fix line after it names them. The secret scan's findings are written out whole, one line per file
// (secretFindings). Nothing here changes what blocks or the exit code.
import path from "path";

const MAX = 15;

// A package's name and versions, a file's name and a rule's come from the repository or are matched
// to it: a control character, or a character that ends a line, does not get to start one here.
const clean = (v) => String(v).replace(/[\x00-\x1f\x7f-\x9f\u2028\u2029]/g, "?");

/**
 * One line naming, for each vulnerable package, the version that fixes it, as the advisories say.
 * A package with several advisories lists each distinct fixed version: the reader takes the one past
 * all of them. A package no advisory has a fix for says so, rather than going unmentioned.
 */
export function dependencyFixLine(findings) {
  const byPackage = new Map();
  for (const f of findings) {
    const key = `${f.ecosystem}/${f.package}@${f.version}`;
    if (!byPackage.has(key)) byPackage.set(key, { name: `${clean(f.package)}@${clean(f.version)}`, fixes: new Set(), unfixed: false });
    const p = byPackage.get(key);
    if (f.fixedVersion) p.fixes.add(clean(f.fixedVersion));
    else p.unfixed = true;
  }
  if (!byPackage.size) return "";
  const parts = [...byPackage.values()].slice(0, MAX).map((p) => {
    const fixes = [...p.fixes];
    if (!fixes.length) return `${p.name}: no fixed version published`;
    return `${p.name}: fixed in ${fixes.join(", ")}${p.unfixed ? " (one advisory has no fix published)" : ""}`;
  });
  const more = byPackage.size > MAX ? `; +${byPackage.size - MAX} more` : "";
  return `To fix, raise each to the fixed version or later — ${parts.join("; ")}${more}.`;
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
