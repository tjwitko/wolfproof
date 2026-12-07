// What to do about a blocking finding, said after the control's own answer, where the control's
// answer is cut to fit. The dependency scan and the secret scan are reported as the control
// returned them, sliced to 1,200 characters: past the first few findings the fixed versions and the
// remedy were cut off, so the reader learned that something was wrong and not what to change.
// Text only: nothing here changes what blocks, what is counted, or the exit code.
import path from "path";

const MAX = 15;

/**
 * One line naming, for each vulnerable package, the version that fixes it, as the advisories say.
 * A package with several advisories lists each distinct fixed version: the reader takes the one past
 * all of them. A package no advisory has a fix for says so, rather than going unmentioned.
 */
export function dependencyFixLine(findings) {
  const byPackage = new Map();
  for (const f of findings) {
    const key = `${f.ecosystem}/${f.package}@${f.version}`;
    if (!byPackage.has(key)) byPackage.set(key, { name: `${f.package}@${f.version}`, fixes: new Set(), unfixed: false });
    const p = byPackage.get(key);
    if (f.fixedVersion) p.fixes.add(f.fixedVersion);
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
 * Where each credential is and what to do, when the control's answer was cut before it said so.
 * Empty when the part shown already holds the remedy.
 */
export function secretFixLines(parsed, shown, projectDir) {
  const remedy = parsed?.remediation || "";
  if (remedy && shown.includes(remedy)) return "";
  const findings = parsed?.findings || [];
  const where = findings
    .slice(0, MAX)
    .map((f) => `${f.file ? path.relative(projectDir, path.resolve(projectDir, String(f.file))) || f.file : "?"}${f.startLine ? `:${f.startLine}` : ""}${f.rule ? ` (${f.rule})` : ""}`)
    // A file's name is the repository's text: a control character in it does not get to start a line.
    .map((s) => s.replace(/[\x00-\x1f\x7f]/g, "?"));
  const lines = [];
  if (where.length) lines.push(`Found at: ${where.join(", ")}${findings.length > MAX ? `, +${findings.length - MAX} more` : ""}.`);
  if (remedy) lines.push(remedy);
  return lines.join("\n");
}
