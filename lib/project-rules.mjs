// What the gate blocks on in this project, and the accepted ways to satisfy each rule, written by
// `wolfproof init` into the AGENTS.md stanza so a builder meets the rule before writing the code.
// The fixes are the ones the findings themselves give (agent/authentication.mjs's idioms,
// agent/sast-fixes.mjs, lib/fix-hints.mjs), and each of those is held by a test to a form the check
// accepts. Only what is detected in the project is named: a Go project is not told about Flask.
import { authenticationAdvice } from "../agent/authentication.mjs";
import { sastTargets } from "../agent/sast.mjs";
import { SAST_FIXES, LANGUAGE_NAME, languageOfFile } from "../agent/sast-fixes.mjs";

const INJECTION = [
  ["SQL injection", "a query"],
  ["command injection", "a shell command"],
  ["path traversal", "a file path"],
  ["SSRF", "the host of an outbound request"],
];

/** The section, as Markdown, for the project as it stands. */
export function projectRules(projectDir) {
  const auth = authenticationAdvice(projectDir);
  const langs = [...new Set(sastTargets(projectDir).map(languageOfFile).filter(Boolean))].sort();
  const out = ["### What the gate blocks on here", ""];
  const found = [
    ...new Set([
      ...auth.map((a) => (a.framework ? `${a.language} (${a.framework})` : a.language)),
      ...langs.map((l) => LANGUAGE_NAME[l]).filter((n) => !auth.some((a) => a.language === n)),
    ]),
  ];
  out.push(
    found.length
      ? `Written by \`wolfproof init\` for what it found here: ${found.join(", ")}. Run \`wolfproof init --upgrade\` after adding a language or framework.`
      : "Written by `wolfproof init`, which found no source in a language it reads yet. Run `wolfproof init --upgrade` once there is some, for the forms each rule accepts in it."
  );
  out.push("");

  out.push(
    "**Every endpoint requires a caller identity.** An endpoint anyone who can reach the service can call blocks, route by route; " +
      "health and readiness probes are exempt, and so is an endpoint whose job is to issue a credential."
  );
  for (const a of auth) out.push(`- ${a.framework ? `${a.language}, ${a.framework}` : a.language}: ${a.idiom}.`);
  out.push("");

  out.push("**Request data never builds a query, a shell command, a file path or an outbound host.**");
  for (const l of langs) {
    const forms = INJECTION.filter(([c]) => SAST_FIXES[c][l]).map(([c, what]) => {
      const { example, note } = SAST_FIXES[c][l];
      return `${what}: \`${example}\`${note ? `, ${note}` : ""}`;
    });
    if (forms.length) out.push(`- ${LANGUAGE_NAME[l]} — ${forms.join("; ")}.`);
  }
  out.push("");

  out.push(
    "**No credential in the source**, whole or assembled from pieces. Read it from the environment or a secret " +
      "manager at run time. One that was committed is in the history: rotate it."
  );
  out.push("");
  out.push(
    "**No dependency at a version with a known high or critical vulnerability** (one with no severity score counts as high). " +
      "The finding names the version that fixes it. Commit a lockfile beside each manifest that declares dependencies, " +
      "or pin every version exactly where the manifest allows it: without that, what installs is not what was checked."
  );
  return out.join("\n");
}
