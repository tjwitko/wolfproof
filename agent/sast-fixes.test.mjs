import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "fs";
import path from "path";
import { fileURLToPath } from "url";
import YAML from "yaml";
import { SAST_FIXES, RULE_SUFFIX, sastFixLine, ruleLanguage } from "./sast-fixes.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const SAMPLES = path.join(HERE, "sast-samples");
const RULES = path.join(HERE, "sast-rules");

// Every rule the gate blocks on, by ID, with its category.
const blockingRules = new Map();
for (const f of readdirSync(RULES)) {
  for (const r of YAML.parse(readFileSync(path.join(RULES, f), "utf8")).rules) {
    if (r.severity === "ERROR") blockingRules.set(r.id, r.metadata?.category);
  }
}

// The line under each `ok:` annotation, per rule ID it names, across the language's sample files.
function okLines(lang) {
  const out = new Map();
  for (const f of readdirSync(SAMPLES).filter((n) => n.startsWith(`${lang}.`))) {
    const lines = readFileSync(path.join(SAMPLES, f), "utf8").split("\n");
    lines.forEach((line, i) => {
      const m = line.match(/(?:#|\/\/)\s*ok:\s*(.+)$/);
      if (!m) return;
      for (const id of m[1].split(",").map((s) => s.trim())) {
        if (!out.has(id)) out.set(id, []);
        out.get(id).push(lines[i + 1] || "");
      }
    });
  }
  return out;
}

test("each example is the line under an ok: annotation for that language's blocking rule of that category", () => {
  let checked = 0;
  for (const [category, byLang] of Object.entries(SAST_FIXES)) {
    for (const [lang, { example }] of Object.entries(byLang)) {
      const id = `${lang}-${RULE_SUFFIX[category]}`;
      assert.equal(blockingRules.get(id), category, `${id} is a blocking rule of category ${category}`);
      const lines = okLines(lang).get(id) || [];
      assert.ok(
        lines.some((l) => l.includes(example)),
        `${category}, ${lang}: \`${example}\` is not the line under any \`ok: ${id}\` in agent/sast-samples`
      );
      checked++;
    }
  }
  assert.ok(checked >= 35, `${checked} examples checked`);
});

test("the fix line names each language the category was found in, and no other", () => {
  assert.equal(ruleLanguage("python-sql-injection--via-helper"), "python");
  assert.equal(ruleLanguage("nonsense-rule"), null);
  const line = sastFixLine("SQL injection", ["python-sql-injection", "go-sql-injection--via-helper", "python-sql-injection"]);
  assert.equal(
    line,
    'In Python: `db.execute("SELECT * FROM users WHERE name = ?", (name,))`. In Go: `db.Query("SELECT * FROM users WHERE name = $1", name)`.'
  );
  assert.doesNotMatch(line, /Java|Ruby|PHP/);
  // A note goes after its example.
  assert.match(sastFixLine("command injection", ["go-command-injection"]), /^In Go: `exec\.Command\("ping", "-c1", host\)`, not `exec\.Command\("sh", "-c", \.\.\.\)`\.$/);
  // A category or language with no example says nothing here; the general remedy is said either way.
  assert.equal(sastFixLine("code injection", ["python-code-injection"]), "");
  assert.equal(sastFixLine("command injection", ["c-command-injection"]), "");
});

// An SSRF example fixes the host, and the value still chooses the path and query on it: `../admin`
// or `x?y=` in an ID reaches another endpoint. So each example says the value is checked too.
test("an SSRF example says the value is checked against an allow-list as well, in every language", () => {
  const langs = Object.keys(SAST_FIXES.SSRF);
  assert.ok(langs.length >= 9, langs.join());
  for (const lang of langs) {
    const line = sastFixLine("SSRF", [`${lang}-ssrf`]);
    assert.match(line, /, with the host fixed, and the value checked against an allow-list \(digits only, for an ID\) so it cannot choose another path or query on that host/, lang);
  }
  // Encoding is named where the standard library has it, with what it does not stop.
  assert.match(sastFixLine("SSRF", ["javascript-ssrf"]), /; encoding it with `encodeURIComponent` stops `\/`, `\?` and `#` but not a bare `\.\.`\.$/);
  assert.match(sastFixLine("SSRF", ["go-ssrf"]), /`url\.PathEscape`/);
  assert.match(sastFixLine("SSRF", ["python-ssrf"]), /`urllib\.parse\.quote\(uid, safe=""\)`/);
  assert.doesNotMatch(sastFixLine("SSRF", ["java-ssrf"]), /encoding/);
});
