import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, mkdirSync, rmSync, readFileSync } from "fs";
import { tmpdir } from "os";
import path from "path";

import { writeStanza, upgradeStanza } from "./init.mjs";
import { authenticationFailures } from "../agent/authentication.mjs";
import { SAST_FIXES } from "../agent/sast-fixes.mjs";

// What `init` writes about the rules: the forms each accepts, for what it finds in the project and
// nothing else, the same forms the findings give.
function project(files) {
  const dir = mkdtempSync(path.join(tmpdir(), "init-rules-"));
  for (const [rel, body] of Object.entries(files)) {
    mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    writeFileSync(path.join(dir, rel), body);
  }
  return dir;
}
const log = { wrote() {}, ok() {}, left() {}, warn() {}, updated() {} };
const OPTS = { dir: ".", task: null, agents: "AGENTS.md", hook: false, mcp: false, isNew: false, force: [] };
const FLASK = 'from flask import Flask\napp = Flask(__name__)\n\n\n@app.get("/reports")\ndef reports():\n    return "[]"\n';
const GIN = 'package main\n\nimport "github.com/gin-gonic/gin"\n\nfunc main() {\n\tr := gin.Default()\n\tr.Run()\n}\n';
const stanza = (dir) => readFileSync(path.join(dir, "AGENTS.md"), "utf8");
const section = (text) => text.slice(text.indexOf("### What the gate blocks on here"));

test("init names the forms each rule accepts in the languages and frameworks it finds, and no others", () => {
  const dir = project({ "api/app.py": FLASK, "web/main.go": GIN });
  try {
    writeStanza(dir, OPTS, log);
    const rules = section(stanza(dir));
    assert.match(rules, /^### What the gate blocks on here\n\nWritten by `wolfproof init` for what it found here: Python \(Flask\), Go \(Gin\)\./);
    assert.match(rules, /\n- Python, Flask: `@login_required` \(Flask-Login\) under the route decorator/);
    assert.match(rules, /\n- Go, Gin: middleware in the route's chain \(`r\.GET\(path, AuthRequired\(\), handler\)`\)/);
    // Every injection form for the two languages, written as given.
    for (const fixes of Object.values(SAST_FIXES)) {
      for (const lang of ["python", "go"]) assert.ok(rules.includes(`\`${fixes[lang].example}\``), fixes[lang].example);
    }
    assert.ok(rules.includes('`db.Query("SELECT * FROM users WHERE name = $1", name)`'));
    assert.doesNotMatch(rules, /FastAPI|Express|e\.GET|Sinatra|PreparedStatement|pool\.query|\n- (Ruby|Java|PHP) /);
    // The same form the finding gives for the open Flask route.
    const failure = authenticationFailures(dir).failures.find((f) => /accept requests from anyone/.test(f));
    const flaskForm = rules.match(/\n- Python, Flask: (.*)\.\n/)[1];
    assert.ok(failure.includes(flaskForm), failure);
    for (const rule of ["Every endpoint requires a caller identity", "Request data never builds", "No credential in the source", "No dependency at a version with a known high or critical vulnerability"]) {
      assert.ok(rules.includes(rule), rule);
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("with no source yet, init writes the rules and says it found nothing to name forms for", () => {
  const dir = project({ "README.md": "# new\n" });
  try {
    writeStanza(dir, OPTS, log);
    const rules = section(stanza(dir));
    assert.match(rules, /which found no source in a language it reads yet\. Run `wolfproof init --upgrade` once there is some/);
    assert.doesNotMatch(rules, /\n- /, "no language's forms");
    assert.match(rules, /\*\*Every endpoint requires a caller identity\.\*\*/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("init --upgrade after adding a language names it", () => {
  const dir = project({ "api/app.py": FLASK });
  try {
    writeStanza(dir, OPTS, log);
    assert.doesNotMatch(section(stanza(dir)), /Gin/);
    writeFileSync(path.join(dir, "main.go"), GIN);
    const seen = [];
    upgradeStanza(dir, OPTS, { ...log, updated: (m) => seen.push(m) });
    assert.match(section(stanza(dir)), /\n- Go, Gin: /);
    assert.match(section(stanza(dir)), /\n- Python, Flask: /);
    assert.equal(seen.length, 1);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a framework read from the routes alone is named: C# has no file-level marker for a minimal API", () => {
  const dir = project({ "Program.cs": 'var app = WebApplication.CreateBuilder(args).Build();\napp.MapGet("/reports", () => Results.Ok());\napp.Run();\n' });
  try {
    writeStanza(dir, OPTS, log);
    const rules = section(stanza(dir));
    assert.match(rules, /\n- C#, ASP\.NET Core minimal API: `\.RequireAuthorization\(\)` on the endpoint or its group/);
    assert.match(rules, /\n- C# — a query: `FromSqlInterpolated\(/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a task file whose name holds a replacement pattern is written as it is", () => {
  const dir = project({ "api/app.py": FLASK });
  try {
    writeStanza(dir, { ...OPTS, task: "spec$&.txt" }, log);
    assert.match(stanza(dir), /^ {4}.+ \. spec\$&\.txt$/m);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("an example or task name holding a replacement pattern survives --upgrade and a forced rewrite", () => {
  // The Go form's `$1` and a task name's `$&` and `$'`, written into a project that already has a
  // stanza: the new one goes in as written, around text that is left as it was.
  const dir = project({ "web/main.go": GIN, "AGENTS.md": "# House rules\n\n<!-- wolfproof:start v1.21.0 -->\nold\n<!-- wolfproof:end -->\n\n## After\n" });
  const task = "spec$&$'.txt";
  const form = '`db.Query("SELECT * FROM users WHERE name = $1", name)`';
  const check = (what) => {
    const text = stanza(dir);
    assert.ok(text.includes(form), `${what}: the Go form as written`);
    assert.match(text, /^ {4}.+ \. spec\$&\$'\.txt$/m, `${what}: the task name as written`);
    assert.equal((text.match(/wolfproof:start/g) || []).length, 1, `${what}: one stanza`);
    assert.ok(text.startsWith("# House rules\n\n<!-- wolfproof:start v"), `${what}: what comes before is kept`);
    assert.ok(text.endsWith("<!-- wolfproof:end -->\n\n## After\n"), `${what}: what comes after is kept`);
    assert.doesNotMatch(text, /\nold\n/, `${what}: the old stanza is gone`);
  };
  try {
    upgradeStanza(dir, { ...OPTS, task }, log);
    check("--upgrade");
    writeFileSync(path.join(dir, "AGENTS.md"), "# House rules\n\n<!-- wolfproof:start v1.21.0 -->\nold\n<!-- wolfproof:end -->\n\n## After\n");
    writeStanza(dir, { ...OPTS, task, force: ["agents"] }, log);
    check("--force");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("the stanza gives a form's note with its example: an SSRF example is not the whole fix", () => {
  const dir = project({ "web/main.go": GIN });
  try {
    writeStanza(dir, OPTS, log);
    const rules = section(stanza(dir));
    for (const category of ["SSRF", "command injection"]) {
      const { example, note } = SAST_FIXES[category].go;
      assert.ok(note, category);
      assert.ok(rules.includes(`\`${example}\`, ${note}`), category);
    }
    assert.match(rules, /the host of an outbound request: `[^`]+`, with the host fixed, and the value checked against an allow-list/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
