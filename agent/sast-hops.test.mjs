// Injection through a project helper (sast-hops.mjs, docs/candidate-rules.md #22). Its own file so
// node runs it beside sast.test.mjs rather than after it: each case is two or three Semgrep runs, and
// in one file the injection tests had grown from 47 to 103 seconds, past the gate's own 120-second
// limit for this repository's suite.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from "fs";
import { spawnSync } from "child_process";
import { tmpdir } from "os";
import path from "path";

import { sastFailures } from "./sast.mjs";
import { mentionOf, loadTaintRules, hopEntries, hopRules, hopResults, patternRules, withoutRefused } from "./sast-hops.mjs";
import { setting } from "../lib/settings.mjs";

const haveSemgrep = spawnSync("semgrep", ["--version"], { env: { ...process.env, SEMGREP_ENABLE_VERSION_CHECK: "0" } }).status === 0;
const required = setting(process.env, "REQUIRE_SCANNERS") === "1";
const scanner = (name, fn) =>
  test(name, { skip: !haveSemgrep && !required && "semgrep not installed" }, () => {
    assert.ok(haveSemgrep, "WOLFPROOF_REQUIRE_SCANNERS is set and semgrep is not on PATH");
    fn();
  });

function project(files) {
  const dir = mkdtempSync(path.join(tmpdir(), "sast-"));
  for (const [rel, body] of Object.entries(files)) {
    mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    writeFileSync(path.join(dir, rel), body);
  }
  return dir;
}
const within = (files, fn) => {
  const d = project(files);
  try {
    return fn(d);
  } finally {
    rmSync(d, { recursive: true, force: true });
  }
};

// ---------------------------------------------------------------------------------------------

// WebGoat's SQL lessons: the handler hands the request parameter to a helper in the same class, and
// only the helper builds and runs the query. Before the helper hops this was an advisory.
scanner("a request parameter passed to a same-class helper that runs SQL blocks, naming the helper", () => {
  const lesson = `package lessons;
import java.sql.*;
public class Lesson5a {
  @PostMapping("/SqlInjection/assignment5a")
  public AttackResult completed(@RequestParam String account, @RequestParam String operator) {
    return injectableQuery(account + " " + operator);
  }
  protected AttackResult injectableQuery(String accountName) {
    String query = "";
    try (Connection connection = dataSource.getConnection()) {
      query = "SELECT * FROM user_data WHERE last_name = '" + accountName + "'";
      try (Statement statement = connection.createStatement()) {
        ResultSet results = statement.executeQuery(query);
      }
    }
    return null;
  }
}
`;
  // Another class with a method of the same name, reached through an object: it could be either.
  const other = `package lessons;
public class Mitigation {
  @PostMapping("/SqlOnlyInputValidation")
  public AttackResult attack(@RequestParam String userId) {
    return lesson.injectableQuery(userId);
  }
  @PostMapping("/relay")
  public AttackResult viaRelay(@RequestParam String userId) {
    return relay(userId);
  }
  // A helper whose only path to a sink is a call through an object: not summarised, so its callers
  // are not reported through it -- the object could be anything.
  AttackResult relay(String id) {
    return lesson.injectableQuery(id);
  }
}
`;
  const { failures, advisories } = within({ "src/Lesson5a.java": lesson, "src/Mitigation.java": other }, (d) => sastFailures(d));
  assert.equal(failures.length, 1, JSON.stringify(failures));
  assert.match(failures[0], /^sast: SQL injection — request data is built into a SQL statement, through a call to a project helper: src\/Lesson5a\.java:6 \(via injectableQuery\(\) at src\/Lesson5a\.java:8\)\./);
  const via = advisories.find((a) => /through a call to a project helper/.test(a));
  assert.ok(via, advisories.join("\n"));
  assert.match(via, /not blocking — the call is through an object whose type is not known here/);
  assert.match(via, /src\/Mitigation\.java:5 \(via injectableQuery\(\) at src\/Lesson5a\.java:8\)/);
  assert.doesNotMatch(advisories.join("\n") + failures.join("\n"), /relay\(\)/);
});

scanner("helpers of helpers across files block; a sanitised helper, a constant argument and a twice-defined name do not", () => {
  const files = {
    "app/db.py":
      "def run_query(db, name):\n    q = \"SELECT * FROM users WHERE name = '\" + name + \"'\"\n    return db.execute(q)\n\n" +
      "def by_id(db, n):\n    return db.execute(\"SELECT * FROM t WHERE id = \" + str(int(n)))\n\n" +
      "def lookup(db, who):\n    return run_query(db, who)\n",
    "app/routes.py":
      "from flask import request\nfrom app.db import lookup, by_id, run_query\nfrom app.cache import purge\n\n" +
      "@app.route('/u')\ndef user():\n    return lookup(db, request.args.get('n'))\n\n" +
      "@app.route('/id')\ndef by_number():\n    return by_id(db, request.args.get('id'))\n\n" +
      "@app.route('/fixed')\ndef fixed():\n    return run_query(db, 'admin')\n\n" +
      "@app.route('/purge')\ndef purge_route():\n    return purge(db, request.args.get('k'))\n\n" +
      "@app.route('/w')\ndef w():\n    return wrapper(db, request.args.get('w'))\n\n" +
      "@app.route('/page')\ndef page():\n    return main.render(db, request.args.get('p'))\n\n" +
      "@app.route('/both')\ndef both():\n    return db.execute(\"SELECT 1 WHERE a = '\" + request.args['b'] + \"'\") or run_query(db, request.args['b']) or repo.lookup(db, request.args['b'])\n",
    // purge is defined twice, and only one definition injects: a bare call cannot say which it reaches.
    "app/cache.py": "def purge(db, key):\n    return db.execute(\"DELETE FROM cache WHERE k = '\" + key + \"'\")\n",
    "app/memo.py": "def purge(db, key):\n    return memo.pop(key)\n",
    // A wrapper the route reaches surely, around a call that is not sure: the chain is only as sure as
    // its weakest link.
    "app/svc.py": "def wrapper(db, k):\n    return purge(db, k)\n",
    // Two modules named main, and only one main.render injects: main.render(...) could be either.
    "app/a/main.py": "def render(db, page):\n    return db.execute(\"SELECT body FROM pages WHERE slug = '\" + page + \"'\")\n",
    "app/b/main.py": "def render(db, page):\n    return templates[page]\n",
  };
  const { failures, advisories } = within(files, (d) => sastFailures(d));
  assert.equal(failures.length, 1, JSON.stringify(failures));
  assert.match(failures[0], /[:,] app\/routes\.py:7 \(via lookup\(\) at app\/db\.py:8 → run_query\(\) at app\/db\.py:1\)\./);
  assert.doesNotMatch(failures[0], /routes\.py:11|routes\.py:15/, "int() sanitises by_id; a literal is not request data");
  assert.match(advisories.join("\n"), /app\/routes\.py:19 \(via purge\(\) at app\/cache\.py:1\)/);
  assert.match(advisories.join("\n"), /app\/routes\.py:23 \(via wrapper\(\) at app\/svc\.py:1 → purge\(\) at app\/cache\.py:1\)/);
  assert.match(advisories.join("\n"), /app\/routes\.py:27 \(via render\(\) at app\/a\/main\.py:1\)/);
  // A line that already blocks for SQL injection is reported once, not again through the helper.
  assert.equal(failures[0].match(/app\/routes\.py:31/g)?.length, 1, failures[0]);
  // ...and the call through an object on that line is not an advisory as well.
  assert.doesNotMatch(advisories.join("\n"), /app\/routes\.py:31/);
});

// RailsGoat's shape: a controller passes an upload to a class method on a model, which passes it on
// to another, which interpolates its file name into a shell command.
scanner("a call through the class that defines the helper blocks, two hops deep", () => {
  const files = {
    "app/models/benefits.rb":
      "class Benefits < ApplicationRecord\n  def self.save(file, backup = false)\n    make_backup(file, backup) if backup == \"true\"\n  end\n\n" +
      "  def self.make_backup(file, full_file_name)\n    system(\"cp #{full_file_name} bak_#{file.original_filename}\")\n  end\nend\n",
    "app/controllers/benefit_forms_controller.rb":
      "class BenefitFormsController < ApplicationController\n  def upload\n    file = params[:benefits][:upload]\n    Benefits.save(file, params[:benefits][:backup])\n  end\nend\n",
  };
  const { failures } = within(files, (d) => sastFailures(d));
  assert.equal(failures.length, 1, JSON.stringify(failures));
  assert.match(failures[0], /^sast: command injection — /);
  assert.match(failures[0], /app\/controllers\/benefit_forms_controller\.rb:4 \(via save\(\) at app\/models\/benefits\.rb:2 → make_backup\(\) at app\/models\/benefits\.rb:6\)/);
});

// The value passed by name, which the positional call patterns missed outright -- not even an
// advisory. Python, Kotlin, C# and PHP 8 all have named arguments, and each is matched in any order.
scanner("a helper called with the value as a named argument blocks; a named argument to a safe parameter does not", () => {
  const files = {
    "py/app.py":
      "from flask import request\n\ndef run_query(db, name):\n    return db.execute(\"SELECT * FROM u WHERE n = '\" + name + \"'\")\n\n" +
      "@app.route('/k')\ndef k():\n    return run_query(db, name=request.args['n'])\n\n" +
      "@app.route('/safe')\ndef safe():\n    return run_query(db=request.args['d'], name='admin')\n",
    "kt/Routes.kt":
      "fun findUser(conn: Connection, name: String) = conn.createStatement().executeQuery(\"SELECT * FROM u WHERE n = '\" + name + \"'\")\n\n" +
      "fun Route.users() {\n    get(\"/u\") {\n        findUser(name = call.parameters[\"n\"]!!, conn = conn)\n    }\n}\n",
    "cs/Users.cs":
      "class Users {\n  static object Find(SqlConnection conn, string name) { return new SqlCommand(\"SELECT * FROM u WHERE n = '\" + name + \"'\", conn); }\n" +
      "  static void Map(WebApplication app) {\n    app.MapGet(\"/u\", (HttpRequest Request) => Find(name: Request.Query[\"n\"], conn: conn));\n  }\n}\n",
    "php/users.php":
      "<?php\nfunction find_user($conn, $name) { return mysqli_query($conn, \"SELECT * FROM u WHERE n = '\" . $name . \"'\"); }\n" +
      "find_user(name: $_GET['n'], conn: $conn);\n",
  };
  const { failures } = within(files, (d) => sastFailures(d));
  const sql = failures.find((f) => /^sast: SQL injection/.test(f)) || "";
  assert.match(sql, /py\/app\.py:8 \(via run_query\(\) at py\/app\.py:3\)/);
  assert.match(sql, /kt\/Routes\.kt:5 \(via findUser\(\) at kt\/Routes\.kt:1\)/);
  assert.match(sql, /cs\/Users\.cs:4 \(via Find\(\) at cs\/Users\.cs:2\)/);
  assert.match(sql, /php\/users\.php:3 \(via find_user\(\) at php\/users\.php:2\)/);
  assert.doesNotMatch(sql, /py\/app\.py:12/, "db= is not the parameter that reaches the query");
});

// Two things the calibration set taught. NetBox names Django migrations 0096_multi_protocol_services,
// which no pattern can spell as a module, and one such helper made the whole check could-not-run.
// Lemmy builds a URL from configuration and puts request data only in its query, and SSRF through a
// helper -- which cannot see whether its caller fixed the host -- blocked falsely three times.
scanner("a helper in a module no pattern can name is still followed; SSRF through a helper is an advisory", () => {
  const files = {
    "app/migrations/0096_backfill.py": "def backfill(db, table):\n    return db.execute(\"UPDATE \" + table + \" SET x = 1\")\n",
    // A keyword passes the identifier test and still cannot be a pattern: its rule is dropped, not the check.
    "app/lambda.py": "def purge_all(db, scope):\n    return db.execute(\"DELETE FROM t WHERE scope = '\" + scope + \"'\")\n",
    "app/fetch.py": "import requests\n\ndef fetch_json(url):\n    return requests.get(url).json()\n",
    "app/views.py":
      "from flask import request\n\n@app.route('/b')\ndef b():\n    return backfill(db, request.args['t'])\n\n" +
      "@app.route('/f')\ndef f():\n    return fetch_json(CONFIG_BASE + '/items?q=' + request.args['q'])\n\n" +
      "@app.route('/p')\ndef p():\n    return purge_all(db, request.args['s'])\n",
  };
  const r = within(files, (d) => sastFailures(d));
  assert.equal(r.couldNotRun, undefined, JSON.stringify(r.couldNotRun));
  assert.equal(r.failures.length, 1, JSON.stringify(r.failures));
  assert.match(r.failures[0], /^sast: SQL injection — .*app\/views\.py:5 \(via backfill\(\) at app\/migrations\/0096_backfill\.py:1\)/);
  assert.match(r.failures[0], /app\/views\.py:13 \(via purge_all\(\) at app\/lambda\.py:1\)/);
  assert.match(r.advisories.join("\n"), /\(SSRF, not blocking — the call is through .*\): app\/views\.py:9 \(via fetch_json\(\) at app\/fetch\.py:3\)/);
});

// A helper's parameters are its sources where they are declared, not every use of the name in its
// body: a helper that overwrites the parameter before the sink does not inject what it was given.
// Matching every use was also what made the first pass take minutes on a minified bundle, whose
// nested functions all name their parameters e, t and n (flaskbb's static/app.js: 353 s under the
// summary rules, 7.5 s under the shipped ones).
scanner("a helper that overwrites its parameter before the sink is not a sink; one that passes it through is", () => {
  const app = `import os
from flask import Flask, request
app = Flask(__name__)

def overwrites(cmd):
    cmd = "ls"
    os.system(cmd)

def passes(cmd):
    os.system(cmd)

@app.get("/a")
def a():
    overwrites(request.args["c"])
    return "ok"

@app.get("/b")
def b():
    passes(request.args["c"])
    return "ok"
`;
  within({ "app.py": app }, (dir) => {
    const r = sastFailures(dir);
    assert.equal(r.failures.length, 1, r.failures.join("\n"));
    assert.match(r.failures[0], /^sast: command injection — .*: app\.py:19 \(via passes\(\) at app\.py:9\)\./);
    assert.doesNotMatch(r.failures[0], /app\.py:14/);
  });
});

// A file over semgrep's 1 MB is scanned as a copy without its longest literals (writeCopies). The
// helper pass reads the same copy, so a helper defined after a replaced literal is where the result's
// offsets say it is.
scanner("a helper defined after a literal semgrep was given without its text is still followed", () => {
  const app = (pre) =>
    `${pre}import os\nfrom flask import Flask, request\napp = Flask(__name__)\ndef run_it(cmd):\n    os.system(cmd)\n` +
    `@app.route("/ping")\ndef ping():\n    run_it("ping " + request.args["host"])\n    return "ok"\n`;
  const blob = `BLOB = """${"QUJDRGVm".repeat(150 * 1024)}"""\n`;
  for (const [pre, at] of [["", "app.py:8 (via run_it() at app.py:4)"], [blob, "app.py:9 (via run_it() at app.py:5)"]]) {
    within({ "app.py": app(pre) }, (d) => {
      const r = sastFailures(d);
      assert.ok(r.failures.some((f) => f.includes(`through a call to a project helper: ${at}`)), JSON.stringify(r.failures));
    });
  }
  // JavaScript, with the literal before the helper, and with the helper between two.
  const big = (n) => `const BLOB${n} = "${"QUJDRGVm".repeat(n * 128)}";\n`;
  const head = `const { exec } = require("child_process");\nconst express = require("express");\nconst app = express();\n`;
  const helper = `function runIt(cmd) {\n  return exec(cmd);\n}\n`;
  const route = `app.get("/ping", (req, res) => {\n  runIt("ping " + req.query.host);\n  res.send("ok");\n});\napp.listen(3000);\n`;
  for (const [body, at] of [
    [head + helper + route, "server.js:8 (via runIt() at server.js:4)"],
    [head + big(1200) + helper + route, "server.js:9 (via runIt() at server.js:5)"],
    [head + big(600) + helper + big(601) + route, "server.js:10 (via runIt() at server.js:5)"],
  ]) {
    within({ "server.js": body }, (d) => {
      const r = sastFailures(d);
      assert.ok(r.failures.some((f) => f.includes(`through a call to a project helper: ${at}`)), JSON.stringify(r.failures));
    });
  }
});

scanner("a helper in C is followed from C++, and one in a header from C", () => {
  const helper = (name) => `#include <stdlib.h>\nvoid ${name}(char *cmd) { system(cmd); }\n`;
  const caller = (name) => `#include <stdlib.h>\nint main(void) {\n  ${name}(getenv("QUERY_STRING"));\n  return 0;\n}\n`;
  within({ "run.c": helper("run_c"), "main.cpp": caller("run_c"), "run.hpp": helper("run_hpp"), "other.c": caller("run_hpp") }, (d) => {
    const { failures } = sastFailures(d);
    assert.equal(failures.length, 1);
    assert.match(failures[0], /main\.cpp:3 \(via run_c\(\)/);
    assert.match(failures[0], /other\.c:3 \(via run_hpp\(\)/);
  });
});

test("a file that could call a helper is found by the name and a bracket, in time that grows with the file", () => {
  const holds = (lang, text) => mentionOf(["go", "run", "$r"], lang).test(text);
  for (const text of ["run(x)", "run (x)", "run?.(x)", "$r(x)", "run<T>(x)", "run<{ a: b }>(x)", "run?.<T>(x)"]) assert.ok(holds("typescript", text), text);
  assert.ok(holds("rust", "run::<T>(x)"));
  for (const text of ["rerun(x)", "run.x(y)", "runs(x)", "$run(x)", "run = x", "run::go2(x)"]) assert.ok(!holds("typescript", text), text);
  for (const lang of ["python", "ruby", "php", "go", "java"]) assert.deepEqual([holds(lang, "run(x)"), holds(lang, "run < x")], [true, false], lang);
  assert.equal(mentionOf([], "go"), null);
  const start = performance.now();
  for (const text of ["run<", "run ", "run::", "run?.", `run${" ".repeat(500)}`]) assert.equal(mentionOf(["run"], "python").test(text.repeat(2e6 / text.length)), false);
  assert.ok(performance.now() - start < 5000);
});

scanner("a helper called with type arguments, in a file that never calls it without, is followed", () => {
  const files = {
    "H.cs": 'public class H {\n  public static void RunCs<T>(string cmd) { Process.Start("sh", cmd); }\n}\n',
    "A.cs": 'public class A : Controller {\n  public IActionResult Get() { H.RunCs<int>(Request.Query["a"]); return Ok(); }\n}\n',
    "h.kt": "fun <T> runKt(cmd: String) { Runtime.getRuntime().exec(cmd) }\n",
    "a.kt": 'fun doGet(request: HttpServletRequest) {\n  runKt<Map<String, Int>>(request.getParameter("a"))\n}\n',
    "h.cpp": "#include <cstdlib>\ntemplate <typename T> void runCpp(const char *cmd) { system(cmd); }\n",
    "a.cpp": '#include <cstdlib>\nint main() { runCpp<int>(getenv("QUERY_STRING")); return 0; }\n',
    "b.h": '#include <cstdlib>\ninline int go() { runCpp<int>(getenv("QUERY_STRING")); return 0; }\n',
    "h.rs": 'use std::process::Command;\npub fn run_rs<T>(cmd: String) { Command::new("sh").arg("-c").arg(cmd).output(); }\n',
    "a.rs": "use axum::extract::Query;\nasync fn h(Query(q): Query<String>) { run_rs::<i32>(q); }\n",
    "h.ts": 'import { exec } from "child_process";\nexport function runTs<T>(x: string) { exec(x); }\nexport function runObj<T>(x: string) { exec(x); }\n',
    "a.ts": 'import { runTs } from "./h";\napp.get("/x", (req, res) => { runTs<string>(req.query.a); });\n',
    "b.ts": 'import { runObj } from "./h";\napp.get("/x", (req, res) => { runObj<{ a: string; b: number }>(req.query.a); });\n',
  };
  within(files, (d) => {
    const { failures } = sastFailures(d);
    for (const at of ["A\\.cs:2 \\(via RunCs", "a\\.kt:2 \\(via runKt", "a\\.cpp:2 \\(via runCpp", "b\\.h:2 \\(via runCpp", "a\\.ts:2 \\(via runTs", "b\\.ts:2 \\(via runObj", "a\\.rs:2 \\(via run_rs"]) assert.match(failures.join("\n"), new RegExp(at));
  });
  // What is passed is not request data, so it is quiet.
  within({ ...files, "A.cs": files["A.cs"].replace('Request.Query["a"]', '"ls"'), "a.kt": "", "a.cpp": "", "b.h": "", "a.ts": "", "b.ts": "", "a.rs": "" }, (d) => assert.deepEqual(sastFailures(d).failures, []));
});

// Semgrep gives a result's offset in bytes: past enough characters outside ASCII, the sink in the first
// run() read as one in the second.
scanner("two helpers of one name are told apart below text that is not ASCII", () => {
  const app = `# ${"é".repeat(300)}
import os
from flask import request
class A:
    def run(self, x):
        os.system(x)
    @app.route('/')
    def h(self):
        self.run(request.args['a'])
class B:
    def run(self, x):
        os.system("b " + x)
`;
  within({ "app.py": app }, (d) => {
    const { failures } = sastFailures(d);
    assert.equal(failures.length, 1);
    assert.match(failures[0], /app\.py:9 \(via run\(\) at app\.py:5\)/);
  });
});

// Semgrep follows request data through a file again for every rule. With a rule for each helper, the
// helper passes over this repository's own files grew past the time a gate run allows them.
const base = new Map(loadTaintRules().map((r) => [r.id, r]));
const helper = (name, more = {}) => ({ base: "javascript-command-injection", lang: "javascript", name, param: "x", index: 0, shift: 0, cls: null, file: "/p/a.js", ...more });
const inRule = (rules, id) => rules.find((r) => r.id === id);

test("a pass's rules do not grow with its helpers, and every way of calling each helper is a sink once", () => {
  const entries = hopEntries(Array.from({ length: 120 }, (_, i) => helper(`run${i}`)), base, 1);
  const { rules, sinks } = hopRules(entries);
  assert.equal(entries.length, 360);
  assert.equal(rules.length, 9, "120 helpers, 40 to a rule, in the three things a pass looks for");
  assert.deepEqual([...sinks.values()].flat(2).map((e) => e.id).sort(), entries.map((e) => e.id).sort());
  for (const [id, list] of sinks) {
    assert.equal(inRule(rules, id)["pattern-sinks"].length, list.length);
    assert.equal(new Set(list.flat().map((e) => `${e.form} ${e.next}`)).size, 1);
  }
  const mixed = hopEntries([helper("a"), helper("b")], base, 1).filter((e) => !e.next && e.form === (e.summary.name === "a" ? "bare" : "receiver"));
  assert.deepEqual(hopRules(mixed).rules.map((r) => r.severity), ["ERROR", "WARNING"], "a call on an object is not in a rule with a bare one");
  const py = (name, base) => helper(name, { base, lang: "python", file: "/p/db.py" });
  const kinds = hopRules(hopEntries([py("run", "python-command-injection"), py("ask", "python-sql-injection")], base, 1));
  assert.equal(kinds.rules.length, 10, "a rule for each of two injections, called bare, by module, and on an object, and two of those for the next pass");
  assert.deepEqual(new Set(rules.map((r) => `${r.severity} ${/--summary$/.test(r.id)}`)), new Set(["ERROR false", "WARNING false", "INFO true"]));
});

test("two helpers that one call's argument could be for are not sinks of one rule; two called alike are one sink", () => {
  const together = (a, b) => {
    const { sinks } = hopRules(hopEntries([a, b], base, 1).filter((e) => e.form === "bare" && !e.next));
    return [sinks.size, [...sinks.values()].flat().length];
  };
  assert.deepEqual(together(helper("run"), helper("run", { file: "/p/b.js" })), [1, 1], "alike in two files");
  assert.deepEqual(together(helper("run"), helper("run", { index: 1 })), [1, 2], "another argument");
  assert.deepEqual(together(helper("run"), helper("run", { hidden: true })), [2, 2], "a private method of the name");
  const py = (more) => helper("run", { base: "python-command-injection", lang: "python", file: "/p/a.py", ...more });
  assert.deepEqual(together(py(), py({ index: 1 })), [2, 2], "run(1, x=v) names the argument either could mean");
  assert.deepEqual(together(py(), { ...py({ index: 1 }), name: "go" }), [1, 2]);
  const [{ "pattern-sinks": calls }] = hopRules(hopEntries([helper("a$X")], base, 1)).rules;
  assert.equal(calls[0].patterns[0]["pattern-either"][0].pattern, "a$X($HOPARG_00, ...)");
});

// Semgrep refuses every rule over one such pattern, and names one of a rule's at a time.
scanner("helpers in many modules no pattern can name are all followed, and so are the others beside them", () => {
  const modules = ["lambda", "class", "import", "global", "with", "yield", "async"];
  const files = Object.fromEntries(modules.map((m) => [`app/${m}.py`, `import os\ndef run_${m}(x):\n    os.system("ls " + x)\n`]));
  const calls = [...modules, "plain"].map((m) => `    run_${m}(request.args["v"])\n`).join("");
  files["app/views.py"] = `import os\nfrom flask import request\ndef run_plain(x):\n    os.system("ls " + x)\n@app.route("/")\ndef view():\n${calls}`;
  files["app/z.py"] = `import os\nfrom flask import request\nrun_plain(request.args["v"])\ndef g( { ) }:\n    x = = 3\n`; // read in part, see PARTLY
  const r = within(files, (d) => sastFailures(d));
  assert.equal(r.couldNotRun, undefined, JSON.stringify(r.couldNotRun));
  assert.match(r.advisories.join("\n"), /could not be fully parsed.*app\/z\.py/);
  for (const m of [...modules, "plain"]) assert.match(r.failures.join("\n"), new RegExp(`via run_${m}\\(\\)`), m);
});

// What Semgrep refuses a pattern with: a name the language keeps for itself. A file it reads only in part
// comes after that in its errors, and then it exits 0 as if nothing had been refused.
// It passes request data to a helper, or Semgrep would not parse it in the helper pass.
const PARTLY = {
  php: '<?php\nplain($_GET["a"]);\nfunction g( { ) }\n$x = = 3;\n',
  rb: 'plain(params[:a])\ndef g(\n  x = = 3\nend end )\n',
  js: 'plain(req.query.a);\nfunction g( { ) }\nconst x = = 3;\n',
  ts: 'plain(req.query.a);\nfunction g( { ) }\nconst x = = 3;\n',
  cs: 'class G { void f() { plain(Request.Query["a"]); } void g( { ) } int x = = 3; }\n',
};
const REFUSED = {
  php: {
    names: ["list", "print", "isset", "plain", "other"],
    text: (names) => `<?php\nclass A {\n${names.map((n) => `  static function ${n}($x) { system("ls " . $x); }\n`).join("")}  function go() {\n${names.map((n, i) => `    ${["$this->", "self::", "A::"][i % 3]}${n}($_GET["a"]);\n`).join("")}  }\n}\n`,
  },
  rb: {
    names: ["class", "plain", "other"],
    text: (names) => `class AController < ApplicationController\n${names.map((n) => `  def ${n}(x)\n    system("ls #{x}")\n  end\n`).join("")}  def index\n${names.map((n) => `    self.${n}(params[:a])\n`).join("")}  end\nend\n`,
  },
  js: {
    names: ["class", "var", "plain", "other"],
    text: (names) => `const { exec } = require("child_process");\nclass A {\n${names.map((n) => `  ${n}(x) { exec("ls " + x); }\n`).join("")}  go(req) {\n${names.map((n) => `    this.${n}(req.query.a);\n`).join("")}  }\n}\n`,
  },
  cs: {
    names: ["async", "plain", "other"],
    text: (names) => `using System.Diagnostics;\nusing Microsoft.AspNetCore.Mvc;\npublic class A : Controller {\n${names.map((n) => `  void ${n}(string x) { Process.Start("/bin/sh", "-c " + x); }\n`).join("")}  [HttpGet]\n  public IActionResult Go() {\n${names.map((n) => `    this.${n}(Request.Query["a"]);\n`).join("")}    return Ok();\n  }\n}\n`,
  },
};
REFUSED.ts = { names: REFUSED.js.names, text: (names) => REFUSED.js.text(names).replace("(x)", "(x: string)") };
for (const [ext, { names, text }] of Object.entries(REFUSED)) {
  scanner(`a helper named as ${ext} code keeps for itself takes no other helper with it, beside a file read in part or not`, () => {
    for (const partly of [false, true]) {
      const r = within({ [`a_controller.${ext}`]: text(names), ...(partly ? { [`z.${ext}`]: PARTLY[ext] } : {}) }, (d) => sastFailures(d));
      assert.equal(r.couldNotRun, undefined, JSON.stringify(r.couldNotRun));
      if (partly) assert.match(r.advisories.join("\n"), new RegExp(`could not be fully parsed.*z\\.${ext}`), "the file was to be read in part");
      for (const n of names) assert.match(r.failures.join("\n"), new RegExp(`via ${n}\\(\\)`), `${n}, partly: ${partly}`);
    }
  });
}

scanner("a helper whose parameter reaches the shell in another function, through a variable they share, is followed", () => {
  const app = (more = "") => `const { exec } = require("child_process");
function setup(app) {
  let kept = "";
  const flush = () => { exec("ls " + kept); };
  const keep = (dir) => { kept = dir; flush(); };
  app.get("/a", (req, res) => { keep(req.query.dir); });
}
${more}`;
  const read = (text) => within({ "app.js": text }, (d) => sastFailures(d));
  const one = read(app());
  assert.equal(one.couldNotRun, undefined, JSON.stringify(one.couldNotRun));
  assert.match(one.failures.join("\n"), /app\.js:6 \(via keep\(\) at app\.js:5\)/);
  // Another with that name and another parameter is not the one.
  assert.match(read(app("function keep(name) { return name; }\n")).failures.join("\n") + "", /via keep\(\) at app\.js:5/);
  // Two with that name and parameter: which one Semgrep means is not known, and that is said.
  const two = read(app("function other() { const keep = (dir) => dir.length; return keep; }\n"));
  assert.match(two.couldNotRun.join("\n"), /definition could not be read.*: keep in app\.js\./);
});

scanner("a method looked for by its name is that method, of that class", () => {
  const files = {
    "a.php": '<?php\nclass A {\n  static function print($x) { system("ls " . $x); }\n  static function printed($x) { echo_safe($x); }\n}\n',
    "b.php": '<?php\nclass B { static function print($x) { return strlen($x); } }\nA::printed($_GET["a"]);\nB::print($_GET["a"]);\nprint($_GET["a"]);\nA::print($_GET["b"]);\n',
  };
  const r = within(files, (d) => sastFailures(d));
  assert.deepEqual(r.failures.join("\n").match(/b\.php:\d+/g), ["b.php:6"]);
});

test("a pattern Semgrep cannot read is left out wherever it is, or looked for by name, and nothing else is", () => {
  const py = (name, more) => helper(name, { base: "python-command-injection", lang: "python", ...more });
  const say = (...patterns) => patterns.map((p) => `Rule parse error in rule tmp.pattern-3:\n Invalid pattern for Python: Stdlib.Parsing.Parse_error\n----- pattern -----\n${p}\n----- end pattern -----\n`);
  const entries = hopEntries([py("run", { file: "/p/lambda.py" }), py("go", { file: "/p/b.py" }), py("run", { file: "/p/c.py" })], base, 1);
  const patterns = (list) => list.map((e) => `${e.summary.file} ${e.form} ${e.next}: ${e.patterns.join(" | ")}`);

  // Refused with any name after it: left out, and an entry with nothing else in it too.
  const lambda = entries.filter((e) => e.form === "qualified" && e.summary.file === "/p/lambda.py");
  assert.equal(lambda.length, 2);
  const all = lambda[0].patterns;
  const gone = withoutRefused(entries, say(...all, ...all.map((p) => p.replace(".run(", ".$HOPNAME("))));
  assert.deepEqual(patterns(gone), patterns(entries.filter((e) => !lambda.includes(e))));
  // One of an entry's patterns: the others stay.
  const one = withoutRefused(entries, say("run($X, ...)"));
  assert.equal(one.length, entries.length);
  assert.ok(one.filter((e) => e.form === "bare" && e.summary.name === "run").every((e) => e.patterns.length === 1 && e.patterns[0] !== "run($X, ...)"));
  // Refused for the name alone: any name, held to that one.
  const named = withoutRefused(entries, say("lambda.run($X, ...)"));
  const { rules } = hopRules(named);
  const either = rules.flatMap((r) => r["pattern-sinks"]).flatMap((s) => s.patterns[0]["pattern-either"]).filter((p) => p.patterns);
  assert.equal(either.length, 2);
  assert.match(either[0].patterns[0].pattern, /^lambda\.\$HOPNAME\(\$HOPARG_\d+, \.\.\.\)$/);
  assert.deepEqual(either[0].patterns[1], { "metavariable-regex": { metavariable: "$HOPNAME", regex: "^run$" } });

  assert.equal(withoutRefused(entries, say("other.run($X, ...)")), null);
  assert.equal(withoutRefused(entries, ["Rule parse error in rule tmp.hop-3: something else"]), null);
  // Asked for once each, with the way of asking by name.
  const asked = patternRules(entries).map((r) => r.pattern);
  assert.equal(new Set(asked).size, asked.length);
  for (const p of [...entries.flatMap((e) => e.patterns), "lambda.$HOPNAME($X, ...)"]) assert.ok(asked.includes(p), p);
});

test("two helpers looked for by name in one class are two sinks", () => {
  const php = (name) => helper(name, { base: "php-command-injection", lang: "php", file: "/p/a.php", cls: "A" });
  const entries = hopEntries([php("list"), php("print")], base, 1).filter((e) => e.form === "qualified" && !e.next);
  const quoted = entries.flatMap((e) => e.patterns).map((p) => `Rule parse error\n----- pattern -----\n${p}\n----- end pattern -----\n`);
  const { sinks } = hopRules(withoutRefused(entries, quoted));
  assert.deepEqual([...sinks.values()].flat().map((s) => s.map((e) => e.summary.name).join()), ["list", "print"]);
});

test("a result is read back to the helper it is for, in the order a rule for each helper gave", () => {
  const summaries = [helper("a", { index: 1 }), helper("b"), helper("a"), helper("b", { file: "/p/b.js" })];
  const entries = hopEntries(summaries, base, 1).filter((e) => e.next);
  const { rules, sinks } = hopRules(entries);
  assert.equal(rules.length, 1);
  const { id, message } = rules[0];
  const said = (n, value, param = "p") => {
    const name = `$HOPARG_${String(n).padStart(2, "0")}`;
    assert.ok(message.includes(name));
    return message.replace("$F", "f").replace("$P", param).replace(name, () => value);
  };
  const at = (path, start, end, text) => ({ check_id: `tmp.${id}`, path, start: { offset: start }, end: { offset: end }, extra: { message: text } });
  const read = (list) => hopResults(list, sinks).map(({ x, entry }) => `${x.path}:${x.start.offset} ${entry.summary.name}${entry.summary.index} ${entry.summary.file}`);
  // The argument's own text can hold what the message is put together with.
  for (const value of ["v", "v~~w", "", "~~$HOPARG_02", "f(() => {\n  g();\n})"]) assert.deepEqual(read([at("/q/z.js", 5, 6, said(0, value))]), ["/q/z.js:5 a1 /p/a.js"], value);
  assert.deepEqual(read([at("/q/z.js", 9, 10, said(2, "v")), at("/q/z.js", 5, 6, said(1, "v")), at("/q/z.js", 5, 7, said(0, "v")), at("/q/z.js", 3, 20, said(2, "v")), at("/q/b.js", 7, 8, said(0, "v"))]), [
    "/q/z.js:3 a0 /p/a.js",
    // Semgrep orders its rules' names as text: hop1-10 before hop1-4.
    "/q/z.js:5 b0 /p/b.js",
    "/q/z.js:5 b0 /p/a.js",
    "/q/z.js:5 a1 /p/a.js",
    "/q/z.js:9 a0 /p/a.js",
    "/q/b.js:7 a1 /p/a.js",
  ]);
  const params = (list) => hopResults(list, sinks).map(({ x }) => x.extra.message.split("~~")[2]);
  assert.deepEqual(params([at("/q/z.js", 5, 6, said(0, "v", "ab")), at("/q/z.js", 5, 6, said(0, "v", "a"))]), ["a", "ab"]);
  assert.equal(read([at("/q/z.js", 5, 6, said(0, "$HOPARG_00"))]).length, 4, "an argument written like one of the names could be any of them");
  assert.deepEqual(read([{ ...at("/q/z.js", 5, 6, said(0, "v")), check_id: "tmp.other" }]), []);
});

scanner("calls inside calls, and to many helpers at once, are each followed to their own helper", () => {
  const many = Array.from({ length: 45 }, (_, i) => `function run${i}(x) { exec("ls " + x); }`);
  const files = {
    "app.js": [
      `const { exec } = require("child_process");`, // 1
      `function outer(a, b) { exec("ls " + a); return b; }`, // 2
      `function inner(a, b) { exec("ls " + b); return a; }`, // 3
      `const a$X = (x) => { exec("ls " + x); };`, // 4
      `app.get("/a", (req, res) => { outer(inner(1, req.query.a), 2); });`, // 5
      `app.get("/b", (req, res) => { inner(req.query.a, 2); });`, // 6
      `app.get("/c", (req, res) => { a$X(req.query.a); });`, // 7
      `app.get("/d", (req, res) => { run44(req.query.a); });`, // 8
      `app.get("/e", (req, res) => { outer(1, req.query.a); });`, // 9
      ...many,
    ].join("\n"),
  };
  const r = within(files, (d) => sastFailures(d));
  assert.equal(r.couldNotRun, undefined, JSON.stringify(r.couldNotRun));
  const found = r.failures.join("\n");
  assert.match(found, /app\.js:5 \(via (?:inner\(\) at app\.js:3|outer\(\) at app\.js:2)\)/);
  assert.match(found, /app\.js:7 \(via a\$X\(\) at app\.js:4\)/);
  assert.match(found, /app\.js:8 \(via run44\(\) at app\.js:54\)/);
  assert.doesNotMatch(found, /app\.js:[69] /);
});
