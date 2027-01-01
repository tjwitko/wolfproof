// Which calls count as unread where Semgrep stopped early in some functions of a file and read the others (inCut in
// sast-unread.mjs, stillCut in sast-lost.mjs). Semgrep stops by the clock, so here it is the real one with a stand-in
// before it that takes out what it found in the functions a test names, and says it stopped early in them.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";

import { sastFailures } from "./sast.mjs";
import { setting } from "../lib/settings.mjs";

const found = spawnSync("sh", ["-c", "command -v semgrep"], { encoding: "utf8" }).stdout.trim();
const scanner = (name, fn) =>
  test(name, { skip: !found && setting(process.env, "REQUIRE_SCANNERS") !== "1" && "semgrep not installed" }, () => {
    assert.ok(found, "WOLFPROOF_REQUIRE_SCANNERS is set and semgrep is not on PATH");
    fn();
  });

// STOPS is a list for each scan that follows data, in order, the last for all after it: names of functions, or "" for
// code outside all of them. A function here ends at the first blank line. Searches stop nowhere. "!" and a rule's id is
// that rule running out of time on a file that holds the word LOSES, and "!f()" the first of those for calls to a helper of that name.
// "~" before a name is a function that semgrep stopped early in after it had reported what it does there, and "?" one
// it stopped early in where it was asked the rules for parameters, after those and no others had reported.
const STAND_IN = `#!/usr/bin/env node
const { spawnSync } = require("child_process");
const fs = require("fs");
const args = process.argv.slice(2);
const r = spawnSync(process.env.REAL_SEMGREP, args, { encoding: "utf8", maxBuffer: 1 << 28 });
const configs = args.flatMap((a, i) => (a === "--config" ? [args[i + 1]] : a.startsWith("--config=") ? [a.slice(9)] : []));
const follows = configs.some((c) => fs.statSync(c).isDirectory() || /mode"?\\s*:\\s*"?taint/.test(fs.readFileSync(c, "utf8")));
if (!follows || !r.stdout) {
  process.stdout.write(r.stdout);
  process.stderr.write(r.stderr);
  process.exit(r.status);
}
const doc = JSON.parse(r.stdout);
const all = JSON.parse(process.env.STOPS);
const n = fs.readFileSync(process.env.STOPS_LOG, "utf8").length;
fs.appendFileSync(process.env.STOPS_LOG, ".");
doc.time = { ...doc.time, fixpoint_timeouts: [] };
for (const file of doc.paths.scanned) {
  const text = fs.readFileSync(file, "utf8");
  for (const given of all[Math.min(n, all.length - 1)]) {
    const name = given.replace(/[~?]/, "");
    if (given[0] === "?" && !configs.some((c) => fs.statSync(c).isDirectory() || /--summary/.test(fs.readFileSync(c, "utf8")))) continue;
    if (name[0] === "!") {
      const asked = configs.map((c) => (fs.statSync(c).isDirectory() ? "" : fs.readFileSync(c, "utf8"))).join("\\n");
      // The first scan gives the project's own rules by their directory. Those for a helper have no name of their own.
      const first = configs.some((c) => fs.statSync(c).isDirectory());
      const rules = asked.split(/^ *- id: /m).slice(1);
      const ids = !text.includes("LOSES") ? [] : first && !name.endsWith("()") ? [name.slice(1)] : rules.filter((t) => (name.endsWith("()") ? t.includes(name.slice(1, -1)) && t.startsWith("hop") : t.split("\\n")[0] === name.slice(1))).map((t) => t.split("\\n")[0]).slice(0, 1);
      for (const id of ids) {
        doc.results = doc.results.filter((x) => x.path !== file || !x.check_id.endsWith("." + id));
        doc.errors.push({ code: 2, level: "warn", type: "Timeout", rule_id: "x." + id, path: file, message: "Timeout when running " + id });
      }
      continue;
    }
    const at = name ? text.indexOf(name + "(") : 0;
    if (at < 0) continue;
    const end = name ? (text.indexOf("\\n\\n", at) + 1 || text.length) : text.length;
    if (given[0] !== "~") doc.results = doc.results.filter((x) => x.path !== file || x.start.offset < at || x.start.offset >= end || (given[0] === "?" && x.check_id.endsWith("--summary")));
    const line = text.slice(0, at).split("\\n").length;
    const col = at - (text.lastIndexOf("\\n", at - 1) + 1);
    const place = (c, offset) => ({ line, col: c, offset });
    doc.time.fixpoint_timeouts.push({ error_type: "Fixpoint timeout", severity: "warn", message: "Fixpoint timeout while performing taint analysis at " + file + ":" + line + ":" + col + " [rules: 1, first: x]", location: { path: file, start: place(col + 1, at), end: place(col + 1 + name.length, at + name.length) } });
  }
}
process.stdout.write(JSON.stringify(doc));
process.exit(r.status);
`;

/** What a scan of `files` says of them where semgrep stops early as `stops` has it: { blocks, unread, advised }. */
function scan(files, stops) {
  const dir = mkdtempSync(path.join(tmpdir(), "sast-cut-"));
  const saved = { ...process.env };
  try {
    const [bin, project] = ["bin", "project"].map((d) => path.join(dir, d));
    for (const d of [bin, project]) mkdirSync(d);
    for (const [name, text] of Object.entries(files)) writeFileSync(path.join(project, name), text);
    writeFileSync(path.join(bin, "semgrep"), STAND_IN);
    chmodSync(path.join(bin, "semgrep"), 0o755);
    writeFileSync(path.join(dir, "log"), "");
    Object.assign(process.env, { PATH: `${bin}${path.delimiter}${process.env.PATH}`, REAL_SEMGREP: found, STOPS: JSON.stringify(stops), STOPS_LOG: path.join(dir, "log") });
    const r = sastFailures(project);
    return { blocks: r.failures.join("\n"), unread: (r.couldNotRun || []).map((l) => l.message ?? l).join("\n"), advised: r.advisories.map((a) => a.message ?? a).filter((a) => a.includes("semgrep stopped early")).join("\n") };
  } finally {
    for (const k of ["PATH", "REAL_SEMGREP", "STOPS", "STOPS_LOG"]) if (saved[k] === undefined) delete process.env[k]; else process.env[k] = saved[k];
    rmSync(dir, { recursive: true, force: true });
  }
}

const VIEW = "const express = require('express');\nconst app = express();\napp.get('/', (req, res) => { res.json(req.query.c); });\n";
const js = (body) => ({ "view.js": VIEW, "run.js": `const { exec } = require('child_process');\nconst last = process.env.LAST;\n\n${body}` });
const OTHER = "function other(a) {\n  exec(a + last);\n}\n\n";
const LONG = "function long(a) {\n  return a + 1;\n}\n\n";

scanner("a call is unread where it could be in a function semgrep stopped early in, and not where it is in one that was read", () => {
  assert.equal(scan(js(OTHER + LONG), [["long"]]).unread, "", "in a function that was read");
  for (const [what, body] of [
    ["in the function itself", "function long(a) {\n  exec(a + last);\n}\n\n"],
    ["in a function inside it", "function long(a) {\n  function inner() {\n    exec(a + last);\n  }\n  return inner;\n}\n\n"],
    ["in a callback inside it", "function long(a) {\n  a.then((b) => exec(b + last));\n}\n\n"],
    ["in code outside all functions", `${LONG}exec(last);\n`],
  ]) {
    const r = scan(js(OTHER + body), [["long"]]);
    assert.match(r.unread, /run\.js was not fully checked for injection\. Reason: semgrep stopped reading 1 function\(s\) in it early/, what);
    assert.match(r.unread, /command injection .*in the call on line \d+\./, what);
    assert.doesNotMatch(r.unread, /on line 5\b/, `${what}: the call that was read is not named with it`);
  }
  assert.match(scan(js(OTHER + LONG), [[""]]).unread, /command injection .*in the call on line 5\./, "where it is the code outside all functions that was not read");
});

scanner("a function is unread only where no look at the file read it, each look for itself", () => {
  const both = js("function one(a) {\n  exec(a + last);\n}\n\nfunction two(a) {\n  exec(last + a);\n}\n\n");
  assert.equal(scan(both, [["one"], ["two"]]).unread, "", "the second look read one, and the first had read two");
  assert.match(scan(both, [["one", "two"], ["two"]]).unread, /semgrep stopped reading 1 function\(s\) in it early \(at line 8\).*command injection .*in the call on line 9\./, "two was read by neither");
  assert.equal(scan(both, [["one", "two"], ["two"], ["one"]]).unread, "", "a third look, at the file by itself");
  assert.match(scan(both, [["one"], ["one"]]).unread, /command injection .*in the call on line 5\./);
});

scanner("a look that lost a rule reads no function for another that lost another", () => {
  const files = js("// LOSES\n\nfunction one(a) {\n  exec(a + last);\n}\n\n");
  const [a, b] = ["!javascript-command-injection--summary", "!javascript-command-injection"];
  const named = /run\.js was not fully checked .*command injection .*in the call on line 7\./;
  assert.match(scan(files, [["one"], [a], [b], []]).unread, named, "neither of the two that stopped nowhere counts");
  assert.match(scan(files, [["one"], [b], [a], []]).unread, named);
  assert.equal(scan(files, [["one"], [a], []]).unread, "", "one that lost none does");
  assert.match(scan(files, [["one", b], [], ["one"]]).unread, named, "nor does it where the first lost one, and that one alone was asked again");
  assert.equal(scan(files, [["one", b], [], []]).unread, "", "and a look at all of them after that is one");
});

scanner("calls to one helper stay unread in a function semgrep stopped early in where the calls to another were asked again", () => {
  const files = {
    "help.js": "const { exec } = require('child_process');\nconst fs = require('fs');\nfunction runs(c) {\n  exec(c);\n}\nfunction reads(c) {\n  return fs.readFileSync(c);\n}\nmodule.exports = { runs, reads };\n",
    "view.js": "// LOSES\nconst app = require('express')();\nconst { runs, reads } = require('./help');\n\nfunction long(req) {\n  runs(req.query.c);\n  reads(req.query.d);\n}\n\napp.get('/', long);\n",
  };
  // The first scan, one for all the helpers together, one with a rule for each, and that for the one it lost.
  const seen = scan(files, [[], ["long"], ["long", "!reads()"], [], ["long"]]);
  assert.match(seen.unread, /view\.js.*command injection .*through .*runs \(help\.js:3\), in the calls on line 6, 7\./);
  assert.equal(scan(files, [[], ["long"], ["long", "!reads()"], [], []]).unread, "");
});

scanner("a file named for a rule it lost and for a function cut off for the others has one line, with both", () => {
  const files = js("// LOSES\n\nfunction one(req) {\n  exec(req.query.c + last);\n}\n\n");
  const r = scan(files, [["one", "!javascript-command-injection"], ["!javascript-command-injection"], ["!javascript-command-injection"], ["one"]]);
  assert.match(r.unread, /^run\.js was not fully checked for injection\. Reason: semgrep ran out of the 30 seconds it gives each rule on one file, semgrep stopped reading 1 function\(s\) in it early \(at line 6\), and .*in the call on line 7; and in calls to its functions, .* in the call on line 7\./);
  assert.equal(r.unread.split("\n").length, 1);
});

scanner("what one look reported in a function stays, whichever look that was", () => {
  const files = { "run.js": "const { exec } = require('child_process');\nconst app = require('express')();\n\nfunction one(req) {\n  exec(req.query.c);\n}\n\nfunction two(req) {\n  exec(req.query.d);\n}\n\napp.get('/1', one);\napp.get('/2', two);\n" };
  const r = scan(files, [["one"], ["two"]]);
  assert.match(r.blocks, /run\.js:5\b/);
  assert.match(r.blocks, /run\.js:9\b/);
  assert.equal(r.unread, "");
  const none = scan(files, [["one", "two"]]);
  assert.equal(none.blocks, "");
  assert.match(none.unread, /command injection .*in the calls on line 5, 9\b/);
});

scanner("request data that a function semgrep stopped early in gives to a helper is still unread there", () => {
  const files = { "help.js": "const { exec } = require('child_process');\nfunction helper(c) {\n  exec(c);\n}\nmodule.exports = { helper };\n", "view.js": "const app = require('express')();\nconst { helper } = require('./help');\n\nfunction long(req) {\n  helper(req.query.c);\n}\n\nfunction short(req) {\n  return req.query.c;\n}\n\napp.get('/', long);\napp.get('/s', short);\n" };
  assert.match(scan(files, [[]]).blocks, /view\.js:5\b/, "where all of it is read");
  const r = scan(files, [["long"]]);
  assert.equal(r.blocks, "");
  assert.match(r.unread, /view\.js.*helper/s);
  const read = scan(files, [["short"]]);
  assert.match(read.blocks, /view\.js:5\b/);
  assert.equal(read.unread, "", "and not where the function with that call was read");
  const two = scan({ ...files, "view.js": files["view.js"].replace("return req.query.c;", "helper(process.env.LAST);") }, [["long"]]);
  assert.match(two.unread, /through helper \(help\.js:2\), in the call on line 5\./, "a call in the function that was read is not named with it");
});

scanner("where the project holds no request data, the calls in such a function are in the advisory, and no others", () => {
  const { "run.js": run } = js(`${OTHER}function long(a) {\n  exec(last);\n}\n\n`);
  assert.match(scan({ "run.js": run }, [["long"]]).advised, /run\.js \(command injection at line 9\)/);
  assert.equal(scan({ "run.js": run }, [["other"], ["long"]]).advised, "");
});

scanner("each language's functions are found by their names, and a call in the one that was read is not unread", () => {
  const PY = "from flask import request\n\ndef view():\n    return request.args['c']\n\n";
  for (const [name, view, code] of [
    ["a.py", PY, (x) => `import os\nlast = os.environ['L']\n\ndef other(a):\n    os.system(a + last)\n\n@cached\ndef long(a, *b, **c):\n    return ${x ? "os.system(last)" : "a"}\n\n`],
    ["a.c", "#include <stdlib.h>\n\nchar *view(void) {\n  return getenv(\"QUERY_STRING\");\n}\n", (x) => `#include <stdlib.h>\nextern char *last;\n\nvoid other(char *a) {\n  system(last);\n}\n\nstatic struct tree *long_one(struct tree *a,\n                int b)\n{\n  ${x ? "system(last);" : "b++;"}\n  return a;\n}\n\n`],
    ["a.go", "package a\n\nimport \"net/http\"\n\nfunc view(w http.ResponseWriter, r *http.Request) {\n\tw.Write([]byte(r.FormValue(\"c\")))\n}\n", (x) => `package a\n\nimport "os/exec"\n\nvar last string\n\nfunc other(a string) {\n\texec.Command("sh", "-c", last).Run()\n}\n\nfunc (s *S) long(a string) {\n\t${x ? "exec.Command(\"sh\", \"-c\", last).Run()" : "s.b = a"}\n}\n\n`],
    ["a.rb", "class V < ApplicationController\n  def view\n    render plain: params[:c]\n  end\nend\n", (x) => `LAST = ENV['L']\n\ndef other(a)\n  system(a + LAST)\nend\n\ndef long()\n  ${x ? "system(LAST)" : "1"}\nend\n\n`],
    ["a.php", "<?php\nfunction view() { echo htmlspecialchars($_GET['c']); }\n", (x) => `<?php\nclass A {\n  public function other($a) {\n    system($a . $this->last);\n  }\n\n  private static function long($a): ?string {\n    ${x ? "system(self::last());" : "return $a;"}\n  }\n\n}\n`],
  ]) {
    const long = name === "a.c" ? "long_one" : "long";
    const ext = path.extname(name);
    const files = (x) => ({ [`view${ext}`]: view, [name]: code(x) });
    assert.equal(scan(files(false), [[long]]).unread, "", name);
    assert.match(scan(files(true), [[long]]).unread, new RegExp(`${name.replace(".", "\\.")} was not fully checked`), `${name}, with a call in it`);
  }
});

const CGI = "#include <stdlib.h>\n\nchar *view(void) {\n  return getenv(\"QUERY_STRING\");\n}\n";
const opens = (body, head = "static int\none(struct a *p)") => ({ "view.c": CGI, "a.c": `#include <fcntl.h>\n\n${head}\n{\n  ${body}\n}\n\n` });

scanner("in C, a call that was reported for each parameter of a function is read where the other rules got through it", () => {
  const through = [["?one"]];
  const named = /a\.c was not fully checked .*path traversal .*in the call on line 6\./;
  const files = opens("return open(p->name, 1);");
  assert.equal(scan(files, through).unread, "");
  assert.match(scan(files, [["~one"]]).unread, named, "where they stopped in it too");
  assert.match(scan(files, [["one"], ["one"], ["one"], []]).unread, named, "where nothing was reported");
  for (const [why, body, head] of [
    ["one of two was not reported", "return open(p->name, 1);", "static int\none(struct a *p, int b)"],
    ["a list that is not certain", "return open(p->name, 1);", "static int\none(struct a *p, ...)"],
    ["a new value", "p = p->next; return open(p->name, 1);", undefined],
  ]) assert.match(scan(opens(body, head), through).unread, named, why);
  assert.match(scan(opens("open(p->name, 1);\n  return open(last(), 1);"), through).unread, /in the calls? on line (?:6, )?7\./, "each call for itself");
  const own = opens("recv(3, p->name, 9, 0);\n  return open(p->name, 1);");
  assert.match(scan(own, through).blocks, /a\.c:7\b/, "a source in the function itself, which the last look reports");
  assert.match(scan(own, [["?one"], ["?one"], ["?one"], ["one"]]).unread, /a\.c was not fully checked .*path traversal .*line 7\b/, "and where it stopped there too");
  const other = opens(files["a.c"].split("{\n  ")[1].split("\n}")[0]);
  other["a.c"] += "void two(char *b) {\n  recv(3, b, 9, 0);\n}\n\n";
  assert.equal(scan(other, through).unread, "", "a source in another function");
  const cpp = opens("return open(p->name, 1);");
  assert.match(scan({ "view.c": CGI, "a.cpp": cpp["a.c"] }, through).unread, /a\.cpp was not fully checked/, "in C++");
  assert.match(scan({ "view.c": CGI, "a.h": cpp["a.c"] }, through).unread, /a\.h was not fully checked/, "in a header");
});

scanner("the same holds for a call to a helper of the project", () => {
  const files = { "help.c": "#include <fcntl.h>\n\nint reads(char *c)\n{\n  return open(c, 1);\n}\n", ...opens("return reads(p->name);") };
  const through = [["?one"]];
  const named = /calls to project helpers in a\.c were not all checked\. .*path traversal .*through reads \(help\.c:3\), in the call on line 6\./;
  assert.equal(scan(files, through).unread, "");
  assert.match(scan(files, [["~one"]]).unread, named, "where they stopped in it too");
  assert.match(scan({ ...files, ...opens("p = p->next; return reads(p->name);") }, through).unread, named, "a new value");
  const own = { ...files, ...opens("recv(3, p->name, 9, 0);\n  return reads(p->name);") };
  assert.match(scan(own, through).blocks, /a\.c:7\b/, "a source in the function itself, which the last look reports");
  assert.match(scan(own, [["one"]]).unread, /path traversal .*through reads \(help\.c:3\), in the call on line 7\./, "and where it stopped there too");
});

scanner("in a file semgrep could not parse all of, the line where a helper is defined is no call of it", () => {
  // `UNUSED` is a macro, which semgrep does not know, and it then reads the definition only in part.
  const body = (call) => `#include <fcntl.h>\n\nint one(struct a *p)\n{\n  return p->n;\n}\n\nint reads(struct a *c,\n          int n UNUSED,\n          struct b **d UNUSED)\n{\n  return open(c->name, 1);\n}\n\nint two(struct a *p)\n{\n  return ${call};\n}\n\n`;
  const r = scan({ "view.c": CGI, "a.c": body("1") }, [["one"]]);
  assert.doesNotMatch(r.unread, /through reads/);
  const cut = scan({ "view.c": CGI, "a.c": body("reads(p, 1, 0)") }, [["two"]]);
  assert.match(cut.unread, /through reads \(a\.c:8\), in the call on line 17\b/, "and a call of it is one");
});

scanner("in a minified file all calls count where a function in it was cut, as where its functions end is not looked for", () => {
  const many = (n) => Array.from({ length: n }, (_, i) => `function f${i}(a){return a+"${"x".repeat(20)}"}`).join("");
  const files = (n, call) => js(`${many(n)}\nfunction other(a) {\n  ${call}\n}\n\nfunction long(a) {\n  return a;\n}\n\n`);
  assert.match(scan(files(300, "exec(a + last);"), [["long"]]).unread, /run\.js was not fully checked .*command injection .*in the call on line 6\./);
  assert.equal(scan(files(3, "exec(a + last);"), [["long"]]).unread, "", "and where it is looked for, not one in a function that was read");
  assert.equal(scan(files(300, "return last;"), [["long"]]).unread, "", "nor is a file named that has no such call");
  const inside = scan(js(`${many(300)}\nfunction long(a) {\n  exec(a + last);\n}\n\n`), [["long"]]);
  assert.match(inside.unread, /run\.js was not fully checked .*command injection .*in the call on line 6\./, "in the function itself");
});
