// What can be left unread where Semgrep stopped early in a function (sast-unread.mjs).
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";

import { readJs } from "./js-functions.mjs";
import { cParameters, definitions, hasEscapedName, inCut, leftAt, linesHeld, muchInFunctions, nameless, rulesFor, searchRules, unreadAdvisory, unreadIn, waysOf, wordsHeld } from "./sast-unread.mjs";
import { builtSteps, WARNING } from "./sast-lost.mjs";
import { LANG_OF_EXT, loadRules, loadTaintRules, summaryRules } from "./sast-hops.mjs";
import { setting } from "../lib/settings.mjs";

const taint = loadTaintRules();
const rule = (id) => taint.find((r) => r.id === id);
const holdsSource = (id, text) => Boolean(wordsHeld(rule(id)["pattern-sources"], text));
const js = (text) => holdsSource("javascript-command-injection", text);

test("text that writes request data the way a rule reads it holds it", () => {
  for (const text of ["run(req.query.c)", "run(req?.body)", "run(request\n  .params.x)", "const { query } = req;", "const { query: { c } } = ctx.request;", "run((req).headers.x)", "f(event.pathParameters)", "new URL(req.url, base).searchParams.get('x')", "run(ctx.query.c)"])
    assert.equal(js(text), true, text);
  for (const text of ["", "run(options.query)", "import.meta.url", "req.queryString", "event.target"])
    assert.equal(js(text), false, text);
});

test("a language whose rules read a parameter or an attribute is told by the words they need", () => {
  for (const [id, yes, no] of [
    ["python-command-injection", "from flask import request as r\nr.path", "def view(req): pass"],
    ["python-command-injection", "@app.get('/')\ndef f(name): pass", "@cached\ndef f(name): pass"],
    ["java-command-injection", "String a(@RequestParam String c) {}", "String a(String c) {}"],
    ["go-command-injection", "func a(w http.ResponseWriter, r *http.Request) { r.FormValue(\"c\") }", "func a(r *Reader) { r.Read() }"],
    ["go-command-injection", "func a(w http.ResponseWriter, r *http.Request) { r.FormValue(\"c\") }", "func a(r *Form) { r.FormValue(\"c\") }"],
    ["php-command-injection", "<?php run($_GET['c']);", "<?php run($argv[1]);"],
    ["php-command-injection", "<?php run($request->input('c'));", "<?php run($form->input('c'));"],
    ["kotlin-command-injection", "fun a(@PathVariable c: String) {}", "fun a(c: String) {}"],
    ["rust-command-injection", "async fn a(Query(c): Query<P>) {}", "async fn a(c: P) {}"],
    ["c-command-injection", "getenv(\"QUERY_STRING\")", "getenv(\"HOME\")"],
  ]) {
    assert.equal(holdsSource(id, yes), true, `${id}: ${yes}`);
    assert.equal(holdsSource(id, no), false, `${id}: ${no}`);
  }
});

test("no rule's request data is taken for present in every text", () => {
  for (const r of taint) assert.equal(wordsHeld(r["pattern-sources"], "x = 1\n"), null, r.id);
});

const near = (id, text) => wordsHeld(rule(id)["pattern-sources"], text, { near: true });
const filler = (n) => ";x".repeat(n / 2);

test("in text semgrep did not read, a source's own words are enough, in any order and however they are written", () => {
  for (const text of ['go(req["query"])', "const { query } = req;", "req\n  .query", "(req)?.query", "req.qu\\u0065ry", "req.\\u{71}uery"])
    assert.deepEqual(near("javascript-command-injection", text), ["req", "query"], text);
  assert.deepEqual(near("javascript-command-injection", "({ request: { body } }) => 1"), ["request", "body"]);
  assert.deepEqual(near("javascript-command-injection", "f(pathParameters, event)"), ["event", "pathParameters"]);
  for (const text of ["x = y.query", "pathParameters", "req.queries", "document.body", "x = 1"]) assert.equal(near("javascript-command-injection", text), null, text);
  assert.ok(near("python-command-injection", "@app.post('/')"));
  assert.equal(near("python-command-injection", "def f(name): pass"), null);
});

/** A text that matches one of a rule's expressions for a name. */
function sample(regex) {
  const ignoring = regex.startsWith("(?i)");
  const re = new RegExp(regex.replace(/^\(\?i\)/, ""), ignoring ? "i" : "");
  const words = regex.replace(/^\(\?i\)/, "").replace(/\\([$.])/g, "$1").replace(/\\w[+*]/g, "HOST").split(/[()|^]/).flatMap((w) => [w, w.replace(/\$$/, "")]);
  const all = [...words, ...words.flatMap((a) => words.flatMap((b) => [a + b, `"${a}${b}"`, `'${a}${b}'`, `Http${b}`]))];
  return all.find((w) => w && re.test(w));
}

/** Each way to write a source of `r`, as { item, own, text }: the source alone, and a text in that form. */
const forms = (r) =>
  r["pattern-sources"].flatMap(waysOf).map(({ patterns, insides, regexes, texts }) => {
    const names = new Map(regexes.map(([name, regex]) => [name, sample(regex)]));
    const written = [...patterns, ...insides].map((p) => p.replace(/\$(?:\.\.\.)?[A-Z][A-Z0-9_]*/g, (n) => names.get(n) ?? "v"));
    return {
      item: [{ patterns: [...patterns.map((pattern) => ({ pattern })), ...insides.map((inside) => ({ "pattern-inside": inside })), ...regexes.map(([metavariable, regex]) => ({ "metavariable-regex": { metavariable, regex } })), ...texts.map((t) => ({ "pattern-regex": t }))] }],
      // The source itself, and not the function around it, which can be long, or where its variable gets its type.
      own: (written[0] || "").replace(/\([\w.]+ v\)/g, "v"),
      text: written.join("\n"),
    };
  });

test("each source of each rule is found by its own form, with its words close together and not far apart", () => {
  let apart = 0;
  for (const r of taint) {
    for (const { item, own, text } of forms(r)) {
      const words = wordsHeld(item, text, { near: true });
      assert.ok(words, `${r.id}: ${text}`);
      const [first, second] = words;
      const at = text.indexOf(first);
      const spread = (n) => text.slice(0, at + first.length) + filler(n) + text.slice(at + first.length);
      assert.ok(wordsHeld(item, spread(150), { near: true }), `${r.id}, 150 apart: ${text}`);
      if (second && own.includes(second) && text.split(second).length === 2 && text.split(first).length === 2) {
        apart++;
        assert.equal(wordsHeld(item, spread(250), { near: true }), null, `${r.id}, 250 apart: ${text}`);
        assert.ok(wordsHeld(item, spread(250)), "semgrep is still asked about a file that has them");
      }
    }
  }
  assert.ok(apart > 20, String(apart));
});

test("a library that holds the same words far apart is not taken for request data", () => {
  // The words of the requests' names in jQuery and its like, as far apart as they stand there.
  const words = "event body url headers params query data request cookies ctx req queryStringParameters pathParameters originalUrl".split(" ");
  const library = words.map((w) => w + filler(360)).join("");
  for (const id of taint.filter((r) => r.languages.includes("javascript")).map((r) => r.id)) {
    assert.equal(near(id, library), null, id);
    assert.ok(near(id, `${library};event.body`), `${id}, and one that does read it is`);
  }
});

test("a comment between two words does not keep them apart, and what looks like one hides nothing", () => {
  const id = "javascript-command-injection";
  const long = "word ".repeat(100);
  for (const text of [`req /* ${long}*/ .query`, `req // ${long}\n  .query`, `req /* ${long}*/ // ${long}\n /* ${long}*/ .query`, `req${" ".repeat(400)}.query`]) assert.ok(near(id, text), text.slice(0, 20));
  assert.ok(near("python-command-injection", `(request  # ${long}\n  .args)`));
  for (const before of ['get("http://x");', "a = '/*';", "a = /[/*]/;", 'a = "/* http://x";']) {
    assert.ok(near(id, `${before} run(req.query.c)`), before);
    assert.ok(near(id, `${before} run(req /* ${long}*/ .query.c)`), `${before} and a comment`);
  }
  for (const between of ['["http://x"], ', "['/*'], ", `["http://x"] /* ${long}*/, `]) assert.ok(near(id, `f(req${between}query)`), between);
  assert.ok(near(id, "f(req['/*'], query /* x */)"), "a string that opens a comment closed by another");
  assert.equal(near(id, `req; ${filler(250)} /* */ query`), null);
});

test("a call in text semgrep did not read is told by its words in order, close together, with its line", () => {
  const items = rule("javascript-ssrf")["pattern-sinks"];
  const lines = (text, spans = [[0, text.length]]) => linesHeld(items, text, spans);
  assert.deepEqual(lines("a;\nb;\nhttp.get(u);\n"), [3]);
  assert.deepEqual(lines("a;\nhttp\n  .get(u);\nx;\nhttp.get(v);\n"), [2, 5]);
  assert.deepEqual(lines(`http /* ${"word ".repeat(100)}*/ .get(u)`), [1]);
  assert.deepEqual(lines(`http${filler(150)}.get(u)`), [1]);
  assert.deepEqual(lines(`http${filler(250)}.get(u)`), []);
  assert.deepEqual(lines("get(u);\nhttp;\n"), [], "in the other order");
  assert.deepEqual(lines("xhttp.get(u); http.getter(u)"), []);
  // Only in a part that was not read, or near one.
  const far = `http.get(a);\n${"y;\n".repeat(400)}http.get(b);\n${"y;\n".repeat(400)}http.get(c);\n`;
  const at = far.indexOf("http.get(b)");
  assert.deepEqual(lines(far, [[at + 100, at + 110]]), [402]);
  assert.deepEqual(lines(far, [[at + 100, at + 110], [at - 40, at - 30]]), [402], "once for two parts");
  assert.deepEqual(lines(`x${"http.get(u);"}${"y".repeat(500)}`, [[501, 502]]), [], "a part does not start inside a word");
  assert.deepEqual(linesHeld(rule("ruby-command-injection")["pattern-sinks"], "a\nx = `ls #{y}`\n", [[0, 16]]), [2], "a command in backticks");
  const c = (text) => linesHeld(rule("c-command-injection")["pattern-sinks"], text, [[0, text.length]]);
  assert.deepEqual(c("snprintf(b, n, f, x);\nother(b);\n"), [], "one that is only dangerous beside another call");
  assert.ok(c("snprintf(b, n, f, x);\nsystem(b);\n").includes(1));
});

test("a type a pattern gives a variable is looked for anywhere, as it is named where the variable is declared", () => {
  const far = `\n${"int n = 1;\n".repeat(100)}`;
  const id = "java-command-injection";
  assert.ok(near(id, `void a(HttpServletRequest q) {${far} run(q.getHeader("c")); }`));
  assert.equal(near(id, `void a(Other q) {${far} run(q.getHeader("c")); }`), null);
  assert.equal(near(id, "import HttpServletRequest;"), null);
  const sql = (text) => linesHeld(rule("java-sql-injection")["pattern-sinks"], text, [[0, text.length]]);
  assert.deepEqual(sql(`Statement s = c.make();${far}s.executeQuery(q);\n`), [102]);
  assert.deepEqual(sql(`Reader s = c.make();${far}s.executeQuery(q);\n`), []);
  // Any method of the variable is one: the call is what is named, and not the declaration.
  assert.deepEqual(sql(`private JdbcTemplate jdbc;${far}other.query(q);\nthis.jdbc.query(q);\n`), [103]);
  assert.deepEqual(sql("x();\nJdbcTemplate.of(y);\n"), [2], "or the type, where the variable is not told");
  // A type of the language's own can be left out, as with var.
  const read = "var p = name();\nnew StreamReader(p);\n";
  assert.deepEqual(linesHeld(rule("csharp-path-traversal")["pattern-sinks"], read, [[0, read.length]]), [2]);
});

test("a name written with an escape is told from one in a string", () => {
  for (const code of ["req.qu\\u0065ry", "\\u0071uery = 1", "a.\\u{71}uery"]) assert.equal(hasEscapedName(code), true, code);
  for (const code of ["x = 'caf\\u00e9s'", "/[\\u0300-\\u036f]/", "req.query"]) assert.equal(hasEscapedName(code), false, code);
});

test("every rule that follows request data has a name to look for in each of its sources, in every rule file", () => {
  const all = loadRules().filter((r) => r.mode === "taint");
  for (const r of all) assert.deepEqual(nameless(r["pattern-sources"]), [], `${r.id}: a source with no fixed name and no metavariable-regex cannot be looked for in text`);
  // A new language is not left out of the list those rules are loaded from.
  assert.deepEqual(taint.map((r) => r.id).sort(), all.filter((r) => r.severity === "ERROR").map((r) => r.id).sort());
  const languages = new Set(taint.flatMap((r) => r.languages));
  for (const language of new Set(Object.values(LANG_OF_EXT))) assert.ok(languages.has(language), language);
  assert.equal(nameless([{ pattern: "$P" }, { patterns: [{ pattern: "$X.$Y(...)" }] }, { pattern: "$R.body" }]).length, 2, "and one without is told");
});

test("rules with one list share one search, and the search says whose it was", () => {
  const { rules, meaning } = searchRules(taint, (r) => r["pattern-sources"]);
  assert.ok(rules.length < taint.length * 2);
  for (const r of taint) for (const kind of ["source", "sink"]) assert.ok([...meaning.values()].some((m) => m.kind === kind && m.ids.includes(r.id)), `${r.id} ${kind}`);
  assert.equal(new Set(rules.map((r) => r.id)).size, rules.length);
});

test("a call is read to its end only where all its value is made of was reported", () => {
  const p = (...n) => new Set(n);
  const scope = "function run(cmd, opts) { exec(cmd); }";
  assert.equal(leftAt("cmd", p("cmd"), scope), "none");
  assert.equal(leftAt("cmd", p(), scope), "open");
  assert.equal(leftAt("cmd + opts.x", p("cmd"), scope), "open", "a second parameter");
  assert.equal(leftAt("cmd + opts.x", p("cmd", "opts"), scope), "none");
  assert.equal(leftAt("inner + outer", p("inner"), ""), "open", "a parameter of the function around it");
  assert.equal(leftAt("last", p("x"), ""), "open", "a variable outside any function");
  assert.equal(leftAt("cmd", p("cmd"), "cmd = cmd + last; exec(cmd)"), "open", "a variable added on the way");
  assert.equal(leftAt("cmd", p("cmd"), "cmd += last\nexec(cmd)"), "open");
  assert.equal(leftAt("cmd", p("cmd"), "cmd = 'ls ' + cmd; exec(cmd)"), "none");
  assert.equal(leftAt("b", p("b"), "if(!b)return null;b=f.trim(b);if(a.JSON&&a.JSON.parse)return a.JSON.parse(b)"), "maybe");
  assert.equal(leftAt("cmd", p("cmd"), "[cmd] = last; exec(cmd)"), "open");
  assert.equal(leftAt("cmd", p("cmd"), "for (cmd of last) exec(cmd)"), "open");
  assert.equal(leftAt("cmd", p("cmd"), "if (cmd === last) exec(cmd)"), "none", "a comparison gives it nothing");
  assert.equal(leftAt("cmd", p("cmd", "opts"), "cmd = opts; opts = last; exec(cmd)"), "open", "given by way of another that was reported");
  assert.equal(leftAt("cmd", p("cmd", "opts"), "cmd = opts; opts = 'a'; exec(cmd)"), "none");
  assert.equal(leftAt("cmd", p("cmd", "opts"), "cmd = opts.join(' '); opts = last; exec(cmd)"), "open");
  assert.equal(leftAt("other.join(cmd)", p("cmd"), ""), "open", "another name at the call, though only a method is called on it");
  assert.equal(leftAt("cmd.replace(/'/g, '') + last + 'a'", p("cmd"), ""), "open", "a quote in a regular expression starts no string");
  assert.equal(leftAt("'ls ' . $last", p("$cmd"), "", "php"), "open", "PHP's point joins two strings, and is not before a property");
  assert.equal(leftAt("'ls ' . $cmd", p("$cmd"), "system('ls ' . $cmd);", "php"), "none");
  assert.equal(leftAt("cmd", p("cmd"), "cmd = 'a; exec(cmd)"), "open", "a source that cannot be followed");
  assert.equal(leftAt("cmd'", p("cmd"), "exec(cmd)"), "open");
  assert.equal(leftAt("cmd", p("cmd"), "exec(cmd)", "cobol"), "open", "a language it does not read");
});

const haveSemgrep = spawnSync("semgrep", ["--version"], { env: { ...process.env, SEMGREP_ENABLE_VERSION_CHECK: "0" } }).status === 0;
const scanner = (name, fn) =>
  test(name, { skip: !haveSemgrep && setting(process.env, "REQUIRE_SCANNERS") !== "1" && "semgrep not installed" }, () => {
    assert.ok(haveSemgrep, "WOLFPROOF_REQUIRE_SCANNERS is set and semgrep is not on PATH");
    fn();
  });

/**
 * The project of `files`, asked with the real semgrep about rule `<language>-command-injection`. `aside` and
 * `unsearched` name those that are not scanned, `partRead` those the first scan did not read all of, and `refuse`
 * one whose text cannot be read.
 */
function asked(files, fn, { aside = [], unsearched = [], partRead = {}, refuse } = {}) {
  const dir = realpathSync(mkdtempSync(path.join(tmpdir(), "unread-")));
  try {
    for (const [name, text] of Object.entries(files)) {
      mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
      writeFileSync(path.join(dir, name), text);
    }
    const all = Object.keys(files);
    const full = (names) => names.map((n) => path.join(dir, n));
    let scans = 0;
    const scan = (these, rules) => {
      scans++;
      if (refuse === "time") return { stopped: "timeout" };
      const config = path.join(dir, "rules.json");
      writeFileSync(config, JSON.stringify({ rules }));
      const r = spawnSync("semgrep", ["scan", "--config", config, "--json", "--quiet", "--metrics=off", "--disable-version-check", "--no-git-ignore", ...these], { encoding: "utf8" });
      return { doc: JSON.parse(r.stdout) };
    };
    const textOf = (f) => (refuse && f === path.join(dir, refuse) ? null : readFileSync(f, "utf8"));
    const scriptOf = (f) => (/\.[jt]sx?$/.test(f) ? readJs(textOf(f), { jsx: false }) : null);
    const ask = unreadIn({ taint, files: full(all.filter((n) => ![...aside, ...unsearched].includes(n))), aside: full(aside), unsearched: full(unsearched), partRead: new Map(Object.entries(partRead).map(([n, errors]) => [path.join(dir, n), errors])), textOf, scriptOf, scan });
    // The ids of the rules that report something in each file.
    const reported = (these, rules) => {
      const by = new Map();
      for (const x of scan(these, rules).doc.results) (by.get(x.path) || by.set(x.path, new Set()).get(x.path)).add(String(x.check_id).split(".").pop());
      return by;
    };
    return fn(ask, { at: (n) => path.join(dir, n), scans: () => scans, reported });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}
const inProject = (language, files, how) => asked(files, (ask) => Boolean(ask.inProject(`${language}-command-injection`)), how);

scanner("request data counts as present in the project wherever it was not looked for to the end", () => {
  const run = "import os\ndef run(c):\n    os.system(c)\n";
  const view = "from flask import request\nx = request.args['c']\n";
  assert.equal(inProject("python", { "run.py": run, "view.py": view }), true);
  assert.equal(inProject("python", { "run.py": run, "view.py": "x = args['c']\n" }), false, "none");
  assert.equal(inProject("python", { "run.py": run, "view.py": "# request.args is read by the caller\nx = 1\n" }), false, "the word alone is searched, and is a comment");
  assert.equal(inProject("javascript", { "a.js": `go(req /* ${"word ".repeat(3000)}*/ .query.c);\n` }), true, "semgrep reads this one, so its words may stand as far apart as they like");
  assert.equal(inProject("python", { "run.py": run, "tests/view.py": view }, { aside: ["tests/view.py"] }), true, "in a marked fixture");
  assert.equal(inProject("python", { "run.py": run, "big.py": view }, { unsearched: ["big.py"] }), true, "in a file over the size limit");
  assert.equal(inProject("python", { "run.py": run, "big.py": "x = 1\n" }, { unsearched: ["big.py"] }), false, "a large file without the words");
  assert.equal(inProject("python", { "run.py": run, "view.py": "x = 1\nprint 'a' request.args['c'] ]]\n" }), true, "in a part semgrep could not parse");
  assert.equal(inProject("python", { "run.py": run, "view.py": "'request.args'\nprint 'a' x ]]\n" }), true, "or anywhere in such a file, as where the part is may not be exact");
  assert.equal(inProject("python", { "run.py": run, "view.py": "# request.args\nprint 'a' x ]]\n" }), false, "but in a comment");
  assert.equal(inProject("python", { "run.py": run, "big.py": "# request.args\n" }, { unsearched: ["big.py"] }), false, "nor in one of a file over the size limit");
  assert.equal(inProject("javascript", { "run.js": "x\n", "big.js": "s = `//${req.query.c}`;\n" }, { unsearched: ["big.js"] }), true, "what only looks like one counts");
  assert.equal(inProject("python", { "run.py": run, "view.py": "print 'a' x ]]\n" }), false, "one without the words");
  const part = [{ type: ["PartialParsing", [{ start: { line: 1, col: 1, offset: 0 }, end: { line: 1, col: 9, offset: 8 } }]], level: "warn" }];
  const escaped = "x = \\u0061b;\n";
  assert.equal(inProject("javascript", { "a.js": escaped }, { partRead: { "a.js": part } }), true, "an escape in a name in the part not read");
  assert.equal(inProject("javascript", { "a.js": escaped }), false, "and not where semgrep read it");
  assert.equal(inProject("javascript", { "a.js": `var a = 1;\n${escaped}` }, { partRead: { "a.js": part } }), false, "nor outside that part");
  assert.equal(inProject("python", { "run.py": run, "view.py": view }, { refuse: "view.py" }), true, "in one that cannot be read");
  assert.equal(inProject("python", { "run.py": run, "view.py": view }, { refuse: "time" }), true, "where the time for it ran out");
});

scanner("request data in TypeScript counts for a JavaScript file, and the other way round, and not for another language", () => {
  const run = "const { exec } = require('child_process');\nfunction run(c) { exec(c); }\n";
  const view = "app.get('/', (req, res) => { go(req.query.c); });\n";
  assert.equal(inProject("javascript", { "run.js": run, "view.ts": view }), true);
  assert.equal(inProject("javascript", { "run.ts": run, "view.js": view }), true);
  assert.equal(inProject("python", { "run.py": "import os\nos.system(c)\n", "view.js": view }), false);
});

test("the project is searched once for rules that read the same request data, and not where no text holds it", () => {
  asked({ "a.py": "x = 1\n" }, (ask, { scans }) => {
    for (const r of taint.filter((t) => t.languages.includes("python"))) assert.equal(ask.inProject(r.id), null);
    assert.equal(scans(), 0);
  });
});

/** What the helper rule and the direct one leave in `file`: `said` is what it reported, as { call, param }, `call` the
 * argument a rule takes for the dangerous part. */
const left = (files, file, said) => leftInEach(files, { [file]: said })[0];
/** The same of several files, in one scan. */
function leftInEach(files, saidOf) {
  const base = "javascript-command-injection";
  return asked(files, (ask, { at }) => {
    const all = ask.callsIn(Object.keys(saidOf).map(at), [rule(base)]);
    return Object.entries(saidOf).map(([file, said]) => leftOf(ask, files[file], at(file), all.get(at(file)), base, said));
  });
}
function leftOf(ask, text, f, held, base, said) {
  const calls = held.calls.get(base) || [];
  const results = said.map(({ call, param }) => {
    const c = calls.find((k) => text.slice(k.start, k.end) === call);
    assert.ok(c, `${call} is one of ${calls.map((k) => text.slice(k.start, k.end))}`);
    return { path: f, start: { offset: c.start }, end: { offset: c.end }, extra: { message: `summary~~run~~${param}` } };
  });
  const lines = (these) => these.map((c) => c.line);
  const of = (follows, results) => {
    const r = ask.leftIn(f, { base, follows, here: held.sources.has(base) }, calls, results);
    return { stop: lines(r.stop), note: lines(r.note) };
  };
  return { helpers: of(true, results), direct: of(false, []) };
}
test("a call counts where a function that was not read could hold it", () => {
  const functions = [{ start: 0, end: 100, from: 1, to: 10 }, { start: 20, end: 60, from: 2, to: 6 }, { start: 200, end: 300, from: 20, to: 30 }, { start: 400, end: 500, from: 40, to: 50 }];
  const at = (start, end = start + 5) => ({ start, end });
  const counts = (cut, calls, of = functions) => calls.filter(inCut(cut, of)).map((c) => c.start ?? "text");
  const all = [at(10), at(30), at(70), at(150), at(250), at(450), {}];
  const every = [10, 30, 70, 150, 250, 450, "text"];
  assert.deepEqual(counts(new Map([["1:0", 5]]), all), [10, 30, 70, 150, "text"], "in it, in one inside it, and outside all functions");
  assert.deepEqual(counts(new Map([["2:0", 22]]), all), [30, 150, "text"], "in the smaller of two");
  assert.deepEqual(counts(new Map([["2:0", 22], ["9:0", 405]]), all), [30, 150, 450, "text"]);
  assert.deepEqual(counts(new Map([["2:0", 22], ["1:0", null]]), all), every, "one whose name is not told");
  assert.deepEqual(counts(new Map([["5:0", 150]]), all), every, "one that is not among the functions found");
  assert.deepEqual(counts(new Map([["5:0", 100]]), all), every, "nor where one just ends");
  assert.deepEqual(counts(null, all), every, "where it was left for another reason");
  assert.deepEqual(counts(new Map([["1:0", 5]]), all, null), every, "where the functions are not known");
  assert.deepEqual(counts(new Map([["3:0", 210]]), [at(195, 205), at(298, 305), at(98, 105), at(300), at(195, 200)]), [195, 298, 98, 300, 195], "over the edge of one that was read, or of the other");
  assert.deepEqual(counts(new Map([["2:0", 22]]), [at(15, 25), at(55, 65), at(10, 20), at(60, 70)]), [15, 55], "over the edge of one inside another that was read");
  // Those told by their line alone.
  const lines = (cut, of = functions) => [1, 5, 10, 15, 20, 21, 30, 45].filter((line) => inCut(cut, of)({ line }));
  assert.deepEqual(lines(new Map([["1:0", 5]])), [1, 5, 10, 15, 20, 30], "and on the line where one that was read starts or ends, another can stand");
  assert.deepEqual([1, 2, 5, 6, 7, 10].filter((line) => inCut(new Map([["2:0", 22]]), functions)({ line })), [1, 2, 5, 6, 10], "on the first and last line of one inside another");
  assert.deepEqual(lines(new Map([["3:0", 210]])), [1, 10, 15, 20, 21, 30]);
  assert.deepEqual(lines(new Map([["1:0", null]])), [1, 5, 10, 15, 20, 21, 30, 45]);
  assert.deepEqual(lines(new Map([["1:0", 5]]), null), [1, 5, 10, 15, 20, 21, 30, 45]);
});

test("a name where a function is defined is no call of it, and every other place with that name is", () => {
  const WORD = {
    python: [["def f(x):", "async def f(x):", "@a\ndef f(x):"], ["f(x)", "x = f(x)", "def g(a=f(x)):", "# def\nf(x)", "undef f(x)", "a.def f(x)", "def g(): f(x)"]],
    ruby: [["def f(x)", "def self.f(x)"], ["f(x)", "def g() f(x) end", "self.f(x)", "# def\nf(x)", ":def; f(x)"]],
    javascript: [["function f(x) {", "async function f(x) {", "function* f(x) {", "function *f(x) {"], ["f(x)", "function g(a = f(x)) {", "function () { f(x)", "// function\nf(x)", "return f(x)", "my$function f(x)", "new f(x)"]],
    typescript: [["function f(x: string): R {", "export function f(x) {"], ["f(x)", "await f(x)", "// function\nf(x)"]],
    php: [["function f($x) {", "private static function f($x)", "function &f($x)"], ["f($x)", "$this->f($x)", "// function\nf($x)", "$function f($x)", "fn($a) => f($x)"]],
    go: [["func f(x string) {", "func (s *S) f(x string) {", "func (s S[T]) f(x string) {"], ["f(x)", "go f(x)", "func() { f(x)", "// func\nf(x)", "func (s *S) g() { f(x)", "func (s *S) g(a T) (b U) { f(x)"]],
    kotlin: [["fun f(x: T) {", "private fun f(x: T)"], ["f(x)", "fun g() = f(x)", "// fun\nf(x)"]],
    rust: [["fn f(x: T) {", "pub fn f(x: T) {"], ["f(x)", "fn g() { f(x)", "// fn\nf(x)"]],
  };
  for (const [lang, [own, calls]] of Object.entries(WORD)) {
    const said = (code) => definitions(code, lang, [])(/(?<!\w)f\(/.exec(code).index);
    for (const code of own) assert.equal(said(code), true, `${lang}: ${code}`);
    for (const code of calls) assert.equal(said(code), false, `${lang}: ${code}`);
  }
  // In these it is for semgrep to say that a function stands there.
  for (const lang of ["c", "cpp", "java", "csharp"]) {
    const said = (code, functions = [[0, code.length]]) => definitions(code, lang, functions)(/(?<!\w)f\s*\(/.exec(code).index);
    for (const code of ["int f(char *x) { }", "static struct a *\nf (char *x) { }", "public void f(A x) { }"]) {
      assert.equal(said(code), true, `${lang}: ${code}`);
      assert.equal(said(code, []), false, `${lang}: ${code}, where semgrep placed none`);
    }
    for (const code of ["else f(x) { }", "return f(x) { }", "int g(int a) { f(x); }", "a.f(x) { }", "ATTR(1) int f(char *x) { }", "f(x) { }"]) assert.equal(said(code), false, `${lang}: ${code}`);
  }
  // On one line with a word of the language, or with a definition of its own, a call is still one.
  const calls = (code, lang, functions = [[0, code.length]]) => {
    const defines = definitions(code, lang, functions);
    return [...code.matchAll(/(?<!\w)f\(/g)].filter((m) => !defines(m.index)).length;
  };
  const SAME_LINE = {
    python: ["return f(x)", "await f(x)", "yield f(x)", "lambda x: f(x)", "if f(x): pass", "def f(x): return f(x)", "def g(x): return f(x)"],
    ruby: ["return f(x)", "else f(x)", "yield f(x)", "def f(x) f(x) end", "def g(x) f(x) end", "def g(x) = f(x)", "def f(x) = f(x)", "do f(x) end"],
    javascript: ["return f(x)", "else f(x)", "new f(x)", "await f(x)", "typeof f(x)", "function f(x) { return f(x) }", "function g(x) { return f(x) }", "function (x) { f(x) }", "async () => f(x)"],
    typescript: ["return f(x)", "else f(x)", "new f(x)", "await f(x)", "function f(x: T) { return f(x) }", "function g(x: T): R { return f(x) }"],
    php: ["return f($x);", "else f($x);", "new f($x);", "echo f($x);", "function f($x) { return f($x); }", "function g($x) { return f($x); }", "fn($x) => f($x)"],
    go: ["return f(x)", "defer f(x)", "go f(x)", "func f(x T) { f(x) }", "func (s *S) f(x T) { f(x) }", "func (s *S) g(x T) { f(x) }", "func(x T) { f(x) }(y)", "defer func() { f(x) }()"],
    kotlin: ["return f(x)", "else f(x)", "fun f(x: T) = f(x)", "fun g(x: T) { f(x) }", "throw f(x)"],
    rust: ["return f(x)", "else { f(x) }", "fn f(x: T) { f(x) }", "fn g(x: T) -> R { f(x) }", "async move { f(x) }"],
    ...Object.fromEntries(["c", "cpp", "java", "csharp"].map((lang) => [lang, ["return f(x);", "else f(x);", "do f(x); while (y);", "case 1: f(x);", "new f(x) { };", "await f(x);", "throw f(x);", "int f(int x) { return f(x); }", "int g(int x) { return f(x); }", "co_await f(x);"]])),
  };
  for (const [lang, forms] of Object.entries(SAME_LINE)) for (const code of forms) assert.equal(calls(code, lang), 1, `${lang}: ${code}`);
  // What a search of the text gives.
  const items = rule("python-command-injection")["pattern-sinks"];
  const text = "def system(c): pass\nos.system(c)\n";
  assert.deepEqual(linesHeld([{ pattern: "system($X)" }], text, [[0, text.length]], definitions(text, "python", [])), [2]);
  assert.deepEqual(linesHeld(items, "os.system(c)\n", [[0, 12]], () => false), [1]);
  // Where a letter is written by its number, the places in the text that is searched are others.
  const moved = 's = "\\u0061"; function ab(){f(x)}';
  assert.deepEqual(linesHeld([{ pattern: "f($X)" }], moved, [[0, moved.length]], definitions(moved, "javascript", [])), [1]);
});

test("the parameters of a C function are told only where its definition and what it does with them are certain", () => {
  const of = (text, name = "f") => {
    const at = text.search(new RegExp(`\\b${name}\\s*\\(`));
    return cParameters(text, at, [text.lastIndexOf("\n\n", at) + 1 && text.lastIndexOf("\n\n", at) + 2, text.length]);
  };
  for (const [text, names] of [
    ["void f(char *p) { open(p); }", ["p"]],
    ["static ngx_int_t\nf(ngx_event_pipe_t *p)\n{\n  open(p->temp, 1);\n}", ["p"]],
    ["int f(const char *a, struct x *b, unsigned long n) { return open(a); }", ["a", "b", "n"]],
    ["char **f(char * const a, size_t b) { return 0; }", ["a", "b"]],
    // What they point to can change, and they can be compared and read.
    ["void f(node_t *p) { p->a = 1; p->n++; ++p->n; g(&p->a); if (p == q && p->b) { open(p); } if (q && p) { g(q); } x.p = 1; x->p = 2; }", ["p"]],
    ["void f(node_t *p) { if (a) { g(p); } else if (b) { h(p); } while (c(p)) { } for (i = 0; i < p->n; i++) { } switch (p->k) { } }", ["p"]],
    ["void f(node_t *p) { LOG(p->a); open(p); }", ["p"]],
  ]) assert.deepEqual(of(text), names, text);
  for (const [why, text] of [
    ["none", "void f(void) { }"],
    ["none told", "void f() { }"],
    ["old style", "int f(a, b) char *a; int b; { open(a); }"],
    ["old style with one line for each", "int\nf(a)\n  char *a;\n{ open(a); }"],
    ["no name", "void f(int) { }"],
    ["no name, of a type with a name", "void f(size_t, char *b) { }"],
    ["no name, of a type of two words", "void f(unsigned int) { }"],
    ["no name, a qualifier first", "void f(const x_t) { }"],
    ["a pointer with no type", "void f(*a) { }"],
    ["no name, of a struct", "void f(struct x) { }"],
    ["no name, a pointer", "void f(char *) { }"],
    ["no name, a qualifier last", "void f(x_t * const) { }"],
    ["any number", "void f(char *a, ...) { }"],
    ["a pointer to a function", "void f(void (*g)(int), char *b) { }"],
    ["an array", "void f(char a[10]) { }"],
    ["a condition in the list", "void f(char *a\n#if X\n, char *b\n#endif\n) { }"],
    ["a macro in the list", "void f(char *a UNUSED) { }"],
    ["a macro for a parameter", "void f(PARAMS) { }"],
    ["a macro of the file", "#define more int x, char\n\nvoid f(more *b) { }"],
    ["a macro as the definition", "DEFINE(f) { }"],
    ["no type", "f(char *a) { }"],
    ["a type that could be a macro", "void f(NODE *p) { open(p); }"],
    ["an attribute after it", "void f(char *a) __attribute__((x)) { }"],
    ["two of one name", "void f(int a, int a) { }"],
    ["a comment that is not told", "void f(char *a /* x */) { }"],
    ["a new value", "void f(char *p) { p = g(); open(p); }"],
    ["a new value after", "void f(char *p) { for (;;) { open(p); p = g(); } }"],
    ["a new value in brackets", "void f(char *p) { (p) = g(); open(p); }"],
    ["moved on", "void f(char *p) { p += 2; open(p); }"],
    ["moved on by one", "void f(char *p) { open(*p++); }"],
    ["moved on by one before", "void f(char *p) { open(*++p); }"],
    ["moved back", "void f(char *p) { --p; open(p); }"],
    ["its address given away", "void f(char *p) { next(&p); open(p); }"],
    ["the second given a new value", "void f(char *a, char *b) { b = g(); open(a, b); }"],
    ["given to a macro", "void f(char *p) { NEXT(p); open(p); }"],
    ["given to a macro of the file", "#define next(x) x = g()\n\nvoid f(char *p) { next(p); open(p); }"],
    ["another of its name", "void f(char *p) { { char *p = g(); open(p); } }"],
    ["a function inside it", "void f(char *p) { int g(char *q) { return open(q); } g(p); }"],
    ["assembly", "void f(char *p) { __asm__(\"\" : \"=r\"(q)); open(p); }"],
  ]) assert.equal(of(text), null, why);
});

/** The calls in `text`, a file of that name, that count as unread where the functions of the names in `cut` were not read. */
const cutCalls = (name, text, cut, rules, how) =>
  asked({ [name]: text }, (ask, { at }) => {
    const f = at(name);
    const held = ask.callsIn([f], rules.map(rule)).get(f);
    const places = new Map(cut.map((c) => [c, Buffer.byteLength(text.slice(0, text.indexOf(c)))]));
    const calls = held.calls.get(rules[0]) || [];
    return ask.leftIn(f, { base: rules[0], follows: false, here: true, cut: places }, calls, []).stop.map((c) => c.line);
  }, how);

scanner("where a function ends is found in each language, and a word of a call in a comment is no call", () => {
  for (const [name, id, text, one, two] of [
    ["a.js", "javascript-command-injection", "const { exec } = require('child_process');\nclass A {\n  one(a) {\n    exec(a);\n  }\n  static async two(a) { exec(a); }\n}\n", [4], [6]],
    ["a.ts", "javascript-command-injection", "import { exec } from 'child_process';\nconst one = (a: string) => { exec(a); };\nconst two = async function (a: string) { exec(a); };\n", [2], [3]],
    ["a.py", "python-command-injection", "import os\n# \u00e9\u00e9\u00e9\nclass A:\n    def one(self, a):\n        os.system(a)\n    async def two(self, a) -> int:\n        os.system(a)\n", [5], [7]],
    ["A.java", "java-command-injection", "class A {\n  void one(String a) throws Exception { Runtime.getRuntime().exec(a); }\n  @X public static <T> T two(String a) { Runtime.getRuntime().exec(a); return null; }\n}\n", [2], [3]],
    ["A.cs", "csharp-command-injection", "class A {\n  void one(string a) { Process.Start(\"cmd.exe\", a); }\n  public static async Task<int> two(string a) { Process.Start(\"cmd.exe\", a); return 1; }\n}\n", [2], [3]],
    ["a.kt", "kotlin-command-injection", "fun one(a: String) { Runtime.getRuntime().exec(a) }\nsuspend fun two(a: String): Process = Runtime.getRuntime().exec(a)\n", [1], [2]],
    ["a.rs", "rust-command-injection", "fn one(a: String) { Command::new(\"sh\").arg(\"-c\").arg(a); }\nimpl S { pub async fn two(&self, a: String) -> i32 { Command::new(\"sh\").arg(\"-c\").arg(a); 1 } }\n", [1], [2]],
    ["a.cpp", "c-command-injection", "void one(char *a) { system(a); }\nclass B { int two(char *a) const { return system(a); } };\n", [1], [2]],
  ]) {
    assert.deepEqual(cutCalls(name, text, ["one"], [id]), one, `${name}: the first`);
    assert.deepEqual(cutCalls(name, text, ["two"], [id]), two, `${name}: the second`);
  }
  const broken = "void one(char *a) { b(a); }\n/* popen(a) as before */\nint x = = ;\n";
  const c = (text) => cutCalls("a.c", text, ["one"], ["c-command-injection"]);
  assert.deepEqual(c(broken), [], "in a comment near a part semgrep could not parse");
  assert.deepEqual(c(broken.replace("x = = ;", "x = = popen(a);")), [3], "and in that part itself");
  const inside = (name) => `void one(char *a) {\n  b(a);\n${name === "one" ? "  int x = = popen(a);\n" : ""}}\nvoid two(char *a) {\n  b(a);\n${name === "two" ? "  int x = = popen(a);\n" : ""}  c(a);\n}\n`;
  assert.deepEqual(c(inside("one")), [3], "in such a part of the function that was not read");
  assert.deepEqual(c(inside("two")), [], "and not in one of a function that was");
  assert.deepEqual(c(broken.replace("/* popen(a) as before */", "s = \"/*\"; popen(a); s = \"*/\";")), [2], "what only looks like one");
});

test("how much text is in functions is told by the lines of each, whatever the length of one line", () => {
  const filled = (code, length) => code.replace("@", "x".repeat(Math.max(0, length - code.length)));
  const rows = (n, per, length, code) => `${Array.from({ length: per }, () => filled(code, Math.floor(length / per))).join("")}\n`.repeat(n);
  const FORMS = {
    javascript: ['function f(a){return "@"}', 'f=function(a){return "@"};', 'f=(a)=>{return "@"};', 'f=a=>"@";'],
    typescript: ['function f(a:T){return "@"}', 'f=a=>"@";'],
    php: ['function f($a){return "@";}'], go: ['func f(a T) R {return "@"};'], kotlin: ['fun f(a: T) {g("@")};'], rust: ['fn f(a: T) -> R {g("@")}'],
    c: ['int f(int a){g("@");}'], cpp: ['int f(int a) const {g("@");}'], java: ['int f(int a) throws X {g("@");}'], csharp: ['int f<T>(int a) where T : X {g("@");}'],
    python: ['def f(a): g("@");'], ruby: ['def f(a) g("@") end;'],
  };
  for (const [lang, forms] of Object.entries(FORMS)) {
    for (const code of forms) {
      assert.equal(muchInFunctions(rows(200, 60, 4900, code), lang), true, `${lang}, many on each of many lines: ${code}`);
      assert.equal(muchInFunctions(rows(1, 100, 100_000, code), lang), true, `${lang}, many on one line: ${code}`);
      assert.equal(muchInFunctions(rows(3000, 1, 200, code), lang), false, `${lang}, one on each line: ${code}`);
      // A line of data is not in a function, however long it is, and is in no more than the one it stands in.
      const data = `x = "${"y".repeat(1_500_000)}";\n`;
      assert.equal(muchInFunctions(data + rows(3000, 1, 100, code), lang), false, `${lang}, with data: ${code}`);
    }
  }
  const data = `static const int t[] = {${"{1,2},".repeat(300_000)}};\n`;
  assert.equal(muchInFunctions(`${data}int f(int a)\n{\n  return t[a];\n}\n`, "c"), false);
  // Each function around another has its lines as well, and one that does not end has all that follows.
  const nested = (n) => `${"function f(){\n".repeat(n)}${"x;\n".repeat(200_000)}${"}\n".repeat(n)}`;
  assert.equal(muchInFunctions(nested(2), "javascript"), false);
  assert.equal(muchInFunctions(nested(5), "javascript"), true);
  assert.equal(muchInFunctions(nested(5).replaceAll("}", ""), "javascript"), true);
});

test("where the functions of a file could not be searched for, each call in it counts", () => {
  const text = "def one(a):\n    os.system(a)\ndef two(a):\n    os.system(a)\n";
  const from = (errors, scanned = ["a.py"]) => {
    const scan = (these, rules) => ({ doc: { errors: rules.some((r) => r.id.startsWith("functions-")) ? errors : [], paths: { scanned: rules.some((r) => r.id.startsWith("functions-")) ? scanned : these }, results: rules.flatMap((r) => (r.id.startsWith("functions-") ? [[0, 29], [29, 58]] : r.message === "sink" ? [[25, 26], [54, 55]] : []).map(([a, b]) => ({ check_id: `tmp.${r.id}`, path: "a.py", start: { line: a > 28 ? 4 : 2, offset: a }, end: { offset: b }, extra: {} }))) } });
    const ask = unreadIn({ taint, files: ["a.py"], textOf: () => text, scriptOf: () => null, scan });
    const base = "python-command-injection";
    const held = ask.callsIn(["a.py"], [rule(base)]).get("a.py");
    return { told: held.told.has(base), lines: ask.leftIn("a.py", { base, follows: false, here: true, cut: new Map([["1:4", 4]]) }, held.calls.get(base), []).stop.map((c) => c.line) };
  };
  const error = (type, rule_id) => ({ type, rule_id, path: "a.py", level: "warn" });
  assert.deepEqual(from([]), { told: true, lines: [2] });
  for (const type of ["Timeout", "Too many matches", "Stack overflow"]) assert.deepEqual(from([error(type, "tmp.functions-python")]), { told: true, lines: [2, 4] }, `${type}, and the calls themselves are still told`);
  assert.deepEqual(from([], []), { told: true, lines: [2, 4] });
});

test("where functions end is not searched for in a file that is much text in functions, nor in one with no call", () => {
  const asked = (texts, results = (rules, f) => rules.filter((r) => r.message === "sink").map((r) => ({ check_id: `tmp.${r.id}`, path: f, start: { line: 1, offset: 0 }, end: { offset: 1 }, extra: {} }))) => {
    const placed = [];
    const scan = (these, rules) => {
      if (rules.some((r) => r.id.startsWith("functions-"))) placed.push(...these);
      return { doc: { errors: [], paths: { scanned: these }, results: these.flatMap((f) => results(rules, f)) } };
    };
    const files = Object.keys(texts);
    const ask = unreadIn({ taint, files, textOf: (f) => texts[f], scriptOf: () => null, scan });
    for (let i = 0; i < 2; i++) ask.callsIn(files, [rule("python-command-injection")]);
    return placed;
  };
  const much = `${"def f(): g()\n".replace("\n", ` # ${"x".repeat(200_000)}\n`)}`.repeat(11);
  assert.deepEqual(asked({ "a.py": "f()\n", "b.py": much, "c.py": null }), ["a.py"], "once, and for that one alone");
  assert.deepEqual(asked({ "a.py": "f()\n" }, () => []), [], "no call");
});

const REQ = { "view.js": "app.get('/', (req, res) => { go(req.query.c); });\n" };
const EXEC = "const { exec } = require('child_process');\n";

scanner("a format written as several strings in C is no value that varies", () => {
  const text = (format) => `#include <stdio.h>\nvoid one(char *a, int b) {\n  fprintf(stderr, ${format});\n  c(a);\n}\n`;
  const said = (format, name = "a.c") => cutCalls(name, text(format), ["one"], ["c-format-string"]);
  for (const name of ["a.c", "a.cpp"]) {
    assert.deepEqual(said('"at %s, "\n    "then \\"%s\\" (and more) "\n  "b.\\n", a, a', name), [], name);
    assert.deepEqual(said('"at %s, "\n    "then more, and more"', name), [], "where nothing comes after it");
    assert.deepEqual(said('"at %s, "\n    "then " AND_MORE', name), [3], "a name after them, which can stand for more than a string");
    assert.deepEqual(said('b ? "at %s, " "then" : a, a', name), [3]);
    assert.deepEqual(said("a", name), [3]);
  }
});

scanner("a call is open unless all its value is made of was reported, in any of the functions around it", () => {
  const cases = [
    ["nothing was reported", "function run(c) {\n  exec(c);\n}\n", [], [3]],
    ["its one parameter was", "function run(c) {\n  exec(c);\n}\n", [{ call: "c", param: "c" }], []],
    ["its one parameter was, in a template string", "function run(c) {\n  exec(`ls -l ${c}`);\n}\n", [{ call: "`ls -l ${c", param: "c" }], []],
    ["its one parameter was, and another function's of that name is given something else", "function run(c) {\n  exec(c);\n}\nfunction go(c) {\n  c = other;\n}\n", [{ call: "c", param: "c" }], []],
    ["one of two", "function run(c, d) {\n  exec(c + d);\n}\n", [{ call: "c + d", param: "c" }], [3]],
    ["an outer function's parameter, in a callback", "function run(c) {\n  each((x) => {\n    exec(c + x);\n  });\n}\n", [{ call: "c + x", param: "x" }], [4]],
    ["an outer function's parameter, given something else outside the callback", "function run(c) {\n  c = other;\n  each((x) => {\n    exec(c);\n  });\n}\n", [{ call: "c", param: "c" }], [5]],
    ["the same, in a function with a name", "function run(c) {\n  c = other;\n  function inner(x) {\n    exec(c);\n  }\n}\n", [{ call: "c", param: "c" }], [5]],
    ["a variable outside any function", "let c;\nfunction run(x) {\n  exec(c + x);\n}\n", [{ call: "c + x", param: "x" }], [4]],
    ["what another variable was given", "function run(x) {\n  const y = x + other;\n  exec(y);\n}\n", [{ call: "y", param: "x" }], [4]],
  ];
  const files = Object.fromEntries(cases.map(([, body], i) => [`run${i}.js`, EXEC + body]));
  const got = leftInEach({ ...REQ, ...files }, Object.fromEntries(cases.map(([, , said], i) => [`run${i}.js`, said])));
  cases.forEach(([name, , , stop], i) => assert.deepEqual(got[i].helpers, { stop, note: [] }, name));
});

scanner("with no request data in the project, an open call is for a person to read and does not stop the run", () => {
  const body = `${EXEC}function run(c) {\n  exec(c);\n}\n`;
  assert.deepEqual(left({ "run.js": body }, "run.js", []), { helpers: { stop: [], note: [3] }, direct: { stop: [], note: [3] } });
  assert.deepEqual(left({ "run.js": `${EXEC}function run(c) {\n  log(c);\n}\n` }, "run.js", []).helpers, { stop: [], note: [] }, "no dangerous call");
});

scanner("a call given only a string is not open, and one given a string made of something else is", () => {
  const values = { "'ls'": false, "'ls ' + 'req'": false, "`ls -l`": false, "`ls ${x}`": true, "'ls ' + x": true, "name()": true };
  const files = Object.fromEntries(Object.keys(values).map((v, i) => [`run${i}.js`, `${EXEC}x = req.query.c;\nexec(${v});\n`]));
  asked(files, (ask, { at }) => {
    const base = "javascript-command-injection";
    const held = ask.callsIn(Object.keys(files).map(at), [rule(base)]);
    Object.values(values).forEach((open, i) => {
      const { calls, sources } = held.get(at(`run${i}.js`));
      const lines = (follows) => ask.leftIn(at(`run${i}.js`), { base, follows, here: sources.has(base) }, calls.get(base) || [], []).stop.map((c) => c.line);
      assert.deepEqual([lines(false), lines(true)], open ? [[3], [3]] : [[], []], `${Object.keys(values)[i]} ${JSON.stringify(calls.get(base))}`);
    });
  });
});

test("a call whose value cannot be read is not taken for one given only a string", () => {
  const text = 'var q = Request.Query["q"];\nProcess.Start("sh", """"ls"""" + q);\nProcess.Start("sh", "ls");\n';
  asked({ "run.cs": text }, (ask, { at }) => {
    const calls = ['""""ls"""" + q', '"ls"'].map((v, i) => ({ start: text.lastIndexOf(v), end: text.lastIndexOf(v) + v.length, line: i + 2 }));
    assert.deepEqual(ask.leftIn(at("run.cs"), { base: "csharp-command-injection", follows: false, here: true }, calls, []).stop.map((c) => c.line), [2]);
  });
});

scanner("a call that a rule did not report from request data in its own file is open for that rule", () => {
  const files = { "run.js": `${EXEC}app.get('/', (req, res) => {\n  exec(req.query.c);\n});\n` };
  assert.deepEqual(left(files, "run.js", []).direct.stop, [3]);
  assert.deepEqual(left({ ...REQ, "run.js": `${EXEC}exec(c);\n` }, "run.js", []).direct.stop, [], "none in this file");
  // Where semgrep placed a call for the rule, the part it did not read adds none by its text.
  const part = `${EXEC}exec(req.query.c);\nx = (01*2, 01*); exec;\n`;
  assert.deepEqual(left({ "run.js": part }, "run.js", []).direct.stop, [2]);
});

scanner("a call beside words of request data that stand far apart in a part semgrep did not read is said, and does not stop the run", () => {
  // Semgrep reads nothing from the second line on, so the calls are told by their text too: exec is on two lines.
  const file = (n) => `${EXEC}x = <a><b></a>;\nreq${filler(n)}.query;\nfunction run(c) {\n  exec(c);\n}\n`;
  const files = { "near.js": file(150), "far.js": file(250) };
  const of = (name) => left({ [name]: files[name] }, name, []);
  assert.deepEqual(of("near.js"), { helpers: { stop: [1, 5], note: [] }, direct: { stop: [1, 5], note: [] } });
  assert.deepEqual(of("far.js"), { helpers: { stop: [], note: [1, 5] }, direct: { stop: [], note: [1, 5] } });
});

test("the advisory names each file with its calls and lines, and groups the many", () => {
  const notes = new Map([["b.js", { calls: new Map([["command injection", new Set([9, 3])], ["SSRF", new Set()]]), languages: new Set(["JavaScript/TypeScript"]), found: false }]]);
  assert.deepEqual(unreadAdvisory(new Map()), []);
  const [one, ...rest] = unreadAdvisory(notes);
  assert.equal(rest.length, 0);
  const turned = new Map([...notes].map(([f, n]) => [f, { ...n, calls: new Map([...n.calls].reverse()) }]));
  assert.deepEqual(unreadAdvisory(turned), [one], "whichever kind was noted first");
  const many = [...Array(14).keys()].map((i) => [`d${i}.py`, { calls: new Map([["SSRF", new Set([30, 4, 100])], ["code injection", new Set([i, 2])]]), languages: new Set([["Python", "Go"][i % 2], "Ruby"]), found: i % 5 === 0, others: i % 3 === 0 }]);
  const back = [...many].reverse().map(([f, n]) => [f, { ...n, calls: new Map([...n.calls].reverse().map(([c, l]) => [c, new Set([...l].reverse())])), languages: new Set([...n.languages].reverse()) }]);
  assert.deepEqual(unreadAdvisory(new Map(back), ["out", "build"]), unreadAdvisory(new Map(many), ["build", "out"]));
  assert.match(one, /^sast: semgrep stopped early in 1 file\(s\), .*: b\.js \(command injection at line 3, 9; SSRF\)\. No request data in a form those rules know was found in this project's JavaScript\/TypeScript\./);
  const single = new Map([["b.js", { calls: new Map([["SSRF", new Set([1])]]), languages: new Set(["JavaScript/TypeScript"]), found: false }]]);
  assert.match(unreadAdvisory(single)[0], /No request data in a form that rule knows was found/);
  for (let i = 10; i < 25; i++) notes.set(`c${i}.py`, { calls: new Map([["SSRF", new Set([1])]]), languages: new Set(["Python"]), found: i === 10 });
  assert.match(unreadAdvisory(new Map([...notes].slice(0, 1)), ["dist", "app/build"])[0], /JavaScript\/TypeScript; not searched, as no check reads them, but in the project's git: app\/build, dist\. If/);
  // Where rules for other calls ran out of time on the file, the calls named are not said to be all.
  const more = new Map([...notes].map(([f, n], i) => [f, i ? n : { ...n, others: true }]));
  const [first] = [...notes.keys()];
  const said = unreadAdvisory(more).filter((l) => l.includes("not all the calls"));
  assert.equal(said.length, 1);
  assert.ok(said[0].endsWith(` These are not all the calls there may be: rules for other kinds of calls ran out of time on ${first}, so calls of those kinds in this file may be unread as well.`), said[0]);
  assert.match(unreadAdvisory(new Map([...notes].map(([f, n]) => [f, { ...n, found: false, others: true }])))[0], /ran out of time on .+, .+, so calls of those kinds in these files may be unread as well\.$/);
  const [none, found] = unreadAdvisory(notes);
  assert.match(none, /in 15 file\(s\).*, \+5 more\. No request data .* JavaScript\/TypeScript, Python\./);
  assert.match(found, /in 1 file\(s\), so what reaches these calls was followed only in part: c10\.py \(SSRF at line 1\)/);
});

test("the advisory for calls followed in part says what to do with each file, and the one for no request data does not", () => {
  const note = (built, found = true) => ({ calls: new Map([["SSRF", new Set([1])]]), languages: new Set(["Python"]), found, others: false, built });
  const fix = (of) => unreadAdvisory(new Map(Object.entries(of))).map((l) => l.split(" To fix: ")[1]);
  const split = "split the longest functions, or move them to files of their own, and run again.";
  const about = (files, it) => `Warning: treat ${files} as suspicious until someone has read ${it}. Padding or unusual formatting that a security check can't read is a known way to get past security controls, or to hide something worse.`;
  assert.deepEqual(fix({ "a.py": note(false), "b.py": note(false) }), [split]);
  assert.deepEqual(fix({ "js/a.py": note(true) }), [`it ${builtSteps(["js/a.py"])} ${WARNING}`]);
  assert.deepEqual(fix({ "js/b.py": note(true), "js/a.py": note(true) }), [`they ${builtSteps(["js/a.py", "js/b.py"])} ${about("js/a.py, js/b.py", "them")}`]);
  assert.match(builtSteps(["js/a.py", "js/b.py"]), /^look minified or generated, so stop committing them and install them as a package or build them in CI\. If they have to stay, have someone read them, /);
  assert.deepEqual(fix({ "js/b.py": note(true), "d.py": note(false), "c.py": note(false) }), [`in c.py, d.py, ${split} js/b.py ${builtSteps(["js/b.py"])} ${about("js/b.py", "it")}`], "the warning is about the minified file, and says so");
  assert.deepEqual(fix({ "a.py": note(true, false), "b.py": note(false, false) }), [undefined]);
  assert.deepEqual(fix({ "js/a.py": note(true, false), "b.py": note(false) }), [undefined, split], "only of the files it is for");
});

const following = [...taint, ...summaryRules(taint)];
const idsOf = (rules) => rules.map((r) => r.id).sort();
const inJs = taint.filter((r) => r.languages.includes("javascript"));

test("a rule is left out of the second look at a file only where semgrep read the whole file for its calls and said so", () => {
  const f = "/p/a.js";
  const other = "/p/b.js";
  const kept = (scan, these = [f]) => {
    const ask = unreadIn({ taint, files: [f, other], textOf: () => "x = 1;\n", scriptOf: () => null, scan });
    return idsOf(rulesFor(following, [ask.callsIn(these, inJs).get(f)])).filter((id) => id.startsWith("javascript-"));
  };
  const all = idsOf([...inJs, ...summaryRules(inJs)]);
  assert.ok(all.length > 5);
  const doc = (more = {}) => () => ({ doc: { results: [], errors: [], paths: { scanned: [f, other] }, ...more } });
  assert.deepEqual(kept(doc()), [], "read to its end, and no call in it");
  assert.deepEqual(kept(doc({ errors: [{ level: "warn", type: "Timeout", path: other, message: "Timeout" }] }), [f, other]), [], "another file was not");
  const error = (type, more = {}) => doc({ errors: [{ level: "warn", type, path: f, message: "x", rule_id: "x.search-0", ...more }] });
  for (const [what, scan] of Object.entries({
    "it ran out of time": () => ({ stopped: "timeout" }),
    "it was stopped": () => ({ stopped: "SIGKILL" }),
    "it failed": () => ({ error: "semgrep failed" }),
    "it was not given": () => ({}),
    "one search ran out of time in the file": error("Timeout"),
    "it had too many matches in the file": error("Too many matches"),
    "it stopped early in a function of the file": error("Fixpoint timeout"),
    "it read the file in part": error(["PartialParsing", [{ path: f, start: { line: 1, col: 1, offset: 0 }, end: { line: 1, col: 2, offset: 1 } }]]),
    "it could not read the file": error("Syntax error"),
    "it says something this code does not know": error("Something new", { level: "info" }),
    "an error names no file": error("Other", { path: undefined }),
    "an error names a file nobody asked about": error("Other", { path: "/tmp/x" }),
    "it left the file out": doc({ paths: { scanned: [other] } }),
    "it does not say what it read": doc({ paths: undefined }),
  }))
    assert.deepEqual(kept(scan), all, what);
  // A call the text could hold leaves the rules without one in, since the file was not read for them either.
  const inPart = unreadIn({ taint, files: [f], textOf: () => "eval(x);\n", scriptOf: () => null, scan: error("Syntax error") }).callsIn([f], inJs).get(f);
  assert.ok(inPart.calls.size > 0 && inPart.calls.size < inJs.length);
  assert.deepEqual(idsOf(rulesFor(following, [inPart])).filter((id) => id.startsWith("javascript-")), all);
  // And a rule nothing was asked about.
  const some = unreadIn({ taint, files: [f], textOf: () => "x = 1;\n", scriptOf: () => null, scan: doc() }).callsIn([f], inJs.slice(1)).get(f);
  assert.deepEqual(idsOf(rulesFor(following, [some])).filter((id) => id.startsWith("javascript-")), idsOf([inJs[0], ...summaryRules([inJs[0]])]));
  // Nor is it told by a search for the rule's request data alone.
  const sourceOnly = { ...inJs[0], "pattern-sinks": [] };
  assert.equal(unreadIn({ taint, files: [f], textOf: () => "x = 1;\n", scriptOf: () => null, scan: doc() }).callsIn([f], [sourceOnly]).get(f).told.size, 0);
});

test("a file semgrep ran out of time on under more than one search is told by its text from then on, and is not searched again", () => {
  const [slow, other] = ["/p/slow.js", "/p/other.js"];
  const texts = { [slow]: "x = 1;\neval(c);\ngo(req.query.c);\n", [other]: "x = req . query;\neval(c);\n" };
  // `late` are the searches that run out of time on slow.js, by their place in the call.
  const asking = (late, type = "Timeout") => {
    const given = [];
    const placed = [];
    const scan = (these, searches) => {
      if (searches[0].id.startsWith("functions-")) {
        placed.push(...these.map((f) => path.basename(f)));
        return { doc: { results: [], errors: [], paths: { scanned: these } } };
      }
      given.push(these.map((f) => path.basename(f)).join("+"));
      const errors = these.includes(slow) ? late.filter((i) => searches[i]).map((i) => ({ level: "warn", type, path: slow, message: "x", rule_id: `tmp.x.${searches[i].id}` })) : [];
      return { doc: { results: [], errors, paths: { scanned: these } } };
    };
    return { given, placed, ask: unreadIn({ taint, files: [slow, other], textOf: (f) => texts[f], scriptOf: () => null, scan }) };
  };
  const twice = asking([1, 2]);
  const first = twice.ask.callsIn([slow, other], inJs);
  const again = twice.ask.callsIn([slow, other], inJs);
  assert.deepEqual(twice.given, ["slow.js+other.js", "other.js"]);
  assert.deepEqual(again, first, "and what is said of it is the same");
  assert.deepEqual(again.get(slow).calls.get("javascript-code-injection"), [{ line: 2 }]);
  assert.ok(again.get(slow).sources.has("javascript-code-injection"));
  assert.equal(again.get(slow).told.size, 0, "no rule is left out of the second look at it");
  assert.ok(again.get(other).told.size > 0);
  assert.deepEqual(twice.placed, [], "nor is it searched for where its functions end");
  // Nor is it given where request data is looked for in the project.
  assert.deepEqual(twice.ask.inProject("javascript-code-injection"), { file: slow, names: ["req", "query"], more: 0 });
  assert.deepEqual(twice.given.slice(2), ["other.js"]);
  twice.ask.callsIn([slow], inJs);
  assert.equal(twice.given.length, 3, "with no other file there is nothing to ask");
  // One search can be slow by itself, however often it is asked, and the others are asked again.
  const once = asking([1]);
  for (let i = 0; i < 3; i++) once.ask.callsIn([slow, other], inJs);
  assert.deepEqual(once.given, Array(3).fill("slow.js+other.js"));
  assert.deepEqual(once.placed, ["slow.js"], "where the functions of that one end is asked once");
  // Another error says nothing of the time the next search takes.
  const many = asking([1, 2], "Too many matches");
  for (let i = 0; i < 2; i++) many.ask.callsIn([slow, other], inJs);
  assert.deepEqual(many.given, Array(2).fill("slow.js+other.js"));
});

test("request data is only taken for absent where the search for it finished in every file that holds its words", () => {
  const view = `request = 1\n${"filler = 1\n".repeat(60)}args = 2\n`;
  const texts = { "/p/a.py": "import os\nos.system(c)\n", "/p/view.py": view, "/p/other.py": "x = 1\n" };
  const present = (answer) =>
    unreadIn({ taint, files: Object.keys(texts), textOf: (f) => texts[f], scriptOf: () => null, scan: (these) => answer(these) }).inProject("python-command-injection");
  const doc = (these, errors = [], scanned = these) => ({ doc: { results: [], errors, paths: { scanned } } });
  assert.equal(present((these) => doc(these)), null, "read to its end, and none there");
  const why = { file: "/p/view.py", why: "the search for it did not finish there", more: 0 };
  const at = (type) => ({ level: "warn", type, path: "/p/view.py", message: "x", rule_id: "search-0" });
  for (const [how, answer] of Object.entries({
    "out of time": (these) => doc(these, [at("Timeout")]),
    "out of memory": (these) => doc(these, [at("Out of memory")]),
    "an error nobody knows": (these) => doc(these, [at("Out of patience")]),
    "an error that names no file": (these) => doc(these, [{ level: "error", type: "SemgrepError", message: "x" }]),
    "an error in a file not asked about": (these) => doc(these, [{ ...at("Timeout"), path: "/p/rules.json" }]),
    "not among the files read": (these) => doc(these, [], []),
    stopped: () => ({ stopped: "timeout" }),
    failed: () => ({ error: "x" }),
  }))
    assert.deepEqual(present(answer), why, how);
  // Two searches that ran out of time in the file before leave it as unknown.
  const ask = unreadIn({ taint, files: Object.keys(texts), textOf: (f) => texts[f], scriptOf: () => null, scan: (these, searches) => doc(these, searches.map((s) => ({ ...at("Timeout"), rule_id: s.id }))) });
  ask.callsIn(["/p/view.py"], taint);
  assert.deepEqual(ask.inProject("python-command-injection"), why);
});

test("which searches run out of time first, or together, changes nothing of what is said", () => {
  const f = "/p/slow.js";
  const text = "eval(c);\ngo(req.query.c);\n";
  const lists = searchRules(inJs, (r) => r["pattern-sources"]).rules.map((s) => JSON.stringify(s["pattern-either"]));
  // `late` names the searches that run out of time in each call, one after the other.
  const said = (late) => {
    let n = 0;
    const scan = (these, searches) => {
      if (searches[0].id.startsWith("functions-")) return { doc: { results: [], errors: [], paths: { scanned: these } } };
      const now = late[n++] || [];
      return { doc: { results: [], errors: searches.filter((s) => now.includes(lists.indexOf(JSON.stringify(s["pattern-either"])))).map((s) => ({ level: "warn", type: "Timeout", path: f, message: "x", rule_id: s.id })), paths: { scanned: these } } };
    };
    const ask = unreadIn({ taint, files: [f], textOf: () => text, scriptOf: () => null, scan });
    ask.callsIn([f], inJs);
    ask.callsIn([f], inJs);
    const out = [ask.callsIn([f], inJs).get(f), ask.inProject("javascript-code-injection")];
    return { out, n };
  };
  const one = said([[1, 2]]);
  assert.deepEqual(one.out[0].calls.get("javascript-code-injection"), [{ line: 1 }]);
  for (const late of [[[2, 1]], [[1], [2]], [[2], [1]], [[1, 2, 3]], [[3], [1, 2]]]) assert.deepEqual(said(late).out, one.out, JSON.stringify(late));
  assert.deepEqual([said([[1, 2]]).n, said([[2], [1]]).n], [1, 2]);
});

test("a rule with a call in one of several files is asked of all of them", () => {
  const told = new Set(["a", "b"]);
  const held = [{ calls: new Map([["a", [{}]]]), told }, { calls: new Map(), told }];
  assert.deepEqual(idsOf(rulesFor([{ id: "a" }, { id: "a--summary" }, { id: "b" }, { id: "b--summary" }], held)), ["a", "a--summary"]);
  assert.deepEqual(idsOf(rulesFor([{ id: "a" }, { id: "b" }], [...held].reverse())), ["a"]);
});

scanner("no rule that reports something in a file is left out of the second look at it", () => {
  const HERE = path.dirname(new URL(import.meta.url).pathname);
  const samples = readdirSync(path.join(HERE, "sast-samples")).filter((n) => n.endsWith(".sample"));
  const files = Object.fromEntries(samples.map((n) => [n.replace(/\.sample$/, ""), readFileSync(path.join(HERE, "sast-samples", n), "utf8")]));
  // Calls of every kind a rule reads, each by itself, so that no other call in the file keeps its rule in.
  files["argument.js"] = "const { exec } = require('child_process');\nfunction run(c) {\n  exec(`ls ${c}`, { cwd: '/' });\n}\n";
  files["method.js"] = "function find(db, q) {\n  return db.query(q);\n}\n";
  files["quiet.js"] = "function add(a, b) {\n  return a + b;\n}\n";
  asked(files, (ask, { at, reported }) => {
    const all = Object.keys(files).map(at);
    const held = ask.callsIn(all, taint);
    const said = reported(all, following);
    let n = 0;
    let left = 0;
    for (const f of all) {
      const kept = new Set(idsOf(rulesFor(following, [held.get(f)])));
      for (const id of said.get(f) || []) assert.ok(kept.has(id), `${id} reports in ${path.basename(f)}`), n++;
      left += following.filter((r) => r.languages.includes(LANG_OF_EXT[path.extname(f)]) && !kept.has(r.id)).length;
    }
    assert.ok(n > 60, `${n} rules reported in a file`);
    assert.ok(left > 10, `${left} rules were left out of a file`);
    assert.deepEqual(rulesFor(following, [held.get(at("quiet.js"))]).filter((r) => r.languages.includes("javascript")), []);
    for (const name of ["argument.js", "method.js"]) assert.ok(said.get(at(name))?.size, `something is reported in ${name}`);
  });
});

scanner("in a file semgrep did not read, a call counts wherever the words that make it one stand, as the search finds it", () => {
  const far = (line) => line.repeat(60);
  const at = {
    js: far("var filler = 1;\n"),
    py: far("filler = 1\n"),
    go: Array.from({ length: 60 }, (_, i) => `var filler${i} = 1\n`).join(""),
  };
  const shapes = [
    ["javascript-command-injection", "js", 'import { exec as run } from "child_process";\n', "run(c);\n"],
    ["javascript-command-injection", "js", 'const cp = require("child_process");\n', "cp.exec(c);\n"],
    ["javascript-command-injection", "js", "", `cp.spawn(c, [], { env: {${" a: 1,".repeat(60)} }, shell: true });\n`],
    ["javascript-path-traversal", "js", 'import { readFile as rf } from "fs";\n', "rf(c);\n"],
    ["javascript-path-traversal", "js", 'const f = require("fs");\n', "f.readFile(c);\n"],
    ["python-command-injection", "py", "import subprocess as sp\n", "sp.run(c, shell=True)\n"],
    ["python-command-injection", "py", "from subprocess import run as r\n", "r(c, shell=True)\n"],
    ["python-command-injection", "py", "import subprocess\n", `subprocess.run(c, env={${'"a": 1, '.repeat(60)}}, shell=True)\n`],
    ["python-command-injection", "py", "import os as o\n", "o.system(c)\n"],
    ["go-command-injection", "go", 'package a\nimport sh "os/exec"\n', 'func f(c string) { sh.Command("sh", "-c", c) }\n'],
    ["go-path-traversal", "go", 'package a\nimport o "os"\n', "func f(c string) { o.Open(c) }\n"],
    ["go-ssrf", "go", 'package a\nimport h "net/http"\n', "func f(c string) { h.Get(c) }\n"],
  ];
  const files = Object.fromEntries(shapes.map(([, ext, top, call], i) => [`s${i}.${ext}`, top + at[ext] + call]));
  asked(files, (ask, { at }) => {
    const names = Object.keys(files);
    const found = ask.callsIn(names.map(at), taint);
    const unread = unreadIn({ taint, files: names.map(at), textOf: (f) => files[path.basename(f)], scriptOf: () => null, scan: () => ({ stopped: "timeout" }) }).callsIn(names.map(at), taint);
    shapes.forEach(([id, , top, call], i) => {
      assert.ok(found.get(at(names[i])).calls.has(id), `the search finds ${top}${call}`);
      const calls = unread.get(at(names[i])).calls.get(id);
      assert.ok(calls?.every((c) => c.line > 0), `the text tells ${top}${call}`);
    });
    // A file in which one of the words is nowhere has no such call.
    const without = unreadIn({ taint, files: ["/p/a.py"], textOf: () => "import subprocess as sp\nsp.run(c)\n", scriptOf: () => null, scan: () => ({ stopped: "timeout" }) }).callsIn(["/p/a.py"], taint).get("/p/a.py");
    assert.equal(without.calls.has("python-command-injection"), false);
  });
});

test("in a file semgrep did not read, the line of a call is that of its name, and in a part it did not read its words stand close", () => {
  const items = rule("python-command-injection")["pattern-sinks"];
  const text = `import os\n${"filler = 1\n".repeat(60)}os.system(c)\nx = 1\nos.popen(c)\n`;
  assert.deepEqual(linesHeld(items, text), [62, 64]);
  const renamed = `import os as o\n${"filler = 1\n".repeat(60)}o.system(c)\n`;
  assert.deepEqual(linesHeld(items, renamed), [62]);
  assert.deepEqual(linesHeld(items, renamed, [[0, renamed.length]]), []);
  assert.deepEqual(linesHeld(items, "x = 1\nsubprocess.run(\n  c,\n  shell=True)\n"), [2], "not that of a word in its arguments");
});
