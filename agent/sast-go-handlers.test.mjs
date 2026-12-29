// Injection in a Go handler, however the handler is written: every form is a line of its own in one
// file, and one scan reads them all.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, rmSync } from "fs";
import { spawnSync } from "child_process";
import { tmpdir } from "os";
import path from "path";

import { sastScan } from "./sast.mjs";
import { setting } from "../lib/settings.mjs";

const haveSemgrep = spawnSync("semgrep", ["--version"], { env: { ...process.env, SEMGREP_ENABLE_VERSION_CHECK: "0" } }).status === 0;
const required = setting(process.env, "REQUIRE_SCANNERS") === "1";

const SINKS = {
  "command injection": (v) => `exec.Command("sh", "-c", ${v}).Run()`,
  "SQL injection": (v) => `db.Query("SELECT * FROM t WHERE n = '" + ${v} + "'")`,
  SSRF: (v) => `http.Get(${v})`,
  "path traversal": (v) => `os.ReadFile("/srv/" + ${v})`,
};
const run = SINKS["command injection"];
const Q = 'r.URL.Query().Get("a")';
const G = 'c.Query("a")';
const HTTP = "w http.ResponseWriter, r *http.Request";
const GIN = "c *gin.Context";

// Each is one line at the top level of a file.
const BLOCKS = [
  // With a name and without one, for each class.
  ...Object.values(SINKS).flatMap((sink, i) => [
    `func named${i}(${HTTP}) { ${sink(Q)} }`,
    `func (s *server) method${i}(${HTTP}) { ${sink(Q)} }`,
    `func ginNamed${i}(${GIN}) { ${sink(G)} }`,
    `func routes${i}(mux *http.ServeMux) { mux.HandleFunc("/a", func(${HTTP}) { ${sink(Q)} }) }`,
    `func ginRoutes${i}(e *gin.Engine) { e.GET("/a", func(${GIN}) { ${sink(G)} }) }`,
  ]),
  // Wherever the function is written.
  `var held = func(${HTTP}) { ${run(Q)} }`,
  `func local() { h := func(${HTTP}) { ${run(Q)} }; http.HandleFunc("/a", h) }`,
  `func converted() http.Handler { return http.HandlerFunc(func(${HTTP}) { ${run(Q)} }) }`,
  `func middleware(next http.Handler) http.Handler { return http.HandlerFunc(func(${HTTP}) { ${run(Q)}; next.ServeHTTP(w, r) }) }`,
  `func ginMiddleware() gin.HandlerFunc { return func(${GIN}) { ${run(G)}; c.Next() } }`,
  `var table = map[string]http.HandlerFunc{"a": func(${HTTP}) { ${run(Q)} }}`,
  `var field = &http.Server{Handler: http.HandlerFunc(func(${HTTP}) { ${run(Q)} })}`,
  `func withError() handler { return func(${HTTP}) error { return ${run(Q)} } }`,
  `func inside() { http.HandleFunc("/a", func(${HTTP}) { go func() { ${run(Q)} }() }) }`,
  // Beside a test's own names, and in a named one that is given a test.
  `func thing(t *Thing) { http.HandleFunc("/a", func(${HTTP}) { ${run(Q)} }) }`,
  `func assertServes(t *testing.T, r *http.Request) { ${run(Q)} }`,
  // Through a helper of the project's.
  `func viaHelper() { http.HandleFunc("/a", func(${HTTP}) { runIt(${Q}) }) }`,
];
const QUIET = [
  `func fixed() { http.HandleFunc("/a", func(${HTTP}) { ${run('"uptime"')} }) }`,
  `func argument() { http.HandleFunc("/a", func(${HTTP}) { exec.Command("ping", "-c1", ${Q}).Run() }) }`,
  `func number() { http.HandleFunc("/a", func(${HTTP}) { n, _ := strconv.Atoi(${Q}); db.Query("SELECT * FROM t LIMIT $1", n) }) }`,
  `func bound(e *gin.Engine) { e.GET("/a", func(${GIN}) { db.Query("SELECT * FROM t WHERE n = $1", ${G}) }) }`,
  `func base() { http.HandleFunc("/a", func(${HTTP}) { os.ReadFile("/srv/" + filepath.Base(${Q})) }) }`,
  // A server a test makes for itself: what it reads is what the test sends.
  ...Object.values(SINKS).flatMap((sink, i) =>
    ["t *testing.T", "b *testing.B", "name string, tb testing.TB, dir string"].flatMap((p, k) => [
      `func mock${i}${k}(${p}) { httptest.NewServer(http.HandlerFunc(func(${HTTP}) { ${sink(Q)} })) }`,
      `func mockGin${i}${k}(${p}) { e.GET("/a", func(${GIN}) { ${sink(G)} }) }`,
    ])
  ),
  `func mockInCase(t *testing.T) { t.Run("a", func(t *testing.T) { http.HandleFunc("/a", func(${HTTP}) { ${run(Q)} }) }) }`,
  // A request the function was not handed as a handler's is one the project makes.
  `func client() { visit(func(r *Record) { ${run('r.URL.Query().Get("a")')} }) }`,
];

// Gin's `c.Query("a")` reads the request, and has the shape of a database's `Query`.
const GIN_BLOCKS = [
  `func sameExpression(${GIN}) { db.Query("SELECT * FROM t WHERE n = '" + ${G} + "'") }`,
  `func inline(e *gin.Engine) { e.GET("/a", func(${GIN}) { db.Query("SELECT * FROM t WHERE n = '" + ${G} + "'") }) }`,
  `func whole(${GIN}) { db.Query(${G}) }`,
  `func held(${GIN}) { name := ${G}; db.Query("SELECT * FROM t WHERE n = '" + name + "'") }`,
  `func formatted(${GIN}) { db.QueryRow(fmt.Sprintf("SELECT * FROM t WHERE n = '%s'", ${G})) }`,
  `func inField(${GIN}) { s.db.Query("SELECT * FROM t WHERE n = '" + ${G} + "'") }`,
  `func (s *store) byMethod(${GIN}) { s.c.Query("SELECT * FROM t WHERE n = '" + ${G} + "'") }`,
  // The database is `c`, and the request another name.
  `func databaseIsC(ctx *gin.Context, c *sql.DB) { c.Query("SELECT * FROM t WHERE n = '" + ctx.Query("a") + "'") }`,
  `func databaseIsCInline(e *gin.Engine, c *sql.DB) { e.GET("/a", func(ctx *gin.Context) { c.Query("SELECT * FROM t WHERE n = '" + ctx.Query("a") + "'") }) }`,
  ...["Param", "PostForm", "GetHeader"].map((f) => `func from${f}(${GIN}) { db.Query("SELECT * FROM t WHERE n = '" + c.${f}("a") + "'") }`),
];
const GIN_QUIET = [
  `func read(${GIN}) { c.JSON(200, ${G}) }`,
  `func readHeld(${GIN}) { name := ${G}; c.JSON(200, name) }`,
  `func readInline(e *gin.Engine) { e.GET("/a", func(${GIN}) { c.JSON(200, ${G}) }) }`,
  `func bound(${GIN}) { db.Query("SELECT * FROM t WHERE n = $1", ${G}) }`,
  `func boundInline(e *gin.Engine) { e.GET("/a", func(${GIN}) { db.Query("SELECT * FROM t WHERE n = $1", ${G}) }) }`,
  `func boundWhereDatabaseIsC(ctx *gin.Context, c *sql.DB) { c.Query("SELECT * FROM t WHERE n = $1", ctx.Query("a")) }`,
];

// What strconv parses is a number or a bool. The text it was given is in its error.
const PARSERS = { Atoi: "", ParseInt: ", 10, 64", ParseUint: ", 10, 64", ParseFloat: ", 64", ParseBool: "" };
const parsed = (f, v = Q) => `strconv.${f}(${v}${PARSERS[f]})`;
// A handler with a name and one without, for each body.
let bodies = 0;
const both = (body) => [`func body${bodies}(${HTTP}) { ${body} }`, `func bodies${bodies++}() { http.HandleFunc("/a", func(${HTTP}) { ${body} }) }`];
const each = (body) => Object.values(SINKS).flatMap((sink) => Object.keys(PARSERS).flatMap((f) => both(body(sink, f))));
const PARSED_BLOCKS = [
  ...each((sink, f) => `_, err := ${parsed(f)}; ${sink("err.Error()")}`),
  ...[
    `n, err := ${parsed("Atoi")}; ${run("fmt.Sprint(n, err)")}`,
    `if n, err := ${parsed("Atoi")}; err != nil { log.Print(n); ${run("err.Error()")} }`,
    `var n int; var err error; n, err = ${parsed("Atoi")}; log.Print(n); ${run("err.Error()")}`,
    `${run(`fmt.Sprint(${parsed("Atoi")})`)}`,
    // The text that was parsed is still text.
    `s := ${Q}; if _, err := ${parsed("Atoi", "s")}; err != nil { return }; ${run("s")}`,
    `n, _ := ${parsed("Atoi")}; log.Print(n); { n := ${Q}; ${run("n")} }`,
    `var n any; n, _ = ${parsed("Atoi")}; n = ${Q}; ${run("fmt.Sprint(n)")}`,
    `var n any = ${Q}; if w != nil { n, _ = strconv.Atoi("1") }; ${run("fmt.Sprint(n)")}`,
    // These give text back.
    ...Object.values(SINKS).flatMap((sink) => [`s, _ := strconv.Unquote(${Q}); ${sink("s")}`, sink(`strconv.Quote(${Q})`)]),
    // Through a helper of the project's.
    `_, err := ${parsed("Atoi")}; runIt(err.Error())`,
  ].flatMap(both),
];
const PARSED_QUIET = [
  ...each((sink, f) => `n, err := ${parsed(f)}; if err != nil { return }; ${sink("fmt.Sprint(n)")}`),
  // Each way to be given it, and what is done with it after.
  ...Object.values(SINKS).flatMap((sink) =>
    [
      `n, _ := ${parsed("Atoi")}; ${sink("strconv.Itoa(n)")}`,
      `var n int; var err error; n, err = ${parsed("Atoi")}; log.Print(err); ${sink("strconv.Itoa(n)")}`,
      `var n, err = ${parsed("Atoi")}; log.Print(err); ${sink("strconv.Itoa(n)")}`,
      `if n, err := ${parsed("Atoi")}; err == nil { ${sink("strconv.Itoa(n)")} }`,
      `n, _ := ${parsed("ParseInt")}; m := int(n); ${sink('fmt.Sprintf("%d", m)')}`,
      `s := ${Q}; n, _ := ${parsed("Atoi", "s")}; m := n*2 + 1; ${sink("fmt.Sprint(m)")}`,
      `n := must(${parsed("Atoi")}); ${sink("strconv.Itoa(n)")}`,
      `n := lo.Must(${parsed("ParseInt")}); ${sink("fmt.Sprint(n)")}`,
    ].flatMap(both)
  ),
  ...[`n, _ := ${parsed("Atoi")}; runIt(strconv.Itoa(n))`, `parseAndRun(${Q})`].flatMap(both),
  // Not told apart where another function is given both, and only the SQL and path rules took it for a number.
  ...["SQL injection", "path traversal"].flatMap((k) => both(`n := orZero(${parsed("Atoi")}); ${SINKS[k]("strconv.Itoa(n)")}`)),
];

const IMPORTS = ["database/sql", "fmt", "log", "net/http", "net/http/httptest", "os", "os/exec", "path/filepath", "strconv", "testing", "github.com/gin-gonic/gin"];
const HEAD = `package main\n\nimport (\n${IMPORTS.map((i) => `\t"${i}"\n`).join("")})\n\nfunc runIt(cmd string) { exec.Command("sh", "-c", cmd).Run() }\nfunc parseAndRun(s string) { n, _ := strconv.Atoi(s); exec.Command("sh", "-c", strconv.Itoa(n)).Run() }\n`;

const judged = (name, blocks, quiet) =>
  test(name, { skip: !haveSemgrep && !required && "semgrep not installed" }, () => {
    assert.ok(haveSemgrep, "WOLFPROOF_REQUIRE_SCANNERS is set and semgrep is not on PATH");
    const dir = mkdtempSync(path.join(tmpdir(), "sast-go-"));
    try {
      const lines = [...blocks, ...quiet];
      writeFileSync(path.join(dir, "main.go"), `${HEAD}\n${lines.join("\n")}\n`);
      const r = sastScan(dir);
      assert.equal(r.couldNotRun, undefined);
      assert.deepEqual(r.unparsed, []);
      const blocked = new Set(r.findings.filter((f) => f.blocking).map((f) => Number(f.at.split(":").pop())));
      const first = HEAD.split("\n").length + 1;
      assert.deepEqual(Object.fromEntries(lines.map((l, i) => [l, blocked.has(first + i)])), Object.fromEntries(lines.map((l, i) => [l, i < blocks.length])));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

judged("request data blocks in a Go handler with a name or without one, wherever it is written", BLOCKS, QUIET);
judged("Gin's c.Query is a read of the request and not a query, and a query built from it blocks", GIN_BLOCKS, GIN_QUIET);
judged("a number strconv parses is not request data, and the error that has the text in it is", PARSED_BLOCKS, PARSED_QUIET);
