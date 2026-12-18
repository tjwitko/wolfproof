import test from "node:test";
import assert from "node:assert/strict";

import { isData, literalSpans, withoutLiterals } from "./literals.mjs";

const LIMIT = 512 * 1024;
// Base64-shaped data, made here so no file holds it.
const data = (n) => "QUJDRGVm".repeat(Math.ceil(n / 8)).slice(0, n);
const lines = (s) => s.split("\n").length;

test("a data module over the limit is read as its code, with the literal's text replaced", () => {
  const js = `// generated\nexport const appsCsv64 = "${data(2 * 1024 * 1024)}";\nexport default appsCsv64;\n`;
  const r = withoutLiterals(js, "js", LIMIT);
  assert.deepEqual(r, { text: '// generated\nexport const appsCsv64 = "literal";\nexport default appsCsv64;\n', literals: 1 });
  const py = `DATA = b'${data(2 * 1024 * 1024)}'\nRAW = r"${data(10)}"\n`;
  assert.deepEqual(withoutLiterals(py, "py", LIMIT), { text: `DATA = b'literal'\nRAW = r"${data(10)}"\n`, literals: 1 });
});

test("a file under the limit is its own text", () => {
  const text = `const x = "${data(1000)}";\n`;
  assert.deepEqual(withoutLiterals(text, "js", LIMIT), { text, literals: 0 });
});

// The acceptance case: code between two huge literals is read, on its own lines.
test("code between two huge literals is kept whole, on the lines it was on", () => {
  const code = 'app.delete("/admin/users", (req, res) => {\n  exec("rm -rf " + req.query.path);\n});\n';
  const js = `const a = "${data(1024 * 1024)}";\n${code}const b = \`${data(500_000)}\n${data(500_000)}\n\`;\nmodule.exports = { a, b };\n`;
  const r = withoutLiterals(js, "js", LIMIT);
  assert.equal(r.literals, 2);
  assert.equal(r.text, `const a = "literal";\n${code}const b = \`literal\n\n\`;\nmodule.exports = { a, b };\n`);
  assert.equal(lines(r.text), lines(js), "line numbers hold");

  const py = `A = """${data(600_000)}\n${data(600_000)}"""\ndef handler(request):\n    os.system("ping " + request.args["host"])\nB = '${data(600_000)}'\n`;
  const p = withoutLiterals(py, "py", LIMIT);
  assert.equal(p.text, `A = """literal\n"""\ndef handler(request):\n    os.system("ping " + request.args["host"])\nB = 'literal'\n`);
  assert.equal(lines(p.text), lines(py));
});

test("only the longest literals go, until the file is under the limit: short ones stay", () => {
  const routes = 'app.get("/health", ok);\napp.post("/admin/keys", rotate);\nconst h = { "x-api-key": process.env.KEY };\n';
  const js = `${routes}const big = "${data(700_000)}";\nconst small = "${data(100_000)}";\n`;
  const r = withoutLiterals(js, "js", LIMIT);
  assert.equal(r.literals, 1);
  assert.equal(r.text, `${routes}const big = "literal";\nconst small = "${data(100_000)}";\n`);
});

test("a template's substitutions are code, and are kept; an f-string's braces make it code-shaped", () => {
  const js = `const t = \`${data(600_000)}\${require("child_process").exec(cmd)}${data(10)}\`;\n`;
  assert.equal(withoutLiterals(js, "js", LIMIT).text, `const t = \`literal\${require("child_process").exec(cmd)}${data(10)}\`;\n`);
  const nested = `const t = \`${data(600_000)}\${ { a: \`\${x}\` }.a }\`;\n`;
  assert.equal(withoutLiterals(nested, "js", LIMIT).text, "const t = `literal${ { a: `${x}` }.a }`;\n");
  const fstring = `X = f"{os.system(cmd)}${data(600_000)}"\n`;
  assert.equal(withoutLiterals(fstring, "py", LIMIT), null, "an f-string is not replaced, so the file stays over");
  const plain = `X = f"{name}${data(600_000)}"\n`;
  assert.equal(withoutLiterals(plain, "py", LIMIT), null, "nor one whose braces hold only a name");
});

test("a quoted string continued over lines keeps its continuations", () => {
  const js = `const s = "${data(300_000)}\\\n${data(300_000)}";\nf();\n`;
  const r = withoutLiterals(js, "js", LIMIT);
  assert.equal(r.text, 'const s = "literal\\\n";\nf();\n');
  assert.equal(lines(r.text), lines(js));
});

test("comments, regular expressions and division are not strings", () => {
  const text = `// it's "quoted"\n/* don't */\nconst r = /"[/']"/g; const q = a / b / c;\nconst s = "${data(600_000)}"; # not a comment in JS\n`;
  assert.equal(withoutLiterals(text, "js", LIMIT).text, `// it's "quoted"\n/* don't */\nconst r = /"[/']"/g; const q = a / b / c;\nconst s = "literal"; # not a comment in JS\n`);
  const py = `# it's "quoted"\nx = a / b  # don't\ns = "${data(600_000)}"\n`;
  assert.equal(withoutLiterals(py, "py", LIMIT).text, `# it's "quoted"\nx = a / b  # don't\ns = "literal"\n`);
});

// What the tokenizer cannot follow, it does not guess: the file stays skipped, as before.
test("a file the tokenizer cannot follow is not read: null", () => {
  const big = data(600_000);
  const cases = [
    ["js", `const s = "${big}\n";\n`, "a quoted string past its line"],
    ["js", `const s = "${big};\n`, "a string that does not end"],
    ["js", `const s = \`${big};\n`, "a template that does not end"],
    ["js", `/* ${big}\n`, "a comment that does not end"],
    ["js", `x = (/abc\n/); const s = "${big}";\n`, "a regular expression past its line"],
    ["js", `f(1)); const s = "${big}";\n`, "a closing bracket with none open"],
    ["js", `f((1); const s = "${big}";\n`, "a bracket left open"],
    // A slash read as division puts the next quote at the start of a string: the swap is caught.
    ["js", `const r = x /"/; const y = f(1, 2); const s = "${big}";\n`, "code and string swapped"],
    ["py", `s = """${big}\n`, "a triple-quoted string that does not end"],
    ["py", `s = "${big}\nx = 1\n`, "a quoted string past its line"],
    ["py", `f(1)); s = "${big}"\n`, "a closing bracket with none open"],
    ["py", `f((1); s = "${big}"\n`, "a bracket left open"],
  ];
  for (const [lang, text, why] of cases) assert.equal(withoutLiterals(text, lang, LIMIT), null, why);
  assert.equal(literalSpans("x", "go"), null, "a language it does not read");
});

test("600 KB of code with a literal is still over: null", () => {
  const text = `${"x = f(1);\n".repeat(62_000)}const s = "${data(1024 * 1024)}";\n`;
  assert.equal(withoutLiterals(text, "js", LIMIT), null);
});

test("a 5 MB literal is measured quickly", () => {
  const text = `export const x = "${data(5 * 1024 * 1024)}";\n`;
  const started = Date.now();
  assert.equal(withoutLiterals(text, "js", LIMIT).literals, 1);
  assert.equal(withoutLiterals(`X = "${data(5 * 1024 * 1024)}"\n`, "py", LIMIT).literals, 1);
  assert.ok(Date.now() - started < 3000, `${Date.now() - started} ms`);
});

// Every check that applies the 512 KB limit reads such a file through readSource, the same way.
test("the source checks read a file over the limit without its literals, and find what its code does", async () => {
  const { mkdtempSync, mkdirSync, writeFileSync, rmSync } = await import("fs");
  const { tmpdir } = await import("os");
  const path = (await import("path")).default;
  const { checkAuthentication } = await import("./authentication.mjs");
  const { checkSecretRotation } = await import("./secret-rotation.mjs");
  const { checkManifestContract } = await import("./manifest-contract.mjs");
  const { walk } = await import("./source-files.mjs");
  const d = mkdtempSync(path.join(tmpdir(), "literals-"));
  try {
    mkdirSync(path.join(d, "src"));
    const big = data(1200 * 1024);
    writeFileSync(path.join(d, "src/server.js"), `const a = "${big}";\nconst app = require("express")();\napp.delete("/admin/users", (req, res) => res.sendStatus(204));\napp.listen(3000);\n`);
    writeFileSync(
      path.join(d, "src/creds.py"),
      `A = """${big}"""\nimport boto3, os\n_cache = {}\ndef secret(name):\n    if name not in _cache:\n        _cache[name] = boto3.client("secretsmanager").get_secret_value(SecretId=name)\n    return _cache[name]\nDB = os.environ["DATABASE_URL"]\n`
    );
    const auth = checkAuthentication(d);
    assert.deepEqual(auth.routes.map((r) => [r.file, r.method, r.route, r.line, r.protectedBy]), [["src/server.js", "DELETE", "/admin/users", 3, null]]);
    assert.deepEqual(checkSecretRotation(d, "The database secret rotates every 30 days.").findings.map((f) => [f.file, f.line]), [["src/creds.py", 6]]);
    assert.match(checkManifestContract(d).unknown, /requires 1 environment variable/);
    assert.deepEqual(walk(d).map((f) => [f.rel, f.text.includes(big), f.text.includes('"literal"')]), [["src/creds.py", false, true], ["src/server.js", false, true]]);
  } finally {
    rmSync(d, { recursive: true, force: true });
  }
});

// A webpack development bundle is its modules' source in eval("...") strings: CTFd commits two, of
// 1.5 and 3 MB. The checks that match text read code in a string as code, so such a literal is never
// replaced, and the file stays skipped.
test("a literal that holds code is not replaced", () => {
  const mod = 'app.get(\\"/admin\\", (req, res) => res.send(\\"ok\\"));\\n';
  const bundle = `eval("${mod.repeat(20_000)}");\n`;
  assert.equal(withoutLiterals(bundle, "js", LIMIT), null);
  for (const ch of ["(", ")", "{", "}", ";"]) {
    assert.equal(withoutLiterals(`const s = "${data(300_000)}${ch}${data(300_000)}";\n`, "js", LIMIT), null, ch);
  }
  assert.equal(withoutLiterals(`exec('''${data(300_000)}\nos.system(cmd)\n${data(300_000)}''')\n`, "py", LIMIT), null);
  // Code needs none of those: a member read returned from a Function body, an index in an exec
  // string, and template text before a substitution. Each would hide an environment variable from
  // the manifest contract.
  const pad = data(600_000);
  assert.equal(withoutLiterals(`const get = new Function("return process.env.DATABASE_URL ${pad}");\n`, "js", LIMIT), null);
  assert.equal(withoutLiterals(`exec("x = os.environ['DATABASE_URL'] ${pad}")\n`, "py", LIMIT), null);
  assert.equal(withoutLiterals(`const f = new Function(\`return process.env.DATABASE_URL ${pad}\${x}\`);\n`, "js", LIMIT), null);
  // CSV is told from code by nothing in its characters, so it is not replaced either.
  const csv = `name,count\\n${"alpha,1\\nbeta,22\\n".repeat(40_000)}`;
  assert.equal(withoutLiterals(`export const csv = "${csv}";\n`, "js", LIMIT), null);
});

test("isData: base64 or hex, one run to a line, wrapped or escaped; nothing else", () => {
  for (const ok of ["QUJD+/==", "QUJD\nRUZH\n", "  QUJD\n  RUZH  \n", "QUJD\\nRUZH", "QUJD\\r\\nRUZH", "QUJD\\\nRUZH", "aGk\\/aGk=", "0a1b2c", "a-b_c", ""]) {
    assert.ok(isData(ok), JSON.stringify(ok));
  }
  for (const no of ["return process", "a.b", "x[1]", "f(x)", "{}", "a;b", "a,b", "a:b", "QUJD RUZH", "\\x28", "\\u0028", "a\tb", "'", "\"", "`", "$"]) {
    assert.ok(!isData(no), JSON.stringify(no));
  }
});
