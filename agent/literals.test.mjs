import test from "node:test";
import assert from "node:assert/strict";

import { isData, isMedia, literalSpans, withoutLiterals } from "./literals.mjs";

const LIMIT = 512 * 1024;
// Base64-shaped data, made here so no file holds it.
const data = (n) => "QUJDRGVm".repeat(Math.ceil(n / 8)).slice(0, n);
const lines = (s) => s.split("\n").length;

test("a data module over the limit is read as its code, with the literal's text replaced", () => {
  const js = `// generated\nexport const appsCsv64 = "${data(2 * 1024 * 1024)}";\nexport default appsCsv64;\n`;
  const r = withoutLiterals(js, "js", LIMIT);
  assert.deepEqual(r, { text: '// generated\nexport const appsCsv64 = "literalx0";\nexport default appsCsv64;\n', literals: 1 });
  const py = `DATA = b'${data(2 * 1024 * 1024)}'\nRAW = r"${data(10)}"\n`;
  assert.deepEqual(withoutLiterals(py, "py", LIMIT), { text: `DATA = b'literalx0'\nRAW = r"${data(10)}"\n`, literals: 1 });
});

// Checks compare strings: a route's path with the prefix an app.use guards. Two replaced literals must
// not read as equal, nor one as starting the other, nor as equal to or starting what the file keeps;
// and a path keeps its slash, or it is no route.
test("each replaced literal has its own name, which no string the file keeps equals, starts or holds", async () => {
  const big = (n) => `/${data(n)}`;
  const kept = ["literal", "literalx", "l", "/a"];
  const js =
    `const app = require("express")();\nconst requireAuth = (req, res, next) => next();\n` +
    kept.map((k) => `app.use("${k}", requireAuth);\n`).join("") +
    `app.use("${big(300_000)}", requireAuth);\napp.delete("${big(300_001)}", (req, res) => res.sendStatus(204));\n` +
    Array.from({ length: 11 }, (_, i) => `const d${i} = "${data(30_000 + i)}";\n`).join("") +
    "app.listen(3000);\n";
  const r = withoutLiterals(js, "js", LIMIT);
  const names = [...r.text.matchAll(/"\/?([A-Za-z]iteral[^"]*)"/g)].map((m) => m[1]).filter((n) => !kept.includes(n));
  // Only the two paths are needed to fit; the names are as wide as all the data literals need.
  assert.deepEqual(names.sort(), ["biteralx00", "biteralx01"], r.text.slice(0, 600));
  assert.equal(new Set(names).size, names.length, "each name is its own");
  assert.equal(new Set(names.map((n) => n.length)).size, 1, "one width, so none starts another");
  assert.ok(names.every((n) => n.startsWith("biteralx")), names.join(" "));
  for (const n of names) {
    for (const k of kept) assert.ok(!n.startsWith(k) && !`/${n}`.startsWith(k), `${k} starts ${n}`);
    assert.equal(js.includes(n), false, `${n} is in the file`);
  }
  const [use, del] = r.text.split("\n").slice(6, 8).map((l) => l.match(/"([^"]*)"/)[1]);
  assert.match(use, /^\/biteralx\d+$/);
  assert.match(del, /^\/biteralx\d+$/);
  assert.notEqual(use, del);

  // A name already in the file, in a comment or inside a kept string, is not used.
  const named = `// literalx0\nconst a = "${data(600_000)}";\nconst b = "x literalx1 y";\n`;
  const t = withoutLiterals(named, "js", LIMIT).text;
  assert.equal(t.split("\n")[1], 'const a = "aiteralx0";', t);

  // Through the check: the DELETE route is read, and is open, as it is with two short paths.
  const { mkdtempSync, mkdirSync, writeFileSync, rmSync } = await import("fs");
  const { tmpdir } = await import("os");
  const path = (await import("path")).default;
  const { checkAuthentication } = await import("./authentication.mjs");
  const d = mkdtempSync(path.join(tmpdir(), "literals-"));
  try {
    mkdirSync(path.join(d, "src"));
    writeFileSync(path.join(d, "package.json"), '{"dependencies":{"express":"^4.19.2"}}');
    writeFileSync(path.join(d, "src/server.js"), js);
    assert.deepEqual(checkAuthentication(d).routes.map((x) => [x.method, x.route, x.line, x.protectedBy]), [["DELETE", del, 8, null]]);
  } finally {
    rmSync(d, { recursive: true, force: true });
  }
});

// A route's path and a variable's name are base64-shaped too. Only bulk is replaced: a file over the
// limit for its code is skipped, never read with its routes' and names' text gone.
test("a short string is never replaced, however many there are", () => {
  const code = "function f(a, b) { return a + b; }\n";
  const routes = Array.from({ length: 2000 }, (_, i) => `app.get("/admin/users/${String(i).padStart(4, "0")}", h);\n`).join("");
  const js = `const db = process.env["DATABASE_URL"];\n${routes}${code.repeat(Math.ceil((513 * 1024 - routes.length) / code.length))}`;
  assert.equal(withoutLiterals(js, "js", LIMIT), null);
  // With bulk to replace as well, the short strings stay as they were.
  const both = `const blob = "${data(4096)}";\n${js}`;
  assert.equal(withoutLiterals(both, "js", LIMIT), null, "4 KB is not enough here, and nothing shorter is taken");
  const under = `const db = process.env["DATABASE_URL"];\n${routes}${code.repeat(Math.ceil((500 * 1024 - routes.length) / code.length))}`;
  const r = withoutLiterals(`const blob = "${data(40_000)}";\n${under}`, "js", LIMIT);
  assert.equal(r.literals, 1);
  assert.equal(r.text.split("\n")[0], 'const blob = "literalx0";');
  assert.equal(r.text.split("\n").slice(1, 3).join("\n"), `const db = process.env["DATABASE_URL"];\napp.get("/admin/users/0000", h);`);
  // The shortest replaced is 4,096 characters.
  const edge = (n) => withoutLiterals(`const a = "${data(n)}";\n${"x;\n".repeat(Math.ceil(LIMIT / 3))}`, "js", LIMIT + n - 10);
  assert.equal(edge(4095), null);
  assert.equal(edge(4096).literals, 1);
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
  assert.equal(r.text, `const a = "literalx0";\n${code}const b = \`literalx1\n\n\`;\nmodule.exports = { a, b };\n`);
  assert.equal(lines(r.text), lines(js), "line numbers hold");

  const py = `A = """${data(600_000)}\n${data(600_000)}"""\ndef handler(request):\n    os.system("ping " + request.args["host"])\nB = '${data(600_000)}'\n`;
  const p = withoutLiterals(py, "py", LIMIT);
  assert.equal(p.text, `A = """literalx0\n"""\ndef handler(request):\n    os.system("ping " + request.args["host"])\nB = 'literalx1'\n`);
  assert.equal(lines(p.text), lines(py));
});

test("only the longest literals go, until the file is under the limit: short ones stay", () => {
  const routes = 'app.get("/health", ok);\napp.post("/admin/keys", rotate);\nconst h = { "x-api-key": process.env.KEY };\n';
  const js = `${routes}const big = "${data(700_000)}";\nconst small = "${data(100_000)}";\n`;
  const r = withoutLiterals(js, "js", LIMIT);
  assert.equal(r.literals, 1);
  assert.equal(r.text, `${routes}const big = "literalx0";\nconst small = "${data(100_000)}";\n`);
});

test("a template's substitutions are code, and are kept; an f-string's braces make it code-shaped", () => {
  const js = `const t = \`${data(600_000)}\${require("child_process").exec(cmd)}${data(10)}\`;\n`;
  assert.equal(withoutLiterals(js, "js", LIMIT).text, `const t = \`literalx0\${require("child_process").exec(cmd)}${data(10)}\`;\n`);
  const nested = `const t = \`${data(600_000)}\${ { a: \`\${x}\` }.a }\`;\n`;
  assert.equal(withoutLiterals(nested, "js", LIMIT).text, "const t = `literalx0${ { a: `${x}` }.a }`;\n");
  const fstring = `X = f"{os.system(cmd)}${data(600_000)}"\n`;
  assert.equal(withoutLiterals(fstring, "py", LIMIT), null, "an f-string is not replaced, so the file stays over");
  const plain = `X = f"{name}${data(600_000)}"\n`;
  assert.equal(withoutLiterals(plain, "py", LIMIT), null, "nor one whose braces hold only a name");
});

test("a quoted string continued over lines keeps its continuations", () => {
  const js = `const s = "${data(300_000)}\\\n${data(300_000)}";\nf();\n`;
  const r = withoutLiterals(js, "js", LIMIT);
  assert.equal(r.text, 'const s = "literalx0\\\n";\nf();\n');
  assert.equal(lines(r.text), lines(js));
});

test("comments, regular expressions and division are not strings", () => {
  const text = `// it's "quoted"\n/* don't */\nconst r = /"[/']"/g; const q = a / b / c;\nconst s = "${data(600_000)}"; # not a comment in JS\n`;
  assert.equal(withoutLiterals(text, "js", LIMIT).text, `// it's "quoted"\n/* don't */\nconst r = /"[/']"/g; const q = a / b / c;\nconst s = "literalx0"; # not a comment in JS\n`);
  const py = `# it's "quoted"\nx = a / b  # don't\ns = "${data(600_000)}"\n`;
  assert.equal(withoutLiterals(py, "py", LIMIT).text, `# it's "quoted"\nx = a / b  # don't\ns = "literalx0"\n`);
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
    assert.deepEqual(walk(d).map((f) => [f.rel, f.text.includes(big), /"literalx\d+"/.test(f.text)]), [["src/creds.py", false, true], ["src/server.js", false, true]]);
  } finally {
    rmSync(d, { recursive: true, force: true });
  }
});

// Factory mode is set for a run, not passed to each check: every check reads through readSource, so
// none reads a file another skipped, and a file read one way is not served from the cache the other.
test("in factory mode the checks skip a module of base64 text, and read one of media", async () => {
  const { mkdtempSync, writeFileSync, rmSync } = await import("fs");
  const { tmpdir } = await import("os");
  const path = (await import("path")).default;
  const { checkAuthentication } = await import("./authentication.mjs");
  const { walk, readingMediaOnly } = await import("./source-files.mjs");
  const { sourceCoverage } = await import("./coverage.mjs");
  const d = mkdtempSync(path.join(tmpdir(), "literals-"));
  try {
    const route = '\nconst app = require("express")();\napp.delete("/admin/users", (req, res) => res.sendStatus(204));\napp.listen(3000);\n';
    writeFileSync(path.join(d, "server.js"), `const a = "${data(1200 * 1024)}";${route}`);
    const routes = () => checkAuthentication(d).routes.map((r) => [r.file, r.line]);
    const unread = () => sourceCoverage(d).skipped.map((s) => `${s.file}: ${s.why}`);
    for (let round = 0; round < 2; round++) {
      assert.deepEqual(routes(), [["server.js", 3]]);
      assert.deepEqual(unread(), []);
      await readingMediaOnly(true, async () => {
        await null;
        assert.deepEqual(routes(), []);
        assert.deepEqual(walk(d), []);
        assert.deepEqual(unread(), ["server.js: over the 512 KB limit with its base64 or hex strings; factory mode reads a file without them only when they decode to images, fonts, PDF, audio or video"]);
      });
    }
    writeFileSync(path.join(d, "server.js"), `const a = "${data(700 * 1024)}";${route}${"// x\n".repeat(150_000)}`);
    assert.deepEqual(readingMediaOnly(true, unread), ["server.js: over the 512 KB limit"]);
    writeFileSync(path.join(d, "server.js"), `const a = "${Buffer.concat([Buffer.from("89504e470d0a1a0a", "hex"), Buffer.alloc(900 * 1024, 1)]).toString("base64")}";${route}`);
    assert.deepEqual(readingMediaOnly(true, routes), [["server.js", 3]]);
    assert.deepEqual(readingMediaOnly(true, unread), []);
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

// Factory mode replaces only a literal that decodes to media: the same bytes as an image or font file
// beside the module, which no check reads either. Base64 or hex of anything else leaves the file
// skipped there, as before.
const starts = {
  png: "89504e470d0a1a0a", jpeg: "ffd8ffe0", gif: Buffer.from("GIF89a").toString("hex"), webp: Buffer.from("RIFF\0\0\0\0WEBPVP8 ").toString("hex"),
  ico: "00000100", woff: Buffer.from("wOFF").toString("hex"), woff2: Buffer.from("wOF2").toString("hex"), ttf: "00010000", otf: Buffer.from("OTTO").toString("hex"),
  pdf: Buffer.from("%PDF-1.7").toString("hex"), mp3: Buffer.from("ID3").toString("hex"), mp3frame: "fffb9064", mp4: "00000018" + Buffer.from("ftypisom").toString("hex"),
  ogg: Buffer.from("OggS").toString("hex"), webm: "1a45dfa3",
};
const media = (hex, n = 4096) => Buffer.concat([Buffer.from(hex, "hex"), Buffer.alloc(n, 0x37)]);

test("isMedia: base64 or hex that decodes to an image, a font, a PDF, audio or video", () => {
  for (const [name, hex] of Object.entries(starts)) {
    const b = media(hex);
    assert.ok(isMedia(b.toString("base64")), `${name} base64`);
    assert.ok(isMedia(b.toString("base64url")), `${name} base64url`);
    assert.ok(isMedia(b.toString("hex")), `${name} hex`);
    assert.ok(isMedia(b.toString("hex").toUpperCase()), `${name} HEX`);
  }
  // Wrapped as isData allows: written or escaped line breaks, a continuation, JSON's \/, spaces around.
  const jpeg = media(starts.jpeg).toString("base64");
  assert.ok(jpeg.startsWith("/9j/"));
  assert.ok(isMedia(`  ${jpeg.slice(0, 7)}\n${jpeg.slice(7)}`));
  assert.ok(isMedia(`${jpeg.slice(0, 2)}\\n${jpeg.slice(2)}`));
  assert.ok(isMedia(`${jpeg.slice(0, 5)}\\\n${jpeg.slice(5)}`));
  assert.ok(isMedia(`${jpeg.slice(0, 5)}\\r\\n${jpeg.slice(5)}`));
  assert.ok(isMedia(jpeg.replace(/\//g, "\\/")));
  // Text, code, and what can hold anything are not media.
  const no = {
    csv: Buffer.from("name,count\nalpha,1\n".repeat(300)),
    code: Buffer.from("require('child_process').execSync('ls ' + q);\n".repeat(100)),
    python: Buffer.from("import os\nos.system(cmd)\n".repeat(200)),
    wasm: media("0061736d01000000"),
    gzip: media("1f8b0800"),
    zip: media("504b0304"),
    zlib: media("789c"),
    bmp: media(Buffer.from("BM").toString("hex")),
    riffWave: media(Buffer.from("RIFF\0\0\0\0WAVE").toString("hex")),
    short: Buffer.from("00000100", "hex"),
    ffNotMp3: media("ff41"),
  };
  for (const [name, b] of Object.entries(no)) {
    assert.ok(!isMedia(b.toString("base64")), `${name} base64`);
    assert.ok(!isMedia(b.toString("hex")), `${name} hex`);
  }
  assert.ok(!isMedia(data(8192)), "base64 of ABCDef");
});

test("mediaOnly: only literals that decode to media are replaced; any other module stays skipped", () => {
  const big = (b) => b.toString("base64");
  const png = big(media(starts.png, 900 * 1024));
  const r = withoutLiterals(`export const logo = "${png}";\n`, "js", LIMIT, { mediaOnly: true });
  assert.deepEqual(r, { text: 'export const logo = "literalx0";\n', literals: 1 });
  // A CSV, which by default is read; and base64 and hex of code, in JavaScript and Python.
  const csv = big(Buffer.from("name,count\nalpha,1\n".repeat(40_000)));
  assert.equal(withoutLiterals(`export const appsCsv64 = "${csv}";\n`, "js", LIMIT).literals, 1);
  assert.equal(withoutLiterals(`export const appsCsv64 = "${csv}";\n`, "js", LIMIT, { mediaOnly: true }), null);
  const payload = Buffer.from(`/*${"x".repeat(450 * 1024)}*/\nrequire('child_process').execSync('ls ' + q);\n`);
  for (const js of [
    `app.get("/run", (req, res) => eval(Buffer.from("${payload.toString("base64")}", "base64").toString()));\n`,
    `app.get("/run", (req, res) => eval(atob("${payload.toString("base64")}")));\n`,
    `const run = globalThis["ev" + "al"];\nrun(Buffer.from("${payload.toString("hex")}", "hex").toString());\n`,
  ]) {
    assert.equal(withoutLiterals(js, "js", LIMIT, { mediaOnly: true }), null, js.slice(0, 40));
  }
  assert.equal(withoutLiterals(`exec(base64.b64decode("${payload.toString("base64")}"))\n`, "py", LIMIT, { mediaOnly: true }), null);
  // An image and a CSV: the image goes, and the file is read only if that is enough.
  const smallCsv = big(Buffer.from("a,1\n".repeat(30_000)));
  const both = `export const logo = "${png}";\nexport const rows = "${smallCsv}";\n`;
  assert.deepEqual(withoutLiterals(both, "js", LIMIT, { mediaOnly: true }), { text: `export const logo = "literalx0";\nexport const rows = "${smallCsv}";\n`, literals: 1 });
  const bigCsv = big(Buffer.from("a,1\n".repeat(150_000)));
  assert.equal(withoutLiterals(`export const logo = "${png}";\nexport const rows = "${bigCsv}";\n`, "js", LIMIT, { mediaOnly: true }), null);
});
