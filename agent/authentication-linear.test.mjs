// Three patterns of the authentication check took time in the square of their input, and are now
// read in one pass. Each is checked against the pattern it replaced, kept here as the reference:
// the same matches, at the same places, on strings built from the pieces each one reads.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "child_process";
import { mkdtempSync, rmSync } from "fs";
import { tmpdir } from "os";
import path from "path";
import { fileURLToPath } from "url";
import { INLINE_HANDLER_HEAD, PY_ENV_CREDENTIAL, credentialComparisonMatches } from "./authentication.mjs";

const WORD = "api_?key|token|secret|credential|password|authorization|bearer";
const OLD_COMPARE = new RegExp(
  `(typeof\\s+)?\\b(\\w*(?:${WORD})\\w*)\\s*(?:===?|!==?)\\s*(?=([^\\s;,)]+))` +
    `|([^\\s;,(=]+)\\s*(?:===?|!==?)\\s*(typeof\\s+)?\\b(\\w*(?:${WORD})\\w*)\\b`,
  "gi"
);
const OLD_HEAD = /(?:\([^()]{0,200}\)|[A-Za-z_$][\w$]*)\s*=>\s*\{|function\s*\*?\s*[A-Za-z_$]*\s*\([^()]{0,200}\)\s*\{/g;
const OLD_PY_ENV =
  /^\s*([A-Z_][A-Z0-9_]*(?:KEY|SECRET|TOKEN|PASSWORD|CREDENTIAL)[A-Z0-9_]*)\s*=\s*os\.(?:getenv\s*\(|environ\.get\s*\()/gm;

// A fixed sequence, so a failure names a string that fails again. The multiplication is Math.imul's:
// as a double the product passes 2^53 and loses its low bits, and the sequence then repeats after
// some 10,000 steps, a thousand different strings in 20,000.
function strings(pieces, count, longest) {
  let seed = 12345;
  const next = () => (seed = (Math.imul(seed, 1103515245) + 12345) & 0x7fffffff) / 0x7fffffff;
  const out = [];
  for (let i = 0; i < count; i++) {
    let s = "";
    for (let k = Math.floor(next() * longest); k > 0; k--) s += pieces[Math.floor(next() * pieces.length)];
    out.push(s);
  }
  assert.ok(new Set(out).size > count / 2, `${new Set(out).size} different strings in ${count}`);
  return out;
}

test("credential comparisons are matched as the pattern matched them", () => {
  const pieces = ["token", "Token", "TOKEN", "api_key", "apiKey", "secret", "bearer", "password", "authorization",
    "credential", "x", "a1", "9", "_", "typeof ", "TYPEOF ", "typeof", "=", "==", "===", "!", "!=", "!==", ";", ",",
    "(", ")", " ", "\n", "\t", ".", "'", '"', "null", "'a'", "&&", "||", "?", "->", "::", "$"];
  const fixed = ["a.token===secret", "x!==token", "null!==token", "typeof token === 'string'", "token == other",
    "a==b&&c==secret", 'credentials==="include"&&i.credentials==="omit"', "tokentoken!=x", "a!=b!=token", ""];
  const shape = (m) => JSON.stringify([m.index, ...Array.from({ length: 7 }, (_, i) => m[i])]);
  let matched = 0;
  for (const s of [...fixed, ...strings(pieces, 20000, 30)]) {
    const want = [...s.matchAll(OLD_COMPARE)].map(shape);
    if (want.length) matched++;
    assert.deepEqual([...credentialComparisonMatches(s)].map(shape), want, JSON.stringify(s));
  }
  assert.ok(matched > 5000, `${matched} strings had a match`);
});

test("an inline handler's head is found where the pattern found it", () => {
  const pieces = ["req => {", "(req, res) => {", "function (", ") {", "function*", "function name(", "function  *  g (",
    "9a=>{", "a9 => {", "$x=>{", "x\n=>\n{", "(", ")", "req", "9", "a", "$", "_", " ", "=>", "=", "{", "function", "*",
    "async", ",", "\n", "."];
  const fixed = ["function a9(x) {", "function ab(x) {", "function 9a(x) {", "function* g(x) {", "function(x) {",
    "function\n*\ng\n(x)\n{", "ab9 => {", "9ab => {", "a.b => {", "(a, b) => {", "x = function $f(a) {"];
  let matched = 0;
  for (const s of [...fixed, ...strings(pieces, 20000, 25)]) {
    OLD_HEAD.lastIndex = 0;
    INLINE_HANDLER_HEAD.lastIndex = 0;
    const want = OLD_HEAD.exec(s);
    const got = INLINE_HANDLER_HEAD.exec(s);
    if (want) matched++;
    assert.deepEqual(got && [got.index, got[0]], want && [want.index, want[0]], JSON.stringify(s));
  }
  assert.ok(matched > 5000, `${matched} strings had a match`);
});

test("a Python credential read from the environment is found as the pattern found it", () => {
  const pieces = ["FOO_KEY = os.getenv(", "  _TOKEN=os.environ.get(", "\n\n  ", "A_SECRET\t=\tos.getenv (",
    "KEY = os.getenv(", "\n", " ", "\t", "\r", "\r\n", "FOO", "_", "KEY", "TOKEN", "K", "EY", "1", "=", "os.getenv(",
    "a", "SECRET", "\u2028", "\u00a0", "\f", "\v", "PASSWORD", "X"];
  const names = (re, s) => [...s.matchAll(re)].map((m) => [m[1], m.index + m[0].length]);
  let matched = 0;
  for (const s of strings(pieces, 20000, 25)) {
    const want = names(OLD_PY_ENV, s);
    if (want.length) matched++;
    assert.deepEqual(names(PY_ENV_CREDENTIAL, s), want, JSON.stringify(s));
  }
  assert.ok(matched > 5000, `${matched} strings had a match`);
});

test("long runs are read in time that grows with their length", () => {
  // Each shape is timed in a child process of its own, so one that is read once per character fails
  // the test when the child is stopped after 20 s, instead of stalling the run. The bound is 1000 ms,
  // far above what each takes (under 50 ms here), so a loaded machine does not fail it, while each
  // shape read the old way takes several seconds at this size, and two of them minutes.
  const n = 40000;
  const shapes = {
    // Minified code: a run with no space and no comparison in it.
    "a run with no space": `a.leakyCredentialCheck("x".repeat(${n}))`,
    "a long name holding the word": `a.leakyCredentialCheck("token".repeat(${n}))`,
    "a run of blank lines": `a.vacuousCredentialDetails("\\n".repeat(${n}))`,
    "a long name in capitals": `a.vacuousCredentialDetails("KEY".repeat(${n}) + "X\\n")`,
    // A route's call is read 20,000 characters in, so one long name costs a bounded amount: twelve do not.
    "long names among twelve routes' arguments": `route(("app.get('/x', " + "a".repeat(19000) + ")\\n").repeat(12))`,
    "space after function": `route("app.get('/x', function" + " ".repeat(${n}) + ")\\n")`,
    // A chain begins at each `.use`, route call or router being made, and each is closed by one
    // reading of the file's brackets, not by reading on from it.
    "uses nested in one another": `route("const express = require('express');\\nconst app = express();\\n" + "app.use(".repeat(10000) + "x" + ")".repeat(10000))`,
    "routers being made, none closed": `route("const express = require('express');\\n" + "Router(".repeat(12000))`,
    "route calls with a name for a path, nested": `route("const express = require('express');\\nconst app = express();\\n" + "app.get(A, ".repeat(9000))`,
    "Hono apps being made, none closed": `route("import { Hono } from 'hono';\\n" + "new Hono(".repeat(9000))`,
  };
  const here = path.dirname(fileURLToPath(import.meta.url));
  for (const [name, call] of Object.entries(shapes)) {
    const dir = mkdtempSync(path.join(tmpdir(), "auth-linear-"));
    try {
      const script = `
        import { writeFileSync } from "fs";
        const a = await import(${JSON.stringify(path.join(here, "authentication.mjs"))});
        const route = (text) => {
          writeFileSync(${JSON.stringify(path.join(dir, "server.js"))}, text);
          return a.checkAuthentication(${JSON.stringify(dir)});
        };
        let best = Infinity;
        for (let r = 0; r < 5 && (r === 0 || best > 1000); r++) {
          const t0 = performance.now();
          ${call};
          best = Math.min(best, performance.now() - t0);
        }
        console.log(best);`;
      const r = spawnSync(process.execPath, ["--input-type=module", "-e", script], { encoding: "utf8", timeout: 20000 });
      assert.equal(r.signal, null, `${name}: stopped after 20 s: ${r.stderr}`);
      assert.equal(r.status, 0, `${name}: ${r.stderr}`);
      assert.ok(Number(r.stdout) < 1000, `${name}: ${Number(r.stdout).toFixed(0)} ms`);
    } finally {
      rmSync(dir, { recursive: true });
    }
  }
});
