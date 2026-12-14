// A credential header is recognised by the words of its name, not by a credential word anywhere in
// it: `x-tokenizer`, `x-author` and `x-monkey` name no credential. The same rule for a name written
// in place, a name held in a constant, Go's `Header.Get` and a FastAPI `Header()` parameter. Each
// handler checks the header's value against a configured key, so that only its name is in question.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "fs";
import { tmpdir } from "os";
import path from "path";
import { checkAuthentication, namesACredential } from "./authentication.mjs";

function credit(file, src) {
  const dir = mkdtempSync(path.join(tmpdir(), "auth-header-names-"));
  try {
    writeFileSync(path.join(dir, file), src);
    const { routes } = checkAuthentication(dir);
    assert.equal(routes.length, 1, src);
    return routes[0].protectedBy;
  } finally {
    rmSync(dir, { recursive: true });
  }
}

const KEY = "const crypto = require('crypto');\nconst KEY = Buffer.from(process.env.API_KEY);\n";
const same = (read) => `crypto.timingSafeEqual(Buffer.from(String(${read})), KEY)`;
const js = (h) =>
  credit("server.js", KEY + `app.get('/x', (req, res) => { if (!${same(`req.get('${h}')`)}) return res.status(401).end(); res.json(db.all()); });\n`);
const jsIndexed = (h) =>
  credit("server.js", KEY + `app.get('/x', (req, res) => { if (!${same(`req.headers['${h}']`)}) return res.status(401).end(); res.json(db.all()); });\n`);
const jsConstant = (h) =>
  credit("server.js", KEY + `const HEADER = '${h}';\napp.get('/x', (req, res) => { if (!${same("req.get(HEADER)")}) return res.status(401).end(); res.json(db.all()); });\n`);
// The handler above its route, so that nothing after the route's registration is in what it names.
const go = (h) =>
  credit(
    "main.go",
    'package main\nimport "net/http"\n' +
      `func h(w http.ResponseWriter, r *http.Request) {\n  if _, ok := tokens.Lookup(r.Header.Get("${h}")); !ok { w.WriteHeader(http.StatusUnauthorized); return }\n  w.Write(nil)\n}\n` +
      'func main() { http.HandleFunc("/x", h) }\n'
  );
const py = (p) =>
  credit(
    "main.py",
    "import hmac, os\nfrom fastapi import FastAPI, Header, HTTPException\napp = FastAPI()\nKEY = os.environ['API_KEY']\n@app.get('/x')\n" +
      `def x(${p}: str = Header(None)):\n    if not hmac.compare_digest(${p} or '', KEY):\n        raise HTTPException(status_code=401)\n    return {}\n`
  );

const CREDENTIALS = ["authorization", "Authorization", "proxy-authorization", "x-api-key", "X-API-KEY", "X-Api-Key", "api-key",
  "x-apikey", "XApiKey", "x-auth", "x-auth-token", "x-auth-user", "x-access-token", "x-accesstoken", "x-user-token",
  "x-client-secret", "x-api-keys", "x-oauthtoken", "x-oauth-token",
  // Node gives header names in lower case: an SSO token run into its word still counts.
  "x-ssotoken",
  // An acronym run into the next word ends before that word's capital.
  "X-SSOToken", "X-HMACToken"];
const NOT_CREDENTIALS = ["x-author", "x-author-name", "x-authority", "x-monkey", "x-keyboard-layout", "x-keycloak-realm",
  "x-tokenizer", "x-secretary", "x-request-id", "origin", "referer", "sec-fetch-site", "x-turkey",
  // A credential word run into a word that is not one of the prefixes, or a name in capitals with
  // nothing to split it at, is one word that is not a credential word.
  "x-licensekey", "x-devkey", "XAPIKEY",
  // A CSRF token proves the request came from the site's own page, not who sent it: no spelling of
  // its name is a credential's, hyphenated, in capitals or run together as Node gives it.
  "x-csrf-token", "X-CSRFToken", "X-CSRF-Token", "x-csrftoken", "x-xsrf-token", "X-XSRF-TOKEN", "x-xsrftoken", "csrf_token",
  // A capital run into a longer word is not split off as a credential word.
  "XTokenizer", "XAuthor", "X-TOKENizer"];

test("a header read in a JavaScript handler counts when a word of its name is a credential", () => {
  const checked = "a credential checked in the handler";
  for (const h of CREDENTIALS) {
    assert.equal(js(h), checked, h);
    assert.equal(jsIndexed(h), checked, h);
    assert.equal(jsConstant(h), checked, h);
  }
  // Compared in constant time with a configured key, a header of any name is a secret checked in the
  // handler. What these names do not do is make it a credential header.
  for (const h of NOT_CREDENTIALS) {
    assert.notEqual(js(h), checked, h);
    assert.notEqual(jsIndexed(h), checked, h);
    assert.notEqual(jsConstant(h), checked, h);
  }
});

test("a header read as a property counts when the property is the whole name", () => {
  const property = (name) =>
    credit("server.js", KEY + `app.get('/x', (req, res) => { if (!${same(`req.headers.${name}`)}) return res.status(401).end(); res.json(db.all()); });\n`);
  for (const name of ["authorization", "Authorization", "apikey", "apiKey", "api_key", "apiKeys"]) {
    assert.equal(property(name), "a credential checked in the handler", name);
  }
  for (const name of ["authorizationHint", "authorization_source", "apikeyId", "api_key_name", "apiKeysUrl"]) {
    assert.notEqual(property(name), "a credential checked in the handler", name);
  }
});

test("a header read in a Go handler counts when a word of its name is a credential", () => {
  for (const h of [...CREDENTIALS, "x-hub-signature", "X-Signature-256"]) assert.equal(go(h), "a credential checked in the handler", h);
  for (const h of NOT_CREDENTIALS) assert.equal(go(h), null, h);
});

test("a FastAPI header parameter counts when a word of its name is a credential", () => {
  for (const p of ["authorization", "x_api_key", "x_apikey", "api_key", "x_internal_token", "x_access_token", "client_secret", "x_credential"]) {
    assert.equal(py(p), "a credential header", p);
  }
  for (const p of ["x_tokenizer", "x_secretary", "x_request_id", "x_author", "x_authority", "x_auth", "x_csrf_token", "x_xsrf_token"]) assert.notEqual(py(p), "a credential header", p);
  // The first parameter that names a credential is the one read, wherever it is in the list.
  assert.equal(
    credit(
      "main.py",
      "import hmac, os\nfrom fastapi import FastAPI, Header, HTTPException\napp = FastAPI()\nKEY = os.environ['API_KEY']\n@app.get('/x')\n" +
        "def x(user_agent: str = Header(None), x_tokenizer: str = Header(None), x_api_key: str = Header(None)):\n" +
        "    if not hmac.compare_digest(x_api_key or '', KEY):\n        raise HTTPException(status_code=401)\n    return {}\n"
    ),
    "a credential header"
  );
});

test("a name is split into its words at separators and at capitals", () => {
  const words = "key|token|secret|auth|authn|authz|authorization|authentication";
  for (const n of ["X-API-Key", "x_api_key", "XApiKey", "apiKey", "x.api.key", "x api key", "sessionToken", "Token2", "v2Token", "oauthtoken", "SSOToken", "ssotoken", "HMACToken"]) {
    assert.ok(namesACredential(n, words), n);
  }
  for (const n of ["Tokenizer", "keyboard", "authorName", "x-hockey", "secretary", "licensekey", "XAPIKEY", "csrftoken", "xsrftoken", "X-CSRFToken", "x-csrf-token", "X-XSRF-TOKEN", "csrf_token"]) assert.ok(!namesACredential(n, words), n);
});
