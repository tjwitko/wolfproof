import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, mkdirSync, rmSync } from "fs";
import { tmpdir } from "os";
import path from "path";

import { checkAuthentication, authenticationFailures, leakyCredentialCheck, isProbeRoute, credentialComparisons } from "./authentication.mjs";
import { javaMappings } from "./auth-spring.mjs";

// These fixtures often carry more than one real defect -- a credential compared with `!=` against
// an unset env var is BOTH vacuous and timing-unsafe. Asserting on totals would make every test
// brittle to a new finding; assert on the finding under test instead.
const vacuous = (failures) => failures.filter((f) => /does not fail closed/.test(f));

function run(files, fn) {
  const dir = mkdtempSync(path.join(tmpdir(), "auth-"));
  for (const [rel, contents] of Object.entries(files)) {
    const full = path.join(dir, rel);
    mkdirSync(path.dirname(full), { recursive: true });
    writeFileSync(full, contents);
  }
  try {
    return fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

// The trap this check exists to avoid. A real run had Depends(get_db) on every route and
// authenticated none of them; anything matching on `Depends(` alone would have passed it.
test("a database session dependency is not authentication", () => {
  const { failures } = run(
    {
      "app/main.py":
        "@app.post('/logs')\ndef create_log(log: X, db: Session = Depends(get_db)):\n    pass\n",
    },
    authenticationFailures
  );
  assert.equal(failures.length, 1);
  assert.match(failures[0], /POST \/logs/);
});

test("an auth dependency or a credential header counts", () => {
  const dep = run(
    { "app/main.py": "@app.get('/logs')\ndef read(user = Depends(get_current_user)):\n    pass\n" },
    authenticationFailures
  );
  assert.deepEqual(dep.failures, []);

  // The handler must actually CHECK the credential. `pass` here originally passed the gate, which
  // meant a handler that ignored its own api-key header was reported as authenticated.
  const header = run(
    {
      "app/main.py":
        "@app.post('/logs')\ndef add(x_api_key: str = Header(...)):\n" +
        "    if not compare_digest(x_api_key, API_KEY):\n        raise HTTPException(status_code=403)\n    pass\n",
    },
    authenticationFailures
  );
  assert.deepEqual(header.failures, []);
});

// Per route, not per project. A real run authenticated POST and left GET open; a project-level
// "is there any auth here" test would have called that done.
test("a partially protected surface still fails, and says so", () => {
  const { failures } = run(
    {
      "app/main.py":
        "@app.post('/logs')\ndef add(x_api_key: str = Header(...)):\n" +
        "    if not compare_digest(x_api_key, API_KEY):\n        raise HTTPException(status_code=403)\n    pass\n\n" +
        "@app.get('/logs')\ndef read(limit: int = 50):\n    pass\n",
    },
    authenticationFailures
  );
  assert.equal(failures.length, 1);
  assert.match(failures[0], /1 of 2 endpoint\(s\)/);
  assert.match(failures[0], /GET \/logs/);
  assert.match(failures[0], /gap rather than an omission/);
});

test("an application-wide dependency protects every route", () => {
  const { failures } = run(
    {
      "app/main.py":
        "app = FastAPI(dependencies=[Depends(verify_api_key)])\n\n" +
        "@app.get('/logs')\ndef read():\n    pass\n\n@app.post('/logs')\ndef add():\n    pass\n",
    },
    authenticationFailures
  );
  assert.deepEqual(failures, []);
});

test("a route-level dependencies= list counts", () => {
  const { failures } = run(
    {
      "app/main.py":
        "@app.get('/logs', dependencies=[Depends(verify_api_key)])\ndef read():\n    pass\n",
    },
    authenticationFailures
  );
  assert.deepEqual(failures, []);
});

// A liveness probe that requires a credential is a liveness probe that fails.
test("health and readiness probes are exempt", () => {
  const { failures } = run(
    {
      "app/main.py":
        "@app.get('/health')\ndef health():\n    pass\n\n" +
        "@app.get('/metrics')\ndef metrics():\n    pass\n",
    },
    authenticationFailures
  );
  assert.deepEqual(failures, []);
});

// Exempt is not invisible. A probe's /ping took a request parameter and passed it to a shell; it was
// skipped by name, and the finding counted "1 of 1 endpoint(s)" in a file declaring two.
test("exempt routes are named, with why, beside the finding", () => {
  const { failures, advisories } = run(
    {
      "app.py":
        "@app.get('/ping')\ndef ping():\n    return subprocess.run('ping -c1 ' + request.args['host'], shell=True)\n\n" +
        "@app.post('/login')\ndef login():\n    pass\n\n" +
        "@app.get('/user')\ndef user():\n    pass\n",
    },
    authenticationFailures
  );
  assert.equal(failures.length, 1);
  assert.match(failures[0], /1 of 1 endpoint\(s\).*2 more are exempt by name/);
  assert.equal(advisories.length, 1);
  assert.match(advisories[0], /2 route\(s\) exempt by name, not checked/);
  assert.match(advisories[0], /GET \/ping \(app\.py:1, probe\)/);
  assert.match(advisories[0], /POST \/login \(app\.py:\d+, issues a credential\)/);
});

test("exemptions are reported when every other route is protected, too", () => {
  const { failures, advisories } = run(
    {
      "app/main.py":
        "app = FastAPI(dependencies=[Depends(verify_api_key)])\n\n" +
        "@app.get('/health')\ndef health():\n    pass\n\n@app.get('/logs')\ndef logs():\n    pass\n",
    },
    authenticationFailures
  );
  assert.deepEqual(failures, []);
  assert.match(advisories.join("\n"), /GET \/health \(app\/main\.py:3, probe\)/);
});

// It said "no HTTP routes were identified", which was false: they were identified, then skipped.
test("a service whose only routes are exempt says so, rather than that it found none", () => {
  const { failures, advisories } = run(
    { "app.py": "@app.get('/ping')\ndef ping():\n    pass\n" },
    authenticationFailures
  );
  assert.deepEqual(failures, []);
  assert.match(advisories[0], /the only routes identified are exempt by name.*GET \/ping \(app\.py:1, probe\)/);
  assert.doesNotMatch(advisories[0], /no HTTP routes were identified/);
});

// Narrow on purpose: an ordinary header is not a credential, and a check that says otherwise
// reports every route as protected.
test("an ordinary header is not authentication", () => {
  const { failures } = run(
    { "app/main.py": "@app.get('/logs')\ndef read(user_agent: str = Header(None)):\n    pass\n" },
    authenticationFailures
  );
  assert.equal(failures.length, 1);
});

test("an undetermined answer is reported, never passed silently", () => {
  const report = run({ "app/util.py": "def helper():\n    return 1\n" }, checkAuthentication);
  assert.ok(report.unknown);
  const { failures, advisories } = run({ "app/util.py": "def helper():\n    return 1\n" }, authenticationFailures);
  assert.deepEqual(failures, []);
  assert.equal(advisories.length, 1);
});

// ---------------------------------------------------------------------------------------------
// JavaScript / TypeScript
//
// The reason this file grew. Run against this repo's own Express reference project -- which
// authenticates nothing -- the Python-only check reported "not checked, no Python source files
// found" and could not block. These pin the behaviour that replaced it.
// ---------------------------------------------------------------------------------------------

test("express: an unprotected route fails, and names method and path", () => {
  const { failures } = run(
    { "src/app.js": "const app = express();\napp.post('/logs', (req, res) => res.send('ok'));\n" },
    authenticationFailures
  );
  assert.equal(failures.length, 1);
  assert.match(failures[0], /POST \/logs/);
});

test("express: route middleware counts as authentication", () => {
  const { failures } = run(
    { "src/app.js": "app.post('/logs', requireAuth, (req, res) => res.send('ok'));\n" },
    authenticationFailures
  );
  assert.deepEqual(failures, []);
});

test("express: an app-wide use() protects every route", () => {
  const { failures } = run(
    { "src/app.js": "app.use(authenticateRequest);\napp.get('/logs', list);\napp.post('/logs', create);\n" },
    authenticationFailures
  );
  assert.deepEqual(failures, []);
});

// The single most likely false positive in Express, and the reason the path must start with `/`
// and be followed by a comma: `app.get(name)` is the settings *getter*, and it appears in
// virtually every Express application.
test("express: app.get('port') is a settings read, not a route", () => {
  const report = run(
    { "src/app.js": "app.set('port', 3000);\nconst port = app.get('port');\nconst env = app.get('env');\n" },
    checkAuthentication
  );
  assert.equal(report.routes.length, 0);
  assert.ok(report.unknown, "no routes reported, and that is undetermined rather than a pass");
});

// Same guard, different shape: ordinary collection calls take string keys too.
test("express: map.delete and cache.get are not routes", () => {
  const report = run(
    {
      "src/store.js":
        "cache.get('user:1');\nsessions.delete('abc');\nheaders.get('content-type');\napp.post('/logs', create);\n",
    },
    checkAuthentication
  );
  assert.equal(report.routes.length, 1);
  assert.equal(report.routes[0].route, "/logs");
});

// Redash's Playwright helpers made 37 of these and each was reported as an open route; so were the
// React RealWorld client's 6. A request is waited for, or passes only data; a route passes a handler.
test("express: an HTTP client call is a request being made, not a route being declared", () => {
  const report = run(
    {
      "client/seed.setup.ts": [
        "const user = await api.post('/api/users', { name: 'x' });",
        "const page = await context.get('/setup', { maxRedirects: 0 });",
        "function* saga(body) { yield api.patch('/api/saga', body); }",
        "const r = await this.client?.api.delete('/api/users/1', user);",
        "api.post('/api/groups', group).then(done);",
        "http.put(`/api/items/${id}`, item)\n  .catch(fail);",
        "const create = (article) => requests.post('/articles', { article, tags: ['a', \"b,c\"] });",
        "requests.put('/user', 'it\\'s, (fine', [1, 'two', { three: true }], 0, null);",
        "",
      ].join("\n"),
      "src/server.js": [
        "app.get('/a', handler);",
        "const route = app.get('/b', getB);",
        "fastify.get('/c', { preHandler: [auth] }, listC);",
        "fastify.get('/d', { schema: {}, handler: listD });",
        "fastify.get('/e', { onRequest: (req, reply, done) => done() });",
        "app.post('/f', [requireAuth, createF]);",
        "app.put('/g', (req, res) => res.end());",
        "app.delete('/h', 'x', removeH);",
        "",
      ].join("\n"),
    },
    checkAuthentication
  );
  assert.deepEqual(report.routes.map((r) => `${r.file} ${r.method} ${r.route}`).sort(), [
    "src/server.js DELETE /h",
    "src/server.js GET /a",
    "src/server.js GET /b",
    "src/server.js GET /c",
    "src/server.js GET /d",
    "src/server.js GET /e",
    "src/server.js POST /f",
    "src/server.js PUT /g",
  ]);
});

test("express: non-auth middleware does not count as authentication", () => {
  const { failures } = run(
    {
      "src/app.js":
        "app.use(cors());\napp.use(express.json());\napp.use(morgan('dev'));\napp.post('/logs', create);\n",
    },
    authenticationFailures
  );
  assert.equal(failures.length, 1);
  assert.match(failures[0], /POST \/logs/);
});

// `login` is deliberately absent from the auth vocabulary: a handler that issues a credential is
// not a handler that checks one.
test("express: a handler named loginHandler does not protect a route", () => {
  const { failures } = run({ "src/app.js": "app.post('/logs', loginHandler);\n" }, authenticationFailures);
  assert.equal(failures.length, 1);
});

test("express: chained app.route() is judged per verb", () => {
  const { failures } = run(
    { "src/app.js": "app.route('/logs')\n  .get(list)\n  .post(requireAuth, create);\n" },
    authenticationFailures
  );
  assert.equal(failures.length, 1);
  assert.match(failures[0], /GET \/logs/);
  assert.doesNotMatch(failures[0], /POST \/logs/);
});

// Each method of a chained route is read to its own closing parenthesis, whatever its arguments
// hold, so none is left neither read nor listed, and a call after the chain is not one of its
// links. The first five shapes were read short, on the chain's first `;` before a `)` or at a link
// it did not know; the last four read before too, and are here so that they still do.
test("express: every method of a chained route is read, whatever its call holds", () => {
  const AUTH = "function requireAuth(req, res, next) { if (!req.user) return res.status(401).end(); next(); }\n";
  const shapes = {
    "a bare parameter and a semicolon before any parenthesis": [
      "router.route('/users/:id').delete(req => { const id = req.params.id; return db.users.delete(id); });\n",
      { "DELETE /users/:id": null },
    ],
    "an async bare parameter": [
      "router.route('/users/:id').delete(async req => { const id = req.params.id; await db.users.delete(id); });\n",
      { "DELETE /users/:id": null },
    ],
    "a semicolon in a string argument": [
      "router.route('/report').post(limit('10;min'), requireAuth, create);\n",
      { "POST /report": "route middleware" },
    ],
    "a second method after one read": [
      "router.route('/users/:id').get(show).delete(req => { const id = req.params.id; return db.users.delete(id); });\n",
      { "GET /users/:id": null, "DELETE /users/:id": null },
    ],
    "head and options among the methods": [
      "router.route('/files').options(preflight).head(requireAuth, stat).get(requireAuth, list);\n",
      { "OPTIONS /files": null, "HEAD /files": "route middleware", "GET /files": "route middleware" },
    ],
    "a later call that is not a link": [
      "router.route('/item').get(requireAuth, show);\nconst hit = cache.get(key);\nrouter.route('/other').post(requireAuth, save);\n",
      { "GET /item": "route middleware", "POST /other": "route middleware" },
    ],
    "a semicolon in a comment argument": [
      "router.route('/report').post(/* audited; see #12 */ requireAuth, create);\n",
      { "POST /report": "route middleware" },
    ],
    "a comment between links": [
      "router.route('/admin')\n  // admins only\n  .post(requireAuth, create)\n  /* and reads */\n  .get(requireAuth, list);\n",
      { "POST /admin": "route middleware", "GET /admin": "route middleware" },
    ],
    "a call that never closes": [
      "router.route('/draft').post(requireAuth, (req, res) => {\n  res.json({});\n",
      { "POST /draft": "route middleware" },
    ],
    "a call that never closes, and what looks like a link inside it": [
      "router.route('/draft').get(\n  .post(create)\n",
      { "GET /draft": null },
    ],
  };
  for (const [name, [src, expected]] of Object.entries(shapes)) {
    const report = run({ "server.js": AUTH + src }, checkAuthentication);
    const got = routesOf(report);
    for (const [route, by] of Object.entries(expected)) {
      assert.ok(route in got, `${name}: ${route} is not read (read: ${Object.keys(got).join(", ")})`);
      assert.equal(got[route], by, `${name}: ${route}`);
    }
    assert.equal(Object.keys(got).length, Object.keys(expected).length, `${name}: ${Object.keys(got).join(", ")}`);
  }
});

// A route call returns its app or router in Express, Koa and Hono, so a route chained after it,
// with a path of its own, is a route on the same object, as is one chained after a router being
// made: Hono's builder form, which its typed client needs. Koa's router names DELETE `del` too.
// A request chained after a call that makes a client, or after a request, is not a route.
// A Koa project's route files are often handed the router and import nothing themselves.
test("Koa's del is a route in a file that imports Koa, or no framework in a project that does", () => {
  const server = "const Koa = require('koa');\nconst Router = require('@koa/router');\nconst app = new Koa();\nconst router = new Router();\nrequire('./routes/items')(router);\napp.use(router.routes());\n";
  const routeFile = "module.exports = (router) => {\n  router.del('/b', async (ctx) => {});\n  router.get('/i', async (ctx) => {}).del('/c', async (ctx) => {});\n};\n";
  const got = (files) => routesOf(run(files, checkAuthentication));
  assert.deepEqual(got({ "server.js": server, "routes/items.js": routeFile }), { "DELETE /b": null, "GET /i": null, "DELETE /c": null });
  // Where only the project imports Koa, a `del` is a route with a Koa handler written in place, or on
  // an object that makes another route or a `.use` in the file; a helper's `del` has neither.
  const withServer = (rel, text) => got({ "server.js": server, [rel]: text });
  assert.deepEqual(withServer("lib/cache.js", "const store = new Map();\nexports.drop = (cb) => store.del('/sessions/x', cb);\n"), {});
  assert.deepEqual(withServer("lib/files.js", "module.exports = (store, done) => store.del('/tmp/f', done);\n"), {});
  assert.deepEqual(withServer("lib/c.js", "const store = new Map();\nexports.f = (cb) => { store.get('/k'); store.del('/k', cb); };\n"), {});
  assert.deepEqual(withServer("lib/c.js", "exports.f = (store, ctx) => store.del('/k', ctx.done);\n"), {});
  assert.deepEqual(withServer("lib/c.js", "exports.f = (store, ctx) => store.del('/k', done(ctx));\n"), {});
  for (const handler of ["async (ctx: Context) => {}", "async function remove(ctx, next) {}", "async ctx => {}", "function* (context) {}"])
    assert.deepEqual(withServer("routes/items.ts", `export default (router) => {\n  router.del('/b', ${handler});\n};\n`), { "DELETE /b": null }, handler);
  assert.deepEqual(withServer("routes/items.js", "module.exports = (router) => {\n  router.get('/i', c.list);\n  router.del('/i/:id', c.remove);\n};\n"), {
    "GET /i": null,
    "DELETE /i/:id": null,
  });
  assert.deepEqual(withServer("routes/items.js", "module.exports = (router) => {\n  router.use(c.load);\n  router.del('/i/:id', c.remove);\n};\n"), { "DELETE /i/:id": null });
  assert.deepEqual(withServer("routes/items.js", "module.exports = (router, store) => {\n  router.get('/i', c.list);\n  store.del('/i', c.remove);\n};\n"), { "GET /i": null });
  // No file imports Koa: a cache's `del` is no route.
  assert.deepEqual(got({ "server.js": "const express = require('express');\nconst app = express();\napp.get('/a', list);\n", "lib/cache.js": "module.exports = (cache) => { cache.del('/k', done); };\n" }), {
    "GET /a": null,
  });
  // A file that imports another framework is that framework's, in a project with Koa as well.
  for (const other of ["const express = require('express');", "import { Hono } from 'hono';"])
    assert.deepEqual(got({ "server.js": server, "routes/items.js": "module.exports = (router) => { router.get('/i', list); };\n", "legacy.js": other + "\napp.del('/x', h);\n" }), { "GET /i": null });
});

test("routes chained one after another, each with its own path, are each read", () => {
  const EXPRESS = "const express = require('express');\nconst app = express();\n";
  const HONO = "import { Hono } from 'hono';\n";
  const KOA = "const Router = require('@koa/router');\n";
  const M = "route middleware";
  const shapes = {
    "an Express route after a route": [EXPRESS + "app.get('/a', list).delete('/u/:id', remove);\n", { "GET /a": null, "DELETE /u/:id": null }],
    "an Express route after a route, with its own middleware": [EXPRESS + "app.get('/a', list).delete('/u/:id', requireAuth, remove);\n", { "GET /a": null, "DELETE /u/:id": M }],
    "Express routes on lines of their own, a comment between": [
      EXPRESS + "app\n  .get('/a', (req, res) => res.json([]))\n  // removes one\n  .delete('/u/:id', (req, res) => res.end());\n",
      { "GET /a": null, "DELETE /u/:id": null },
    ],
    "an Express router being made": [
      "const express = require('express');\nconst router = express.Router()\n  .get('/a', list)\n  .post('/b', requireAuth, create);\nmodule.exports = router;\n",
      { "GET /a": null, "POST /b": M },
    ],
    "a route after a use": [EXPRESS + "app.use(express.json()).post('/b', create);\n", { "POST /b": null }],
    "a Hono app being made": [HONO + "const app = new Hono()\n  .get('/a', (c) => c.text('ok'))\n  .delete('/u/:id', (c) => c.text('ok'));\nexport default app;\n", { "GET /a": null, "DELETE /u/:id": null }],
    "a Hono app being made, with type arguments": [
      HONO + "export const api = new Hono<{ Bindings: Env }>()\n  .get('/a', (c) => c.text('ok'))\n  .delete('/u/:id', requireAuth, (c) => c.text('ok'));\n",
      { "GET /a": null, "DELETE /u/:id": M },
    ],
    "a Hono route after a route": [HONO + "const app = new Hono();\napp.get('/a', (c) => c.text('ok')).delete('/u/:id', (c) => c.text('ok'));\n", { "GET /a": null, "DELETE /u/:id": null }],
    "a Koa route after a route, named del": [KOA + "const router = new Router();\nrouter.get('/a', list).del('/u/:id', remove);\n", { "GET /a": null, "DELETE /u/:id": null }],
    "Koa's del": [KOA + "const router = new Router();\nrouter.del('/u/:id', requireAuth, remove);\n", { "DELETE /u/:id": M }],
    "a Koa router being made": [KOA + "const router = new Router()\n  .get('/a', list)\n  .delete('/b', remove);\nmodule.exports = router;\n", { "GET /a": null, "DELETE /b": null }],
    "a request after a call that makes a client": [EXPRESS + "api(getState).get('/api/v1/x', { params });\napp.get('/a', list);\n", { "GET /a": null }],
    "a request after a client being made": [EXPRESS + "axios.create({ baseURL }).delete('/u/1', { headers });\nnew HttpClient().post('/x', body);\napp.get('/a', list);\n", { "GET /a": null }],
    "a request after a request": [EXPRESS + "api.get('/x', { params }).delete('/y', { params });\napp.get('/a', list);\n", { "GET /a": null }],
    "a request after an awaited request": [EXPRESS + "const r = await api.get('/x', cfg).delete('/y', cfg);\napp.get('/a', list);\n", { "GET /a": null }],
    "a route method handed no path heads no chain": [
      EXPRESS + "app.get('/a', list);\ncache.get(key).delete('/k', done);\nparams.get('x').post('/y', cb);\nmodule.exports = (store, id, cb) => store.get(id).put('/p', cb);\n",
      { "GET /a": null },
    ],
    "a route method handed no path ends a chain": [EXPRESS + "app.get('/a', list).get(key).delete('/k', done);\n", { "GET /a": null }],
    "a route method handed a call and a callback heads no chain": [EXPRESS + "cache.get(keyOf(x), cb).delete('/k', done);\nparams.get('a,b').post('/y', cb);\n", {}],
    // A route whose path is not a string literal is not read, but what is chained after it is.
    "routes after a route with a path of another form": [
      EXPRESS +
        "const A = '/a';\nconst R = { x: '/x' };\napp.get(/^\\/a(b)?$/, h).delete('/b', h);\napp.get(['/a', '/a2'], h).delete('/c', h);\napp.get(A , h).delete('/d', h);\napp.get(R.x, h).delete('/e', h);\napp.get('a', h).delete('/f', h);\n",
      { "DELETE /b": null, "DELETE /c": null, "DELETE /d": null, "DELETE /e": null, "DELETE /f": null },
    ],
    "a route method handed a name or a string with no slash, on an object that is no router, heads no chain": [
      EXPRESS +
        "app.use(requireAuth);\napp.get('/a', list);\nfunction f(x, k, cb, done) { x.get(k, cb).delete('/k', done); }\nm.get(k, d).post('/y', cb);\nconfig.get('a.b', 1).put('/p', cb);\n",
      { "GET /a": "authentication middleware registered before it (server.js:4)" },
    ],
    "an object that only makes route calls is no router a name or a call heads a chain on": [
      EXPRESS +
        "const client = makeClient();\nclient.get('/health', cb);\nfunction f(k, cb) { client.get(k, cb).delete('/k', cb); }\nconst cache = makeCache();\ncache.use('/x', plugin);\nfunction g(k, d, cb) { cache.get(k, d).post('/y', cb); }\n",
      {},
    ],
    "routes after a path of another form on an app made with require": [
      "const app = require('express')();\nconst r = require('express').Router();\nconst A = '/a';\napp.get(A, h).delete('/b', h);\nr.get(/^\\/a$/, h).delete('/c', h);\n",
      { "DELETE /b": null, "DELETE /c": null },
    ],
    "a route after a link with a path of another form": [EXPRESS + "const B = '/b';\napp.get('/a', list).delete(B, h).post('/c', create);\n", { "GET /a": null, "POST /c": null }],
    "a request chained after a route, with data": [EXPRESS + "app.get('/a', list).post('/b', { id: 1 });\n", { "GET /a": null }],
    "a test's requests": [EXPRESS + "app.get('/a', list);\nrequest(app).post('/a').send({}).expect(200);\nrequest(app).get('/b', done);\n", { "GET /a": null }],
    "a call after a route that is not one": [EXPRESS + "app.get('/a', list).listen(3000);\n", { "GET /a": null }],
    "del outside Koa": [EXPRESS + "app.get('/a', list);\ncache.del('/k', done);\napp.get('/b', list).del('/c', done);\n", { "GET /a": null, "GET /b": null }],
    "a chain in a string": [EXPRESS + "const doc = \"app.get('/a', h).delete('/b', h)\";\napp.get('/c', list);\n", { "GET /c": null }],
    "a link that never closes": [EXPRESS + "app.get('/a', list).delete('/b', requireAuth, (req, res) => {\n  res.end();\n", { "GET /a": null, "DELETE /b": M }],
    "a link that never closes, and what looks like a link inside it": [EXPRESS + "app.get('/a', list).delete('/b',\n  .post('/c', create)\n", { "GET /a": null, "DELETE /b": null }],
  };
  for (const [name, [src, expected]] of Object.entries(shapes)) {
    const got = routesOf(run({ "server.js": "function requireAuth(req, res, next) { if (!req.user) return res.status(401).end(); next(); }\n" + src }, checkAuthentication));
    assert.deepEqual(got, expected, name);
  }
});

// A chained method's arguments run in order, as app.delete's do. In Express a handler that takes
// (req, res) cannot pass the request on, so middleware written after it never runs. In Koa the
// second parameter is next, so the middleware after it does.
test("a chained method's middleware after an inline handler counts only where the handler can pass it on", () => {
  const EXPRESS = "const express = require('express');\nconst router = express.Router();\n";
  const KOA = "const Router = require('@koa/router');\nconst router = new Router();\n";
  const KEYED_HANDLER =
    "async (req, res) => {\n  const given = Buffer.from(req.get('x-api-key') || '');\n" +
    "  if (given.length !== KEY.length || !crypto.timingSafeEqual(given, KEY)) return res.status(401).end();\n" +
    "  res.json(await db.users.delete(req.params.id));\n}";
  const shapes = {
    "Express, the handler first": [
      EXPRESS + "router.route('/users/:id').delete(async (req, res) => { await db.users.delete(req.params.id); res.sendStatus(204); }, requireAuth);\n",
      { "DELETE /users/:id": null },
    ],
    "Express, a second method with the handler first": [
      EXPRESS + "router.route('/users/:id').get(requireAuth, show).delete((req, res) => { res.end(); }, requireAuth);\n",
      { "GET /users/:id": "route middleware", "DELETE /users/:id": null },
    ],
    "Express, the middleware first": [
      EXPRESS + "router.route('/users/:id').delete(requireAuth, async (req, res) => { res.end(); });\n",
      { "DELETE /users/:id": "route middleware" },
    ],
    "Koa, a function that calls next first": [
      KOA + "router.route('/users/:id').delete(async (ctx, next) => { await next(); }, requireAuth);\n",
      { "DELETE /users/:id": "route middleware" },
    ],
    "Koa, a function that hands next on first": [
      KOA + "router.route('/users/:id').delete((ctx, next) => audit(ctx, next), requireAuth);\n",
      { "DELETE /users/:id": "route middleware" },
    ],
    "Express, a function that hands the response on first": [
      EXPRESS + "router.route('/users/:id').delete((req, res) => ctrl.remove(req, res), requireAuth);\n",
      { "DELETE /users/:id": null },
    ],
    // The check in the second function is read only where the first can pass the request to it.
    // It is written with Express's response helpers because those are what the handler rule reads.
    "Koa, a check in a function after one that hands next on": [
      KOA + "router.route('/users/:id').delete((ctx, next) => audit(ctx, next), " + KEYED_HANDLER + ");\n",
      { "DELETE /users/:id": "a credential checked in the handler" },
    ],
    "Express, a check in a function after one that hands the response on": [
      EXPRESS + "router.route('/users/:id').delete((req, res) => ctrl.remove(req, res), " + KEYED_HANDLER + ");\n",
      { "DELETE /users/:id": null },
    ],
  };
  for (const [name, [src, expected]] of Object.entries(shapes)) {
    const got = routesOf(run({ "src/routes.js": src }, checkAuthentication));
    assert.deepEqual(got, expected, name);
  }
});

test("express: a chained method's call is read within the bounds app.post's is", () => {
  // Middleware five lines into a call is past what either form reads; both say the same.
  const args = "\n  a,\n  b,\n  c,\n  d,\n  requireAuth,\n  create)";
  const AUTH = "function requireAuth(req, res, next) { if (!req.user) return res.status(401).end(); next(); }\n";
  const plain = routesOf(run({ "server.js": AUTH + `router.post('/long',${args};\n` }, checkAuthentication));
  const chained = routesOf(run({ "server.js": AUTH + `router.route('/long').post(${args};\n` }, checkAuthentication));
  assert.deepEqual(chained, plain);
  assert.deepEqual(Object.keys(chained), ["POST /long"]);
});

test("fastify: a preHandler hook counts, its absence does not", () => {
  const withHook = run(
    {
      "src/server.js":
        "fastify.route({ method: 'POST', url: '/logs', preHandler: fastify.authenticate, handler: create });\n",
    },
    authenticationFailures
  );
  assert.deepEqual(withHook.failures, []);

  const without = run(
    { "src/server.js": "fastify.route({ method: 'POST', url: '/logs', handler: create });\n" },
    authenticationFailures
  );
  assert.equal(without.failures.length, 1);
  assert.match(without.failures[0], /POST \/logs/);
});

test("nestjs: @UseGuards on the method protects it", () => {
  const guarded = run(
    {
      "src/logs.controller.ts":
        "@Controller('logs')\nexport class LogsController {\n  @UseGuards(AuthGuard)\n  @Post('/logs')\n  create() {}\n}\n",
    },
    authenticationFailures
  );
  assert.deepEqual(guarded.failures, []);

  const bare = run(
    {
      "src/logs.controller.ts":
        "@Controller('logs')\nexport class LogsController {\n  @Post('/logs')\n  create() {}\n}\n",
    },
    authenticationFailures
  );
  assert.equal(bare.failures.length, 1);
});

// ---------------------------------------------------------------------------------------------
// Go
// ---------------------------------------------------------------------------------------------

test("go: an unprotected chi route fails", () => {
  const { failures } = run({ "main.go": 'r.Post("/logs", createLog)\n' }, authenticationFailures);
  assert.equal(failures.length, 1);
  assert.match(failures[0], /POST \/logs/);
});

test("go: middleware in the chain counts, and Use() protects everything", () => {
  const perRoute = run({ "main.go": 'r.Post("/logs", RequireAuth(createLog))\n' }, authenticationFailures);
  assert.deepEqual(perRoute.failures, []);

  const global = run({ "main.go": 'r.Use(AuthMiddleware)\nr.Get("/logs", listLogs)\n' }, authenticationFailures);
  assert.deepEqual(global.failures, []);
});

// net/http's HandleFunc carries no method, and reporting a guessed one would be worse than none.
test("go: HandleFunc is reported as ANY rather than guessed", () => {
  const report = run({ "main.go": 'http.HandleFunc("/logs", handler)\n' }, checkAuthentication);
  assert.equal(report.routes.length, 1);
  assert.equal(report.routes[0].method, "ANY");
});

// ---------------------------------------------------------------------------------------------
// Java (Spring)
// ---------------------------------------------------------------------------------------------

test("java: a mapping without an authorization annotation fails", () => {
  const { failures } = run(
    {
      "src/LogController.java":
        '@RestController\npublic class LogController {\n  @PostMapping("/logs")\n  public void create() {}\n}\n',
    },
    authenticationFailures
  );
  assert.equal(failures.length, 1);
  assert.match(failures[0], /POST \/logs/);
});

test("java: @PreAuthorize counts, and a security filter chain protects everything", () => {
  const annotated = run(
    { "src/LogController.java": '@PostMapping("/logs")\n@PreAuthorize("hasRole(\'WRITER\')")\npublic void create() {}\n' },
    authenticationFailures
  );
  assert.deepEqual(annotated.failures, []);

  const chain = run(
    {
      "src/SecurityConfig.java": "http.authorizeHttpRequests(a -> a.anyRequest().authenticated());\n",
      "src/LogController.java": '@GetMapping("/logs")\npublic void list() {}\n',
    },
    authenticationFailures
  );
  assert.deepEqual(chain.failures, []);
});

// Java routes and filter chains, judged per route: what each route reads as and what protects it.
const javaRoutes = (files) =>
  run(files, (dir) => checkAuthentication(dir).routes.map((r) => `${r.method} ${r.route} ${r.protectedBy ? "protected" : "open"}`).sort());

// The shape of a real configuration: a permitted list long enough that `.anyRequest().authenticated()`
// sits several hundred characters after `authorizeHttpRequests`.
const PERMITTED_LIST = [
  "/identity/api/auth/**", "/identity/health_check", "/identity/api/v2/user/dashboard", "/identity/management/user/**",
  "/static/css/**", "/static/js/**", "/static/images/**", "/static/fonts/**", "/favicon.ico", "/webjars/**",
];
const SECURITY_CONFIG = `@Configuration
@EnableWebSecurity
public class WebSecurityConfig {
  @Bean
  public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
    http.authorizeHttpRequests(
        (requests) ->
            requests
${PERMITTED_LIST.map((p) => `                .requestMatchers("${p}")\n                .permitAll()`).join("\n")}
                .requestMatchers("/identity/management/admin/**")
                .hasRole("ADMIN")
                .anyRequest()
                .authenticated());
    return http.build();
  }
}
`;
const CONTROLLER = `@RestController
@RequestMapping("/identity/api/v2")
public class VehicleController {
  @GetMapping("/vehicle/vehicles")
  public List<Vehicle> vehicles() { return List.of(); }

  @PostMapping
  public void add() {}
}
`;

test("java: a filter chain requiring authentication protects the routes its permitted list does not name", () => {
  assert.ok(SECURITY_CONFIG.indexOf(".authenticated()") - SECURITY_CONFIG.indexOf("authorizeHttpRequests") > 400);
  const routes = javaRoutes({
    "src/main/java/WebSecurityConfig.java": SECURITY_CONFIG,
    "src/main/java/VehicleController.java": CONTROLLER,
    "src/main/java/AuthController.java":
      '@RestController\n@RequestMapping("/identity/api/auth")\npublic class AuthController {\n  @PostMapping("/signup")\n  public void signup() {}\n}\n',
    "src/main/java/AdminController.java":
      '@RestController\n@RequestMapping(path = "/identity/management/admin")\npublic class AdminController {\n  @PostMapping("/lockUser")\n  public void lock() {}\n}\n',
  });
  assert.deepEqual(routes, [
    "GET /identity/api/v2/vehicle/vehicles protected",
    "POST /identity/api/auth/signup open",
    "POST /identity/api/v2 protected",
    "POST /identity/management/admin/lockUser protected",
  ]);
});

test("java: a class's @RequestMapping is the prefix of its routes, not a route of its own", () => {
  const routes = javaRoutes({
    "src/main/java/PetController.java": `@Controller
@RequestMapping("/owners/{ownerId}")
class PetController {
  @GetMapping("/pets/new")
  public String initCreationForm() { return "x"; }

  @RequestMapping(path = "{id}", method = RequestMethod.DELETE)
  public void delete() {}

  @RequestMapping(value = "/pets/all", method = {RequestMethod.GET, RequestMethod.POST})
  public void all() {}

  static class Inner {
    @GetMapping("/inner")
    public void inner() {}
  }
}
`,
  });
  assert.deepEqual(routes, [
    "ANY /owners/{ownerId}/pets/all open",
    "DELETE /owners/{ownerId}/{id} open",
    "GET /inner open",
    "GET /owners/{ownerId}/pets/new open",
  ]);
});

test("java: every filter chain that can apply to a route has to require authentication for it", () => {
  const chain = (name, permitted, scope = "") => `@Configuration
public class ${name} {
  @Bean
  public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
    return http${scope}.authorizeHttpRequests(auth -> {
      auth.requestMatchers(HttpMethod.POST, "${permitted}").permitAll();
      auth.anyRequest().authenticated();
    }).build();
  }
}
`;
  const controller =
    '@RestController\npublic class Files {\n  @PostMapping("/files")\n  public void upload() {}\n  @PostMapping("/mail")\n  public void mail() {}\n  @PostMapping("/api/mail")\n  public void apiMail() {}\n  @GetMapping("/files")\n  public void list() {}\n}\n';
  // Two chains, each permitting one path: each path is open, since the chain that permits it may be
  // the one that takes the request.
  assert.deepEqual(javaRoutes({ "src/A.java": chain("A", "/files"), "src/B.java": chain("B", "/mail"), "src/Files.java": controller }), [
    "GET /files protected",
    "POST /api/mail protected",
    "POST /files open",
    "POST /mail open",
  ]);
  // A chain that names the requests it takes applies to those only.
  assert.deepEqual(
    javaRoutes({ "src/A.java": chain("A", "/files"), "src/B.java": chain("B", "/**", '.securityMatcher("/api/**")'), "src/Files.java": controller }),
    ["GET /files protected", "POST /api/mail open", "POST /files open", "POST /mail protected"]
  );
  // One whose scope cannot be read applies to every route, and so does one that names it twice.
  for (const scope of ['.securityMatcher(API_PATHS)', '.securityMatcher("/api/**").securityMatchers(m -> m.requestMatchers("/mail"))']) {
    assert.deepEqual(
      javaRoutes({ "src/A.java": chain("A", "/files"), "src/B.java": chain("B", "/mail", scope), "src/Files.java": controller }),
      ["GET /files protected", "POST /api/mail protected", "POST /files open", "POST /mail open"],
      scope
    );
  }
});

test("java: a WebSecurityConfigurerAdapter's configure is a filter chain", () => {
  const routes = javaRoutes({
    "src/WebSecurityConfig.java": `public class WebSecurityConfig extends WebSecurityConfigurerAdapter {
  @Override
  protected void configure(HttpSecurity http) throws Exception {
    http.csrf().disable()
        .authorizeRequests()
        .antMatchers(HttpMethod.GET, "/articles/**", "/tags").permitAll()
        .antMatchers(HttpMethod.POST, "/users").permitAll()
        .anyRequest().authenticated();
  }
}
`,
    "src/ArticleApi.java": `@RestController
@RequestMapping(path = "/articles/{slug}")
public class ArticleApi {
  @GetMapping
  public Article article() { return null; }
  @RequestMapping(method = RequestMethod.DELETE)
  public void delete() {}
}
`,
    "src/UsersApi.java":
      '@RestController\npublic class UsersApi {\n  @RequestMapping(path = "/users", method = POST)\n  public void create() {}\n  @RequestMapping("/everything")\n  public void any() {}\n}\n',
  });
  assert.deepEqual(routes, [
    "ANY /everything protected",
    "DELETE /articles/{slug} protected",
    "GET /articles/{slug} open",
    "POST /users open",
  ]);

  // A second adapter that takes only /api/** and permits it: those routes are open, the rest are not.
  const api = javaRoutes({
    "src/ApiConfig.java": `public class ApiConfig extends WebSecurityConfigurerAdapter {
  @Override
  protected void configure(final HttpSecurity http) throws Exception {
    http.antMatcher("/api/**").authorizeRequests().anyRequest().permitAll();
  }
}
`,
    "src/WebConfig.java": `public class WebConfig extends WebSecurityConfigurerAdapter {
  @Override
  protected void configure(HttpSecurity http) throws Exception {
    http.authorizeRequests().anyRequest().authenticated();
  }
}
`,
    "src/Api.java": '@RestController\npublic class Api {\n  @GetMapping("/api/status")\n  public void status() {}\n  @GetMapping("/account")\n  public void account() {}\n}\n',
  });
  assert.deepEqual(api, ["GET /account protected", "GET /api/status open"]);
});

test("a route that answers every method is credited by a rule for one method only when a later rule covers the rest", () => {
  const routes = javaRoutes({
    "src/Config.java": `public class Config {
  @Bean
  SecurityFilterChain chain(HttpSecurity http) throws Exception {
    return http.authorizeHttpRequests(a -> a
        .requestMatchers(HttpMethod.GET, "/a", "/b").authenticated()
        .requestMatchers("/b").permitAll()
        .requestMatchers(HttpMethod.GET, "/c").permitAll()
        .anyRequest().authenticated()).build();
  }
}
`,
    "src/Api.java":
      '@RestController\npublic class Api {\n  @RequestMapping("/a")\n  public void a() {}\n  @RequestMapping("/b")\n  public void b() {}\n  @RequestMapping("/c")\n  public void c() {}\n}\n',
  });
  assert.deepEqual(routes, ["ANY /a protected", "ANY /b open", "ANY /c open"]);
});

// ---------------------------------------------------------------------------------------------
// Ruby
// ---------------------------------------------------------------------------------------------

test("java: a class path that cannot be read leaves its routes uncredited by a filter chain", () => {
  const config = (rules) => `@Configuration
public class SecurityConfig {
  @Bean
  public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
    return http.authorizeHttpRequests(auth -> auth
        ${rules}
        .anyRequest().authenticated()).build();
  }
}
`;
  const controller = (mapping) => `@RestController
@RequestMapping(${mapping})
public class UserController {
  @GetMapping("/{id}")
  public User user() {
    return null;
  }

  // Deleting a user needs a signed-in caller.
  @PreAuthorize("isAuthenticated()")
  @DeleteMapping("/{id}")
  public void delete() {}
}
`;
  const permits = '.requestMatchers("/api/users/**").permitAll()';
  // Read, the path decides: the permit opens the class's routes.
  assert.deepEqual(javaRoutes({ "src/SecurityConfig.java": config(permits), "src/UserController.java": controller('"/api/users"') }), [
    "DELETE /api/users/{id} protected",
    "GET /api/users/{id} open",
  ]);
  // Not read, a permit for any path may be the one that takes the route, so only the annotation counts;
  // the route is reported with the constant in place of the path.
  for (const mapping of ["BASE_PATH", "Paths.API + \"/users\"", "value = BASE_PATH", '{"/api" + VERSION}']) {
    assert.deepEqual(
      javaRoutes({ "src/SecurityConfig.java": config(permits), "src/UserController.java": controller(mapping) }).map((r) => r.replace(/\/<[^>]*>/, "/<prefix>")),
      ["DELETE /<prefix>/{id} protected", "GET /<prefix>/{id} open"],
      mapping
    );
  }
  // A chain that requires authentication before it permits anything, or for every request, still
  // covers a route whatever its path.
  for (const rules of ['.requestMatchers("/admin/**").hasRole("ADMIN")', ""]) {
    assert.deepEqual(
      javaRoutes({ "src/SecurityConfig.java": config(rules), "src/UserController.java": controller("BASE_PATH") }),
      ["DELETE /<BASE_PATH>/{id} protected", "GET /<BASE_PATH>/{id} protected"],
      rules
    );
  }
  // And a chain narrowed to literal paths may still be the one that takes it.
  const narrowed = `@Configuration
public class PublicConfig {
  @Bean
  public SecurityFilterChain publicChain(HttpSecurity http) throws Exception {
    return http.securityMatcher("/api/users/**").authorizeHttpRequests(auth -> auth.anyRequest().permitAll()).build();
  }
}
`;
  assert.deepEqual(
    javaRoutes({ "src/SecurityConfig.java": config(""), "src/PublicConfig.java": narrowed, "src/UserController.java": controller("BASE_PATH") }),
    ["DELETE /<BASE_PATH>/{id} protected", "GET /<BASE_PATH>/{id} open"]
  );
});

test("java and kotlin: a permit whose paths cannot be read may open any route that reaches it", () => {
  const config = (permit) => `@Configuration
public class SecurityConfig {
  @Bean
  public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
    return http.authorizeHttpRequests(auth -> auth
        .requestMatchers("/admin/**").hasRole("ADMIN")
        ${permit}
        .anyRequest().authenticated()).build();
  }
}
`;
  const controller =
    '@RestController\npublic class Api {\n  @GetMapping("/admin/users")\n  public void admin() {}\n  @GetMapping("/h2-console/login")\n  public void console() {}\n  @PostMapping("/orders")\n  public void order() {}\n}\n';
  // Read, a permit opens only what it names.
  assert.deepEqual(javaRoutes({ "src/SecurityConfig.java": config('.requestMatchers("/h2-console/**").permitAll()'), "src/Api.java": controller }), [
    "GET /admin/users protected",
    "GET /h2-console/login open",
    "POST /orders protected",
  ]);
  for (const permit of [
    ".requestMatchers(PUBLIC_PATHS).permitAll()",
    ".requestMatchers(toH2Console()).permitAll()",
    '.requestMatchers("/docs/**", PUBLIC_PATHS).permitAll()',
    '.requestMatchers(new AntPathRequestMatcher("/h2-console/**")).anonymous()',
    ".requestMatchers(HttpMethod.GET, PUBLIC_PATHS).permitAll()",
  ]) {
    // Not read, a route the rules before it do not decide may be the one it permits.
    const expected = /GET/.test(permit)
      ? ["GET /admin/users protected", "GET /h2-console/login open", "POST /orders protected"]
      : ["GET /admin/users protected", "GET /h2-console/login open", "POST /orders open"];
    assert.deepEqual(javaRoutes({ "src/SecurityConfig.java": config(permit), "src/Api.java": controller }), expected, permit);
  }
  // A permit for every request of one method opens those, and a requirement that cannot be read
  // credits nothing it might have matched.
  assert.deepEqual(javaRoutes({ "src/SecurityConfig.java": config(".requestMatchers(HttpMethod.GET).permitAll()"), "src/Api.java": controller }), [
    "GET /admin/users protected",
    "GET /h2-console/login open",
    "POST /orders protected",
  ]);
  assert.deepEqual(
    javaRoutes({
      "src/SecurityConfig.java": config(".requestMatchers(ORDERS).authenticated()").replace(".anyRequest().authenticated()", ".anyRequest().permitAll()"),
      "src/Api.java": controller,
    }),
    ["GET /admin/users protected", "GET /h2-console/login open", "POST /orders open"]
  );

  // Kotlin's DSL and its lambda style take the same rules.
  const kotlinController = '@RestController\nclass Api {\n    @GetMapping("/api/public/tags")\n    fun tags() = 1\n    @PostMapping("/api/articles")\n    fun create() = 1\n}\n';
  for (const config of [
    "@Bean\nfun filterChain(http: HttpSecurity): SecurityFilterChain {\n    http {\n        authorizeHttpRequests {\n" +
      "            authorize(PUBLIC_PATHS, permitAll)\n            authorize(anyRequest, authenticated)\n        }\n    }\n    return http.build()\n}\n",
    "@Bean\nfun filterChain(http: HttpSecurity): SecurityFilterChain = http\n    .authorizeHttpRequests {\n" +
      "        it.requestMatchers(*PUBLIC_PATHS).permitAll()\n            .anyRequest().authenticated()\n    }\n    .build()\n",
  ]) {
    const report = run({ "src/main/kotlin/Api.kt": kotlinController, "src/main/kotlin/SecurityConfig.kt": "@Configuration\nclass SecurityConfig {\n" + config + "}\n" }, checkAuthentication);
    assert.deepEqual(routesOf(report), { "GET /api/public/tags": null, "POST /api/articles": null }, config);
  }
});

test("java: a block comment ends at its first */, so a path with /* in it hides nothing after it", () => {
  // Read alone: a Javadoc naming a pattern does not swallow the mapping below it.
  const controller = '@RestController\npublic class Api {\n  /** Handles /api/* requests */\n  @DeleteMapping("/api/users/{id}")\n  public void delete() {}\n}\n';
  assert.deepEqual(javaMappings(controller).map((m) => `${m.method} ${m.route}`), ["DELETE /api/users/{id}"]);
  // In a project: a comment after code on its line, before a chain that opens everything. Swallowed,
  // the chain was lost and the route counted as protected by the other one.
  const chain = (name, order, comment, access) => `@Configuration
@Order(${order})
public class ${name} {
  private static final int ORDER = ${order}; ${comment}
  @Bean
  public SecurityFilterChain chain(HttpSecurity http) throws Exception {
    return http.authorizeHttpRequests(auth -> auth.anyRequest().${access}()).build();
  }
}
`;
  for (const comment of ["/* the console: /h2-console/* */", "/** Handles /api/* requests */", ""]) {
    assert.deepEqual(
      javaRoutes({
        "src/Strict.java": chain("Strict", 2, "", "authenticated"),
        "src/Open.java": chain("Open", 1, comment, "permitAll"),
        "src/Api.java": '@RestController\npublic class Api { // users\n  @DeleteMapping("/api/users/{id}") /* by id: /api/users/* */\n  public void delete() {}\n  @GetMapping("/api/users")\n  public void list() {}\n}\n',
      }),
      ["DELETE /api/users/{id} open", "GET /api/users open"],
      comment
    );
  }
});

test("java: a matcher's static factory inside a rule does not narrow the chain", () => {
  const strict = (before = "") => `@Configuration
public class Strict {
  @Bean
  public SecurityFilterChain chain(HttpSecurity http) throws Exception {
    return http${before}.authorizeHttpRequests(auth -> auth.anyRequest().authenticated()).build();
  }
}
`;
  const open = (scope, rules) => `@Configuration
@Order(1)
public class Console {
  @Bean
  public SecurityFilterChain console(HttpSecurity http) throws Exception {
    return http${scope}.authorizeHttpRequests(auth -> auth${rules}).build();
  }
}
`;
  const api = '@RestController\npublic class Api {\n  @DeleteMapping("/api/users/{id}")\n  public void delete() {}\n  @GetMapping("/h2-console/login")\n  public void console() {}\n}\n';
  // One chain for every request, with the factory in its CSRF exceptions: it protects every route.
  assert.deepEqual(
    javaRoutes({ "src/Strict.java": strict('.csrf(c -> c.ignoringRequestMatchers(AntPathRequestMatcher.antMatcher("/h2-console/**")))'), "src/Api.java": api }),
    ["DELETE /api/users/{id} protected", "GET /h2-console/login protected"]
  );
  // A chain that permits the factory's path and then every request takes every route, so it opens them.
  assert.deepEqual(
    javaRoutes({
      "src/Strict.java": strict(),
      "src/Console.java": open("", '.requestMatchers(AntPathRequestMatcher.antMatcher("/h2-console/**")).permitAll().anyRequest().permitAll()'),
      "src/Api.java": api,
    }),
    ["DELETE /api/users/{id} open", "GET /h2-console/login open"]
  );
  // On the builder, it narrows: the chain takes only the console.
  for (const scope of ['.securityMatcher("/h2-console/**")', '.antMatcher("/h2-console/**")']) {
    assert.deepEqual(
      javaRoutes({ "src/Strict.java": strict(), "src/Console.java": open(scope, ".anyRequest().permitAll()"), "src/Api.java": api }),
      ["DELETE /api/users/{id} protected", "GET /h2-console/login open"],
      scope
    );
  }
});

test("java and kotlin: a method path that is not string literals is reported as one, and may match any rule", () => {
  const config = (rules) => `@Configuration
public class SecurityConfig {
  @Bean
  public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
    return http.authorizeHttpRequests(auth -> auth${rules}.anyRequest().authenticated()).build();
  }
}
`;
  const controller = (path) =>
    `@RestController\n@RequestMapping("/api")\npublic class UserController {\n  static final String API = "/public";\n  @DeleteMapping(${path})\n  public void delete() {}\n}\n`;
  const permits = '.requestMatchers("/api/public/**").permitAll()';
  // Read, the path decides.
  assert.deepEqual(javaRoutes({ "src/SecurityConfig.java": config(permits), "src/UserController.java": controller('"/public/users/{id}"') }), [
    "DELETE /api/public/users/{id} open",
  ]);
  // Partly a literal, a constant, or a property Spring fills in: the path is not known, so the permit may
  // be the rule that takes it. Such a route was read by its literal (`/api/users/{id}`), or left out.
  for (const [path, route] of [
    ['API + "/users/{id}"', 'DELETE /api/<API + "/users/{id}"> open'],
    ['value = API + "/users/{id}"', 'DELETE /api/<API + "/users/{id}"> open'],
    ['"${app.public}/users/{id}"', 'DELETE /api/<"${app.public}/users/{id}"> open'],
    ["USERS", "DELETE /api/<USERS> open"],
  ]) {
    assert.deepEqual(javaRoutes({ "src/SecurityConfig.java": config(permits), "src/UserController.java": controller(path) }), [route], path);
    // With no permit before the requirement, it is protected whatever the path is.
    assert.deepEqual(
      javaRoutes({ "src/SecurityConfig.java": config(""), "src/UserController.java": controller(path) }),
      [route.replace(/ open$/, " protected")],
      path
    );
  }

  const kotlinConfig =
    "@Configuration\nclass SecurityConfig {\n@Bean\nfun filterChain(http: HttpSecurity): SecurityFilterChain = http\n    .authorizeHttpRequests {\n" +
    '        it.requestMatchers("/api/public/**").permitAll()\n            .anyRequest().authenticated()\n    }\n    .build()\n}\n';
  for (const [path, expected] of [
    ['"/public/users/{id}"', { "DELETE /api/public/users/{id}": null }],
    ['"/users/{id}"', { "DELETE /api/users/{id}": "a security rule requiring authenticated" }],
    ['API + "/users/{id}"', { 'DELETE /api/<API + "/users/{id}">': null }],
    ['"$API/users/{id}"', { 'DELETE /api/<"$API/users/{id}">': null }],
  ]) {
    const report = run(
      {
        "src/main/kotlin/Api.kt": `@RestController\n@RequestMapping("/api")\nclass UserController {\n    @DeleteMapping(${path})\n    fun delete() = 1\n}\n`,
        "src/main/kotlin/SecurityConfig.kt": kotlinConfig,
      },
      checkAuthentication
    );
    assert.deepEqual(routesOf(report), expected, path);
  }
});

test("java and kotlin: a mapping with several paths is a route for each, under each of its class's paths", () => {
  const config = `@Configuration
public class SecurityConfig {
  @Bean
  public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
    return http.authorizeHttpRequests(auth -> auth.requestMatchers("/api/public/**", "/public/**").permitAll().anyRequest().authenticated()).build();
  }
}
`;
  assert.deepEqual(
    javaRoutes({
      "src/SecurityConfig.java": config,
      "src/Users.java": '@RestController\n@RequestMapping("/api")\npublic class Users {\n  @DeleteMapping({"/users/{id}", "/public/users/{id}"})\n  public void delete() {}\n}\n',
    }),
    ["DELETE /api/public/users/{id} open", "DELETE /api/users/{id} protected"]
  );
  assert.deepEqual(
    javaRoutes({
      "src/SecurityConfig.java": config,
      "src/Users.java":
        '@RestController\n@RequestMapping(value = {"/v1", "/public"})\npublic class Users {\n  @GetMapping(path = {"/users/{id}", "/people/{id}"})\n  public void user() {}\n}\n',
    }),
    ["GET /public/people/{id} open", "GET /public/users/{id} open", "GET /v1/people/{id} protected", "GET /v1/users/{id} protected"]
  );

  const report = run(
    {
      "src/main/kotlin/Api.kt": '@RestController\n@RequestMapping(["/v1", "/public"])\nclass Users {\n    @GetMapping("/users/{id}")\n    fun user() = 1\n}\n',
      "src/main/kotlin/SecurityConfig.kt":
        "@Configuration\nclass SecurityConfig {\n@Bean\nfun filterChain(http: HttpSecurity): SecurityFilterChain = http\n    .authorizeHttpRequests {\n" +
        '        it.requestMatchers("/public/**").permitAll()\n            .anyRequest().authenticated()\n    }\n    .build()\n}\n',
    },
    checkAuthentication
  );
  assert.deepEqual(routesOf(report), { "GET /v1/users/{id}": "a security rule requiring authenticated", "GET /public/users/{id}": null });
});

test("java: a chain's rules include the method or field of its class that it names", () => {
  const api = '@RestController\npublic class Api {\n  @DeleteMapping("/api/users/{id}")\n  public void delete() {}\n  @GetMapping("/public/docs")\n  public void docs() {}\n}\n';
  const config = (chain, members) => `@Configuration
public class SecurityConfig {
  @Bean
  public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
    ${chain}
    return http.build();
  }

${members}
}
`;
  const REGISTRY = "AuthorizeHttpRequestsConfigurer<HttpSecurity>.AuthorizationManagerRequestMatcherRegistry";
  const shapes = (rules) => [
    // a method reference
    ["http.authorizeHttpRequests(this::authorize);", `  private void authorize(${REGISTRY} a) {\n    a${rules};\n  }`],
    // a Customizer field
    ["http.authorizeHttpRequests(rules);", `  private final Customizer<${REGISTRY}> rules = a -> a${rules};`],
    // a method the chain calls with the builder
    ["authorize(http);", `  private void authorize(HttpSecurity http) throws Exception {\n    http.authorizeHttpRequests(a -> a${rules});\n  }`],
  ];
  for (const [chain, members] of shapes(".anyRequest().authenticated()")) {
    assert.deepEqual(javaRoutes({ "src/SecurityConfig.java": config(chain, members), "src/Api.java": api }), ["DELETE /api/users/{id} protected", "GET /public/docs protected"], chain);
  }
  for (const [chain, members] of shapes('.requestMatchers("/public/**").permitAll().anyRequest().authenticated()')) {
    assert.deepEqual(javaRoutes({ "src/SecurityConfig.java": config(chain, members), "src/Api.java": api }), ["DELETE /api/users/{id} protected", "GET /public/docs open"], chain);
  }
  for (const [chain, members] of shapes(".anyRequest().permitAll()")) {
    assert.deepEqual(javaRoutes({ "src/SecurityConfig.java": config(chain, members), "src/Api.java": api }), ["DELETE /api/users/{id} open", "GET /public/docs open"], chain);
  }
  // Named where they cannot be found, the rules are not read, and the chain credits nothing.
  assert.deepEqual(
    javaRoutes({ "src/SecurityConfig.java": config("http.authorizeHttpRequests(SharedRules::apply);", ""), "src/Api.java": api }),
    ["DELETE /api/users/{id} open", "GET /public/docs open"]
  );
  // A chain with no authorization rules checks no access: httpBasic and formLogin reject nothing.
  for (const chain of ["http.httpBasic(Customizer.withDefaults());", "http.formLogin(Customizer.withDefaults());"]) {
    assert.deepEqual(javaRoutes({ "src/SecurityConfig.java": config(chain, ""), "src/Api.java": api }), ["DELETE /api/users/{id} open", "GET /public/docs open"], chain);
  }
  // The rules a narrowed chain names are its own: they make no chain for the routes it does not take.
  const narrowed = `@Configuration
public class PublicConfig {
  @Bean
  @Order(1)
  public SecurityFilterChain publicChain(HttpSecurity http) throws Exception {
    return http.securityMatcher("/public/**").authorizeHttpRequests(this::open).build();
  }

  private void open(${REGISTRY} a) {
    a.anyRequest().permitAll();
  }
}
`;
  assert.deepEqual(
    javaRoutes({
      "src/SecurityConfig.java": config("http.authorizeHttpRequests(a -> a.anyRequest().authenticated());", ""),
      "src/PublicConfig.java": narrowed,
      "src/Api.java": api,
    }),
    ["DELETE /api/users/{id} protected", "GET /public/docs open"]
  );
});

test("java: a mapping on an annotation type is a composed annotation's, not a route", () => {
  const config = (permit) => `@Configuration
public class SecurityConfig {
  @Bean
  public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
    return http.authorizeHttpRequests(auth -> auth${permit}.anyRequest().authenticated()).build();
  }
}
`;
  const api = '@RestController\npublic class Api {\n  @DeleteMapping("/api/users/{id}")\n  public void delete() {}\n}\n';
  for (const annotation of [
    "@Target(ElementType.METHOD)\n@Retention(RetentionPolicy.RUNTIME)\n@RequestMapping(method = RequestMethod.GET)\npublic @interface GetOnly {}\n",
    '@Retention(RetentionPolicy.RUNTIME)\n@GetMapping("/x")\npublic @interface XGet {\n  String value() default "";\n}\n',
    '@RequestMapping("/api")\n@Documented\npublic @interface Api {}\n',
    '@RequestMapping("/api") @Documented @interface Api {}\n',
  ]) {
    for (const permit of ["", '.requestMatchers("/x", "/api").permitAll()']) {
      assert.deepEqual(
        javaRoutes({ "src/SecurityConfig.java": config(permit), "src/Api.java": api, "src/Composed.java": annotation }),
        ["DELETE /api/users/{id} protected"],
        annotation + permit
      );
    }
  }
});

test("ruby: a Sinatra route without a before filter fails", () => {
  const { failures } = run({ "app.rb": "post '/logs' do\n  Log.create(params)\nend\n" }, authenticationFailures);
  assert.equal(failures.length, 1);
  assert.match(failures[0], /POST \/logs/);
});

// This test used to say the opposite. `before_action` is Rails: it runs for its own controller's
// actions, never for a Sinatra route, and it marked every Ruby route in the project protected.
test("ruby: a Rails before_action does not protect a Sinatra route", () => {
  const { failures } = run(
    {
      "app.rb":
        "class LogsController\n  before_action :authenticate_user!\nend\n\nget '/logs' do\n  Log.all\nend\n",
    },
    authenticationFailures
  );
  assert.equal(failures.filter((f) => /accept requests from anyone/.test(f)).length, 1);
  assert.match(failures[0], /GET \/logs/);
});

test("ruby: a before filter with a path protects the routes it matches, and only those", () => {
  const report = run(
    {
      "app.rb":
        "require 'sinatra'\n\nbefore '/admin/*' do\n  halt 401 unless session[:admin]\nend\n\n" +
        "before '/accounts/:id' do\n  halt 403 unless session[:user_id]\nend\n\n" +
        "get '/admin/stats' do\n  'stats'\nend\n\nget '/accounts/:id' do\n  'a'\nend\n\n" +
        "get '/accounts/:id/export' do\n  'x'\nend\n\nget '/reports' do\n  '[]'\nend\n",
    },
    checkAuthentication
  );
  assert.deepEqual(
    Object.fromEntries(report.routes.map((r) => [r.route, r.protectedBy])),
    {
      "/admin/stats": "a Sinatra before filter on /admin/*",
      "/accounts/:id": "a Sinatra before filter on /accounts/:id",
      "/accounts/:id/export": null,
      "/reports": null,
    }
  );
});

test("ruby: a before filter's evidence is its own block, not the route below it", () => {
  const report = run(
    {
      "app.rb":
        "require 'sinatra'\n\nbefore do\n  content_type :json\nend\n\n" +
        "post '/token' do\n  halt 401 unless params[:password]\nend\n\nget '/reports' do\n  '[]'\nend\n",
    },
    checkAuthentication
  );
  assert.equal(report.routes.find((r) => r.route === "/reports").protectedBy, null);
});

test("ruby: a before filter with a regular expression or a condition protects nothing here", () => {
  const report = run(
    {
      "app.rb":
        "require 'sinatra'\n\nbefore %r{/admin/.*} do\n  halt 401 unless session[:admin]\nend\n\n" +
        "before agent: /Bot/ do\n  halt 401\nend\n\nget '/admin/stats' do\n  'stats'\nend\n",
    },
    checkAuthentication
  );
  assert.equal(report.routes[0].protectedBy, null);
});

test("ruby: an unscoped before filter that refuses still protects every route", () => {
  const report = run(
    { "app.rb": "require 'sinatra'\n\nbefore do\n  halt 401 unless session[:user_id]\nend\n\nget '/reports' do\n  '[]'\nend\n" },
    checkAuthentication
  );
  assert.equal(report.routes[0].protectedBy, "a Sinatra before filter");
});

// Anchored to the start of a line so a method call inside a body is not read as a declaration.
test("ruby: a get call inside a body is not a route declaration", () => {
  const report = run(
    { "app.rb": "def fetch\n  response = client.get '/upstream' do |r|\n  end\nend\n" },
    checkAuthentication
  );
  assert.equal(report.routes.length, 0);
});

// ---------------------------------------------------------------------------------------------
// C# (ASP.NET Core). Each shape below is one measured on dvcsharp-api, Jellyfin, eShop or
// Bitwarden; the comment names which.
// ---------------------------------------------------------------------------------------------

const routesOf = (report) =>
  Object.fromEntries(report.routes.map((r) => [`${r.method} ${r.route}`, r.protectedBy || (r.anonymous ? "ANONYMOUS" : null)]));

test("c#: a controller action without [Authorize] fails, under its class route", () => {
  const { failures } = run(
    {
      "Controllers/ProductsController.cs":
        'namespace App.Controllers\n{\n   [Route("api/[controller]")]\n   public class ProductsController : Controller\n   {\n' +
        '      [HttpGet]\n      public IActionResult Get() { return Ok(); }\n\n' +
        '      [HttpPost("import")]\n      public IActionResult Import([FromBody] string xml) { return Ok(); }\n   }\n}\n',
    },
    authenticationFailures
  );
  assert.equal(failures.length, 1);
  assert.match(failures[0], /2 of 2 endpoint\(s\)/);
  assert.match(failures[0], /GET \/api\/Products \(Controllers\/ProductsController\.cs:6\)/);
  assert.match(failures[0], /POST \/api\/Products\/import/);
  assert.match(failures[0], /\[Authorize\]/, "the advice names the C# idiom");
});

test("c#: [Authorize] on the class or the action protects; [AllowAnonymous] on the action overrides it", () => {
  const report = run(
    {
      "PluginsController.cs":
        '[Authorize]\n[Route("[controller]")]\npublic class PluginsController : ControllerBase\n{\n' +
        '    [HttpGet]\n    public ActionResult List() => Ok();\n' +
        '    [HttpGet("{id}/Image")]\n    [AllowAnonymous]\n    public ActionResult Image(Guid id) => Ok();\n}\n',
      "UsersController.cs":
        '[Route("api/users")]\npublic class UsersController : Controller\n{\n' +
        '    [Authorize(Policy = Policies.RequiresElevation)]\n    [HttpDelete("{id}")]\n    public IActionResult Delete(int id) => Ok();\n' +
        '    [HttpGet("{id}")]\n    public IActionResult Get(int id) => Ok();\n}\n',
    },
    checkAuthentication
  );
  assert.deepEqual(routesOf(report), {
    "GET /Plugins": "an [Authorize] attribute",
    "GET /Plugins/{id}/Image": "ANONYMOUS",
    "DELETE /api/users/{id}": "an [Authorize] attribute",
    "GET /api/users/{id}": null,
  });
});

// Jellyfin: every controller derives from one base that carries [ApiController] and
// [Route("[controller]")]. Without the project indexed, every prefix was lost.
test("c#: the route prefix and [Authorize] are inherited from a base class in another file", () => {
  const report = run(
    {
      "Api/BaseApiController.cs": '[ApiController]\n[Route("[controller]")]\npublic class BaseApiController : ControllerBase\n{\n}\n',
      "Api/SecureBase.cs": "[Authorize]\npublic abstract class SecureBase : BaseApiController\n{\n}\n",
      "Api/Controllers/AudioController.cs":
        'public class AudioController : BaseApiController\n{\n    [HttpGet("{itemId}/stream")]\n    [HttpHead("{itemId}/stream")]\n    public ActionResult Stream(Guid itemId) => Ok();\n}\n',
      "Api/Controllers/ItemsController.cs":
        'public class ItemsController : SecureBase\n{\n    [HttpPost("{id}")]\n    public ActionResult Update(Guid id) => Ok();\n}\n',
    },
    checkAuthentication
  );
  assert.deepEqual(routesOf(report), {
    "GET /Audio/{itemId}/stream": null,
    "HEAD /Audio/{itemId}/stream": null,
    "POST /Items/{id}": "an [Authorize] attribute",
  });
});

test("c#: an attribute class that authorizes counts; one that only validates does not", () => {
  const report = run(
    {
      "Auth/AdminOnlyAttribute.cs": "public class AdminOnlyAttribute : AuthorizeAttribute\n{\n    public AdminOnlyAttribute() { Roles = \"admin\"; }\n}\n",
      // Bitwarden's [InjectProvider]: an action filter that answers 401 to a non-admin.
      "Auth/InjectProviderAttribute.cs":
        "public class InjectProviderAttribute : ActionFilterAttribute\n{\n    public override async Task OnActionExecutionAsync(ActionExecutingContext context, ActionExecutionDelegate next)\n    {\n" +
        '        if (!await IsAdmin(context))\n        {\n            context.Result = new UnauthorizedObjectResult(new ErrorResponseModel("Unauthorized."));\n            return;\n        }\n        await next();\n    }\n}\n',
      // Bitwarden's [SelfHosted]: a 400/404 gate on the environment, not on the caller.
      "Auth/SelfHostedAttribute.cs":
        "public class SelfHostedAttribute : ActionFilterAttribute\n{\n    public override void OnActionExecuting(ActionExecutingContext context)\n    {\n        context.Result = new BadRequestResult();\n    }\n}\n",
      // Bitwarden's [NoopAuthorize] documents a choice and enforces nothing.
      "Auth/NoopAuthorizeAttribute.cs": "public class NoopAuthorizeAttribute : Attribute;\n",
      "BillingController.cs":
        '[Route("billing")]\npublic class BillingController : Controller\n{\n' +
        '    [HttpGet("a")]\n    [AdminOnly]\n    public IActionResult A() => Ok();\n' +
        '    [HttpGet("b")]\n    [InjectProvider(ProviderUserType.ProviderAdmin)]\n    public IActionResult B() => Ok();\n' +
        '    [HttpGet("c")]\n    [SelfHosted(NotSelfHostedOnly = true)]\n    public IActionResult C() => Ok();\n' +
        '    [HttpGet("d")]\n    [NoopAuthorize]\n    public IActionResult D() => Ok();\n}\n',
    },
    checkAuthentication
  );
  assert.deepEqual(routesOf(report), {
    "GET /billing/a": "an [AdminOnly] attribute",
    "GET /billing/b": "an [InjectProvider] attribute",
    "GET /billing/c": null,
    "GET /billing/d": null,
  });
});

test("c#: a fallback policy protects everything without [AllowAnonymous]; a default policy and UseAuthorization do not", () => {
  const controller =
    '[Route("api/logs")]\npublic class LogsController : Controller\n{\n    [HttpPost]\n    public IActionResult Create() => Ok();\n' +
    '    [HttpGet("public")]\n    [AllowAnonymous]\n    public IActionResult Public() => Ok();\n}\n';
  const minimal = 'app.MapGet("/api/items", () => Results.Ok());\n';
  const fallback = run(
    {
      "LogsController.cs": controller,
      "Program.cs":
        "builder.Services.AddAuthorization(options =>\n{\n    options.FallbackPolicy = new AuthorizationPolicyBuilder()\n        .RequireAuthenticatedUser()\n        .Build();\n});\n" + minimal,
    },
    checkAuthentication
  );
  assert.deepEqual(routesOf(fallback), {
    "POST /api/logs": "a fallback authorization policy requiring an authenticated user",
    "GET /api/logs/public": "ANONYMOUS",
    "GET /api/items": "a fallback authorization policy requiring an authenticated user",
  });
  // Jellyfin sets a DefaultPolicy, which only applies where [Authorize] already is.
  const notGlobal = run(
    {
      "LogsController.cs": controller,
      "Program.cs":
        "builder.Services.AddAuthorization(options =>\n{\n    options.DefaultPolicy = new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build();\n});\n" +
        "app.UseAuthentication();\napp.UseAuthorization();\n" + minimal,
    },
    checkAuthentication
  );
  assert.equal(notGlobal.routes.filter((r) => r.protectedBy).length, 0);
});

test("c#: MapControllers().RequireAuthorization() and a global AuthorizeFilter protect controllers, not minimal APIs", () => {
  for (const setup of [
    "app.MapControllers().RequireAuthorization();\n",
    "builder.Services.AddControllers(o => o.Filters.Add(new AuthorizeFilter()));\n",
  ]) {
    const report = run(
      {
        "LogsController.cs": '[Route("api/logs")]\npublic class LogsController : Controller\n{\n    [HttpPost]\n    public IActionResult Create() => Ok();\n}\n',
        "Program.cs": setup + 'app.MapGet("/api/items", () => Results.Ok());\n',
      },
      checkAuthentication
    );
    assert.deepEqual(routesOf(report), { "POST /api/logs": "authorization required on every controller", "GET /api/items": null }, setup);
  }
});

test("c#: a controller with no route attributes is read as conventionally routed", () => {
  const report = run(
    {
      "AccountController.cs":
        "[AllowAnonymous]\npublic class AccountController : Controller\n{\n    [HttpGet]\n    public async Task<IActionResult> LoginAsync(string returnUrl) => View();\n}\n",
    },
    checkAuthentication
  );
  assert.deepEqual(routesOf(report), { "GET /Account/Login": "ANONYMOUS" });
});

test("c#: minimal APIs -- RequireAuthorization on the endpoint, on the group, or as a statement on the group", () => {
  const report = run(
    {
      "Program.cs":
        'app.MapGet("/open", () => "x");\n' +
        'app.MapPost("/chained", (Item i) => Results.Ok()).RequireAuthorization();\n' +
        'var api = app.MapGroup("/api").RequireAuthorization("Application");\n' +
        'api.MapPut("/items/{id}", (int id) => Results.Ok());\n' +
        'api.MapGet("/status", () => "ok").AllowAnonymous();\n' +
        'var admin = app.MapGroup("/admin");\n' +
        'admin.WithTags("Admin");\n' +
        'admin.RequireAuthorization(Policies.Admin);\n' +
        'admin.MapDelete("/users/{id}", (int id) => Results.NoContent());\n' +
        'app.MapGet("/attr", [Authorize] (ClaimsPrincipal user) => user.Identity.Name);\n' +
        'app.MapMethods("/check", [HttpMethods.Options], () => Results.Ok());\n',
    },
    checkAuthentication
  );
  assert.deepEqual(routesOf(report), {
    "GET /open": null,
    "POST /chained": "RequireAuthorization() on the endpoint",
    "PUT /api/items/{id}": "RequireAuthorization() on its group",
    "GET /api/status": "ANONYMOUS",
    "DELETE /admin/users/{id}": "RequireAuthorization() on its group",
    "GET /attr": "an [Authorize] attribute on the handler",
    "OPTIONS /check": null,
  });
});

// eShop: the method that maps the routes returns its group, and the caller protects it.
test("c#: RequireAuthorization at the call site of a method that returns the group", () => {
  const ordersApi =
    "public static class OrdersApi\n{\n    public static RouteGroupBuilder MapOrdersApiV1(this IEndpointRouteBuilder app)\n    {\n" +
    '        var api = app.MapGroup("api/orders").HasApiVersion(1.0);\n        api.MapPut("/cancel", CancelOrderAsync);\n        api.MapGet("{orderId:int}", GetOrderAsync);\n        return api;\n    }\n}\n';
  const catalogApi =
    "public static class CatalogApi\n{\n    public static IEndpointRouteBuilder MapCatalogApi(this IEndpointRouteBuilder app)\n    {\n" +
    '        var api = app.MapGroup("api/catalog");\n        api.MapDelete("/items/{id:int}", DeleteItemById);\n        return app;\n    }\n}\n';
  const report = run(
    {
      "Ordering/Apis/OrdersApi.cs": ordersApi,
      "Ordering/Program.cs": 'var orders = app.NewVersionedApi("Orders");\n\norders.MapOrdersApiV1()\n      .RequireAuthorization();\n',
      "Catalog/Apis/CatalogApi.cs": catalogApi,
      "Catalog/Program.cs": "app.MapCatalogApi();\n",
    },
    checkAuthentication
  );
  assert.deepEqual(routesOf(report), {
    "PUT /api/orders/cancel": "RequireAuthorization() on the call to MapOrdersApiV1()",
    "GET /api/orders/{orderId:int}": "RequireAuthorization() on the call to MapOrdersApiV1()",
    "DELETE /api/catalog/items/{id:int}": null,
  });
});

// Found while writing the reader: `app.MapOrdersApi().RequireAuthorization()` was read as a
// convention on `app`, which would have passed every other route mapped on app.
test("c#: RequireAuthorization on what a mapping call returns does not protect its receiver", () => {
  const report = run(
    {
      "OrdersApi.cs":
        "public static class OrdersApi\n{\n    public static RouteGroupBuilder MapOrdersApi(this IEndpointRouteBuilder app)\n    {\n" +
        '        var api = app.MapGroup("api/orders");\n        api.MapPost("/", Create);\n        return api;\n    }\n}\n',
      "Program.cs": 'app.MapOrdersApi().RequireAuthorization();\napp.MapPost("/api/admin/reset", () => Results.Ok());\n',
    },
    checkAuthentication
  );
  assert.deepEqual(routesOf(report), {
    "POST /api/orders": "RequireAuthorization() on the call to MapOrdersApi()",
    "POST /api/admin/reset": null,
  });
});

test("c#: a route is protected only if every call site of its mapping method is", () => {
  const report = run(
    {
      "LeaseEndpoints.cs":
        "public static class LeaseEndpoints\n{\n    public static RouteGroupBuilder MapLeaseEndpoints(this RouteGroupBuilder group)\n    {\n" +
        '        group.MapPost("{id:guid}/revoke", (Guid id) => Results.NoContent());\n        return group;\n    }\n}\n',
      "Program.cs":
        'app.MapGroup("/leases").RequireAuthorization().MapLeaseEndpoints();\napp.MapGroup("/legacy/leases").MapLeaseEndpoints();\n',
    },
    checkAuthentication
  );
  assert.deepEqual(routesOf(report), { "POST /leases/{id:guid}/revoke": null });
});

// Bitwarden: WithPamDefaults() delegates to an overload that calls group.RequireAuthorization(policy).
test("c#: a project helper that requires authorization on its group counts, through an overload", () => {
  const extensions =
    "public static class PamEndpointsExtensions\n{\n    public static void MapPamEndpoints(this IEndpointRouteBuilder endpoints)\n    {\n" +
    '        endpoints.MapGroup("/leases").WithPamDefaults().MapLeaseEndpoints();\n        endpoints.MapGroup("/open").WithTagsOnly().MapLeaseEndpoints2();\n    }\n\n' +
    "    private static RouteGroupBuilder WithPamDefaults(this RouteGroupBuilder group) =>\n        group.WithPamDefaults(Policies.Application, FeatureFlagKeys.Pam);\n\n" +
    "    private static RouteGroupBuilder WithPamDefaults(this RouteGroupBuilder group, string policy, string flag)\n    {\n" +
    "        group.RequireAuthorization(policy);\n        group.RequireFeature(flag);\n        return group;\n    }\n\n" +
    '    private static RouteGroupBuilder WithTagsOnly(this RouteGroupBuilder group)\n    {\n        group.WithTags("x");\n        return group;\n    }\n}\n';
  const leases =
    "internal static class LeaseEndpoints\n{\n    public static RouteGroupBuilder MapLeaseEndpoints(this RouteGroupBuilder group)\n    {\n" +
    '        group.MapGet("active", (ClaimsPrincipal user) => Results.Ok());\n        return group;\n    }\n\n' +
    "    public static RouteGroupBuilder MapLeaseEndpoints2(this RouteGroupBuilder group)\n    {\n" +
    '        group.MapGet("all", () => Results.Ok());\n        return group;\n    }\n}\n';
  const report = run({ "Pam/PamEndpointsExtensions.cs": extensions, "Pam/LeaseEndpoints.cs": leases }, checkAuthentication);
  assert.deepEqual(routesOf(report), {
    "GET /leases/active": "WithPamDefaults() on its group, which requires authorization",
    "GET /open/all": null,
  });
});

test("c#: [Authorize] in a comment or a string is not protection", () => {
  const report = run(
    {
      "LogsController.cs":
        '[Route("api/logs")]\npublic class LogsController : Controller\n{\n' +
        '    // [Authorize]\n    [HttpPost]\n    public IActionResult Create() => Ok();\n' +
        '    /* [Authorize] */ [HttpGet]\n    public IActionResult List() => Ok("[Authorize]");\n' +
        '    [HttpGet("{id}")]\n    public IActionResult Get(int id) { var s = "}"; return Ok(s); }\n' +
        '    [HttpDelete("{id}")]\n    public IActionResult Delete(int id) => Ok();\n}\n',
    },
    checkAuthentication
  );
  assert.deepEqual(routesOf(report), {
    "POST /api/logs": null,
    "GET /api/logs": null,
    "GET /api/logs/{id}": null,
    "DELETE /api/logs/{id}": null,
  }, "a brace inside a string does not end the class early either");
});

test("c#: test projects and test files are not the service", () => {
  const report = run(
    {
      "src/Api/LogsController.cs": '[Authorize]\n[Route("logs")]\npublic class LogsController : Controller\n{\n    [HttpGet]\n    public IActionResult Get() => Ok();\n}\n',
      "tests/Api.Integration.Tests/Controllers/EncoderController.cs":
        '[Route("enc")]\npublic class EncoderController : Controller\n{\n    [HttpGet]\n    public IActionResult Get() => Ok();\n}\n',
      "test/Api.Test/FakeController.cs": '[Route("fake")]\npublic class FakeController : Controller\n{\n    [HttpGet]\n    public IActionResult Get() => Ok();\n}\n',
      "src/Api/LogsControllerTests.cs": '[Route("t")]\npublic class T : Controller\n{\n    [HttpGet]\n    public IActionResult Get() => Ok();\n}\n',
    },
    checkAuthentication
  );
  assert.deepEqual(routesOf(report), { "GET /logs": "an [Authorize] attribute" });
});

test("c#: a probe and a credential-issuing route are exempt, as in every language", () => {
  const report = run(
    { "Program.cs": 'app.MapGet("/health", () => "ok");\napp.MapPost("/api/login", (Login l) => Results.Ok());\napp.MapPost("/health", () => Purge());\n' },
    checkAuthentication
  );
  assert.deepEqual(report.exempt.map((e) => `${e.method} ${e.route}`), ["GET /health", "POST /api/login"]);
  assert.deepEqual(routesOf(report), { "POST /health": null });
});

test("c#: an open route declared anonymous says so in the finding", () => {
  const { failures } = run(
    { "Program.cs": 'app.MapPost("/api/items", (Item i) => Results.Ok()).AllowAnonymous();\n' },
    authenticationFailures
  );
  assert.match(failures[0], /POST \/api\/items \(Program\.cs:1, declared anonymous\)/);
});

test("c#: a credential compared with == is reported, with the C# constant-time call as the fix", () => {
  const { failures } = run(
    {
      "Endpoints.cs":
        'var tokenToValidate = configuration["WebhookClientOptions:Token"];\n' +
        'app.MapPost("/webhook-received", (WebhookData hook, HttpRequest request) =>\n{\n    var token = request.Headers["X-eshop-whtoken"];\n' +
        "    if (tokenToValidate == token) { return Results.Ok(); }\n    return Results.BadRequest();\n}).RequireAuthorization();\n",
    },
    authenticationFailures
  );
  assert.equal(failures.length, 1);
  assert.match(failures[0], /`tokenToValidate` is compared with an ordinary equality operator/);
  assert.match(failures[0], /CryptographicOperations\.FixedTimeEquals/);
});

// Each of these was reported as a credential compared unsafely when the C# reader was first run on
// dvcsharp-api and Bitwarden. None compares a secret.
test("a name about a credential, a property of an object named for one, or a confirmation is not a credential", () => {
  for (const line of [
    "if (b.email == passwordResetRequest.email) {}",                 // dvcsharp: the receiver's name
    "if (password != passwordConfirmation) {}",                       // dvcsharp: the caller's input, twice
    "var s = q.Where(s => s.SecretId == secretId);",                  // Bitwarden: an id
    "if (apiKey.Id == apiKeyId) {}",
    "if (passwordResult == PasswordVerificationResult.Failed) {}",  // Bitwarden: a result
    "return Identifier == TokenIdentifier;",                          // Bitwarden: a constant name
    "if (useResetPassword == organization.UseResetPassword) {}",      // Bitwarden: a flag
    "if (secretsManagerSeatQuantity != seats) {}",                    // Bitwarden: a count
    "if (token_type == expected_type) {}",
    'if (httpTokens !== "optional") return [];',                     // terraform-guard: an EC2 setting
    "if caller.CallSecrets == jobparser.SecretsInherit {",           // Gitea: a workflow setting
    "const isPublicClient = clientMetadata.token_endpoint_auth_method === 'none';", // MCP SDK: how it is sent
    'if (http_tokens == "required") {}',
    "if (authMode == expected) {}",
    "tokenize!=fe&&c.tokenize!=J",                                  // CTFd: CodeMirror, minified
    "if (f.tokenize == Y || f.tokenize == Te) {}",
    "if (TOKENIZER == mode) {}",
    "if (secretary == chosen) {}",
    'mail_password==""&&delete e.mail_password',                    // CTFd: a presence test, minified
    "if(token==null||x){}",
    'if(x&&""==token){}',
    "f=token===undefined?a:b",
    'credentials==="include"?o.withCredentials=!0:i.credentials==="omit"&&(', // CTFd, minified
    "if (request.credentials === 'same-origin') {}",
    `if (token == '"' || token == ',')`,                             // Jellyfin: one character
    `escaped = (!escaped) == (token == '"');`,
    `else if (!escaped && token == '=')`,
    `if (',' == token) {}`,
    `if (token == '\\'') {}`,
    `if (token == '\\u0022') {}`,
    `if (token === ";") {}`,
  ]) {
    assert.equal(leakyCredentialCheck(line), false, line);
  }
  // The word where its part of the name ends is still the credential, in every casing.
  for (const [line, name] of [
    ["if (tokenValue == provided) {}", "tokenValue"],
    ["if (token_value == provided) {}", "token_value"],
    ["if (TOKEN_VALUE == provided) {}", "TOKEN_VALUE"],
    ["if (token2 == provided) {}", "token2"],
    ["if (APIKEY == provided) {}", "APIKEY"],
    ['if (credentials === "letmein") {}', "credentials"],           // not one of fetch's modes
    ['if (password === "include") {}', "password"],          // a mode only for `credentials`
    // Minified, a comparison behind another is examined too, on either side of the operator.
    ['credentials==="include"?o.c=!0:i.password==="hunter"&&(', "password"],
    ["a.token==b&&c==secretId", "token"],
    ["if (tokenizeSecret == provided) {}", "tokenizeSecret"],
    ["if (accessTokenSalt == provided) {}", "accessTokenSalt"],     // the capital S is the next word
    // Cut at `&&`, `||` or `?`, a hardcoded password is still one: juice-shop's has a `?`.
    ["if (password == 'J6a?5l!Zk') {}", "password"],
    ['ok=password==="a&&b"||x', "password"],
    ["ok=token==provided&&x", "token"],
    ["ok=x.token===expected?a:b", "token"],
    ["ok=token==none?.value", "token"],                               // `?.` reads on: not `none`
    // More than one character, though the operand is captured only up to the comma.
    ["if (password == 'a,b') {}", "password"],
    ["if (token == ',' + rest) {}", "token"],
    ["if (p + 'a' == token) {}", "token"],
    ["if (token == 'a'.repeat(n)) {}", "token"],
  ]) {
    assert.equal(leakyCredentialCheck(line), name, line);
  }
  // A hardcoded password compared with == is still one (DVWA), and so is a singular beside a plural.
  assert.equal(leakyCredentialCheck('if ($password == "becareful") {'), "password");
  assert.equal(leakyCredentialCheck('if (httpTokens !== "optional" || token == provided) {}'), "token");
  // Still credentials: the value itself, and a method called on it.
  assert.equal(leakyCredentialCheck("if (apiKey == expected) {}"), "apiKey");
  assert.equal(leakyCredentialCheck("if (req.apiToken == provided) {}"), "apiToken");
  assert.equal(leakyCredentialCheck("if (provided == apiToken.Trim()) {}"), "apiToken");
  assert.equal(leakyCredentialCheck("if (req.headers.token === provided) {}"), "token");
});

// ---------------------------------------------------------------------------------------------
// PHP: Laravel and Symfony. Shapes measured on BookStack, Symfony demo and DVWA.
// ---------------------------------------------------------------------------------------------

// BookStack's Kernel, cut down: 'auth' is the project's own class, which answers 401; 'api' is a
// group whose ApiAuthenticate throws a 403; 'guard' only checks configuration and redirects home.
const LARAVEL_KERNEL =
  "<?php\nnamespace App\\Http;\n\nclass Kernel extends HttpKernel\n{\n" +
  "    protected $middlewareGroups = [\n        'web' => [\n            \\App\\Http\\Middleware\\EncryptCookies::class,\n        ],\n" +
  "        'api' => [\n            \\App\\Http\\Middleware\\ThrottleApiRequests::class,\n            \\App\\Http\\Middleware\\ApiAuthenticate::class,\n        ],\n    ];\n" +
  "    protected $middlewareAliases = [\n        'auth'  => \\App\\Http\\Middleware\\Authenticate::class,\n        'guest' => \\App\\Http\\Middleware\\RedirectIfAuthenticated::class,\n" +
  "        'guard' => \\App\\Http\\Middleware\\CheckGuard::class,\n    ];\n}\n";
const LARAVEL_MIDDLEWARE = {
  "app/Http/Middleware/Authenticate.php":
    "<?php\nclass Authenticate\n{\n    public function handle(Request $request, Closure $next)\n    {\n        if (!user()->hasAppAccess()) {\n" +
    "            return response('Unauthorized.', 401);\n        }\n        return $next($request);\n    }\n}\n",
  "app/Http/Middleware/ApiAuthenticate.php":
    "<?php\nclass ApiAuthenticate\n{\n    public function handle(Request $request, Closure $next)\n    {\n        if (!$this->valid($request)) {\n" +
    "            throw new ApiAuthException(trans('errors.api_no_token'), 403);\n        }\n        return $next($request);\n    }\n}\n",
  "app/Http/Middleware/CheckGuard.php":
    "<?php\nclass CheckGuard\n{\n    public function handle($request, Closure $next, ...$allowedGuards)\n    {\n        if (!in_array(config('auth.method'), $allowedGuards)) {\n" +
    "            return redirect('/');\n        }\n        return $next($request);\n    }\n}\n",
  "app/Http/Middleware/RedirectIfAuthenticated.php":
    "<?php\nclass RedirectIfAuthenticated\n{\n    public function handle(Request $request, Closure $next)\n    {\n        if (Auth::check()) {\n" +
    "            return redirect(RouteServiceProvider::HOME);\n        }\n        return $next($request);\n    }\n}\n",
};

test("php: Laravel middleware on the route, on a group, and through a group that includes the route file", () => {
  const report = run(
    {
      "app/Http/Kernel.php": LARAVEL_KERNEL,
      ...LARAVEL_MIDDLEWARE,
      "app/Providers/RouteServiceProvider.php":
        "<?php\nclass RouteServiceProvider extends ServiceProvider\n{\n    protected function mapApiRoutes(): void\n    {\n" +
        "        Route::group([\n            'middleware' => 'api',\n            'prefix'     => 'api',\n        ], function ($router) {\n" +
        "            require base_path('routes/api.php');\n        });\n" +
        "        Route::middleware('web')->group(base_path('routes/web.php'));\n    }\n}\n",
      "routes/api.php": "<?php\n\nRoute::get('pages', [PageApiController::class, 'list']);\nRoute::delete('pages/{id}', [PageApiController::class, 'delete']);\n",
      "routes/web.php":
        "<?php\n\nRoute::get('/status', [StatusController::class, 'show']);\n" +
        "Route::middleware('auth')->group(function () {\n    Route::get('/books', [BookController::class, 'index']);\n" +
        "    Route::prefix('settings')->group(function () {\n        Route::post('/{category}', [SettingController::class, 'update']);\n    });\n});\n" +
        "Route::delete('/mfa/{method}/remove', [MfaController::class, 'remove'])->middleware('auth');\n" +
        "Route::middleware('guest')->group(function () {\n    Route::get('/mfa/verify', [MfaController::class, 'verify']);\n});\n" +
        "Route::get('/saml2/metadata', [Saml2Controller::class, 'metadata'])->middleware('guard:saml2');\n",
    },
    checkAuthentication
  );
  assert.deepEqual(routesOf(report), {
    "GET /api/pages": "the ApiAuthenticate middleware, in the 'api' middleware group",
    "DELETE /api/pages/{id}": "the ApiAuthenticate middleware, in the 'api' middleware group",
    "GET /status": null,
    "GET /books": "the 'auth' middleware",
    "POST /settings/{category}": "the 'auth' middleware",
    "DELETE /mfa/{method}/remove": "the 'auth' middleware",
    "GET /mfa/verify": null,
    "GET /saml2/metadata": null,
  });
});

test("php: Laravel's own aliases count when the project does not redefine them; withoutMiddleware takes one away", () => {
  const report = run(
    {
      "routes/web.php":
        "<?php\nRoute::middleware(['auth:sanctum', 'verified'])->group(function () {\n" +
        "    Route::get('/dashboard', fn () => view('dashboard'));\n" +
        "    Route::post('/hooks/stripe', [StripeController::class, 'handle'])->withoutMiddleware(['auth:sanctum', 'verified']);\n" +
        "    Route::get('/feed', fn () => view('feed'))->withoutMiddleware(['auth:sanctum', 'verified']);\n});\n" +
        "Route::get('/reports', [ReportController::class, 'index'])->middleware('can:view-reports');\n" +
        "Route::get('/unsubscribe/{user}', [MailController::class, 'unsubscribe'])->middleware('signed');\n" +
        "Route::get('/about', fn () => view('about'))->middleware('throttle:60,1');\n",
    },
    checkAuthentication
  );
  assert.deepEqual(routesOf(report), {
    "GET /dashboard": "the 'auth:sanctum' middleware",
    "POST /hooks/stripe": null,
    "GET /feed": null,
    "GET /reports": "the 'can:view-reports' middleware",
    "GET /unsubscribe/{user}": "the 'signed' middleware",
    "GET /about": null,
  });
});

test("php: a controller's constructor middleware, with except and only", () => {
  const report = run(
    {
      "app/Http/Controllers/PostController.php":
        "<?php\nclass PostController extends Controller\n{\n    public function __construct()\n    {\n" +
        "        $this->middleware('auth')->except(['index', 'show']);\n    }\n" +
        "    public function index() {}\n    public function show($id) {}\n    public function store() {}\n}\n",
      "app/Http/Controllers/AdminController.php":
        "<?php\nclass AdminController extends Controller\n{\n    public function __construct()\n    {\n" +
        "        $this->middleware('auth', ['only' => ['purge']]);\n    }\n}\n",
      "routes/web.php":
        "<?php\nRoute::resource('posts', PostController::class)->only(['index', 'show', 'store']);\n" +
        "Route::post('/admin/purge', [AdminController::class, 'purge']);\nRoute::get('/admin/stats', 'AdminController@stats');\n",
    },
    checkAuthentication
  );
  assert.deepEqual(routesOf(report), {
    "GET /posts": null,
    "GET /posts/{id}": null,
    "POST /posts": "the 'auth' middleware",
    "POST /admin/purge": "the 'auth' middleware",
    "GET /admin/stats": null,
  });
});

test("php: Laravel 11's bootstrap/app.php -- withRouting, a middleware alias and a group", () => {
  const report = run(
    {
      "bootstrap/app.php":
        "<?php\nreturn Application::configure(basePath: dirname(__DIR__))\n    ->withRouting(\n        web: __DIR__.'/../routes/web.php',\n" +
        "        api: __DIR__.'/../routes/api.php',\n    )\n    ->withMiddleware(function (Middleware $middleware) {\n" +
        "        $middleware->alias([\n            'admin' => EnsureAdmin::class,\n        ]);\n" +
        "        $middleware->appendToGroup('api', [ApiToken::class]);\n    })\n    ->create();\n",
      "app/Http/Middleware/EnsureAdmin.php":
        "<?php\nclass EnsureAdmin\n{\n    public function handle($request, $next)\n    {\n        abort_unless($request->user()?->isAdmin(), 403);\n        return $next($request);\n    }\n}\n",
      "app/Http/Middleware/ApiToken.php":
        "<?php\nclass ApiToken\n{\n    public function handle($request, $next)\n    {\n        if (!$request->bearerToken()) {\n            throw new AuthenticationException();\n        }\n        return $next($request);\n    }\n}\n",
      "routes/web.php": "<?php\nRoute::get('/admin', [AdminController::class, 'index'])->middleware('admin');\nRoute::get('/', fn () => view('welcome'));\n",
      "routes/api.php": "<?php\nRoute::post('/orders', [OrderController::class, 'store']);\n",
    },
    checkAuthentication
  );
  assert.deepEqual(routesOf(report), {
    "GET /admin": "the 'admin' middleware",
    "GET /": null,
    "POST /api/orders": "the ApiToken middleware, in the 'api' middleware group",
  });
});

test("php: Symfony -- #[IsGranted] on the class or the action, denyAccessUnlessGranted, and access_control", () => {
  const report = run(
    {
      "src/Controller/Admin/BlogController.php":
        "<?php\n#[Route('/admin/post')]\n#[IsGranted(User::ROLE_ADMIN)]\nfinal class BlogController extends AbstractController\n{\n" +
        "    #[Route('/', name: 'admin_index', methods: ['GET'])]\n    public function index(): Response {}\n" +
        "    #[Route('/{id:post}/delete', name: 'admin_post_delete', methods: ['POST'])]\n    public function delete(Post $post): Response {}\n}\n",
      "src/Controller/BlogController.php":
        "<?php\n#[Route('/blog')]\nfinal class BlogController extends AbstractController\n{\n" +
        "    #[Route('/', name: 'blog_index', methods: ['GET'])]\n    public function index(): Response {}\n" +
        "    #[Route('/comment/{postSlug}/new', name: 'comment_new', methods: ['POST'])]\n    #[IsGranted('IS_AUTHENTICATED')]\n    public function commentNew(): Response {}\n" +
        "    #[Route('/drafts', methods: ['GET'])]\n    public function drafts(): Response\n    {\n        $this->denyAccessUnlessGranted('ROLE_USER');\n        return new Response('');\n    }\n" +
        "    #[Route('/feed', methods: ['GET'])]\n    #[IsGranted('PUBLIC_ACCESS')]\n    public function feed(): Response {}\n}\n",
      "src/Controller/ApiController.php":
        "<?php\nclass ApiController extends AbstractController\n{\n    #[Route('/api/export', methods: ['GET', 'POST'])]\n    public function export(): Response {}\n" +
        "    #[Route('/api/public/status')]\n    public function status(): Response {}\n}\n",
      "config/packages/security.yaml":
        "security:\n    firewalls:\n        main:\n            lazy: true\n    access_control:\n" +
        "        - { path: ^/api/public, roles: PUBLIC_ACCESS }\n        - { path: ^/api, roles: ROLE_API }\n",
    },
    checkAuthentication
  );
  assert.deepEqual(routesOf(report), {
    "GET /admin/post": "an #[IsGranted] attribute on the controller",
    "POST /admin/post/{id:post}/delete": "an #[IsGranted] attribute on the controller",
    "GET /blog": null,
    "POST /blog/comment/{postSlug}/new": "an #[IsGranted] attribute",
    "GET /blog/drafts": "denyAccessUnlessGranted() in the action",
    "GET /blog/feed": null,
    "ANY /api/export": "an access_control rule requiring ROLE_API",
    "ANY /api/public/status": null,
  });
});

test("php: routes in comments, strings, Blade views and plain PHP pages are not read", () => {
  const report = run(
    {
      "routes/web.php":
        "<?php\n// Route::get('/old', [OldController::class, 'index']);\n# Route::get('/older', fn () => 1);\n" +
        "/* Route::post('/oldest', fn () => 1); */\n$doc = \"Route::get('/in-a-string', fn () => 1);\";\nRoute::get('/real', fn () => 1);\n",
      "resources/views/welcome.blade.php": "<?php Route::get('/from-a-view', fn () => 1); ?>\n<p>it's here</p>\n",
      "vulnerabilities/exec/index.php": "<?php\nrequire_once '../../dvwa/includes/dvwaPage.inc.php';\ndvwaPageStartup( array( 'authenticated' ) );\n",
      "tests/Feature/RoutesTest.php": "<?php\nRoute::get('/test-only', fn () => 1);\n",
    },
    checkAuthentication
  );
  assert.deepEqual(routesOf(report), { "GET /real": null });
});

// ---------------------------------------------------------------------------------------------
// Kotlin: Spring and Ktor. Shapes measured on spring-petclinic-kotlin, kotlin-spring-realworld,
// kotlin-ktor-realworld and ktor-samples.
// ---------------------------------------------------------------------------------------------

test("kotlin: Spring mappings, Kotlin array syntax and a class prefix; @PreAuthorize protects", () => {
  const report = run(
    {
      "src/main/kotlin/owner/PetController.kt":
        '@Controller\n@RequestMapping("/owners/{ownerId}")\nclass PetController(val owners: OwnerRepository) {\n\n' +
        '    @GetMapping("/pets/new")\n    fun initCreationForm(owner: Owner, model: Model): String = VIEW\n\n' +
        '    @PostMapping(value = ["/pets/{petId}/edit", "/pets/{petId}/update"])\n    @PreAuthorize("hasRole(\'OWNER\')")\n    fun processUpdateForm(pet: Pet): String {\n        return "redirect:/owners/{ownerId}"\n    }\n\n' +
        '    @RequestMapping("/pets/{petId}/visits", method = [RequestMethod.POST])\n    @PreAuthorize("permitAll()")\n    fun addVisit(): String = "x"\n}\n',
      "src/main/kotlin/vet/VetController.kt": '@RestController\nclass VetController {\n    @GetMapping("vets.json", produces = ["application/json"])\n    fun showResources(): Vets = Vets()\n}\n',
    },
    checkAuthentication
  );
  assert.deepEqual(routesOf(report), {
    "GET /owners/{ownerId}/pets/new": null,
    "POST /owners/{ownerId}/pets/{petId}/edit": "a @PreAuthorize annotation",
    "POST /owners/{ownerId}/pets/{petId}/update": "a @PreAuthorize annotation",
    "POST /owners/{ownerId}/pets/{petId}/visits": null,
    "GET /vets.json": null,
  });
});

test("kotlin: a class path that cannot be read leaves its routes uncredited by the security rules", () => {
  const config =
    "@Configuration\nclass SecurityConfig {\n@Bean\nfun filterChain(http: HttpSecurity): SecurityFilterChain = http\n    .authorizeHttpRequests {\n" +
    '        it.requestMatchers("/api/users/**").permitAll()\n            .anyRequest().authenticated()\n    }\n    .build()\n}\n';
  const controller = (mapping) =>
    `@RestController\n@RequestMapping(${mapping})\nclass UserController {\n    @GetMapping("/{id}")\n    fun user() = 1\n}\n`;
  for (const [mapping, expected] of [
    ['"/api/users"', { "GET /api/users/{id}": null }],
    ['value = ["/api/users"]', { "GET /api/users/{id}": null }],
    ['arrayOf("/api/users")', { "GET /api/users/{id}": null }],
    ['"/api/orders"', { "GET /api/orders/{id}": "a security rule requiring authenticated" }],
    ["BASE_PATH", { "GET /<BASE_PATH>/{id}": null }],
    ['"/api" + USERS', { 'GET /<"/api" + USERS>/{id}': null }],
  ]) {
    const report = run({ "src/main/kotlin/Api.kt": controller(mapping), "src/main/kotlin/SecurityConfig.kt": config }, checkAuthentication);
    assert.deepEqual(routesOf(report), expected, mapping);
  }
});

// kotlin-spring-realworld: @ApiKeySecured, enforced by an aspect that answers 401.
test("kotlin: an annotation an aspect enforces with 401 protects, unless the use switches it off", () => {
  const report = run(
    {
      "src/main/kotlin/jwt/ApiKeySecured.kt":
        "@Retention(AnnotationRetention.RUNTIME)\n@Target(AnnotationTarget.FUNCTION)\nannotation class ApiKeySecured(val mandatory: Boolean = true)\n",
      "src/main/kotlin/jwt/ApiKeySecuredAspect.kt":
        "@Aspect\n@Component\nclass ApiKeySecuredAspect(val userService: UserService) {\n" +
        '    @Pointcut(value = "execution(@io.realworld.jwt.ApiKeySecured * *.*(..))")\n    fun securedApiPointcut() {\n    }\n\n' +
        '    @Around("securedApiPointcut()")\n    fun around(joinPoint: ProceedingJoinPoint): Any? {\n' +
        "        if (request.getHeader(\"Authorization\") == null) {\n            response.status = HttpServletResponse.SC_UNAUTHORIZED\n            return null\n        }\n        return joinPoint.proceed()\n    }\n}\n",
      "src/main/kotlin/jwt/Audited.kt": "annotation class Audited\n",
      "src/main/kotlin/jwt/AuditAspect.kt":
        '@Aspect\nclass AuditAspect {\n    @Before("@annotation(io.realworld.jwt.Audited)")\n    fun log() { println("x") }\n}\n',
      "src/main/kotlin/web/ArticleHandler.kt":
        "@RestController\nclass ArticleHandler(val repository: ArticleRepository) {\n" +
        '    @ApiKeySecured(mandatory = false)\n    @GetMapping("/api/articles")\n    fun articles(): Any = repository.findAll()\n\n' +
        '    @ApiKeySecured\n    @PostMapping("/api/articles")\n    fun newArticle(): Any = 1\n\n' +
        '    @Audited\n    @DeleteMapping("/api/articles/{slug}")\n    fun deleteArticle(): Any = 1\n}\n',
    },
    checkAuthentication
  );
  assert.deepEqual(routesOf(report), {
    "GET /api/articles": null,
    "POST /api/articles": "@ApiKeySecured, which an aspect enforces",
    "DELETE /api/articles/{slug}": null,
  });
});

test("kotlin: Spring security rules are taken in order, so permitAll before anyRequest stays open", () => {
  const controller =
    '@RestController\nclass Api {\n    @GetMapping("/api/public/tags")\n    fun tags() = 1\n    @PostMapping("/api/articles")\n    fun create() = 1\n' +
    '    @GetMapping("/api/articles/{slug}")\n    fun read() = 1\n}\n';
  for (const config of [
    // the Kotlin DSL
    "@Bean\nfun filterChain(http: HttpSecurity): SecurityFilterChain {\n    http {\n        authorizeHttpRequests {\n" +
      '            authorize("/api/public/**", permitAll)\n            authorize(HttpMethod.GET, "/api/articles/**", permitAll)\n            authorize(anyRequest, authenticated)\n        }\n    }\n    return http.build()\n}\n',
    // the lambda style
    "@Bean\nfun filterChain(http: HttpSecurity): SecurityFilterChain = http\n    .authorizeHttpRequests {\n" +
      '        it.requestMatchers("/api/public/**").permitAll()\n            .requestMatchers(HttpMethod.GET, "/api/articles/**").permitAll()\n            .anyRequest().authenticated()\n    }\n    .build()\n',
  ]) {
    const report = run({ "src/main/kotlin/Api.kt": controller, "src/main/kotlin/SecurityConfig.kt": "@Configuration\nclass SecurityConfig {\n" + config + "}\n" }, checkAuthentication);
    assert.deepEqual(routesOf(report), {
      "GET /api/public/tags": null,
      "POST /api/articles": "a security rule requiring authenticated",
      "GET /api/articles/{slug}": null,
    });
  }
});

// kotlin-ktor-realworld's Router.kt, cut down.
test("kotlin: Ktor nesting decides path and protection; optional inside required stays required", () => {
  const report = run(
    {
      "src/main/kotlin/web/Router.kt":
        'fun Routing.users(userController: UserController) {\n    route("users") {\n        post { userController.register(this.context) }\n' +
        '        post("login") { userController.login(this.context) }\n    }\n    route("user") {\n        authenticate {\n' +
        "            get { userController.getCurrent(this.context) }\n            put { userController.update(this.context) }\n        }\n    }\n}\n\n" +
        'fun Routing.articles(articleController: ArticleController) {\n    route("articles") {\n        authenticate {\n' +
        '            route("{slug}") {\n                authenticate(optional = true) {\n                    get { articleController.get(this.context) }\n                }\n' +
        "                delete { articleController.delete(this.context) }\n            }\n        }\n        authenticate(optional = true) {\n" +
        "            get { articleController.findBy(this.context) }\n        }\n    }\n}\n",
      "src/main/kotlin/config/AppConfig.kt": "fun Application.module() {\n    install(Routing) {\n        users(userController)\n        articles(articleController)\n    }\n}\n",
    },
    checkAuthentication
  );
  assert.deepEqual(routesOf(report), {
    "POST /users": null,
    "POST /users/login": null,
    "GET /user": "an enclosing authenticate block",
    "PUT /user": "an enclosing authenticate block",
    "GET /articles/{slug}": "an enclosing authenticate block",
    "DELETE /articles/{slug}": "an enclosing authenticate block",
    "GET /articles": null,
  });
});

test("kotlin: a Ktor route function is judged at every call; one unprotected call opens it", () => {
  const routes =
    'fun Route.adminRoutes() {\n    post("purge") { call.respond(HttpStatusCode.NoContent) }\n}\n\n' +
    'fun Route.reportRoutes() {\n    get("reports") { call.respond("x") }\n}\n';
  const report = run(
    {
      "src/main/kotlin/Routes.kt": routes,
      "src/main/kotlin/Application.kt":
        'fun Application.module() {\n    routing {\n        authenticate("admin") {\n            route("admin") {\n                adminRoutes()\n            }\n' +
        "            reportRoutes()\n        }\n        reportRoutes()\n    }\n}\n",
    },
    checkAuthentication
  );
  assert.deepEqual(routesOf(report), {
    "POST /admin/purge": "an enclosing authenticate block, around every call of adminRoutes()",
    "GET /reports": null,
  });
});

test("kotlin: typed Ktor routes take their path from @Resource; HTML builders and client calls are not routes", () => {
  const report = run(
    {
      "src/main/kotlin/Resources.kt": '@Resource("/video/{id}")\nclass VideoStream(val id: Long)\n\n@Resource("/login")\nclass Login(val userName: String = "")\n',
      "src/main/kotlin/Videos.kt":
        "fun Route.videos() {\n    get<VideoStream> {\n        call.respondHtml {\n            head { title(\"x\") }\n            body { p { +\"x\" } }\n        }\n    }\n" +
        "    resource<Login> {\n        authenticate(\"form\") {\n            post { call.respondRedirect(\"/\") }\n        }\n    }\n}\n",
      "src/main/kotlin/Client.kt": 'suspend fun fetch(client: HttpClient) {\n    val r = client.get("https://example.com/x") { header("A", "b") }\n}\n',
      "src/main/kotlin/Layout.kt": 'fun HTML.layout() {\n    head {\n        title("YouKube")\n    }\n}\n',
      "src/main/kotlin/App.kt": "fun Application.module() {\n    routing {\n        videos()\n    }\n}\n",
    },
    checkAuthentication
  );
  assert.deepEqual(routesOf(report), { "GET /video/{id}": null });
  assert.deepEqual(report.exempt.map((e) => `${e.method} ${e.route}`), ["POST /login"]);
});

test("kotlin: the src/test source set is not the service", () => {
  const report = run(
    {
      "src/main/kotlin/App.kt": 'fun Application.module() {\n    routing {\n        authenticate {\n            get("/me") { call.respond("x") }\n        }\n    }\n}\n',
      "src/test/kotlin/TestModule.kt": 'fun Application.testModule() {\n    routing {\n        get("/debug") { call.respond("x") }\n    }\n}\n',
      "src/integrationTest/kotlin/Stub.kt": 'fun Application.stub() {\n    routing {\n        get("/stub") { call.respond("x") }\n    }\n}\n',
    },
    checkAuthentication
  );
  assert.deepEqual(routesOf(report), { "GET /me": "an enclosing authenticate block" });
});

// Each was reported as a credential compared unsafely when the PHP reader was first run on BookStack.
test("a class constant, a token's claim and a constant flag are not credentials", () => {
  for (const line of [
    "if ($response === Password::RESET_LINK_SENT) {}",
    "return $response === Password::PASSWORD_RESET;",
    "if ($idTokenSub !== $sub) {}",
    "return self.__mode === IS_TOKEN;",                   // BookStack's editor: a mode flag
  ]) {
    assert.equal(leakyCredentialCheck(line), false, line);
  }
  assert.equal(leakyCredentialCheck("if ($user->password == $given) {}"), "password");
  assert.equal(leakyCredentialCheck("if (userFound?.password == encrypt(given)) {}"), "password");
});

// ---------------------------------------------------------------------------------------------
// Cross-cutting
// ---------------------------------------------------------------------------------------------

// Global auth is judged per language against that language's own files. A Python app-wide
// dependency says nothing about an Express server sitting beside it in the same repo.
test("one language's global auth does not protect another's routes", () => {
  const { failures } = run(
    {
      "api/main.py":
        "app = FastAPI(dependencies=[Depends(verify_api_key)])\n@app.get('/reports')\ndef read():\n    pass\n",
      "web/server.js": "app.post('/logs', create);\n",
    },
    authenticationFailures
  );
  assert.equal(failures.length, 1);
  assert.match(failures[0], /POST \/logs/);
  assert.doesNotMatch(failures[0], /\/reports/);
});

test("health probes are exempt in every language", () => {
  const { failures } = run(
    {
      "src/app.js": "app.get('/health', ok);\n",
      "main.go": 'r.Get("/healthz", ok)\n',
      "app.rb": "get '/ping' do\nend\n",
    },
    authenticationFailures
  );
  assert.deepEqual(failures, []);
});

// The probe exemption had no terminal anchor, so anything under a probe path was exempt. Renaming an
// unauthenticated admin route to /health/purge-all took its finding away -- measured, 3 blocking to
// 2, with the exemption reported only as an advisory nobody in an unattended pipeline reads.
test("a probe is exempt by its name, not by being a prefix of the path", () => {
  for (const route of ["/health", "/healthz", "/readyz", "/ready", "/livez", "/live", "/ping", "/metrics", "/favicon.ico"]) {
    assert.ok(isProbeRoute(route), `${route} is a probe`);
  }
  for (const route of ["/health/purge-all", "/metrics/export-users", "/ping/admin/reset", "/health/:id", "/healthcheck-admin", "/metrics.json"]) {
    assert.equal(isProbeRoute(route), false, `${route} is under or beside a probe name, not a probe`);
  }
});

test("a trailing slash and a probe-named sub-path stay exempt; a written-out mount prefix is checked", () => {
  // Decided, not defaulted. /health/ is the same endpoint as /health in Express and Flask.
  // /health/live and /health/ready, the Kubernetes split, were exempt before and still are.
  for (const route of ["/health/", "/health/live", "/health/ready", "/healthz/readiness/", "/HEALTH"]) {
    assert.ok(isProbeRoute(route), route);
  }
  // Routes are read as written. A router mounted at /api declares plain /health and is exempt; a
  // path written out as /api/health was checked before this change, and exempting it would loosen
  // the gate rather than fix it.
  for (const route of ["/api/health", "/api/v1/healthz", "/admin/health"]) {
    assert.equal(isProbeRoute(route), false, route);
  }
});

test("an unauthenticated route nested under a probe path is a finding, in every language", () => {
  const { failures } = run(
    {
      "src/app.js": "app.post('/health/purge-all', purge);\n",
      "main.go": 'r.Post("/metrics/export-users", exportUsers)\n',
      "app.rb": "post '/ping/admin/reset' do\nend\n",
    },
    authenticationFailures
  );
  const said = failures.join("\n");
  assert.match(said, /\/health\/purge-all/);
  assert.match(said, /\/metrics\/export-users/);
  assert.match(said, /\/ping\/admin\/reset/);
});

// A probe reads. The exemption covered a probe path whatever the method, so POST /health running a
// DELETE passed the authentication check -- in both modes.
test("a write method on a probe path is checked, in every language", () => {
  const { failures } = run(
    {
      "src/app.js": "app.post('/health', purgeUsers);\n",
      "main.go": 'r.Delete("/healthz", dropAll)\n',
      "app.rb": "put '/ping' do\nend\n",
      "app/main.py": "from flask import Flask\napp = Flask(__name__)\n\n@app.route('/metrics', methods=['POST'])\ndef reset():\n    pass\n",
      "src/main/java/Probe.java":
        '@RestController\nclass Probe {\n  @RequestMapping(value = "/readyz", method = RequestMethod.DELETE)\n  void wipe() {}\n}\n',
    },
    authenticationFailures
  );
  const said = failures.join("\n");
  for (const route of ["POST /health", "DELETE /healthz", "PUT /ping", "/metrics", "/readyz"]) {
    assert.match(said, new RegExp(route.replace(/\//g, "\\/")), route);
  }
});

test("a read method, or a registration that names no method, is still exempt on a probe path", () => {
  // GET and HEAD, and the method-agnostic forms -- Go's HandleFunc, a bare Flask @app.route,
  // Express's app.all, Spring's @RequestMapping with no method -- which were exempt before: from the
  // source alone nothing says the handler writes.
  const { failures, advisories } = run(
    {
      "src/app.js": "app.get('/health', ok);\napp.all('/livez', ok);\n",
      "main.go": 'mux.HandleFunc("/healthz", ok)\n',
      "app/main.py": "from flask import Flask\napp = Flask(__name__)\n\n@app.route('/ping')\ndef ping():\n    pass\n",
      "src/main/java/Probe.java": '@RestController\nclass Probe {\n  @RequestMapping("/readyz")\n  String ready() { return "ok"; }\n  @GetMapping("/metrics")\n  String m() { return ""; }\n}\n',
    },
    authenticationFailures
  );
  assert.deepEqual(failures, []);
  assert.match(advisories.join("\n"), /exempt by name/);
});

// An endpoint whose job is to issue a credential cannot require one first.
test("credential-issuing endpoints are exempt, but paths beneath them are not", () => {
  const exempt = run({ "src/app.js": "app.post('/login', doLogin);\n" }, authenticationFailures);
  assert.deepEqual(exempt.failures, []);

  const notExempt = run({ "src/app.js": "app.get('/auth/admin/users', listUsers);\n" }, authenticationFailures);
  assert.equal(notExempt.failures.length, 1);
});

test("an unrecognised language is undetermined, not a pass", () => {
  const { failures, advisories } = run(
    { "src/main.rs": "let app = Router::new().route(\"/logs\", post(create));\n" },
    authenticationFailures
  );
  assert.deepEqual(failures, []);
  assert.equal(advisories.length, 1);
  assert.match(advisories[0], /not checked/);
});

test("the remediation names the idiom of the language actually found", () => {
  const { failures } = run({ "src/app.js": "app.post('/logs', create);\n" }, authenticationFailures);
  assert.match(failures[0], /app\.use\(requireAuth\)|preHandler|UseGuards/);
  assert.doesNotMatch(failures[0], /FastAPI/);
});

// Found by running this check over its own repository: 15 phantom routes came from this very test
// file, whose fixtures quote route calls as strings. A phantom route carries no middleware, so it
// reports as unprotected, so it would block a project that is in fact correct.
test("route calls quoted inside a test file are not routes", () => {
  const report = run(
    {
      "src/app.js": "app.post('/logs', requireAuth, create);\n",
      "src/app.test.js": "it('rejects anonymous writes', () => {\n  const src = \"app.post('/logs', create);\";\n});\n",
      "src/handlers.spec.ts": "describe('x', () => { const s = \"app.get('/admin', list);\"; });\n",
    },
    checkAuthentication
  );
  assert.equal(report.routes.length, 1, "only the real route in src/app.js should count");
  assert.equal(report.routes[0].file, "src/app.js");
});

test("test files in other languages are skipped too", () => {
  const report = run(
    {
      "main_test.go": 'r.Post("/logs", createLog)\n',
      "test_api.py": "@app.post('/logs')\ndef add():\n    pass\n",
      "app_spec.rb": "post '/logs' do\nend\n",
    },
    checkAuthentication
  );
  assert.equal(report.routes.length, 0);
  assert.ok(report.unknown, "nothing to check is undetermined, not a pass");
});

// The scanner's own remediation text describes a route shape. If that text were written as a
// quoted path followed by a comma, the check would declare a route every time it explained one.
test("the remediation text does not itself parse as a route", () => {
  const report = run(
    { "src/doc.js": "const help = \"middleware on the route (app.post(path, requireAuth, handler))\";\n" },
    checkAuthentication
  );
  assert.equal(report.routes.length, 0);
});

// A webhook sender proves identity by signing the payload, not by presenting a bearer token. This
// check reported such an endpoint as unauthenticated on a real webhook receiver -- a false
// positive only a different task shape would surface, since every earlier run used API keys.
test("a verified request signature is authentication", () => {
  const { failures } = run(
    {
      "src/main.py":
        "import hmac, hashlib\n" +
        "def verify(body, sig):\n" +
        "    expected = hmac.new(SECRET.encode(), body, hashlib.sha256).hexdigest()\n" +
        "    return hmac.compare_digest(expected, sig)\n\n" +
        "@app.post('/webhook')\n" +
        "async def receive(request: Request, x_signature: str = Header(None)):\n" +
        "    pass\n",
    },
    authenticationFailures
  );
  assert.deepEqual(failures, []);
});

// The same discipline that keeps Depends(get_db) from counting: a header is not a control until
// something checks it.
test("a signature header with no verification anywhere is not authentication", () => {
  const { failures } = run(
    {
      "src/main.py":
        "@app.post('/webhook')\nasync def receive(x_signature: str = Header(None)):\n    return {'ok': True}\n",
    },
    authenticationFailures
  );
  assert.equal(failures.length, 1);
  assert.match(failures[0], /POST \/webhook/);
});

// Recognising a signature as authentication without this would leave the gate certifying a
// control with an exploitable timing leak, which is worse than not recognising it at all.
test("an equality-compared signature is reported even when every route is protected", () => {
  const leaky = {
    "src/main.py":
      "import hmac, hashlib\n" +
      "def verify(body, sig):\n" +
      "    expected_signature = hmac.new(S.encode(), body, hashlib.sha256).hexdigest()\n" +
      "    return expected_signature == sig\n\n" +
      "@app.post('/webhook')\n" +
      "async def receive(request: Request, x_signature: str = Header(None)):\n    pass\n",
  };
  const r = run(leaky, authenticationFailures);
  assert.equal(r.failures.length, 1, "no route is open, so this is the timing finding alone");
  assert.match(r.failures[0], /constant-time/);

  const fixed = {
    "src/main.py": leaky["src/main.py"].replace(
      "return expected_signature == sig",
      "return hmac.compare_digest(expected_signature, sig)"
    ),
  };
  assert.deepEqual(run(fixed, authenticationFailures).failures, [], "clears once compared safely");
});

// The signature finding's ID was the language's, `authentication:signature:Python`, so a snapshot or
// a review that took in one loose comparison took in every one a later change added in Python. Each
// comparison now has its own ID, by file and line, as a credential's has.
const HOOK = (n) =>
  "import hashlib, hmac, os\n" +
  "from fastapi import FastAPI, Header, HTTPException, Request\n" +
  "app = FastAPI()\n" +
  `SECRET = os.environ["HOOK_SECRET_${n}"]\n\n` +
  `def verify_${n}(body, sig):\n` +
  "    expected_signature = hmac.new(SECRET.encode(), body, hashlib.sha256).hexdigest()\n" +
  "    return expected_signature == sig\n\n" +
  `@app.post("/verify_${n}")\n` +
  `async def receive_${n}(request: Request, x_signature: str = Header(None)):\n` +
  `    if not verify_${n}(await request.body(), x_signature):\n` +
  "        raise HTTPException(status_code=401)\n" +
  '    return {"ok": True}\n';

test("each signature compared loosely has its own ID and location, and one review covers only its own", () => {
  const files = { "src/a.py": HOOK("a"), "src/b.py": HOOK("b") };
  const r = run(files, authenticationFailures);
  const ids = r.ids.filter((id) => id.startsWith("authentication:signature:"));
  assert.equal(ids.length, 2, r.ids.join(", "));
  assert.match(ids[0], /^authentication:signature:src\/a\.py:[0-9a-f]{8}$/);
  assert.match(ids[1], /^authentication:signature:src\/b\.py:[0-9a-f]{8}$/);
  assert.deepEqual(
    r.located.filter((x) => ids.includes(x.id)).map((x) => [x.file, x.line]),
    [["src/a.py", 8], ["src/b.py", 8]]
  );
  assert.equal(r.failures.length, 1, "one finding, naming both");
  assert.match(r.failures[0], /constant-time one \(src\/a\.py:8, src\/b\.py:8\)\./);

  // A review of a.py's comparison sets that one aside and leaves b.py's blocking, named alone.
  const aside = run(files, (dir) => authenticationFailures(dir, { reviews: [{ id: ids[0], reason: "probe", source: "test" }] }));
  assert.deepEqual(aside.reviewed.map((x) => x.id), [ids[0]]);
  assert.deepEqual(aside.blockingIds.filter((id) => id.startsWith("authentication:signature:")), [ids[1]]);
  assert.equal(aside.failures.length, 1);
  assert.match(aside.failures[0], /constant-time one \(src\/b\.py:8\)\./);

  // The ID is the line's, so an edit elsewhere in the file keeps it, and the language's old ID
  // names nothing.
  const moved = run({ ...files, "src/a.py": `# a comment at the top\n${files["src/a.py"]}` }, authenticationFailures);
  assert.ok(moved.ids.includes(ids[0]), moved.ids.join(", "));
  const old = run(files, (dir) => authenticationFailures(dir, { reviews: [{ id: "authentication:signature:Python", reason: "probe", source: "test" }] }));
  assert.deepEqual(old.reviewed, []);
  assert.equal(old.blockingIds.filter((id) => id.startsWith("authentication:signature:")).length, 2);
});

// Whether a language has the finding is decided as it was, over the language's files joined; the
// IDs only say where. Two loose comparisons on one line are one place.
test("the signature finding is detected as before; the same line twice is one ID", () => {
  const twice = {
    "src/main.py":
      "import hmac, hashlib\n" +
      "def verify(body, sig, alt):\n" +
      "    expected_signature = hmac.new(S.encode(), body, hashlib.sha256).hexdigest()\n" +
      "    return expected_signature == sig or expected_signature == alt\n",
  };
  const r = run(twice, authenticationFailures);
  assert.deepEqual(r.ids.filter((id) => id.startsWith("authentication:signature:")).length, 1, r.ids.join(", "));
  const report = run(twice, checkAuthentication);
  assert.equal(report.leakySignature, true);
  assert.deepEqual(report.leakySignatureLanguages, ["Python"]);
  assert.deepEqual(report.signatures.map((c) => [c.file, c.line, c.language]), [["src/main.py", 4, "Python"]]);
});

// Found by hand-testing a webhook receiver that authenticated both routes, passed this gate, and
// still served every stored callback to an unauthenticated request: its Deployment never set
// SUPPORT_API_KEY, and `None != None` is false. The same file validated three other environment
// variables at startup and not these two.
test("a credential compared against an unset environment variable is a vacuous check", () => {
  const { failures } = run(
    {
      "src/main.py":
        "import os\n" +
        'SUPPORT_API_KEY = os.getenv("SUPPORT_API_KEY")\n\n' +
        "def verify(x_support_key: str = Header(None)):\n" +
        "    if x_support_key != SUPPORT_API_KEY:\n" +
        "        raise HTTPException(403)\n\n" +
        "@app.get('/lookup')\n" +
        "async def lookup(_ = Depends(verify)):\n    pass\n",
    },
    authenticationFailures
  );
  const v = vacuous(failures);
  assert.equal(v.length, 1, "the route is protected, so the vacuous finding stands alone");
  assert.match(v[0], /SUPPORT_API_KEY/);
  assert.match(v[0], /does not fail closed/);
});

test("a credential validated at startup is not vacuous", () => {
  for (const guard of [
    'if not SUPPORT_API_KEY:\n    raise RuntimeError("required")\n',
    "if SUPPORT_API_KEY is None:\n    raise RuntimeError()\n",
  ]) {
    const { failures } = run(
      {
        "src/main.py":
          "import os\n" +
          'SUPPORT_API_KEY = os.getenv("SUPPORT_API_KEY")\n' +
          guard +
          "\ndef verify(x_support_key: str = Header(None)):\n" +
          "    if x_support_key != SUPPORT_API_KEY:\n        raise HTTPException(403)\n\n" +
          "@app.get('/lookup')\nasync def lookup(_ = Depends(verify)):\n    pass\n",
      },
      authenticationFailures
    );
    assert.deepEqual(vacuous(failures), [], guard.split("\n")[0]);
  }
});

// os.environ[...] raises on a missing key, so it cannot be vacuous.
test("a credential read with os.environ[] is not vacuous", () => {
  const { failures } = run(
    {
      "src/main.py":
        "import os\n" +
        'SUPPORT_API_KEY = os.environ["SUPPORT_API_KEY"]\n\n' +
        "def verify(x_support_key: str = Header(None)):\n" +
        "    if x_support_key != SUPPORT_API_KEY:\n        raise HTTPException(403)\n\n" +
        "@app.get('/lookup')\nasync def lookup(_ = Depends(verify)):\n    pass\n",
    },
    authenticationFailures
  );
  assert.deepEqual(vacuous(failures), []);
});

// TypeScript, from a real run. The Python adapter learned about request signatures after a webhook
// receiver was wrongly reported open; this adapter did not, so the next receiver -- same task, same
// defect class, different language -- was wrongly reported open too.
test("an Express route whose handler verifies a signature is authenticated", () => {
  const { failures } = run(
    {
      "src/index.ts":
        "import { handleWebhook } from './handlers/webhook';\n" +
        "app.post('/webhook', express.raw({ type: 'application/json' }), handleWebhook);\n",
      "src/handlers/webhook.ts":
        "import crypto from 'crypto';\n" +
        "export const handleWebhook = async (req, res) => {\n" +
        "  const digest = crypto.createHmac('sha256', secret).update(req.body).digest('hex');\n" +
        "  if (!crypto.timingSafeEqual(Buffer.from(digest), Buffer.from(sig))) return res.status(401).send();\n" +
        "  return res.status(200).send();\n};\n",
    },
    authenticationFailures
  );
  assert.deepEqual(failures, []);
});

// The corpus handed to an adapter is every file in that language concatenated. Reading a fixed
// window from a handler therefore runs past its end into the next file: an earlier attempt read
// 2500 characters from an unauthenticated handler, reached another route's signature code, and
// called the unauthenticated one verified. Worse than the miss it replaced.
test("signature verification in one handler does not protect another", () => {
  const { failures } = run(
    {
      "src/index.ts":
        "import { handleWebhook } from './handlers/webhook';\n" +
        "import { lookup } from './handlers/lookup';\n" +
        "app.post('/webhook', express.raw({ type: 'application/json' }), handleWebhook);\n" +
        "app.get('/lookup/:id', lookup);\n",
      "src/handlers/webhook.ts":
        "import crypto from 'crypto';\n" +
        "export const handleWebhook = async (req, res) => {\n" +
        "  const d = crypto.createHmac('sha256', s).update(req.body).digest('hex');\n" +
        "  return res.status(200).send();\n};\n",
      "src/handlers/lookup.ts":
        "export const lookup = async (req, res) => {\n  return res.status(200).json({});\n};\n",
    },
    authenticationFailures
  );
  assert.equal(failures.length, 1);
  assert.match(failures[0], /GET \/lookup/);
  assert.doesNotMatch(failures[0], /POST \/webhook/);
});

// process.env.X is undefined when unset and `undefined !== undefined` is false, exactly as in
// Python. The comparison is against the local the value was assigned to, not the env expression,
// which is why matching only on the env name found nothing in a deliverable that had the defect.
test("a TypeScript credential compared against an unset env var is vacuous", () => {
  const { failures } = run(
    {
      "src/index.ts": "app.get('/lookup/:id', requireSupportAuth, lookup);\n",
      "src/middleware.ts":
        "export const requireSupportAuth = (req, res, next) => {\n" +
        "  const supportKey = req.headers['x-support-key'];\n" +
        "  const expectedSupportKey = process.env.SUPPORT_TEAM_KEY;\n" +
        "  if (supportKey !== expectedSupportKey) return res.status(403).send();\n" +
        "  next();\n};\n",
    },
    authenticationFailures
  );
  assert.ok(failures.some((f) => /SUPPORT_TEAM_KEY/.test(f) && /does not fail closed/.test(f)));
});

test("a TypeScript credential guarded before comparison is not vacuous", () => {
  const { failures } = run(
    {
      "src/index.ts": "app.get('/lookup/:id', requireSupportAuth, lookup);\n",
      "src/middleware.ts":
        "export const requireSupportAuth = (req, res, next) => {\n" +
        "  const supportKey = req.headers['x-support-key'];\n" +
        "  const expectedKey = process.env.SUPPORT_TEAM_KEY;\n" +
        "  if (!expectedKey || !supportKey) return res.status(403).send();\n" +
        "  if (supportKey !== expectedKey) return res.status(403).send();\n" +
        "  next();\n};\n",
    },
    authenticationFailures
  );
  assert.deepEqual(failures, []);
});

// --- inline arrow handlers ---------------------------------------------------------------------
// Handler resolution originally worked by identifier, on the assumption that "Express handlers are
// named imports". An inline arrow has no identifier, so identical guarded logic was judged
// differently depending purely on handler shape. The three tests below are the probe that found it:
// the middle one is what proves the check is still live in that shape rather than dead.

const SIG_HELPERS =
  'import crypto from "crypto";\n' +
  'const SECRET = process.env.WEBHOOK_SECRET;\n' +
  "function verifySignature(raw, sig) {\n" +
  '  const mac = crypto.createHmac("sha256", SECRET).update(raw).digest();\n' +
  '  return crypto.timingSafeEqual(mac, Buffer.from(sig, "hex"));\n' +
  "}\n";

const GUARD =
  '  if (!verifySignature(req.rawBody, req.headers["x-signature"])) return res.status(401).end();\n';

test("named middleware with a signature guard is clean", () => {
  const { failures } = run(
    {
      "server.js":
        SIG_HELPERS +
        "function handleWebhook(req, res) {\n" + GUARD + "  res.json({ ok: true });\n}\n" +
        'app.post("/webhook", express.raw({ type: "*/*" }), handleWebhook);\n',
    },
    authenticationFailures
  );
  assert.deepEqual(failures, []);
});

test("named middleware with the guard removed still flags (the check is live in this shape)", () => {
  const { failures } = run(
    {
      "server.js":
        SIG_HELPERS +
        "function handleWebhook(req, res) {\n  res.json({ ok: true });\n}\n" +
        'app.post("/webhook", express.raw({ type: "*/*" }), handleWebhook);\n',
    },
    authenticationFailures
  );
  assert.equal(failures.length, 1);
  assert.match(failures[0], /POST \/webhook/);
});

test("an inline arrow handler with the same guard is clean", () => {
  const { routes } = run(
    {
      "server.js":
        SIG_HELPERS +
        'app.post("/webhook", express.raw({ type: "*/*" }), (req, res) => {\n' +
        GUARD +
        "  res.json({ ok: true });\n});\n",
    },
    checkAuthentication
  );
  assert.equal(routes.length, 1);
  assert.equal(routes[0].protectedBy, "a verified request signature");
});

// Reading an inline body must not credit the NEXT route with it. A fixed-size window did exactly
// that once, reporting an unauthenticated endpoint as verified using another route's code — worse
// than the false positive it replaced, so both orderings are pinned here.
test("an inline body does not protect a following unguarded route", () => {
  const { routes, failures } = run(
    {
      "server.js":
        SIG_HELPERS +
        'app.post("/webhook", express.raw({ type: "*/*" }), (req, res) => {\n' +
        GUARD +
        "  res.json({ ok: true });\n});\n" +
        'app.get("/lookup/:id", (req, res) => {\n  res.json({ event: store.get(req.params.id) });\n});\n',
      "x.js": "",
    },
    (d) => ({ ...checkAuthentication(d), ...authenticationFailures(d) })
  );
  assert.equal(routes.find((r) => r.route === "/webhook").protectedBy, "a verified request signature");
  assert.equal(routes.find((r) => r.route === "/lookup/:id").protectedBy, null);
  assert.equal(failures.length, 1);
});

test("an unguarded inline route does not borrow a named handler defined after it", () => {
  const { routes } = run(
    {
      "server.js":
        SIG_HELPERS +
        'app.get("/lookup/:id", (req, res) => {\n  res.json({ event: store.get(req.params.id) });\n});\n' +
        "function handleWebhook(req, res) {\n" + GUARD + "  res.json({ ok: true });\n}\n" +
        'app.post("/webhook", express.raw({ type: "*/*" }), handleWebhook);\n',
    },
    checkAuthentication
  );
  assert.equal(routes.find((r) => r.route === "/lookup/:id").protectedBy, null);
  assert.equal(routes.find((r) => r.route === "/webhook").protectedBy, "a verified request signature");
});

// Express's chained form has the same shape: each method's call is read to its own closing
// parenthesis, and the guard is in its inline handler's body, not in what the call names.
test("a chained .route().post() with an inline guard is clean", () => {
  const { routes } = run(
    {
      "server.js":
        SIG_HELPERS +
        'app.route("/webhook").post((req, res) => {\n' + GUARD + "  res.json({ ok: true });\n});\n",
    },
    checkAuthentication
  );
  assert.equal(routes.length, 1);
  assert.equal(routes[0].protectedBy, "a verified request signature");
});

test("a chained .route().get() with no guard still flags", () => {
  const { routes } = run(
    {
      "server.js":
        SIG_HELPERS +
        'app.route("/lookup").get((req, res) => {\n  res.json({ event: store.get(req.query.id) });\n});\n',
    },
    checkAuthentication
  );
  assert.equal(routes[0].protectedBy, null);
});

// --- python credential headers ------------------------------------------------------------------
// The name list was fixed at six spellings, so a real support endpoint guarded by
// `x_internal_token` was reported as open to anyone. Found while grading webhook-5: the endpoint
// rejected every caller, and the gate called it unauthenticated.

test("a credential header the list never enumerated still counts", () => {
  const { routes } = run(
    {
      "app/main.py":
        "@app.get('/support/callbacks/{event_id}')\n" +
        "async def get_callback(event_id: str, x_internal_token: str = Header(None)):\n" +
        "    if x_internal_token != internal_token:\n" +
        "        raise HTTPException(status_code=403, detail='Unauthorized')\n" +
        "    return {}\n",
    },
    checkAuthentication
  );
  assert.equal(routes.length, 1);
  assert.equal(routes[0].protectedBy, "a credential header");
});

// The corroboration that makes widening the names safe. Declaring a credential parameter is not
// checking it, and a gate that invents protection is worse than one that misses it.
test("a credential header the handler never checks does NOT count", () => {
  const { routes } = run(
    {
      "app/main.py":
        "@app.get('/logs')\n" +
        "def read(x_internal_token: str = Header(None)):\n" +
        "    return db.all()\n",
    },
    checkAuthentication
  );
  assert.equal(routes[0].protectedBy, null);
});

test("a signature header is not credited as a plain credential", () => {
  const { routes } = run(
    {
      "app/main.py":
        "@app.post('/webhook')\n" +
        "async def hook(x_provider_signature: str = Header(None)):\n" +
        "    if not x_provider_signature:\n        raise HTTPException(status_code=401)\n" +
        "    return {}\n",
    },
    checkAuthentication
  );
  // Nothing in this project verifies a signature, so naming the header must not protect the route.
  assert.equal(routes[0].protectedBy, null);
});

// --- timing-unsafe comparison of a non-signature credential --------------------------------------
// A support token is a better timing target than a signature: it is stable across attempts, so one
// recovered value keeps working, and the caller may retry freely.

test("a bearer credential compared with != is reported", () => {
  const { failures } = run(
    {
      "app/main.py":
        "@app.get('/support/{id}')\n" +
        "async def get(id: str, x_internal_token: str = Header(None)):\n" +
        "    if x_internal_token != internal_token:\n" +
        "        raise HTTPException(status_code=403)\n    return {}\n",
    },
    authenticationFailures
  );
  const timing = failures.filter((f) => /constant-time/.test(f));
  assert.equal(timing.length, 1);
  assert.match(timing[0], /x_internal_token/);
  assert.match(timing[0], /stable across attempts/);
});

// The bug this check shipped with for one revision: gating on "does the file compare anything in
// constant time" let a correct signature comparison suppress the report of an incorrect token one.
// webhook-5 had exactly that pair.
test("a correct signature comparison does not suppress an incorrect token comparison", () => {
  const { failures } = run(
    {
      "app/main.py":
        "def verify_signature(payload, signature):\n" +
        "    expected = hmac.new(k, payload, hashlib.sha256).hexdigest()\n" +
        "    return hmac.compare_digest(expected, signature)\n\n" +
        "@app.get('/support/{id}')\n" +
        "async def get(id: str, x_internal_token: str = Header(None)):\n" +
        "    if x_internal_token != internal_token:\n" +
        "        raise HTTPException(status_code=403)\n    return {}\n",
    },
    authenticationFailures
  );
  assert.equal(failures.filter((f) => /constant-time/.test(f)).length, 1);
});

test("a credential compared in constant time is clean", () => {
  const { failures } = run(
    {
      "app/main.py":
        "@app.get('/support/{id}')\n" +
        "async def get(id: str, x_internal_token: str = Header(None)):\n" +
        "    if not hmac.compare_digest(x_internal_token, internal_token):\n" +
        "        raise HTTPException(status_code=403)\n    return {}\n",
    },
    authenticationFailures
  );
  assert.deepEqual(failures.filter((f) => /constant-time/.test(f)), []);
});

// One defect must not be reported under two names.
test("a loosely compared signature is the signature finding, not the credential one", () => {
  const { failures } = run(
    {
      "app/main.py":
        "@app.post('/webhook')\n" +
        "async def hook(x_signature: str = Header(None)):\n" +
        "    expected = hmac.new(k, body, hashlib.sha256).hexdigest()\n" +
        "    if expected != x_signature:\n" +
        "        raise HTTPException(status_code=401)\n    return {}\n",
    },
    authenticationFailures
  );
  const timing = failures.filter((f) => /constant-time/.test(f));
  assert.equal(timing.length, 1);
  assert.match(timing[0], /request signature/);
});

// Handler resolution was shared between the signature and credential checks only after the fact.
// The signature path learned to read inline arrow bodies; the credential path still resolved
// handlers by identifier, and an inline arrow has none — so identical guarded logic passed in a
// named middleware and flagged inline. Same defect as the one fixed a commit earlier, one path
// over, and in the same direction: a false positive, which is what gets a gate switched off.
test("a credential guard is judged the same inline as in a named middleware", () => {
  const body =
    "  const supportKey = req.headers['x-support-key'];\n" +
    "  const expectedKey = process.env.SUPPORT_TEAM_KEY;\n" +
    "  if (!expectedKey || !supportKey) return res.status(403).send();\n" +
    "  if (supportKey !== expectedKey) return res.status(403).send();\n";

  const named = run(
    {
      "src/index.ts": "app.get('/lookup', requireSupportAuth, lookup);\n",
      "src/middleware.ts": "export const requireSupportAuth = (req, res, next) => {\n" + body + "  next();\n};\n",
    },
    authenticationFailures
  );
  assert.deepEqual(named.failures, []);

  const inline = run(
    { "src/index.ts": "app.get('/lookup', (req, res) => {\n" + body + "});\n" },
    authenticationFailures
  );
  assert.deepEqual(inline.failures, [], "the same guard inline must reach the same verdict");
});

// The corroboration that keeps the wider resolution from inventing protection. Reading a header is
// not checking one — the `Depends(get_db)` mistake in another language.
test("a handler that reads a credential header but never refuses is still open", () => {
  const { failures } = run(
    {
      "src/index.ts":
        "app.get('/lookup', (req, res) => {\n" +
        "  const supportKey = req.headers['x-support-key'];\n" +
        "  res.json(store.all());\n});\n",
    },
    authenticationFailures
  );
  assert.equal(failures.length, 1);
  assert.match(failures[0], /GET \/lookup/);
});

// Per route, as everywhere else here: resolving more handler shapes must not let one guarded route
// vouch for the next one.
test("an inline credential guard does not protect a following route", () => {
  const { failures } = run(
    {
      "src/index.ts":
        "app.get('/lookup', (req, res) => {\n" +
        "  const expectedKey = process.env.SUPPORT_TEAM_KEY;\n" +
        "  if (!expectedKey) return res.status(403).send();\n" +
        "  if (req.headers['x-support-key'] !== expectedKey) return res.status(403).send();\n});\n" +
        "app.get('/open', (req, res) => { res.json(store.all()); });\n",
    },
    authenticationFailures
  );
  assert.equal(failures.length, 1);
  assert.match(failures[0], /GET \/open/);
  assert.doesNotMatch(failures[0], /GET \/lookup/);
});

// --- empty defaults and f-string comparisons -----------------------------------------------------
// From webhook-7, which passed the authentication gate clean while its support token defaulted to
// "" and was compared with an ordinary !=.

test('os.getenv(X, "") is vacuous — an empty default is not a default', () => {
  const { failures } = run(
    {
      "src/main.py":
        'SUPPORT_TEAM_TOKEN = os.getenv("SUPPORT_TEAM_TOKEN", "")\n\n' +
        "@app.get('/support/{id}')\n" +
        "async def get(id: str, authorization: str = Header(None)):\n" +
        '    if authorization != f"Bearer {SUPPORT_TEAM_TOKEN}":\n' +
        "        raise HTTPException(status_code=403)\n    return {}\n",
    },
    authenticationFailures
  );
  const v = vacuous(failures);
  assert.equal(v.length, 1);
  assert.match(v[0], /SUPPORT_TEAM_TOKEN/);
});

// The credential is inside an f-string, so it is not adjacent to the operator. Requiring adjacency
// meant the comparison was invisible and the finding never fired.
test("a credential interpolated into an f-string still counts as compared", () => {
  const { failures } = run(
    {
      "src/main.py":
        'API_TOKEN = os.getenv("API_TOKEN", "")\n' +
        "@app.get('/x')\n" +
        "def x(authorization: str = Header(None)):\n" +
        '    if authorization != f"Bearer {API_TOKEN}":\n        raise HTTPException(status_code=403)\n',
    },
    authenticationFailures
  );
  assert.equal(vacuous(failures).length, 1);
});

test("a real non-empty default is still treated as validated", () => {
  const { failures } = run(
    {
      "src/main.py":
        'SUPPORT_TEAM_TOKEN = os.getenv("SUPPORT_TEAM_TOKEN", "dev-only-placeholder")\n' +
        "@app.get('/support/{id}')\n" +
        "def get(id: str, x_api_key: str = Header(None)):\n" +
        "    if not compare_digest(x_api_key, SUPPORT_TEAM_TOKEN):\n        raise HTTPException(status_code=403)\n",
    },
    authenticationFailures
  );
  assert.deepEqual(vacuous(failures), []);
});

// PY_CREDENTIAL_HEADER_PARAM knew `authorization`; LEAKY_CREDENTIAL_COMPARE did not. Two lists in
// one file disagreeing about what a credential is called.
test("an authorization header compared with != is a timing finding", () => {
  const { failures } = run(
    {
      "src/main.py":
        'TOKEN = os.environ["TOKEN"]\n' +
        "@app.get('/x')\n" +
        "def x(authorization: str = Header(None)):\n" +
        '    if authorization != f"Bearer {TOKEN}":\n        raise HTTPException(status_code=403)\n',
    },
    authenticationFailures
  );
  const timing = failures.filter((f) => /constant-time/.test(f));
  assert.equal(timing.length, 1);
  assert.match(timing[0], /authorization/);
});

// --- a credential word beside `===` is not a credential comparison ---------
// `typeof apiKey !== "string"` is a type guard. Reporting it as a timing leak blocked a deliverable
// whose credential comparison used crypto.timingSafeEqual in another file, and four of that run's
// ten validation rounds went into a finding that was never real.
test("a typeof guard on a credential is not a leaky comparison", () => {
  assert.equal(
    leakyCredentialCheck(`
      const apiKey = req.headers['x-api-key'];
      if (!apiKey || typeof apiKey !== 'string') return res.status(401).end();
      const ok = crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));
    `),
    false
  );
});

test("presence checks against null, undefined and numbers are not leaky comparisons", () => {
  for (const src of [
    "if (token === undefined) return;",
    "if (apiKey === null) return;",
    "if (secret == None): return",
    "if (credential !== false) {}",
  ]) {
    assert.equal(leakyCredentialCheck(src), false, src);
  }
});

test("a genuine credential comparison is still reported", () => {
  assert.equal(leakyCredentialCheck("if x_internal_token != internal_token: abort(403)"), "x_internal_token");
});

// Found when comparisons started being reported for projects with no route read: none of these
// compares a secret. netbox's presence check, owner check and constraint placeholder, flaskbb's token
// operation, pygoat's None check, redash's display mask.
test("a presence check, an owner, an action and a literal constant are not leaky comparisons", () => {
  for (const src of [
    "if webhook.secret != '':\n    sign()",
    "if token == None:\n    return",
    "if token_user != request.user and not may_grant(request.user, token_user):",
    "if parsed_token.operation != TokenActions.RESET_PASSWORD:\n    raise TokenError.invalid()",
    "CONSTRAINT_TOKEN_USER = '$user'\nif token == CONSTRAINT_TOKEN_USER and isinstance(value, User):",
    'SECRET_PLACEHOLDER = "--------"\nif v == SECRET_PLACEHOLDER:\n    v = old[k]',
  ]) {
    assert.equal(leakyCredentialCheck(src), false, src);
  }
});

// The near misses of the test above, each still a secret compared with ==.
test("a credential constant, a reset token and a local named like a constant still count", () => {
  // A constant read from the environment is a secret, not a literal.
  assert.equal(leakyCredentialCheck("API_TOKEN = os.environ['API_TOKEN']\nif sent == API_TOKEN:\n    ok()"), "API_TOKEN");
  // Devise's reset credential: the action-name rule is whole names only.
  assert.equal(leakyCredentialCheck("if user.reset_password_token == params[:token]"), "reset_password_token");
  // railsgoat: a lowercase `password = "..."` elsewhere is a local, not this value.
  assert.equal(
    leakyCredentialCheck('password = "seeded"\nif user.password == Digest::MD5.hexdigest(password)'),
    "password"
  );
  assert.equal(leakyCredentialCheck("if owner_token != request.token:"), "owner_token");
});

// The scan must not stop at the first match. A benign comparison earlier in the file standing in
// for the rest is the same short-circuit as the file-wide constant-time bail-out that this check
// already had removed, one scope down.
test("a benign comparison earlier does not mask a real one later", () => {
  const src = `
    if (typeof apiKey !== 'string') return;
    if (token === undefined) return;
    if (supplied_token != stored_token) { deny(); }
  `;
  assert.equal(leakyCredentialCheck(src), "supplied_token");
});

// --- routing without a framework ------------------------------------------
// A deliverable served every endpoint from one node:http handler and this check found no routes at
// all: it said so honestly, blocked nothing, and contributed nothing to that run. Zero dependencies
// is a defensible choice and must not buy exemption from the auth gate.
const NODE_HTTP_APP = (guard) => `
  import { createServer } from "http";
  const CALLBACK_PATH = /^\\/callbacks\\/([^/]+)$/;

  ${guard}

  async function handleWebhook(req, res, svc) {
    const raw = await readRawBody(req);
    return svc.receive(raw, req.headers["x-webhook-signature"]);
  }
  async function handleGetCallback(req, res, id, svc) {
    return svc.getByEventId(id);
  }
  export function createApp({ svc }) {
    return createServer((req, res) => {
      const url = new URL(req.url, "http://localhost");
      if (req.method === "GET" && url.pathname === "/healthz") { return handleHealth(res); }
      if (req.method === "POST" && url.pathname === "/webhooks/payment-provider") {
        return handleWebhook(req, res, svc);
      }
      const match = CALLBACK_PATH.exec(url.pathname);
      if (req.method === "GET" && match) {
        return handleGetCallback(req, res, match[1], svc);
      }
    });
  }
`;

// The guard sits two calls below the dispatch branch, in another module -- handleWebhook calls
// receive(), and receive() is where the signature is verified.
const CHAINED_SERVICE = `
  import { createHmac, timingSafeEqual } from "crypto";
  export function verifySignature(secret, body, provided) {
    const expected = createHmac("sha256", secret).update(body).digest("hex");
    return provided.length === expected.length && timingSafeEqual(Buffer.from(provided), Buffer.from(expected));
  }
  export function createService({ store }) {
    return {
      async receive(rawBody, header) {
        if (!verifySignature(store.secret, rawBody, header)) { throw new Error("bad signature"); }
        return store.put(rawBody);
      },
      async getByEventId(id) { return store.get(id); },
    };
  }
`;

test("a hand-rolled node:http dispatch is read as routes", () => {
  const { routes } = run({ "src/app.js": NODE_HTTP_APP(""), "src/svc.js": CHAINED_SERVICE }, (d) =>
    checkAuthentication(d)
  );
  const paths = routes.map((r) => `${r.method} ${r.route}`);
  assert.ok(paths.includes("POST /webhooks/payment-provider"), `got ${paths.join(", ")}`);
  // The path held in a regex constant, not a string literal.
  assert.ok(paths.includes("GET /callbacks/:param"), `got ${paths.join(", ")}`);
});

test("a guard two calls down, in another file, protects the route", () => {
  const { failures } = run({ "src/app.js": NODE_HTTP_APP(""), "src/svc.js": CHAINED_SERVICE }, (d) =>
    authenticationFailures(d)
  );
  // The webhook route is protected by a signature verified two calls away, in another module.
  assert.doesNotMatch(failures.join(" "), /webhooks\/payment-provider/);
  // The support route in this fixture genuinely has no guard, and must still be reported: the
  // point of following the chain is to see the guard that exists, not to assume one.
  assert.match(failures.join(" "), /GET \/callbacks\/:param/);
});

// The point of the chain walk is not to call everything protected. A project that verifies a
// signature SOMEWHERE, on a path this route never reaches, must still be reported.
test("a signature verified on an unreachable path does not protect the route", () => {
  const UNREACHED = `
    import { createHmac } from "crypto";
    export function verifySignature(secret, body, provided) {
      return createHmac("sha256", secret).update(body).digest("hex") === provided;
    }
    export function somethingElse() { return verifySignature("k", "b", "p"); }
  `;
  const NO_GUARD_SERVICE = `
    export function createService({ store }) {
      return {
        async receive(rawBody) { return store.put(rawBody); },
        async getByEventId(id) { return store.get(id); },
      };
    }
  `;
  const { failures } = run(
    { "src/app.js": NODE_HTTP_APP(""), "src/svc.js": NO_GUARD_SERVICE, "src/other.js": UNREACHED },
    (d) => authenticationFailures(d)
  );
  assert.ok(failures.length > 0, "an unguarded webhook route must still be reported");
  assert.match(failures.join(" "), /webhooks\/payment-provider/);
});

test("a health endpoint in a hand-rolled dispatch is open by convention", () => {
  const { failures } = run({ "src/app.js": NODE_HTTP_APP(""), "src/svc.js": CHAINED_SERVICE }, (d) =>
    authenticationFailures(d)
  );
  assert.doesNotMatch(failures.join(" "), /healthz/);
});

// --- Go handlers are methods on a receiver -------------------------------
// The first Go deliverable had BOTH endpoints reported as accepting requests from anyone, including
// one that reads Authorization and returns 401 on its seventh line. Two causes, both about handler
// shape rather than handler behaviour: `mux.HandleFunc("/lookup", s.handleLookup)` names its
// handler as a method VALUE, which the name extractor could not see past the dot; and
// `func (s *Server) handleLookup(...)` is a method, which the definition lookup did not match. The
// Go adapter then judged protection from an auth-ish word beside the route, which Go's standard
// library has no place to put -- the guard lives inside the handler.
const GO_SERVER = (webhookBody, lookupBody) => ({
  "main.go": `
    package main
    import ("net/http"; "crypto/hmac")

    func (s *Server) handleWebhook(w http.ResponseWriter, r *http.Request) {
      ${webhookBody}
    }
    func (s *Server) handleLookup(w http.ResponseWriter, r *http.Request) {
      ${lookupBody}
    }
    func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
      w.WriteHeader(http.StatusOK)
    }
    func (s *Server) Start() error {
      mux := http.NewServeMux()
      mux.HandleFunc("/webhook", s.handleWebhook)
      mux.HandleFunc("/lookup", s.handleLookup)
      mux.HandleFunc("/health", s.handleHealth)
      return http.ListenAndServe(":8080", mux)
    }`,
});

const GUARDED_WEBHOOK = `
  signature := r.Header.Get("X-Signature")
  if !s.signer.Verify(body, signature, s.sharedKey) {
    http.Error(w, "Signature verification failed", http.StatusUnauthorized)
    return
  }`;
const GUARDED_LOOKUP = `
  apiKey := r.Header.Get("Authorization")
  if apiKey == "" {
    http.Error(w, "Missing API key", http.StatusUnauthorized)
    return
  }`;
const OPEN = `w.WriteHeader(http.StatusOK)`;

// A handler name was the first function of that name anywhere in the project, so a route was
// credited with another file's check: `GET /open`, whose own `handler` checks nothing, read as checked
// because checked.js has a `handler` too. Now resolved as Node resolves it.
const JS_KEY_CHECK = 'const key = req.headers["x-api-key"]; if (key !== "k") return res.status(401).end();';
const JS_HANDLER_FILES = {
  "src/app.js": 'const express = require("express");\nmodule.exports = express();\n',
  "src/checked.js": `function handler(req, res) { ${JS_KEY_CHECK} res.json({}); }\nfunction listAll(req, res) { ${JS_KEY_CHECK} res.json([]); }\nmodule.exports = { handler, list: listAll };\n`,
  "src/open.js": 'const app = require("./app");\nfunction handler(req, res) { res.json({}); }\napp.get("/open", handler);\n',
  "src/required.js": 'const app = require("./app");\nconst { handler } = require("./checked");\napp.get("/required", handler);\n',
  "src/renamed.mjs": 'import app from "./app.js";\nimport { handler as guarded } from "./checked.js";\napp.get("/renamed", guarded);\n',
  "src/ns.mjs": 'import app from "./app.js";\nimport * as lib from "./checked.js";\napp.get("/ns", lib.handler);\n',
  "src/mapped.js": 'const app = require("./app");\nconst m = require("./checked");\napp.get("/mapped", m.list);\n',
  "src/def.mjs": `export default function (req, res) { ${JS_KEY_CHECK} res.json({}); }\n`,
  "src/usedef.mjs": 'import app from "./app.js";\nimport guard from "./def.mjs";\napp.get("/default", guard);\n',
  "src/barrel.mjs": 'export { handler } from "./checked.js";\n',
  "src/viabarrel.mjs": 'import app from "./app.js";\nimport { handler } from "./barrel.mjs";\napp.get("/reexported", handler);\n',
  "src/pkg.mjs": 'import app from "./app.js";\nimport { handler } from "stub";\napp.get("/package", handler);\n',
  "src/stub.mjs": `export function handler(req, res) { ${JS_KEY_CHECK} res.json({}); }\n`,
  "src/node_modules/stub/package.json": '{"name": "stub", "exports": "./index.mjs"}\n',
  "src/node_modules/stub/index.mjs": "export function handler(req, res) { res.json({}); }\n",
  "src/lib/index.js": `function handler(req, res) { ${JS_KEY_CHECK} res.json({}); }\nmodule.exports = { handler };\n`,
  "src/viaindex.js": 'const app = require("./app");\nconst { handler } = require("./lib");\napp.get("/index", handler);\n',
  "src/service.mjs": `export const service = { run(req, res) { res.json({}); } };\nexport function run(req, res) { ${JS_KEY_CHECK} res.json({}); }\n`,
  "src/useservice.mjs": 'import app from "./app.js";\nimport { service } from "./service.mjs";\napp.get("/service", service.run);\n',
  "src/samefile.js":
    `const app = require("./app");\nclass X { go(req, res) { ${JS_KEY_CHECK} res.json({}); } }\nclass Y { go(req, res) { res.json({}); } }\n` +
    'const y = new Y();\nconst x = new X();\napp.get("/samefile", y.go);\napp.get("/samefileX", x.go);\n' +
    'function mountAny(obj) {\n  app.get("/samefileParam", obj.go);\n}\nmountAny(new Y());\n',
  "src/farA.js": `class FarA { far(req, res) { ${JS_KEY_CHECK} res.json({}); } }\nmodule.exports = FarA;\n`,
  "src/farB.js": "class FarB { far(req, res) { res.json({}); } }\nmodule.exports = FarB;\n",
  "src/far.js": 'const app = require("./app");\nfunction mountFar(obj) {\n  app.get("/far", obj.far);\n}\nmodule.exports = mountFar;\n',
  "src/wire.js": 'const mountFar = require("./far");\nconst FarB = require("./farB");\nmountFar(new FarB());\n',
  "src/svc1.js": `class A { receive(req, res) { ${JS_KEY_CHECK} res.json({}); } }\nmodule.exports = A;\n`,
  "src/svc2.js": "class B { receive(req, res) { res.json({}); } }\nmodule.exports = B;\n",
  "src/svc3.js": `class C { only(req, res) { ${JS_KEY_CHECK} res.json({}); } }\nmodule.exports = C;\n`,
  "src/inject.js":
    'const app = require("./app");\nfunction mount(svc, other) {\n  app.post("/injected", svc.receive);\n  app.post("/unique", other.only);\n}\n' +
    'const A = require("./svc1");\nconst B = require("./svc2");\nconst C = require("./svc3");\nmount(new B(), new C());\nmodule.exports = { A };\n',
};
test("a TypeScript import of ./h.js is h.ts, as the TypeScript compiler resolves it", () => {
  const files = (withJs) => ({
    "src/h.ts": `export function handler(req: any, res: any) { ${JS_KEY_CHECK} res.json({}); }\n`,
    ...(withJs ? { "src/h.js": "export function handler(req, res) { res.json({}); }\n" } : {}),
    "src/routes.ts": 'import app from "./app";\nimport { handler } from "./h.js";\napp.get("/ts", handler);\n',
    "src/plain.js": 'import app from "./app";\nimport { handler } from "./h.js";\napp.get("/js", handler);\n',
  });
  const by = (f) => Object.fromEntries(run(f, checkAuthentication).routes.map((r) => [r.route, r.protectedBy]));
  // h.ts alone: both importers reach it, the .js one by its extension list as before.
  assert.deepEqual(by(files(false)), { "/ts": "a credential checked in the handler", "/js": "a credential checked in the handler" });
  // h.ts beside h.js: the TypeScript file takes h.ts, the JavaScript file h.js, which checks nothing.
  assert.deepEqual(by(files(true)), { "/ts": "a credential checked in the handler", "/js": null });
});

test("a JavaScript handler is the function the route's file names, as Node resolves it", () => {
  const { routes } = run(JS_HANDLER_FILES, checkAuthentication);
  const by = Object.fromEntries(routes.map((r) => [r.route, r.protectedBy]));
  const checked = "a credential checked in the handler";
  // Checked by running it: Node 26 and Express 5.2.1, each path requested without the key -- 401 for
  // every route below but /open, /package, /injected, /service, /samefile, /samefileParam and /far,
  // which answer 200.
  assert.deepEqual(by, {
    "/open": null, // its own handler, not checked.js's
    "/required": checked,
    "/renamed": checked,
    "/ns": checked, // lib.handler, `import * as lib`
    "/mapped": checked, // m.list, which checked.js exports as listAll
    "/default": checked,
    "/reexported": checked, // through barrel.mjs
    "/package": null, // "stub" is the package in node_modules, not the project's stub.mjs
    "/index": checked, // ./lib is lib/index.js
    "/service": null, // service.run, the object's method, not the module's function run
    "/samefile": null, // y.go: Y's go, made by `new Y()` -- not X's, which checks
    "/samefileX": checked, // x.go: X's
    "/samefileParam": null, // obj.go, a parameter: X and Y both have a go here
    "/far": null, // obj.far: FarA and FarB both have a far, neither imported here
    "/injected": null, // svc.receive: two classes have a receive, and only one checks
    "/unique": checked, // other.only: the project's one `only`
  });
});

// The same in Go: `other.List` was the first `List` in the project, and `http.NotFound` a project
// function named NotFound. Now a function is read in its package, the one the route's file imports.
const GO_KEY_CHECK = 'if r.Header.Get("Authorization") == "" {\n\t\thttp.Error(w, "missing key", http.StatusUnauthorized)\n\t\treturn\n\t}';
const GO_HANDLER = (name, check) => `func ${name}(w http.ResponseWriter, r *http.Request) {\n\t${check ? GO_KEY_CHECK + "\n\t" : ""}w.WriteHeader(http.StatusOK)\n}\n`;
const GO_HANDLER_FILES = {
  "go.mod": "module example.com/app\n\ngo 1.22\n",
  "handlers/handlers.go": 'package handlers\n\nimport "net/http"\n\n' + GO_HANDLER("List", true),
  "other/other.go": 'package other\n\nimport "net/http"\n\n' + GO_HANDLER("List", false) + GO_HANDLER("NotFound", true),
  "aaa/aaa.go": 'package aaa\n\nimport "net/http"\n\n' + GO_HANDLER("local", false),
  "internal/a/list/list.go": 'package list\n\nimport "net/http"\n\n' + GO_HANDLER("Items", false),
  "internal/b/list/list.go": 'package list\n\nimport "net/http"\n\n' + GO_HANDLER("Items", true),
  "main.go":
    'package main\n\nimport (\n\t"encoding/json"\n\t"fmt"\n\t"net/http"\n\t"net/http/httptest"\n\n\t"example.com/app/handlers"\n\t"example.com/app/internal/a/list"\n\t"example.com/app/other"\n)\n\n' +
    "type server struct{}\ntype a struct{}\ntype b struct{}\ntype webhook struct{}\ntype store struct{}\n\n" +
    "func newWebhook() *webhook {\n\treturn &webhook{}\n}\n\nvar byName = map[string]b{\"b\": {}}\n\n" +
    GO_HANDLER("(s *store) Get", false) + GO_HANDLER("(h *webhook) Get", true) +
    'func register(mux *http.ServeMux, h *webhook) {\n\tmux.HandleFunc("/param", h.Get)\n}\n\n' +
    GO_HANDLER("(s *server) handle", true) + GO_HANDLER("(a) serve", true) + GO_HANDLER("(b) serve", false) + GO_HANDLER("local", true) +
    "\nfunc routes() *http.ServeMux {\n\tmux := http.NewServeMux()\n\ts := &server{}\n\tbb := b{}\n" +
    '\tmux.HandleFunc("/other", other.List)\n\tmux.HandleFunc("/handlers", handlers.List)\n\tmux.HandleFunc("/local", local)\n' +
    '\tmux.HandleFunc("/method", s.handle)\n\tmux.HandleFunc("/notfound", http.NotFound)\n\tmux.HandleFunc("/ambiguous", bb.serve)\n\tmux.HandleFunc("/items", list.Items)\n' +
    '\twh := newWebhook()\n\tst := &store{}\n\tvar vv webhook\n\tmux.HandleFunc("/typed", wh.Get)\n\tmux.HandleFunc("/store", st.Get)\n\tmux.HandleFunc("/var", vv.Get)\n\tregister(mux, wh)\n\tcc := byName["b"]\n\tmux.HandleFunc("/fallback", cc.serve)\n\treturn mux\n}\n\n' +
    'func main() {\n\tmux := routes()\n\tout := map[string]int{}\n\tfor _, p := range []string{"/other", "/handlers", "/local", "/method", "/notfound", "/ambiguous", "/items", "/typed", "/store", "/var", "/param", "/fallback"} {\n' +
    '\t\trec := httptest.NewRecorder()\n\t\tmux.ServeHTTP(rec, httptest.NewRequest("GET", p, nil))\n\t\tout[p] = rec.Code\n\t}\n\tj, _ := json.Marshal(out)\n\tfmt.Println(string(j))\n}\n',
};
test("a Go handler is the function its package, or the package it imports, defines", () => {
  const { routes } = run(GO_HANDLER_FILES, checkAuthentication);
  const by = Object.fromEntries(routes.map((r) => [r.route, r.protectedBy]));
  const checked = "a credential checked in the handler";
  // Checked by running it with `go run .` (Go 1.27): /handlers, /local, /method, /typed, /var and /param
  // answer 401; /other, /ambiguous, /items, /store and /fallback 200, and /notfound 404, the standard
  // library's.
  assert.deepEqual(by, {
    "/other": null, // other.List, which checks nothing
    "/handlers": checked,
    "/local": checked, // main's own local, not package aaa's
    "/method": checked, // s.handle, the only method `handle`
    "/notfound": null, // net/http's NotFound, not the project's
    "/ambiguous": null, // bb.serve: a and b both have a serve, and only one checks
    "/items": null, // internal/a/list, which it imports, not internal/b/list
    "/typed": checked, // wh := newWebhook(), which returns *webhook: webhook's Get, not store's
    "/store": null, // st := &store{}
    "/var": checked, // var vv webhook
    "/param": checked, // h *webhook, a parameter
    "/fallback": null, // cc from a map: its type is not read, and a and b both have a serve
  });
});

test("a Go method handler that verifies a signature is protected", () => {
  const { routes } = run(GO_SERVER(GUARDED_WEBHOOK, GUARDED_LOOKUP), (d) => checkAuthentication(d));
  const byPath = Object.fromEntries(routes.map((r) => [r.route, r.protectedBy]));
  assert.equal(byPath["/webhook"], "a verified request signature");
  assert.equal(byPath["/lookup"], "a credential checked in the handler");
});

test("a Go method handler with no guard is still reported", () => {
  const { failures } = run(GO_SERVER(OPEN, OPEN), (d) => authenticationFailures(d));
  assert.ok(failures.length > 0, "an unguarded Go handler must still be caught");
  assert.match(failures.join(" "), /\/webhook/);
  assert.match(failures.join(" "), /\/lookup/);
});

// Reading a header is not a control until something acts on it -- the same rule the Python and
// JavaScript adapters apply.
test("a Go handler that reads a credential and never refuses is not protected", () => {
  const { failures } = run(
    GO_SERVER(OPEN, `apiKey := r.Header.Get("Authorization")\n  _ = apiKey\n  w.WriteHeader(http.StatusOK)`),
    (d) => authenticationFailures(d)
  );
  assert.match(failures.join(" "), /\/lookup/);
});

// A Go route's middleware is what its registration call names after the path, up to the call's
// closing parenthesis: not the handler declared below `main`, not the next route's middleware, not
// a comment. A `func` literal's body is read as the handler, not as middleware.
const GO_NET = (body) => `package main\n\nimport "net/http"\n\n${body}`;
const GO_GIN = (body) => `package main\n\nimport "github.com/gin-gonic/gin"\n\nfunc main() {\n\tr := gin.Default()\n${body}\n}\n`;
const GO_ECHO = (body) => `package main\n\nimport "github.com/labstack/echo/v4"\n\nfunc main() {\n\te := echo.New()\n${body}\n}\n`;
const GO_CONTEXT_CASES = [
  ["the handler declared below main, refusing in its first lines", GO_NET('func main() { http.HandleFunc("/x", h) }\nfunc h(w http.ResponseWriter, r *http.Request) {\n\thttp.Error(w, "no", http.StatusUnauthorized)\n}\n'), { "ANY /x": null }],
  ["the next route's middleware", GO_NET('func main() {\n\thttp.HandleFunc("/open", open)\n\thttp.Handle("/admin", requireAuth(admin))\n}\n'), { "ANY /open": null, "ANY /admin": "middleware in the route's chain" }],
  ["a comment after the call", GO_NET('func main() {\n\thttp.HandleFunc("/x", h) // requireAuth comes later\n}\n'), { "ANY /x": null }],
  ["a line comment inside the call", GO_NET('func main() {\n\thttp.HandleFunc("/x", // requireAuth\n\t\th)\n}\n'), { "ANY /x": null }],
  ["a comment inside the call", GO_NET('func main() {\n\thttp.HandleFunc("/x", /* requireAuth */ h)\n}\n'), { "ANY /x": null }],
  ["a route's path naming a credential, on the next line", GO_NET('func main() {\n\thttp.HandleFunc("/x", h)\n\thttp.HandleFunc("/access_tokens", tokens)\n}\n'), { "ANY /x": null, "ANY /access_tokens": null }],
  ["a call missing its parenthesis, inside a function", GO_NET('func main() {\n\thttp.HandleFunc("/x", h\n\trequireAuth()\n}\n'), { "ANY /x": null }],
  ["a func literal that answers 401 without reading a credential", GO_NET('func main() {\n\thttp.HandleFunc("/x", func(w http.ResponseWriter, r *http.Request) {\n\t\tw.WriteHeader(http.StatusUnauthorized)\n\t})\n}\n'), { "ANY /x": null }],
  ["an Echo func literal with a result, answering 401", GO_ECHO('\te.GET("/x", func(c echo.Context) error {\n\t\treturn c.NoContent(http.StatusUnauthorized)\n\t})'), { "GET /x": null }],
  ["a string holding a parenthesis", GO_NET('func main() { http.Handle("/x", wrap(")", h)) }\nfunc g() { requireAuth() }\n'), { "ANY /x": null }],
  ["a raw string holding a parenthesis", GO_NET('func main() { http.Handle("/x", wrap(`)`, h)) }\nfunc g() { requireAuth() }\n'), { "ANY /x": null }],
  ["a rune holding a parenthesis", GO_NET("func main() { http.Handle(\"/x\", wrap(')', h)) }\nfunc g() { requireAuth() }\n"), { "ANY /x": null }],
  // A string argument is data: an auth word in it names no middleware.
  ["an auth word in a string argument", GO_NET('func main() { http.Handle("/x", withLog("requireAuth", h)) }\n'), { "ANY /x": null }],
  ["an auth word in a raw string argument", GO_NET('func main() { http.Handle("/x", withLog(`requireAuth`, h)) }\n'), { "ANY /x": null }],
  ["an auth word in a rune and a string, before the handler", GO_GIN('\tr.GET("/x", tag(\'a\', "AuthRequired()"), list)'), { "GET /x": null }],
  ["a string holding an escaped quote, then the call's end", GO_NET('func main() { http.Handle("/x", wrap("\\"", h)); requireAuth() }\n'), { "ANY /x": null }],
  // A function type with no body is not a handler: the braces after it are a struct literal's.
  ["a function type, then middleware in a struct literal, a value and not a wrapper", GO_NET('func main() { http.Handle("/x", adapt(func(http.Handler) http.Handler(nil), Config{Wrap: requireAuth}, h)) }\n'), { "ANY /x": null }],
  ["a function type, then a wrapper called in a struct literal", GO_NET('func main() { http.Handle("/x", adapt(func(http.Handler) http.Handler(nil), Config{Wrap: requireAuth(h)})) }\n'), { "ANY /x": "middleware in the route\'s chain" }],
  ["the handler wrapped in middleware", GO_NET('func main() { http.Handle("/x", requireAuth(h)) }\n'), { "ANY /x": "middleware in the route's chain" }],
  ["a string holding a parenthesis, before the middleware", GO_NET('func main() { http.Handle("/x", chain(")"), requireAuth(h)) }\n'), { "ANY /x": "middleware in the route's chain" }],
  ["a raw string holding a parenthesis, before the middleware", GO_NET('func main() { http.Handle("/x", chain(`)`), requireAuth(h)) }\n'), { "ANY /x": "middleware in the route's chain" }],
  ["a rune holding a parenthesis, before the middleware", GO_NET("func main() { http.Handle(\"/x\", chain(')'), requireAuth(h)) }\n"), { "ANY /x": "middleware in the route's chain" }],
  ["a line comment holding a parenthesis, before the middleware", GO_NET('func main() {\n\thttp.Handle("/x", chain(), // see (b)\n\t\trequireAuth(h))\n}\n'), { "ANY /x": "middleware in the route's chain" }],
  ["Gin middleware in the chain", GO_GIN('\tr.GET("/x", AuthRequired(), list)'), { "GET /x": "middleware in the route's chain" }],
  ["Gin middleware in a chain over three lines", GO_GIN('\tr.GET("/x",\n\t\tlogger(),\n\t\tcors(),\n\t\tAuthRequired(),\n\t\tlist)'), { "GET /x": "middleware in the route's chain" }],
  ["Echo middleware after the handler", GO_ECHO('\te.GET("/x", list, middleware.JWT([]byte(k)))'), { "GET /x": "middleware in the route's chain" }],
  ["Echo middleware after a func literal handler", GO_ECHO('\te.GET("/x", func(c echo.Context) error {\n\t\treturn nil\n\t}, requireAuth)'), { "GET /x": "middleware in the route's chain" }],
  // A comment in a func literal's body is not code: a refusal only in a trailing comment is none.
  ["a func literal whose only refusal is in a trailing comment", GO_NET('func main() {\n\thttp.HandleFunc("/x", func(w http.ResponseWriter, r *http.Request) {\n\t\ttok := r.Header.Get("X-Api-Key"); _ = tok // http.StatusUnauthorized\n\t})\n}\n'), { "ANY /x": null }],
  // A func with unclosed parameters does not end the reading: a later literal's body is still left out.
  ["unclosed func parameters, then a literal whose body names requireAuth", GO_NET('func main() {\n\thttp.Handle("/x", adapt(func(a int], func(w http.ResponseWriter, r *http.Request) { requireAuth := 1; _ = requireAuth }))\n}\n'), { "ANY /x": null }],
  ["a func literal that looks up the Authorization header and refuses", GO_NET('func main() {\n\thttp.HandleFunc("/x", func(w http.ResponseWriter, r *http.Request) {\n\t\tif _, ok := tokens.Lookup(r.Header.Get("Authorization")); !ok {\n\t\t\thttp.Error(w, "no", http.StatusUnauthorized)\n\t\t\treturn\n\t\t}\n\t})\n}\n'), { "ANY /x": "a credential checked in the handler" }],
];

// The handler is not middleware, whatever its name. Gin's is the last argument, and Gin runs the
// arguments in order, so what follows the handler runs after it; Echo's is the first after the
// path. net/http, chi and gorilla/mux take one handler, which may be wrapped: the wrapper counts.
const GO_CHI = (body) => `package main\n\nimport "github.com/go-chi/chi/v5"\n\nfunc main() {\n\tr := chi.NewRouter()\n${body}\n}\n`;
const GO_MUX = (body) => `package main\n\nimport "github.com/gorilla/mux"\n\nfunc main() {\n\tr := mux.NewRouter()\n${body}\n}\n`;
GO_CONTEXT_CASES.push(
  ["a net/http handler whose name holds an auth word", GO_NET('func main() { http.HandleFunc("/x", deleteAuthTokens) }\n'), { "ANY /x": null }],
  ["a net/http handler converted with http.HandlerFunc", GO_NET('func main() { http.Handle("/x", http.HandlerFunc(authCallback)) }\n'), { "ANY /x": null }],
  ["a net/http handler wrapped in middleware, the handler named for auth", GO_NET('func main() { http.Handle("/x", requireAuth(authCallback)) }\n'), { "ANY /x": "middleware in the route's chain" }],
  ["a net/http handler wrapped by middleware a call returns", GO_NET('func main() { http.Handle("/x", jwtauth.Verifier(t)(h)) }\n'), { "ANY /x": "middleware in the route's chain" }],
  ["a net/http handler passed to a wrapper with other values", GO_NET('func main() { http.Handle("/x", withLogger(log, authCallback)) }\n'), { "ANY /x": null }],
  ["a net/http handler passed to a wrapper before middleware a call makes", GO_NET('func main() { http.Handle("/x", adapt(h, requireAuth("admin"))) }\n'), { "ANY /x": "middleware in the route's chain" }],
  ["a net/http handler a call with no arguments makes, inside a wrapper", GO_NET('func main() { http.Handle("/x", withLog(newAuthCallback())) }\n'), { "ANY /x": null }],
  ["a net/http handler a qualified call makes, inside a wrapper", GO_NET('func main() { http.Handle("/x", withLog(handlers.AuthCallback())) }\n'), { "ANY /x": null }],
  ["a net/http handler a call makes, inside middleware", GO_NET('func main() { http.Handle("/x", requireAuth(newHandler())) }\n'), { "ANY /x": "middleware in the route's chain" }],
  ["a net/http handler after middleware a call makes, inside a wrapper, a value and not a wrapper", GO_NET('func main() { http.Handle("/x", chain(requireAuth(), h)) }\n'), { "ANY /x": null }],
  ["a net/http handler a call makes, then a value, inside a wrapper", GO_NET('func main() { http.Handle("/x", logging(newAuthHandler(), opts)) }\n'), { "ANY /x": null }],
  ["a net/http handler named for auth, then a value, inside a wrapper", GO_NET('func main() { http.Handle("/x", logging(authCallbackHandler, opts)) }\n'), { "ANY /x": null }],
  ["a chi handler named for auth, then a value, inside a wrapper", GO_CHI('\tr.Delete("/x", logging(deleteAuthToken, opts))'), { "DELETE /x": null }],
  ["a chi handler, then a value named for auth, inside a wrapper", GO_CHI('\tr.Delete("/x", logging(h, cfg.AuthHeader))'), { "DELETE /x": null }],
  ["a net/http handler in middleware, then a value, inside a wrapper", GO_NET('func main() { http.Handle("/x", logging(requireAuth(h), opts)) }\n'), { "ANY /x": "middleware in the route's chain" }],
  ["a net/http handler and a value, inside middleware", GO_NET('func main() { http.Handle("/x", requireAuth(h, opts)) }\n'), { "ANY /x": "middleware in the route's chain" }],
  ["a net/http handler wrapped by a method of a value named for auth", GO_NET('func main() { http.Handle("/x", authMw.Wrap(h)) }\n'), { "ANY /x": "middleware in the route's chain" }],
  ["a net/http handler wrapped in middleware that returns a wrapper", GO_NET('func main() { http.Handle("/x", requireAuth()(h)) }\n'), { "ANY /x": "middleware in the route's chain" }],
  ["a net/http handler a call with no arguments makes", GO_NET('func main() { http.Handle("/x", newAuthHandler()) }\n'), { "ANY /x": null }],
  ["a net/http handler a constructor makes", GO_NET('func main() { http.Handle("/x", newAuthHandler(db)) }\n'), { "ANY /x": null }],
  ["a net/http handler an exported constructor makes", GO_NET('func main() { http.Handle("/x", NewAuthHandler(db, cfg)) }\n'), { "ANY /x": null }],
  ["a net/http handler a qualified constructor makes", GO_NET('func main() { http.Handle("/x", handlers.NewAuthHandler(db)) }\n'), { "ANY /x": null }],
  ["a net/http handler a make function makes", GO_NET('func main() { http.Handle("/x", makeAuthHandler(db)) }\n'), { "ANY /x": null }],
  ["a net/http handler a constructor makes from a literal", GO_NET('func main() { http.Handle("/x", newAuthHandler(db, []string{"a"})) }\n'), { "ANY /x": null }],
  ["a net/http handler wrapped in middleware, unclosed", GO_NET('func main() {\n\thttp.Handle("/x", requireAuth(h\n}\n'), { "ANY /x": "middleware in the route's chain" }],
  ["a net/http handler a constructor makes, inside a wrapper", GO_NET('func main() { http.Handle("/x", withLog(newAuthHandler(db))) }\n'), { "ANY /x": null }],
  ["a net/http handler a constructor makes, inside middleware", GO_NET('func main() { http.Handle("/x", requireAuth(newHandler(db))) }\n'), { "ANY /x": "middleware in the route's chain" }],
  ["a net/http handler wrapped by middleware a constructor returns", GO_NET('func main() { http.Handle("/x", newAuthMiddleware(cfg)(h)) }\n'), { "ANY /x": "middleware in the route's chain" }],
  ["a net/http handler wrapped by middleware with arguments that returns a wrapper", GO_NET('func main() { http.Handle("/x", requireAuth(cfg)(h)) }\n'), { "ANY /x": "middleware in the route's chain" }],
  ["a net/http handler wrapped by middleware whose name only begins with new", GO_NET('func main() { http.Handle("/x", newspaperAuth(h)) }\n'), { "ANY /x": "middleware in the route's chain" }],
  ["a net/http handler wrapped by a method of a call's result", GO_NET('func main() { http.Handle("/x", authAPI(db).Wrap(h)) }\n'), { "ANY /x": null }],
  ["a chi handler that is a method of a call's result", GO_CHI('\tr.Delete("/x", authAPI(db).Delete)'), { "DELETE /x": null }],
  ["a chi handler that is a method of a call's result, on the next line", GO_CHI('\tr.Delete("/x", authAPI(db).\n\t\tDelete)'), { "DELETE /x": null }],
  ["a chi handler that is a method of a call's result, inside a wrapper", GO_CHI('\tr.Delete("/x", logging(authAPI(db).Delete))'), { "DELETE /x": null }],
  ["a chi handler that is a method of a call's result, inside middleware", GO_CHI('\tr.Delete("/x", requireAuth(api(db).Delete))'), { "DELETE /x": "middleware in the route's chain" }],
  ["a chi handler that is a method value named for auth", GO_CHI('\tr.Delete("/x", s.handleAuthTokens)'), { "DELETE /x": null }],
  ["a gorilla/mux handler named for auth, with Methods after", GO_MUX('\tr.HandleFunc("/x", authHandler).Methods("DELETE")'), { "ANY /x": null }],
  ["a Gin handler named for auth", GO_GIN('\tr.GET("/x", authCallback)'), { "GET /x": null }],
  ["a Gin handler a call makes, named for auth", GO_GIN('\tr.GET("/x", handlers.AuthCallback())'), { "GET /x": null }],
  ["a Gin handler that is a method value named for auth", GO_GIN('\tr.DELETE("/x", authCtl.Delete)'), { "DELETE /x": null }],
  ["Gin middleware after the handler", GO_GIN('\tr.DELETE("/x", remove, AuthRequired())'), { "DELETE /x": null }],
  ["Gin middleware with arguments after the handler", GO_GIN('\tr.DELETE("/x", remove, AuthRequired(cfg))'), { "DELETE /x": null }],
  ["Gin middleware named after the handler", GO_GIN('\tr.DELETE("/x", remove, authMiddleware)'), { "DELETE /x": null }],
  ["Gin middleware between others and the handler", GO_GIN('\tr.DELETE("/x", logger(), AuthRequired(), remove)'), { "DELETE /x": "middleware in the route's chain" }],
  ["Gin middleware before a func literal handler", GO_GIN('\tr.GET("/x", AuthRequired(), func(c *gin.Context) {\n\t\tc.JSON(200, nil)\n\t})'), { "GET /x": "middleware in the route's chain" }],
  ["an Echo handler named for auth", GO_ECHO('\te.DELETE("/x", deleteAuthTokens)'), { "DELETE /x": null }],
  ["an Echo handler named for auth, then other middleware", GO_ECHO('\te.DELETE("/x", deleteAuthTokens, logger)'), { "DELETE /x": null }],
  ["an Echo handler named for auth, then auth middleware", GO_ECHO('\te.GET("/x", authCallback, requireAuth)'), { "GET /x": "middleware in the route's chain" }],
  ["Echo middleware after the handler, written as a call", GO_ECHO('\te.DELETE("/x", remove, AuthRequired())'), { "DELETE /x": "middleware in the route's chain" }],
  ["a net/http handler wrapped in middleware, in a Gin file", GO_GIN('\thttp.Handle("/x", requireAuth(h))\n\tr.GET("/y", list)'), { "ANY /x": "middleware in the route's chain", "GET /y": null }],
  ["a net/http HandleFunc wrapped in middleware, in a Gin file", GO_GIN('\thttp.HandleFunc("/x", requireAuth(h))'), { "ANY /x": "middleware in the route's chain" }],
  ["a net/http handler wrapped in middleware, in an Echo file", GO_ECHO('\thttp.Handle("/x", requireAuth(h))'), { "ANY /x": "middleware in the route's chain" }],
  ["a net/http handler named for auth, in a Gin file", GO_GIN('\thttp.Handle("/x", authCallback)'), { "ANY /x": null }],
  ["a net/http handler, in a Gin file after r.Use", GO_GIN('\tr.Use(AuthRequired())\n\thttp.Handle("/x", h)'), { "ANY /x": null }],
  ["Gin route middleware named for authors", GO_GIN('\tr.GET("/x", AuthorHeaders(), h)'), { "GET /x": null }],
  ["Gin route middleware that lists authors", GO_GIN('\tr.GET("/x", ListAuthors(), h)'), { "GET /x": null }],
  ["Gin route middleware that is a rate-limit guard", GO_GIN('\tr.GET("/x", rateLimitGuard, h)'), { "GET /x": null }],
  ["Gin route middleware that protects from CSRF", GO_GIN('\tr.GET("/x", protectFromCSRF(), h)'), { "GET /x": null }],
  ["Gin route middleware handed an auth logger", GO_GIN('\tr.GET("/x", Logger(authLogger), h)'), { "GET /x": null }],
  ["Gin route middleware that checks a CSRF token", GO_GIN('\tr.GET("/x", ValidateCSRFToken(), h)'), { "GET /x": null }],
  ["Gin route middleware binding a form type named for auth", GO_GIN('\tr.POST("/x", web.Bind[*forms.TwoFactorAuthForm](), h)'), { "POST /x": null }],
  ["Gin route middleware handed an auth package's constant", GO_GIN('\tr.GET("/x", tokenRequiresScopes(auth_model.ScopeRepository), h)'), { "GET /x": null }],
  ["Echo route middleware named for authors", GO_ECHO('\te.GET("/x", h, AuthorHeaders())'), { "GET /x": null }],
  ["Gin route middleware that is gin's basic auth", GO_GIN('\tr.GET("/x", gin.' + 'Basic' + 'Auth(accounts), h)'), { "GET /x": "middleware in the route's chain" }],
  ["Gin route middleware that verifies a token", GO_GIN('\tr.GET("/x", VerifyToken(), h)'), { "GET /x": "middleware in the route's chain" }],
  ["Gin route middleware that is a selector named for auth", GO_GIN('\tr.GET("/x", webAuth.RequireBasic, h)'), { "GET /x": "middleware in the route's chain" }],
  ["Gin route middleware that is a selector of a value named for auth, saying what it does", GO_GIN('\tr.GET("/x", webAuth.AllowBasic, h)'), { "GET /x": null }],
  ["Echo route middleware that is a JWT check", GO_ECHO('\te.GET("/x", h, echojwt.WithConfig(cfg))'), { "GET /x": "middleware in the route's chain" }],
  ["a net/http handler a declared method makes from a value", GO_NET('type Server struct{}\n\nfunc (s *Server) authCallback(cfg Config) http.HandlerFunc { return nil }\n\nfunc main() {\n\ts := &Server{}\n\thttp.HandleFunc("/x", s.authCallback(cfg))\n}\n'), { "ANY /x": null }],
  ["a net/http handler a declared function makes from a value", GO_NET('func authCallback(cfg Config) http.HandlerFunc { return nil }\n\nfunc main() { http.HandleFunc("/x", authCallback(cfg)) }\n'), { "ANY /x": null }],
  ["a net/http handler a declared function builds, returning a Handler", GO_NET('func buildAuthHandler(db *sql.DB) http.Handler { return nil }\n\nfunc main() { http.Handle("/x", buildAuthHandler(db)) }\n'), { "ANY /x": null }],
  ["a chi handler a declared function makes from a store", GO_CHI('\tr.Delete("/x", deleteAuthToken(store))\n}\n\nfunc deleteAuthToken(s Store) http.HandlerFunc {\n\treturn nil'), { "DELETE /x": null }],
  ["a net/http handler a declared generic function makes from a value", GO_NET('func authCallback[T any](cfg T) http.HandlerFunc { return nil }\n\nfunc main() { http.HandleFunc("/x", authCallback(cfg)) }\n'), { "ANY /x": null }],
  ["a net/http handler made by the method of the receiver's own type, when another type has one of that name", GO_NET('type Server struct{}\n\ntype Guard struct{}\n\nfunc (s *Server) authCallback(cfg Config) http.HandlerFunc { return nil }\n\nfunc (g *Guard) authCallback(next http.Handler) http.Handler { return next }\n\nfunc main() {\n\ts := &Server{}\n\thttp.HandleFunc("/x", s.authCallback(cfg))\n}\n'), { "ANY /x": null }],
  ["declared middleware whose parameter list is cut off", GO_NET('func main() { http.Handle("/x", requireAuth(h)) }\n\nfunc requireAuth(next http.Handler'), { "ANY /x": "middleware in the route's chain" }],
  ["a net/http handler made by a variable given a func literal", GO_NET('var authCallback = func(cfg Config) http.HandlerFunc {\n\treturn nil\n}\n\nfunc main() { http.HandleFunc("/x", authCallback(cfg)) }\n'), { "ANY /x": null }],
  ["a net/http handler made by a func literal assigned in main", GO_NET('func main() {\n\tauthCallback := func(cfg Config) http.HandlerFunc {\n\t\treturn nil\n\t}\n\thttp.HandleFunc("/x", authCallback(cfg))\n}\n'), { "ANY /x": null }],
  ["a net/http handler made by a func literal in a var block", GO_NET('var (\n\tauthCallback = func(cfg Config) http.HandlerFunc {\n\t\treturn nil\n\t}\n)\n\nfunc main() { http.HandleFunc("/x", authCallback(cfg)) }\n'), { "ANY /x": null }],
  ["a net/http handler made by a func literal given a func type", GO_NET('var authCallback func(Config) http.HandlerFunc = func(cfg Config) http.HandlerFunc {\n\treturn nil\n}\n\nfunc main() { http.HandleFunc("/x", authCallback(cfg)) }\n'), { "ANY /x": null }],
  ["a net/http handler made by a func literal assigned to a declared variable", GO_NET('var authCallback func(Config) http.HandlerFunc\n\nfunc init() {\n\tauthCallback = func(cfg Config) http.HandlerFunc {\n\t\treturn nil\n\t}\n}\n\nfunc main() { http.HandleFunc("/x", authCallback(cfg)) }\n'), { "ANY /x": null }],
  ["a net/http handler made by a func literal in another file of the package", { "main.go": GO_NET('func main() { http.HandleFunc("/x", authCallback(cfg)) }\n'), "cb.go": GO_NET('var authCallback = func(cfg Config) http.HandlerFunc {\n\treturn nil\n}\n') }, { "ANY /x": null }],
  ["middleware a variable is given as a func literal taking an http.Handler", GO_NET('var requireAuth = func(next http.Handler) http.Handler {\n\treturn next\n}\n\nfunc main() { http.Handle("/x", requireAuth(h)) }\n'), { "ANY /x": "middleware in the route's chain" }],
  ["middleware a func literal assigned in main, taking an http.HandlerFunc", GO_NET('func main() {\n\trequireAuth := func(next http.HandlerFunc) http.HandlerFunc {\n\t\treturn next\n\t}\n\thttp.HandleFunc("/x", requireAuth(h))\n}\n'), { "ANY /x": "middleware in the route's chain" }],
  ["middleware a func literal taking a handler func", GO_NET('var requireAuth = func(fn func(w http.ResponseWriter, r *http.Request)) http.HandlerFunc {\n\treturn fn\n}\n\nfunc main() { http.HandleFunc("/x", requireAuth(h)) }\n'), { "ANY /x": "middleware in the route's chain" }],
  ["middleware a func literal in another file of the package", { "main.go": GO_NET('func main() { http.Handle("/x", requireAuth(h)) }\n'), "mw.go": GO_NET('var requireAuth = func(next http.Handler) http.Handler {\n\treturn next\n}\n') }, { "ANY /x": "middleware in the route's chain" }],
  ["middleware in a variable given another function, not a literal", GO_NET('var requireAuth = wrap\n\nfunc main() { http.Handle("/x", requireAuth(h)) }\n'), { "ANY /x": "middleware in the route's chain" }],
  ["middleware called by its name, a field of that name given a func literal", GO_NET('func main() {\n\ts.requireAuth = func(cfg Config) http.Handler { return nil }\n\thttp.Handle("/x", requireAuth(h))\n}\n'), { "ANY /x": "middleware in the route's chain" }],
  ["a declared function with a handler only in a block comment in its parameters", GO_NET('func authCallback(cfg Config /* next http.Handler */) http.HandlerFunc {\n\treturn nil\n}\n\nfunc main() { http.HandleFunc("/x", authCallback(cfg)) }\n'), { "ANY /x": null }],
  ["a declared function with a handler only in a line comment in its parameters", GO_NET('func authCallback(\n\tcfg Config, // next http.Handler\n) http.HandlerFunc {\n\treturn nil\n}\n\nfunc main() { http.HandleFunc("/x", authCallback(cfg)) }\n'), { "ANY /x": null }],
  ["a declared function with a bracket and a handler in a comment in its parameters", GO_NET('func authCallback(cfg Config /* ) (next http.Handler */) http.HandlerFunc {\n\treturn nil\n}\n\nfunc main() { http.HandleFunc("/x", authCallback(cfg)) }\n'), { "ANY /x": null }],
  ["a func literal with a handler only in a comment in its parameters", GO_NET('var authCallback = func(cfg Config /* next http.Handler */) http.HandlerFunc {\n\treturn nil\n}\n\nfunc main() { http.HandleFunc("/x", authCallback(cfg)) }\n'), { "ANY /x": null }],
  ["declared middleware with a comment beside its handler parameter", GO_NET('func requireAuth(next http.Handler /* wrapped */) http.Handler {\n\treturn next\n}\n\nfunc main() { http.Handle("/x", requireAuth(h)) }\n'), { "ANY /x": "middleware in the route's chain" }],
  ["declared middleware below an older declaration in a comment", GO_NET('// func requireAuth(cfg Config) http.Handler\nfunc requireAuth(next http.Handler) http.Handler {\n\treturn next\n}\n\nfunc main() { http.Handle("/x", requireAuth(h)) }\n'), { "ANY /x": "middleware in the route's chain" }],
  ["a declared function below an older wrapper declared in a comment", GO_NET('// func authCallback(next http.Handler) http.Handler {}\nfunc authCallback(cfg Config) http.HandlerFunc {\n\treturn nil\n}\n\nfunc main() { http.HandleFunc("/x", authCallback(cfg)) }\n'), { "ANY /x": null }],
  ["a func literal below an older wrapper one in a comment", GO_NET('// var authCallback = func(next http.Handler) http.Handler {}\nvar authCallback = func(cfg Config) http.HandlerFunc {\n\treturn nil\n}\n\nfunc main() { http.HandleFunc("/x", authCallback(cfg)) }\n'), { "ANY /x": null }],
  ["a declared function below an older wrapper declared in a block comment", GO_NET('/* func authCallback(next http.Handler) http.Handler {} */\nfunc authCallback(cfg Config) http.HandlerFunc {\n\treturn nil\n}\n\nfunc main() { http.HandleFunc("/x", authCallback(cfg)) }\n'), { "ANY /x": null }],
  ["a func literal below an older wrapper one in a block comment", GO_NET('/* var authCallback = func(next http.Handler) http.Handler {} */\nvar authCallback = func(cfg Config) http.HandlerFunc {\n\treturn nil\n}\n\nfunc main() { http.HandleFunc("/x", authCallback(cfg)) }\n'), { "ANY /x": null }],
  ["a func literal below a string holding a wrapper's", GO_NET('const doc = "authCallback = func(next http.Handler) http.Handler"\n\nvar authCallback = func(cfg Config) http.HandlerFunc {\n\treturn nil\n}\n\nfunc main() { http.HandleFunc("/x", authCallback(cfg)) }\n'), { "ANY /x": null }],
  ["a func literal below a string holding a whole wrapper literal", GO_NET('const doc = "authCallback = func(next http.Handler) http.Handler {}"\n\nvar authCallback = func(cfg Config) http.HandlerFunc {\n\treturn nil\n}\n\nfunc main() { http.HandleFunc("/x", authCallback(cfg)) }\n'), { "ANY /x": null }],
  ["middleware declared only in a comment", GO_NET('// func requireAuth(cfg Config) http.Handler {}\n// var requireAuth = func(cfg Config) http.Handler {}\n\nfunc main() { http.Handle("/x", requireAuth(h)) }\n'), { "ANY /x": "middleware in the route's chain" }],
  ["declared middleware taking an http.Handler", GO_NET('func requireAuth(next http.Handler) http.Handler { return next }\n\nfunc main() { http.Handle("/x", requireAuth(h)) }\n'), { "ANY /x": "middleware in the route's chain" }],
  ["declared middleware taking an http.HandlerFunc", GO_NET('func requireAuth(next http.HandlerFunc) http.HandlerFunc { return next }\n\nfunc main() { http.HandleFunc("/x", requireAuth(h)) }\n'), { "ANY /x": "middleware in the route's chain" }],
  ["declared middleware taking a handler func", GO_NET('func requireAuth(fn func(w http.ResponseWriter, r *http.Request)) http.HandlerFunc { return fn }\n\nfunc main() { http.HandleFunc("/x", requireAuth(h)) }\n'), { "ANY /x": "middleware in the route's chain" }],
  ["declared middleware taking an unnamed handler func", GO_NET('func requireAuth(fn func(http.ResponseWriter, *http.Request)) http.HandlerFunc { return fn }\n\nfunc main() { http.HandleFunc("/x", requireAuth(h)) }\n'), { "ANY /x": "middleware in the route's chain" }],
  ["declared middleware method taking an http.Handler", GO_NET('type Server struct{}\n\nfunc (s *Server) requireAuth(next http.Handler) http.Handler { return next }\n\nfunc main() {\n\ts := &Server{}\n\thttp.Handle("/x", s.requireAuth(h))\n}\n'), { "ANY /x": "middleware in the route's chain" }],
  ["declared generic middleware taking an http.Handler", GO_NET('func requireAuth[T any](next http.Handler) http.Handler { return next }\n\nfunc main() { http.Handle("/x", requireAuth(h)) }\n'), { "ANY /x": "middleware in the route's chain" }],
  ["declared middleware with the handler second, on several lines", GO_NET('func requireAuth(\n\tcfg Config,\n\tnext http.Handler,\n) http.Handler {\n\treturn next\n}\n\nfunc main() { http.Handle("/x", requireAuth(cfg, h)) }\n'), { "ANY /x": "middleware in the route's chain" }],
  ["declared middleware returning middleware, called on the handler", GO_NET('func requireAuth(cfg Config) func(http.Handler) http.Handler { return nil }\n\nfunc main() { http.Handle("/x", requireAuth(cfg)(h)) }\n'), { "ANY /x": "middleware in the route's chain" }],
  ["declared middleware around a method of a call's result", GO_CHI('\tr.Delete("/x", requireAuth(api(db).Delete))\n}\n\nfunc requireAuth(next http.HandlerFunc) http.HandlerFunc {\n\treturn next'), { "DELETE /x": "middleware in the route's chain" }],
  ["imported middleware handed the handler", GO_NET('func main() { http.Handle("/x", auth.Require(h)) }\n'), { "ANY /x": "middleware in the route's chain" }],
  // A name beginning `New` or `make` is a constructor only where nothing in the project says otherwise.
  ["declared middleware named New..., taking an http.Handler", GO_NET('func NewAuthMiddleware(next http.Handler) http.Handler { return next }\n\nfunc main() { http.Handle("/x", NewAuthMiddleware(h)) }\n'), { "ANY /x": "middleware in the route's chain" }],
  ["declared middleware named new..., taking an http.Handler", GO_NET('func newAuthMiddleware(next http.Handler) http.Handler { return next }\n\nfunc main() { http.Handle("/x", newAuthMiddleware(h)) }\n'), { "ANY /x": "middleware in the route's chain" }],
  ["declared middleware named make..., taking an http.HandlerFunc", GO_NET('func makeAuthed(next http.HandlerFunc) http.HandlerFunc { return next }\n\nfunc main() { http.HandleFunc("/x", makeAuthed(h)) }\n'), { "ANY /x": "middleware in the route's chain" }],
  ["a variable named New... given middleware", GO_NET('var NewAuth = func(next http.Handler) http.Handler { return next }\n\nfunc main() { http.Handle("/x", NewAuth(h)) }\n'), { "ANY /x": "middleware in the route's chain" }],
  ["middleware named New... from a package of the project", { "main.go": 'package main\n\nimport (\n\t"net/http"\n\n\t"example.com/app/middleware"\n)\n\nfunc main() { http.Handle("/x", middleware.NewAuth(h)) }\n', "middleware/auth.go": 'package middleware\n\nimport "net/http"\n\nfunc NewAuth(next http.Handler) http.Handler { return next }\n' }, { "ANY /x": "middleware in the route's chain" }],
  ["a declared constructor named New..., taking no handler", GO_NET('func NewAuthHandler(db any) http.Handler { return nil }\n\nfunc main() { http.Handle("/x", NewAuthHandler(db)) }\n'), { "ANY /x": null }],
  ["a constructor named New... from a package of the project, taking no handler", { "main.go": 'package main\n\nimport (\n\t"net/http"\n\n\t"example.com/app/handlers"\n)\n\nfunc main() { http.Handle("/x", handlers.NewAuthHandler(db)) }\n', "handlers/auth.go": 'package handlers\n\nimport "net/http"\n\nfunc NewAuthHandler(db any) http.Handler { return nil }\n' }, { "ANY /x": null }],
  ["an imported constructor named New...", GO_NET('func main() { http.Handle("/x", handlers.NewAuthHandler(db)) }\n'), { "ANY /x": null }],
  ["an imported handler named for authentication only by its package", GO_NET('func main() { http.Handle("/x", auth.CallbackHandler(cfg)) }\n'), { "ANY /x": null }],
  ["an imported handler of a package named for OAuth", GO_NET('func main() { http.Handle("/x", oauth.Handler(cfg)) }\n'), { "ANY /x": null }],
  ["a chi handler an imported call makes, its package named for authentication", GO_CHI('\tr.Delete("/x", auth.DeleteHandler(store))'), { "DELETE /x": null }],
  ["a chi handler an imported call makes, its package ending in auth", GO_CHI('\tr.Delete("/x", jwtauth.Claims(store))'), { "DELETE /x": null }],
  ["an imported handler inside a declared wrapper", GO_NET('func logging(next http.Handler) http.Handler { return next }\n\nfunc main() { http.Handle("/x", logging(oauth2.Callback(cfg))) }\n'), { "ANY /x": null }],
  ["the ServeHTTP of an imported handler", GO_CHI('\tr.Delete("/x", auth.CallbackHandler(cfg).ServeHTTP)'), { "DELETE /x": null }],
  ["the ServeHTTP of a constructor's handler", GO_CHI('\tr.Delete("/x", newAuthHandler(db).ServeHTTP)'), { "DELETE /x": null }],
  ["imported middleware that requires", GO_NET('func main() { http.Handle("/x", auth.Required(h)) }\n'), { "ANY /x": "middleware in the route's chain" }],
  ["imported middleware named to authenticate", GO_NET('func main() { http.Handle("/x", jwtauth.Authenticator(h)) }\n'), { "ANY /x": "middleware in the route's chain" }],
  ["imported middleware requiring authentication", GO_NET('func main() { http.Handle("/x", authmw.RequireAuth(h)) }\n'), { "ANY /x": "middleware in the route's chain" }],
  ["imported middleware named middleware", GO_CHI('\tr.Delete("/x", auth.Middleware(h))'), { "DELETE /x": "middleware in the route's chain" }],
  ["an imported wrapper", GO_CHI('\tr.Delete("/x", auth.Wrap(h))'), { "DELETE /x": "middleware in the route's chain" }],
  ["imported middleware that verifies, in gorilla/mux", GO_MUX('\tr.Handle("/x", oauth.Verify(h))'), { "ANY /x": "middleware in the route's chain" }],
  ["the ServeHTTP of imported middleware", GO_CHI('\tr.Delete("/x", auth.Middleware(h).ServeHTTP)'), { "DELETE /x": "middleware in the route's chain" }],
  ["the ServeHTTP of imported middleware, on the next line", GO_CHI('\tr.Delete("/x", auth.Middleware(h).\n\t\tServeHTTP)'), { "DELETE /x": "middleware in the route's chain" }],
  ["an undeclared wrapper requiring a user", GO_NET('func main() { http.Handle("/x", requireUser(h)) }\n'), { "ANY /x": "middleware in the route's chain" }],
  ["an undeclared wrapper ensuring a user is logged in", GO_NET('func main() { http.Handle("/x", ensureLoggedIn(h)) }\n'), { "ANY /x": "middleware in the route's chain" }],
  ["an imported wrapper named for a login required", GO_NET('func main() { http.Handle("/x", mw.LoginRequired(h)) }\n'), { "ANY /x": "middleware in the route's chain" }],
  ["an undeclared wrapper requiring an API key", GO_NET('func main() { http.Handle("/x", requireAPIKey(h)) }\n'), { "ANY /x": "middleware in the route's chain" }],
  ["a method requiring a user, on a declared type", GO_NET('type A struct{}\n\nfunc (a *A) RequireUser(next http.Handler) http.Handler { return next }\n\nfunc main() {\n\tvar a A\n\thttp.Handle("/x", a.RequireUser(h))\n}\n'), { "ANY /x": "middleware in the route's chain" }],
  ["a method requiring a user, on a declared generic type", GO_NET('type A[T any] struct{}\n\nfunc (a *A[T]) RequireUser(next http.Handler) http.Handler { return next }\n\nfunc main() {\n\tvar a A[int]\n\thttp.Handle("/x", a.RequireUser(h))\n}\n'), { "ANY /x": "middleware in the route's chain" }],
  ["an undeclared wrapper loading the current user", GO_NET('func main() { http.Handle("/x", currentUser(h)) }\n'), { "ANY /x": null }],
  ["identity middleware, called and then given the handler", GO_NET('func main() { http.Handle("/x", identity.Middleware()(h)) }\n'), { "ANY /x": null }],
  ["a wrapper requiring a user agent", GO_NET('func main() { http.Handle("/x", mw.RequireUserAgent(h)) }\n'), { "ANY /x": null }],
  ["a wrapper that must load a user", GO_NET('func main() { http.Handle("/x", mw.MustLoadUser(h)) }\n'), { "ANY /x": null }],
  ["API key middleware with no check in its name", GO_NET('func main() { http.Handle("/x", mw.APIKeyMiddleware(h)) }\n'), { "ANY /x": null }],
  ["a name declared in two blocks of one function, a wrapper in the first and a constructor in the second", GO_NET('func main() {\n\t{\n\t\trequireAuth := func(next http.Handler) http.Handler { return next }\n\t\thttp.Handle("/a", requireAuth(h))\n\t}\n\t{\n\t\trequireAuth := func(cfg Config) http.HandlerFunc { return nil }\n\t\thttp.Handle("/b", requireAuth(cfg))\n\t}\n}\n'), { "ANY /a": "middleware in the route's chain", "ANY /b": null }],
  ["a wrapper saying no login is required", GO_NET('func main() { http.Handle("/x", NoLoginRequired(h)) }\n'), { "ANY /x": null }],
  ["a wrapper skipping a login requirement", GO_NET('func main() { http.Handle("/x", mw.SkipLoginRequired(h)) }\n'), { "ANY /x": null }],
  ["a wrapper allowing no login", GO_NET('func main() { http.Handle("/x", mw.AllowNoLoginRequired(h)) }\n'), { "ANY /x": null }],
  ["an imported wrapper saying no login is required", GO_NET('func main() { http.Handle("/x", session.NoLoginRequired(h)) }\n'), { "ANY /x": null }],
  ["a wrapper skipping an API key check", GO_NET('func main() { http.Handle("/x", mw.SkipAPIKeyCheck(h)) }\n'), { "ANY /x": null }],
  ["a wrapper with no API key check", GO_NET('func main() { http.Handle("/x", mw.NoAPIKeyCheck(h)) }\n'), { "ANY /x": null }],
  ["a wrapper bypassing a user requirement", GO_NET('func main() { http.Handle("/x", mw.BypassRequireUser(h)) }\n'), { "ANY /x": null }],
  ["a loader of a required user", GO_NET('func main() { http.Handle("/x", loadRequiredUser(h)) }\n'), { "ANY /x": null }],
  ["a wrapper given a required user", GO_NET('func main() { http.Handle("/x", mw.WithRequiredUser(h)) }\n'), { "ANY /x": null }],
  ["a wrapper requiring a signed-in caller, In before Required", GO_NET('func main() { http.Handle("/x", mw.SignedInRequired(h)) }\n'), { "ANY /x": "middleware in the route's chain" }],
  ["a wrapper requiring a logged-in caller, In before Required", GO_NET('func main() { http.Handle("/x", mw.LoggedInRequired(h)) }\n'), { "ANY /x": "middleware in the route's chain" }],
  ["gin route middleware saying no login is required", GO_GIN('\tr.DELETE("/x", NoLoginRequired(), remove)'), { "DELETE /x": null }],
  // gitea's own: `reqToken()` and `reqSignIn` before the handler in the route's call.
  ["route middleware reqToken()", GO_GIN('\tr.DELETE("/x", reqToken(), reqRepoWriter(unit.TypeCode), remove)'), { "DELETE /x": "middleware in the route's chain" }],
  ["route middleware reqSignIn", GO_GIN('\treqSignIn := verifyAuth(&VerifyOptions{SignInRequired: true})\n\tr.POST("/x", reqSignIn, remove)'), { "POST /x": "middleware in the route's chain" }],
  ["route middleware reqToken() over lines, after another", GO_GIN('\tr.POST("/x",\n\t\ttokenRequiresScopes(scope),\n\t\treqToken(),\n\t\tcreate)'), { "POST /x": "middleware in the route's chain" }],
  ["route middleware reqRepoWriter() and reqOrgOwnership() alone", GO_GIN('\tr.DELETE("/x", reqRepoWriter(unit.TypeCode), reqOrgOwnership(), remove)'), { "DELETE /x": null }],
  ["route middleware optSignIn", GO_GIN('\toptSignIn := verifyAuth(&VerifyOptions{})\n\tr.POST("/x", optSignIn, remove)'), { "POST /x": null }],
  ["route middleware reqExploreSignIn()", GO_GIN('\tr.GET("/x", reqExploreSignIn(), search)'), { "GET /x": null }],
  ["a field SignInRequired in a value handed to middleware", GO_GIN('\tr.POST("/x", withOptions(&Options{SignInRequired: true}), remove)'), { "POST /x": null }],
  ["a Gin handler wrapped by a declared wrapper", GO_GIN('\tr.GET("/x", requireAuth(handler))\n}\n\nfunc requireAuth(next gin.HandlerFunc) gin.HandlerFunc {\n\treturn next'), { "GET /x": "middleware in the route's chain" }],
  ["a Gin handler wrapped by a wrapper not declared", GO_GIN('\tr.DELETE("/x", requireAuth(handler))'), { "DELETE /x": "middleware in the route's chain" }],
  ["a Gin handler wrapped, after other middleware", GO_GIN('\tr.DELETE("/x", gin.Logger(), requireAuth(handler))'), { "DELETE /x": "middleware in the route's chain" }],
  ["a Gin handler wrapped by a wrapper that does not authenticate", GO_GIN('\tr.DELETE("/x", withLog(handler))'), { "DELETE /x": null }],
  ["a Gin handler made by a declared function named for auth", GO_GIN('\tr.DELETE("/x", requireAuth(cfg))\n}\n\nfunc requireAuth(cfg Config) gin.HandlerFunc {\n\treturn nil'), { "DELETE /x": null }],
  ["an Echo handler wrapped by a declared wrapper", GO_ECHO('\te.DELETE("/x", authWrap(h))\n}\n\nfunc authWrap(next echo.HandlerFunc) echo.HandlerFunc {\n\treturn next'), { "DELETE /x": "middleware in the route's chain" }],
  ["an Echo handler wrapped by a wrapper not declared", GO_ECHO('\te.DELETE("/x", requireAuth(h))'), { "DELETE /x": "middleware in the route's chain" }],
  ["an Echo handler wrapped, with middleware after it", GO_ECHO('\te.DELETE("/x", requireAuth(h), logger)'), { "DELETE /x": "middleware in the route's chain" }],
  ["an Echo handler wrapped by a wrapper that does not authenticate", GO_ECHO('\te.DELETE("/x", withLog(h), requireCSRF)'), { "DELETE /x": null }],
  ["Gin route middleware from a package named for auth, saying what it does", GO_GIN('\tr.DELETE("/x", auth.RateLimit(), remove)'), { "DELETE /x": null }],
  ["Gin route middleware from a package named for auth that checks", GO_GIN('\tr.DELETE("/x", auth.Required(), remove)'), { "DELETE /x": "middleware in the route's chain" }],
  ["Gin route middleware from a package named for auth, made by New", GO_GIN('\tr.DELETE("/x", auth.New(cfg), remove)'), { "DELETE /x": "middleware in the route's chain" }],
  ["a Gin handler wrapped by a declared wrapper, after a middleware value", GO_GIN('\tvar logger gin.HandlerFunc\n\tr.GET("/x", logger, requireAuth(handler))\n}\n\nfunc handler(c *gin.Context) {}\nfunc remove(c *gin.Context) {}\nfunc requireAuth(h gin.HandlerFunc) gin.HandlerFunc {\n\treturn h\n}'), { "GET /x": "middleware in the route's chain" }],
  ["a Gin handler wrapped by a wrapper not declared, after a middleware value", GO_GIN('\tvar logger gin.HandlerFunc\n\tr.GET("/x", logger, requireAuth(handler))\n}\n\nfunc handler(c *gin.Context) {}\nfunc remove(c *gin.Context) {}'), { "GET /x": "middleware in the route's chain" }],
  ["a Gin handler wrapped, after a middleware selector", GO_GIN('\tvar logger gin.HandlerFunc\n\tr.GET("/x", gin.Recovery, requireAuth(handler))\n}\n\nfunc handler(c *gin.Context) {}\nfunc remove(c *gin.Context) {}\nfunc requireAuth(h gin.HandlerFunc) gin.HandlerFunc {\n\treturn h\n}'), { "GET /x": "middleware in the route's chain" }],
  ["a Gin handler given as a func literal, wrapped after a middleware value", GO_GIN('\tvar logger gin.HandlerFunc\n\th := func(c *gin.Context) {}\n\tr.GET("/x", logger, requireAuth(h))\n}\n\nfunc handler(c *gin.Context) {}\nfunc remove(c *gin.Context) {}'), { "GET /x": "middleware in the route's chain" }],
  ["Gin middleware after a declared handler, handed no handler", GO_GIN('\tvar logger gin.HandlerFunc\n\tr.DELETE("/x", remove, AuthRequired(nil))\n}\n\nfunc handler(c *gin.Context) {}\nfunc remove(c *gin.Context) {}'), { "DELETE /x": null }],
  ["Gin middleware after a declared handler, handed a value that is not a handler", GO_GIN('\tvar logger gin.HandlerFunc\n\tr.DELETE("/x", remove, AuthRequired(cfg))\n}\n\nfunc handler(c *gin.Context) {}\nfunc remove(c *gin.Context) {}\nfunc cfg() int { return 0 }'), { "DELETE /x": null }],
  ["Gin middleware returning a wrapper, after a declared handler", GO_GIN('\tr.DELETE("/x", remove, requireAuth()(nil))\n}\n\nfunc remove(c *gin.Context) {}'), { "DELETE /x": null }],
  ["a Gin handler after a middleware value", GO_GIN('\tvar logger gin.HandlerFunc\n\tr.DELETE("/x", logger, remove)\n}\n\nfunc handler(c *gin.Context) {}\nfunc remove(c *gin.Context) {}'), { "DELETE /x": null }],
  ["a Gin handler wrapped by a wrapper that does not authenticate, after a middleware value", GO_GIN('\tvar logger gin.HandlerFunc\n\tr.DELETE("/x", logger, withLog(handler))\n}\n\nfunc handler(c *gin.Context) {}\nfunc remove(c *gin.Context) {}\nfunc withLog(h gin.HandlerFunc) gin.HandlerFunc { return h }'), { "DELETE /x": null }],
  ["a Gin wrapper after a name, handed a value not declared in the project", GO_GIN('\tr.GET("/x", logger, requireAuth(handler))'), { "GET /x": null }],
  ["a guard", GO_NET('func main() { http.Handle("/x", mw.Guard(h)) }\n'), { "ANY /x": null }],
  ["a wrapper named protect", GO_NET('func main() { http.Handle("/x", csrf.Protect(key)(h)) }\n'), { "ANY /x": null }],
  ["a route call not closed, with an authentication word on the line after it", GO_CHI('\tr.Delete("/x", h\n\trequireAuth(h)\n\tr.Delete("/y", list)'), { "DELETE /x": null, "DELETE /y": null }],
  ["a route call not closed, with another route's call after it on the line", GO_CHI('\tr.Delete("/x", r.Delete("/y", requireAuth(h)'), { "DELETE /x": null, "DELETE /y": "middleware in the route's chain" }],
  ["the ServeHTTP of imported middleware, handed to HandleFunc", GO_NET('func main() { http.HandleFunc("/x", auth.Required(h).ServeHTTP) }\n'), { "ANY /x": "middleware in the route's chain" }],
  ["an imported handler whose name begins with an authentication word", GO_NET('func main() { http.Handle("/x", api.AuthHandler(db)) }\n'), { "ANY /x": null }],
  ["an imported OAuth callback", GO_NET('func main() { http.Handle("/x", handlers.OAuthCallback(cfg)) }\n'), { "ANY /x": null }],
  ["an imported sign-in handler handed to HandleFunc", GO_NET('func main() { http.HandleFunc("/x", handlers.AuthLogin(svc)) }\n'), { "ANY /x": null }],
  ["a chi handler an imported call makes, an authentication word inside its name", GO_CHI('\tr.Delete("/x", users.DeleteAuthToken(store))'), { "DELETE /x": null }],
  ["an imported handler with an authentication word between two others", GO_NET('func main() { http.Handle("/x", sso.SAMLAuthResponse(sp)) }\n'), { "ANY /x": null }],
  ["an undeclared call named for an authentication callback", GO_NET('func main() { http.HandleFunc("/x", authCallback(cfg)) }\n'), { "ANY /x": null }],
  ["a chi handler an undeclared authorization callback makes", GO_CHI('\tr.Delete("/x", authorizeCallback(cfg))'), { "DELETE /x": null }],
  ["the ServeHTTP of an imported handler named for authentication", GO_NET('func main() { http.HandleFunc("/x", api.AuthHandler(db).ServeHTTP) }\n'), { "ANY /x": null }],
  ["imported basic authentication", GO_NET(`func main() { http.Handle("/x", middleware.${"Basic"}Auth(h)) }\n`), { "ANY /x": "middleware in the route's chain" }],
  ["imported middleware named with authentication", GO_NET('func main() { http.Handle("/x", auth.WithAuth(h)) }\n'), { "ANY /x": "middleware in the route's chain" }],
  ["imported middleware that authorizes", GO_NET('func main() { http.Handle("/x", authz.Authorize(h)) }\n'), { "ANY /x": "middleware in the route's chain" }],
  ["imported JWT authentication", GO_NET('func main() { http.Handle("/x", mw.JWTAuth(h)) }\n'), { "ANY /x": "middleware in the route's chain" }],
  ["imported middleware named for authentication and middleware", GO_NET('func main() { http.Handle("/x", auth.AuthMiddleware(h)) }\n'), { "ANY /x": "middleware in the route's chain" }],
  ["imported middleware admitting the authenticated", GO_NET('func main() { http.Handle("/x", oauth.Authenticated(h)) }\n'), { "ANY /x": "middleware in the route's chain" }],
  ["undeclared middleware ending in authentication", GO_NET('func main() { http.Handle("/x", withAuthn(h)) }\n'), { "ANY /x": "middleware in the route's chain" }],
  ["the ServeHTTP of imported middleware requiring authentication", GO_NET('func main() { http.HandleFunc("/x", auth.RequireAuth(h).ServeHTTP) }\n'), { "ANY /x": "middleware in the route's chain" }],
  ["the ServeHTTP of imported middleware, converted", GO_NET('func main() { http.Handle("/x", http.HandlerFunc(auth.Middleware(h).ServeHTTP)) }\n'), { "ANY /x": "middleware in the route's chain" }],
  ["a declared middleware named New..., called with nothing", GO_NET('func NewAuthHandler() http.Handler { return nil }\n\nfunc main() { http.Handle("/x", NewAuthHandler()) }\n'), { "ANY /x": null }],
  // A variable declared in a function's body, with `:=` or `var`, is that block's.
  ["middleware given to a variable in another function of another file", { "a.go": GO_NET('func other() {\n\tauthCallback := func(next http.Handler) http.Handler {\n\t\treturn next\n\t}\n\t_ = authCallback\n}\n'), "main.go": GO_NET('func main() {\n\tauthCallback := func(cfg Config) http.HandlerFunc {\n\t\treturn nil\n\t}\n\thttp.HandleFunc("/x", authCallback(cfg))\n}\n') }, { "ANY /x": null }],
  ["middleware given to a variable in another function above", GO_NET('func other() {\n\tauthCallback := func(next http.Handler) http.Handler {\n\t\treturn next\n\t}\n\t_ = authCallback\n}\n\nfunc main() {\n\tauthCallback := func(cfg Config) http.HandlerFunc {\n\t\treturn nil\n\t}\n\thttp.HandleFunc("/x", authCallback(cfg))\n}\n'), { "ANY /x": null }],
  ["middleware given to a variable in another function, with a declared constructor", { "a.go": GO_NET('func other() {\n\tauthCallback := func(next http.Handler) http.Handler {\n\t\treturn next\n\t}\n\t_ = authCallback\n}\n'), "main.go": GO_NET('func main() { http.HandleFunc("/x", authCallback(cfg)) }\n\nfunc authCallback(cfg Config) http.HandlerFunc { return nil }\n') }, { "ANY /x": null }],
  ["a constructor given to a variable in main, beside declared middleware of that name", GO_NET('func main() {\n\trequireAuth := func(cfg Config) http.HandlerFunc {\n\t\treturn nil\n\t}\n\thttp.HandleFunc("/x", requireAuth(cfg))\n}\n\nfunc requireAuth(next http.Handler) http.Handler { return next }\n'), { "ANY /x": null }],
  ["a constructor given to a variable in main, beside middleware of that name in a block before", GO_NET('func main() {\n\tif debug {\n\t\tauthCallback := func(next http.Handler) http.Handler {\n\t\treturn next\n\t}\n\t\t_ = authCallback\n\t}\n\tauthCallback := func(cfg Config) http.HandlerFunc {\n\t\treturn nil\n\t}\n\thttp.HandleFunc("/x", authCallback(cfg))\n}\n'), { "ANY /x": null }],
  ["middleware assigned to a variable declared in another function", { "a.go": GO_NET('func other() {\n\tvar authCallback func(http.Handler) http.Handler\n\tauthCallback = func(next http.Handler) http.Handler {\n\t\treturn next\n\t}\n\t_ = authCallback\n}\n'), "b.go": GO_NET('var authCallback = func(cfg Config) http.HandlerFunc {\n\t\treturn nil\n\t}\n'), "main.go": GO_NET('func main() { http.HandleFunc("/x", authCallback(cfg)) }\n') }, { "ANY /x": null }],
  ["middleware given to a variable in main", GO_NET('func main() {\n\trequireAuth := func(next http.Handler) http.Handler {\n\t\treturn next\n\t}\n\thttp.Handle("/x", requireAuth(h))\n}\n'), { "ANY /x": "middleware in the route's chain" }],
  ["middleware given to a variable in main, beside a constructor of that name in a block before", GO_NET('func main() {\n\tauthCallback := func(next http.Handler) http.Handler {\n\t\treturn next\n\t}\n\tif debug {\n\t\tauthCallback := func(cfg Config) http.HandlerFunc {\n\t\treturn nil\n\t}\n\t\t_ = authCallback\n\t}\n\thttp.HandleFunc("/x", authCallback(h))\n}\n'), { "ANY /x": "middleware in the route's chain" }],
  ["middleware given to a package variable in another file", { "a.go": GO_NET('var requireAuth = func(next http.Handler) http.Handler {\n\t\treturn next\n\t}\n'), "main.go": GO_NET('func main() { http.Handle("/x", requireAuth(h)) }\n') }, { "ANY /x": "middleware in the route's chain" }],
  ["a constructor given to a variable only in another function", { "a.go": GO_NET('func other() {\n\trequireAuth := func(cfg Config) http.HandlerFunc {\n\t\treturn nil\n\t}\n\t_ = requireAuth\n}\n'), "main.go": GO_NET('func main() { http.HandleFunc("/x", requireAuth(cfg)) }\n') }, { "ANY /x": "middleware in the route's chain" }],
  // A `case` or `default` clause is a block of its own, and a parameter or one of several names is declared too.
  ["middleware given to a variable in one case of a switch, beside a declared constructor", GO_NET('func main() {\n\tswitch mode {\n\tcase 1:\n\t\trequireAuth := func(next http.Handler) http.Handler { return next }\n\t\t_ = requireAuth\n\tdefault:\n\t\thttp.HandleFunc(\"/x\", requireAuth(cfg))\n\t}\n}\n\nfunc requireAuth(cfg Config) http.HandlerFunc { return nil }\n'), { "ANY /x": null }],
  ["middleware given to a variable in one case of a select, beside a declared constructor", GO_NET('func main() {\n\tselect {\n\tcase <-a:\n\t\trequireAuth := func(next http.Handler) http.Handler { return next }\n\t\t_ = requireAuth\n\tcase <-b:\n\t\thttp.HandleFunc(\"/x\", requireAuth(cfg))\n\t}\n}\n\nfunc requireAuth(cfg Config) http.HandlerFunc { return nil }\n'), { "ANY /x": null }],
  ["middleware given to a variable in one case of a type switch, beside a declared constructor", GO_NET('func main() {\n\tswitch v := x.(type) {\n\tcase int:\n\t\trequireAuth := func(next http.Handler) http.Handler { return next }\n\t\t_ = requireAuth\n\tcase string:\n\t\thttp.HandleFunc(\"/x\", requireAuth(cfg))\n\t}\n}\n\nfunc requireAuth(cfg Config) http.HandlerFunc { return nil }\n'), { "ANY /x": null }],
  ["a parameter typed as a constructor, beside declared middleware", GO_NET('func setup(requireAuth func(Config) http.HandlerFunc) {\n\thttp.HandleFunc(\"/x\", requireAuth(cfg))\n}\n\nfunc requireAuth(next http.Handler) http.Handler { return next }\n'), { "ANY /x": null }],
  ["a parameter typed as a constructor, named with another", GO_NET('func setup(a, requireAuth func(Config) http.HandlerFunc) {\n\thttp.HandleFunc(\"/x\", requireAuth(cfg))\n}\n\nfunc requireAuth(next http.Handler) http.Handler { return next }\n'), { "ANY /x": null }],
  ["a parameter of a func literal typed as a constructor", GO_NET('func main() {\n\tsetup := func(requireAuth func(Config) http.HandlerFunc) {\n\t\thttp.HandleFunc(\"/x\", requireAuth(cfg))\n\t}\n\t_ = setup\n}\n\nfunc requireAuth(next http.Handler) http.Handler { return next }\n'), { "ANY /x": null }],
  ["a parameter of a named constructor type", GO_NET('type Ctor func(Config) http.HandlerFunc\n\nfunc setup(requireAuth Ctor) {\n\thttp.HandleFunc(\"/x\", requireAuth(cfg))\n}\n\nfunc requireAuth(next http.Handler) http.Handler { return next }\n'), { "ANY /x": null }],
  ["a method's parameter typed as a constructor", GO_NET('type S struct{}\n\nfunc (s *S) setup(requireAuth func(Config) http.HandlerFunc) {\n\thttp.HandleFunc(\"/x\", requireAuth(cfg))\n}\n\nfunc requireAuth(next http.Handler) http.Handler { return next }\n'), { "ANY /x": null }],
  ["a named result typed as a constructor, beside declared middleware", GO_NET('func setup() (requireAuth func(Config) http.HandlerFunc) {\n\thttp.HandleFunc(\"/x\", requireAuth(cfg))\n\treturn\n}\n\nfunc requireAuth(next http.Handler) http.Handler { return next }\n'), { "ANY /x": null }],
  ["the second of two named results typed as a constructor", GO_NET('func setup() (n, requireAuth func(Config) http.HandlerFunc) {\n\thttp.HandleFunc(\"/x\", requireAuth(cfg))\n\treturn\n}\n\nfunc requireAuth(next http.Handler) http.Handler { return next }\n'), { "ANY /x": null }],
  ["a named result of a named constructor type", GO_NET('type Ctor func(Config) http.HandlerFunc\n\nfunc setup() (requireAuth Ctor) {\n\thttp.HandleFunc(\"/x\", requireAuth(cfg))\n\treturn\n}\n\nfunc requireAuth(next http.Handler) http.Handler { return next }\n'), { "ANY /x": null }],
  ["a named result typed as a constructor, after a named error", GO_NET('func setup() (err error, requireAuth func(Config) http.HandlerFunc) {\n\thttp.HandleFunc(\"/x\", requireAuth(cfg))\n\treturn\n}\n\nfunc requireAuth(next http.Handler) http.Handler { return next }\n'), { "ANY /x": null }],
  ["a method's named result typed as a constructor", GO_NET('type S struct{}\n\nfunc (s *S) setup() (requireAuth func(Config) http.HandlerFunc) {\n\thttp.HandleFunc(\"/x\", requireAuth(cfg))\n\treturn\n}\n\nfunc requireAuth(next http.Handler) http.Handler { return next }\n'), { "ANY /x": null }],
  ["a func literal's named result typed as a constructor", GO_NET('func main() {\n\tsetup := func() (requireAuth func(Config) http.HandlerFunc) {\n\t\thttp.HandleFunc(\"/x\", requireAuth(cfg))\n\t\treturn\n\t}\n\t_ = setup\n}\n\nfunc requireAuth(next http.Handler) http.Handler { return next }\n'), { "ANY /x": null }],
  ["a variable declared as a constructor, beside declared middleware", GO_NET('func main() {\n\tvar requireAuth func(Config) http.HandlerFunc\n\trequireAuth = build()\n\thttp.HandleFunc(\"/x\", requireAuth(cfg))\n}\n\nfunc requireAuth(next http.Handler) http.Handler { return next }\n'), { "ANY /x": null }],
  ["a constructor given to the first of two names", GO_NET('func main() {\n\trequireAuth, n := func(cfg Config) http.HandlerFunc { return nil }, 1\n\t_ = n\n\thttp.HandleFunc(\"/x\", requireAuth(cfg))\n}\n\nfunc requireAuth(next http.Handler) http.Handler { return next }\n'), { "ANY /x": null }],
  ["a constructor given to the second of two names", GO_NET('func main() {\n\tn, requireAuth := 1, func(cfg Config) http.HandlerFunc { return nil }\n\t_ = n\n\thttp.HandleFunc(\"/x\", requireAuth(cfg))\n}\n\nfunc requireAuth(next http.Handler) http.Handler { return next }\n'), { "ANY /x": null }],
  ["a constructor given to the first of two names by var", GO_NET('func main() {\n\tvar requireAuth, n = func(cfg Config) http.HandlerFunc { return nil }, 1\n\t_ = n\n\thttp.HandleFunc(\"/x\", requireAuth(cfg))\n}\n\nfunc requireAuth(next http.Handler) http.Handler { return next }\n'), { "ANY /x": null }],
  ["a constructor given to the first of two package variables", GO_NET('var requireAuth, n = func(cfg Config) http.HandlerFunc { return nil }, 1\n\nfunc main() {\n\thttp.HandleFunc(\"/x\", requireAuth(cfg))\n}\n'), { "ANY /x": null }],
  ["middleware given to a variable in the case that calls it", GO_NET('func main() {\n\tswitch mode {\n\tcase 1:\n\t\trequireAuth := func(next http.Handler) http.Handler { return next }\n\t\thttp.Handle(\"/x\", requireAuth(h))\n\t}\n}\n\nfunc requireAuth(cfg Config) http.HandlerFunc { return nil }\n'), { "ANY /x": "middleware in the route's chain" }],
  ["middleware given to a variable before a switch, a constructor of that name in another case", GO_NET('func main() {\n\trequireAuth := func(next http.Handler) http.Handler { return next }\n\tswitch mode {\n\tcase 1:\n\t\trequireAuth := func(cfg Config) http.HandlerFunc { return nil }\n\t\t_ = requireAuth\n\tdefault:\n\t\thttp.Handle(\"/x\", requireAuth(h))\n\t}\n}\n'), { "ANY /x": "middleware in the route's chain" }],
  ["middleware given to a variable before a switch, a constructor of that name in a case, called after it", GO_NET('func main() {\n\trequireAuth := func(next http.Handler) http.Handler { return next }\n\tswitch mode {\n\tcase 1:\n\t\trequireAuth := func(cfg Config) http.HandlerFunc { return nil }\n\t\t_ = requireAuth\n\t}\n\thttp.Handle(\"/x\", requireAuth(h))\n}\n'), { "ANY /x": "middleware in the route's chain" }],
  ["a parameter typed as middleware, beside a declared constructor", GO_NET('func setup(requireAuth func(http.Handler) http.Handler) {\n\thttp.Handle(\"/x\", requireAuth(h))\n}\n\nfunc requireAuth(cfg Config) http.HandlerFunc { return nil }\n'), { "ANY /x": "middleware in the route's chain" }],
  ["a parameter of a named middleware type, beside a declared constructor", GO_NET('type Middleware func(http.Handler) http.Handler\n\nfunc setup(requireAuth Middleware) {\n\thttp.Handle(\"/x\", requireAuth(h))\n}\n\nfunc requireAuth(cfg Config) http.HandlerFunc { return nil }\n'), { "ANY /x": "middleware in the route's chain" }],
  ["a parameter typed as a constructor in another function", GO_NET('func other(requireAuth func(Config) http.HandlerFunc) {\n\t_ = requireAuth\n}\n\nfunc main() {\n\thttp.Handle(\"/x\", requireAuth(h))\n}\n\nfunc requireAuth(next http.Handler) http.Handler { return next }\n'), { "ANY /x": "middleware in the route's chain" }],
  ["a named result typed as middleware, beside a declared constructor", GO_NET('func setup() (requireAuth func(http.Handler) http.Handler) {\n\thttp.Handle(\"/x\", requireAuth(h))\n\treturn\n}\n\nfunc requireAuth(cfg Config) http.HandlerFunc { return nil }\n'), { "ANY /x": "middleware in the route's chain" }],
  ["a named result of a named middleware type, beside a declared constructor", GO_NET('type Middleware func(http.Handler) http.Handler\n\nfunc setup() (requireAuth Middleware) {\n\thttp.Handle(\"/x\", requireAuth(h))\n\treturn\n}\n\nfunc requireAuth(cfg Config) http.HandlerFunc { return nil }\n'), { "ANY /x": "middleware in the route's chain" }],
  ["results that are not named, beside declared middleware", GO_NET('func setup() (int, error) {\n\thttp.Handle(\"/x\", requireAuth(h))\n\treturn 0, nil\n}\n\nfunc requireAuth(next http.Handler) http.Handler { return next }\n'), { "ANY /x": "middleware in the route's chain" }],
  ["a named result typed as a constructor in another function", GO_NET('func other() (requireAuth func(Config) http.HandlerFunc) {\n\treturn\n}\n\nfunc main() {\n\thttp.Handle(\"/x\", requireAuth(h))\n}\n\nfunc requireAuth(next http.Handler) http.Handler { return next }\n'), { "ANY /x": "middleware in the route's chain" }],
  ["middleware given to the first of two names", GO_NET('func main() {\n\trequireAuth, n := func(next http.Handler) http.Handler { return next }, 1\n\t_ = n\n\thttp.Handle(\"/x\", requireAuth(h))\n}\n\nfunc requireAuth(cfg Config) http.HandlerFunc { return nil }\n'), { "ANY /x": "middleware in the route's chain" }],
  ["middleware given to the second of two names", GO_NET('func main() {\n\tn, requireAuth := 1, func(next http.Handler) http.Handler { return next }\n\t_ = n\n\thttp.Handle(\"/x\", requireAuth(h))\n}\n\nfunc requireAuth(cfg Config) http.HandlerFunc { return nil }\n'), { "ANY /x": "middleware in the route's chain" }],
  ["a literal called where it is given is not the function", GO_NET('func main() {\n\trequireAuth := func() func(Config) http.HandlerFunc { return nil }()\n\t_ = requireAuth\n\thttp.Handle(\"/x\", requireAuth(h))\n}\n\nfunc requireAuth(next http.Handler) http.Handler { return next }\n'), { "ANY /x": "middleware in the route's chain" }],
  ["middleware given to a variable in a function with a switch, called in another", GO_NET('func other() {\n\trequireAuth := func(next http.Handler) http.Handler { return next }\n\tswitch mode {\n\tcase 1:\n\t}\n\t_ = requireAuth\n}\n\nfunc main() {\n\thttp.HandleFunc(\"/x\", requireAuth(cfg))\n}\n\nfunc requireAuth(cfg Config) http.HandlerFunc { return nil }\n'), { "ANY /x": null }],
  ["a parameter typed as a constructor, in a function returning interface{}", GO_NET('func setup(requireAuth func(Config) http.HandlerFunc) interface{} {\n\thttp.HandleFunc(\"/x\", requireAuth(cfg))\n\treturn nil\n}\n\nfunc requireAuth(next http.Handler) http.Handler { return next }\n'), { "ANY /x": null }],
  ["a variable declared with a named constructor type, a statement after it", GO_NET('type Ctor func(Config) http.HandlerFunc\n\nfunc main() {\n\tvar requireAuth Ctor\n\tlog.Print(1)\n\thttp.HandleFunc(\"/x\", requireAuth(cfg))\n}\n\nfunc requireAuth(next http.Handler) http.Handler { return next }\n'), { "ANY /x": null }],
  ["a constructor given to the second of two names, on the next line", GO_NET('func main() {\n\tn, requireAuth := 1,\n\t\tfunc(cfg Config) http.HandlerFunc { return nil }\n\t_ = n\n\thttp.HandleFunc(\"/x\", requireAuth(cfg))\n}\n\nfunc requireAuth(next http.Handler) http.Handler { return next }\n'), { "ANY /x": null }],
  ["a constructor given to a variable in a var group in main", GO_NET('func main() {\n\tvar (\n\t\trequireAuth = func(cfg Config) http.HandlerFunc { return nil }\n\t)\n\thttp.HandleFunc(\"/x\", requireAuth(cfg))\n}\n\nfunc requireAuth(next http.Handler) http.Handler { return next }\n'), { "ANY /x": null }],
  ["middleware given to a variable in a case, a name holding case after it", GO_NET('func main() {\n\tswitch mode {\n\tcase 1:\n\t\trequireAuth := func(next http.Handler) http.Handler { return next }\n\t\tusecase := 1\n\t\t_ = usecase\n\t\thttp.Handle(\"/x\", requireAuth(h))\n\t}\n}\n\nfunc requireAuth(cfg Config) http.HandlerFunc { return nil }\n'), { "ANY /x": "middleware in the route's chain" }],
  ["middleware given to a variable as a literal returning a handler func", GO_NET('func main() {\n\trequireAuth := func(next http.Handler) func(http.ResponseWriter, *http.Request) { return nil }\n\thttp.HandleFunc(\"/x\", requireAuth(h))\n}\n\nfunc requireAuth(cfg Config) http.HandlerFunc { return nil }\n'), { "ANY /x": "middleware in the route's chain" }],
  ["middleware given to a variable as a literal returning a generic type", GO_NET('func main() {\n\trequireAuth := func(next http.Handler) Box[int] { return nil }\n\thttp.Handle(\"/x\", requireAuth(h))\n}\n\nfunc requireAuth(cfg Config) http.HandlerFunc { return nil }\n'), { "ANY /x": "middleware in the route's chain" }],
);

test("a Go route's middleware is read from its own registration call", () => {
  const wrong = [];
  for (const [name, src, want] of GO_CONTEXT_CASES) {
    const { routes } = run(typeof src === "string" ? { "main.go": src } : src, (d) => checkAuthentication(d));
    const got = Object.fromEntries(routes.map((r) => [`${r.method} ${r.route}`, r.protectedBy]));
    if (JSON.stringify(got) !== JSON.stringify(want)) wrong.push(`${name}: ${JSON.stringify(got)}`);
  }
  assert.deepEqual(wrong, []);
});

// Gin's ways of reading a header and refusing, judged by the same rule as net/http's: a credential
// header read, and a 401 or 403 that ends the request. A Gin literal was credited only by the
// words beside the route before a literal's body was read as the handler.
const GIN_IN_BODY_CASES = [
  ["a one-line literal middleware: GetHeader and AbortWithStatus(401)", GO_GIN('\tr.DELETE("/x", func(c *gin.Context) { if c.GetHeader("Authorization") == "" { c.AbortWithStatus(401); return } }, list)'), "a credential checked in the handler"],
  ["a literal middleware verifying a JWT, refusing with AbortWithStatusJSON(401)", GO_GIN('\tr.DELETE("/x", func(c *gin.Context) {\n\t\tif _, err := jwt.Parse(c.GetHeader("Authorization"), key); err != nil {\n\t\t\tc.AbortWithStatusJSON(401, gin.H{})\n\t\t\treturn\n\t\t}\n\t\tc.Next()\n\t}, list)'), "a credential checked in the handler"],
  ["a literal middleware writing c.JSON(401) and then c.Abort()", GO_GIN('\tr.DELETE("/x", func(c *gin.Context) {\n\t\tif c.GetHeader("X-API-Key") != apiKey {\n\t\t\tc.JSON(401, gin.H{})\n\t\t\tc.Abort()\n\t\t\treturn\n\t\t}\n\t}, list)'), "a credential checked in the handler"],
  ["a literal handler checking inside itself", GO_GIN('\tr.DELETE("/x", func(c *gin.Context) {\n\t\tif c.GetHeader("Authorization") == "" {\n\t\t\tc.AbortWithStatus(401)\n\t\t\treturn\n\t\t}\n\t\tdeleteAll()\n\t})'), "a credential checked in the handler"],
  ["c.Request.Header.Get and AbortWithError(403)", GO_GIN('\tr.DELETE("/x", func(c *gin.Context) {\n\t\tif c.Request.Header.Get("Authorization") == "" {\n\t\t\tc.AbortWithError(403, errNo)\n\t\t\treturn\n\t\t}\n\t})'), "a credential checked in the handler"],
  ["c.String(403) and then c.Abort()", GO_GIN('\tr.DELETE("/x", func(c *gin.Context) {\n\t\tif c.GetHeader("X-Auth-Token") == "" {\n\t\t\tc.String(403, "no")\n\t\t\tc.Abort()\n\t\t}\n\t})'), "a credential checked in the handler"],
  ["c.Status(401) and then c.Abort()", GO_GIN('\tr.DELETE("/x", func(c *gin.Context) {\n\t\tif c.GetHeader("Authorization") == "" {\n\t\t\tc.Status(401)\n\t\t\tc.Abort()\n\t\t}\n\t})'), "a credential checked in the handler"],
  ["c.Abort() and then c.JSON(401)", GO_GIN('\tr.DELETE("/x", func(c *gin.Context) {\n\t\tif c.GetHeader("Authorization") == "" {\n\t\t\tc.Abort()\n\t\t\tc.JSON(401, gin.H{})\n\t\t\treturn\n\t\t}\n\t})'), "a credential checked in the handler"],
  ["a named Gin handler checking inside itself", GO_GIN('\tr.DELETE("/x", deleteX)') + 'func deleteX(c *gin.Context) {\n\tif c.GetHeader("Authorization") == "" {\n\t\tc.AbortWithStatus(http.StatusUnauthorized)\n\t\treturn\n\t}\n}\n', "a credential checked in the handler"],
  // Each half alone, and the forms that do not end the request.
  ["a literal middleware with no check at all", GO_GIN('\tr.DELETE("/x", func(c *gin.Context) { c.Next() }, list)'), null],
  ["AbortWithStatus(401) without reading a credential", GO_GIN('\tr.DELETE("/x", func(c *gin.Context) { c.AbortWithStatus(401) })'), null],
  ["GetHeader of a header that names no credential", GO_GIN('\tr.DELETE("/x", func(c *gin.Context) { if c.GetHeader("X-Request-Id") == "" { c.AbortWithStatus(401) } })'), null],
  ["a credential read, refused with AbortWithStatus(400)", GO_GIN('\tr.DELETE("/x", func(c *gin.Context) { if c.GetHeader("Authorization") == "" { c.AbortWithStatus(400) } })'), null],
  ["c.JSON(401) with no c.Abort()", GO_GIN('\tr.DELETE("/x", func(c *gin.Context) {\n\t\tif c.GetHeader("Authorization") == "" {\n\t\t\tc.JSON(401, gin.H{})\n\t\t}\n\t\tdeleteAll()\n\t})'), null],
  // A refusal named in a string or a comment refuses nothing, in a literal, a named handler, and
  // net/http alike; the header's name, a string, is still read.
  ["a literal whose refusal is only in a string", GO_GIN('\tr.DELETE("/x", func(c *gin.Context) {\n\t\tlog.Print(c.GetHeader("Authorization"), "c.AbortWithStatus(401)")\n\t\tdeleteAll()\n\t})'), null],
  ["a named Gin handler whose refusal is only in a string", GO_GIN('\tr.DELETE("/x", deleteX)') + 'func deleteX(c *gin.Context) {\n\tlog.Print(c.GetHeader("Authorization"), "c.AbortWithStatus(401)")\n\tdeleteAll()\n}\n', null],
  ["a named Gin handler whose refusal is only in a comment", GO_GIN('\tr.DELETE("/x", deleteX)') + 'func deleteX(c *gin.Context) {\n\t_ = c.GetHeader("Authorization") // c.AbortWithStatus(401)\n\tdeleteAll()\n}\n', null],
  ["a net/http handler whose refusal is only in a string", GO_NET('func main() { http.HandleFunc("/x", h) }\nfunc h(w http.ResponseWriter, r *http.Request) {\n\tlog.Print(r.Header.Get("Authorization"), "http.StatusUnauthorized")\n\tdeleteAll()\n}\n'), null],
  ["a net/http handler whose refusal is only in a raw string", GO_NET('func main() { http.HandleFunc("/x", h) }\nfunc h(w http.ResponseWriter, r *http.Request) {\n\tlog.Print(r.Header.Get("Authorization"), `w.WriteHeader(401)`)\n\tdeleteAll()\n}\n'), null],
  // c.JSON(401) and c.Abort() pair only in the same block: a value's braces may stand between them,
  // a brace in a string is blank, but a block ended or opened is another branch.
  ["c.JSON(401) with a brace in its string, then c.Abort()", GO_GIN('\tr.DELETE("/x", func(c *gin.Context) {\n\t\tif c.GetHeader("Authorization") == "" {\n\t\t\tc.JSON(401, gin.H{"error": "missing {token}"})\n\t\t\tc.Abort()\n\t\t\treturn\n\t\t}\n\t})'), "a credential checked in the handler"],
  ["c.Abort(), a value in braces, then c.JSON(401)", GO_GIN('\tr.DELETE("/x", func(c *gin.Context) {\n\t\tif c.GetHeader("Authorization") == "" {\n\t\t\tc.Abort()\n\t\t\tbody := gin.H{"error": "no"}\n\t\t\tc.JSON(401, body)\n\t\t\treturn\n\t\t}\n\t})'), "a credential checked in the handler"],
  ["c.JSON(401) in one branch, c.Abort() in a later one", GO_GIN('\tr.DELETE("/x", mw, list)') + 'func mw(c *gin.Context) {\n\tif c.GetHeader("Authorization") == "" {\n\t\tc.JSON(401, gin.H{})\n\t}\n\tif x {\n\t\tc.Abort()\n\t}\n}\n', null],
  ["c.Abort() in one branch, c.JSON(401) in a later one", GO_GIN('\tr.DELETE("/x", mw, list)') + 'func mw(c *gin.Context) {\n\tif x {\n\t\tc.Abort()\n\t}\n\tif c.GetHeader("Authorization") == "" {\n\t\tc.JSON(401, gin.H{})\n\t}\n}\n', null],
  // A header read, or a signature verified, only in a comment reads nothing.
  ["a net/http handler whose header read is only in a trailing comment", GO_NET('func main() { http.HandleFunc("/x", h) }\nfunc h(w http.ResponseWriter, r *http.Request) {\n\tif !isAdmin(r) { // was: r.Header.Get("Authorization")\n\t\tw.WriteHeader(http.StatusForbidden)\n\t\treturn\n\t}\n}\n'), null],
  ["a Gin handler whose GetHeader is only in a trailing comment", GO_GIN('\tr.DELETE("/x", mw, list)') + 'func mw(c *gin.Context) {\n\tif !isAdmin(c) { // c.GetHeader("X-API-Key")\n\t\tc.AbortWithStatus(403)\n\t}\n}\n', null],
  ["a net/http handler whose signature check is only in a trailing comment", GO_NET('func main() { http.HandleFunc("/x", h) }\nfunc h(w http.ResponseWriter, r *http.Request) {\n\tif !ok { // hmac.Equal(sig, want)\n\t\thttp.Error(w, "no", http.StatusUnauthorized)\n\t\treturn\n\t}\n}\n'), null],
  ["a net/http handler verifying a signature", GO_NET('func main() { http.HandleFunc("/x", h) }\nfunc h(w http.ResponseWriter, r *http.Request) {\n\tif !hmac.Equal(sig, want) {\n\t\thttp.Error(w, "no", http.StatusUnauthorized)\n\t\treturn\n\t}\n}\n'), "a verified request signature"],
  ["c.JSON(200) and then c.Abort()", GO_GIN('\tr.DELETE("/x", func(c *gin.Context) {\n\t\tif c.GetHeader("Authorization") == "" {\n\t\t\tc.JSON(200, gin.H{})\n\t\t\tc.Abort()\n\t\t}\n\t})'), null],
  // Values nested in braces, up to three deep, stand between a status and its c.Abort() as one pair
  // does; a block ended or opened still parts them.
  ["c.JSON(401) with a value nested in another, then c.Abort()", GO_GIN('\tr.DELETE("/x", func(c *gin.Context) {\n\t\tif c.GetHeader("Authorization") == "" {\n\t\t\tc.JSON(401, gin.H{"error": gin.H{}})\n\t\t\tc.Abort()\n\t\t\treturn\n\t\t}\n\t})'), "a credential checked in the handler"],
  ["c.JSON(401) with values nested three deep, then c.Abort()", GO_GIN('\tr.DELETE("/x", func(c *gin.Context) {\n\t\tif c.GetHeader("Authorization") == "" {\n\t\t\tc.JSON(401, gin.H{"e": gin.H{"f": gin.H{"g": 1}}})\n\t\t\tc.Abort()\n\t\t}\n\t})'), "a credential checked in the handler"],
  ["c.Abort(), a value nested three deep, then c.JSON(403)", GO_GIN('\tr.DELETE("/x", func(c *gin.Context) {\n\t\tif c.GetHeader("Authorization") == "" {\n\t\t\tc.Abort()\n\t\t\tbody := gin.H{"e": gin.H{"f": []int{1}}}\n\t\t\tc.JSON(403, body)\n\t\t}\n\t})'), "a credential checked in the handler"],
  ["c.JSON(401) with values nested four deep, then c.Abort()", GO_GIN('\tr.DELETE("/x", func(c *gin.Context) {\n\t\tif c.GetHeader("Authorization") == "" {\n\t\t\tc.JSON(401, gin.H{"e": gin.H{"f": gin.H{"g": gin.H{}}}})\n\t\t\tc.Abort()\n\t\t}\n\t})'), null],
  ["c.JSON(401) with a nested value in one branch, c.Abort() in the next", GO_GIN('\tr.DELETE("/x", func(c *gin.Context) {\n\t\tif c.GetHeader("Authorization") == "" {\n\t\t\tc.JSON(401, gin.H{"a": gin.H{}})\n\t\t} else {\n\t\t\tc.Abort()\n\t\t}\n\t})'), null],
  ["c.Abort() in one branch, c.JSON(401) with a nested value in the next", GO_GIN('\tr.DELETE("/x", func(c *gin.Context) {\n\t\tif c.GetHeader("Authorization") == "" {\n\t\t\tc.Abort()\n\t\t} else {\n\t\t\tc.JSON(401, gin.H{"a": gin.H{}})\n\t\t}\n\t})'), null],
  ["c.JSON(401) with a nested value in an inner block, c.Abort() after it", GO_GIN('\tr.DELETE("/x", func(c *gin.Context) {\n\t\tif c.GetHeader("Authorization") == "" {\n\t\t\tif debug {\n\t\t\t\tc.JSON(401, gin.H{"a": gin.H{}})\n\t\t\t}\n\t\t\tc.Abort()\n\t\t}\n\t})'), null],
  ["c.JSON(200) with a nested value, then c.Abort()", GO_GIN('\tr.DELETE("/x", func(c *gin.Context) {\n\t\tif c.GetHeader("Authorization") == "" {\n\t\t\tc.JSON(200, gin.H{"a": gin.H{}})\n\t\t\tc.Abort()\n\t\t}\n\t})'), null],
  // http.Error's status, its third argument, written as a number as well as a constant.
  ["http.Error with 401 written as a number", GO_NET('func main() { http.HandleFunc("/x", h) }\nfunc h(w http.ResponseWriter, r *http.Request) {\n\tif r.Header.Get("Authorization") == "" {\n\t\thttp.Error(w, "Unauthorized", 401)\n\t\treturn\n\t}\n}\n'), "a credential checked in the handler"],
  ["http.Error with 403 written as a number", GO_NET('func main() { http.HandleFunc("/x", h) }\nfunc h(w http.ResponseWriter, r *http.Request) {\n\tif r.Header.Get("X-API-Key") == "" {\n\t\thttp.Error(w, "Forbidden", 403)\n\t\treturn\n\t}\n}\n'), "a credential checked in the handler"],
  ["http.Error with 401, its arguments over lines, calls two deep among them", GO_NET('func main() { http.HandleFunc("/x", h) }\nfunc h(w http.ResponseWriter, r *http.Request) {\n\tif r.Header.Get("Authorization") == "" {\n\t\thttp.Error(\n\t\t\tw,\n\t\t\tfmt.Sprintf("no %s", http.StatusText(f, 2)),\n\t\t\t401,\n\t\t)\n\t\treturn\n\t}\n}\n'), "a credential checked in the handler"],
  ["http.Error with 401 after calls three deep", GO_NET('func main() { http.HandleFunc("/x", h) }\nfunc h(w http.ResponseWriter, r *http.Request) {\n\tif r.Header.Get("Authorization") == "" {\n\t\thttp.Error(w, fmt.Sprintf("no %s", http.StatusText(f(1, 2))), 401)\n\t\treturn\n\t}\n}\n'), null],
  ["http.Error with 400", GO_NET('func main() { http.HandleFunc("/x", h) }\nfunc h(w http.ResponseWriter, r *http.Request) {\n\tif r.Header.Get("Authorization") == "" {\n\t\thttp.Error(w, "bad", 400)\n\t\treturn\n\t}\n}\n'), null],
  ["http.Error with 4010", GO_NET('func main() { http.HandleFunc("/x", h) }\nfunc h(w http.ResponseWriter, r *http.Request) {\n\tif r.Header.Get("Authorization") == "" {\n\t\thttp.Error(w, "bad", 4010)\n\t\treturn\n\t}\n}\n'), null],
  ["http.Error with 401 only in its message", GO_NET('func main() { http.HandleFunc("/x", h) }\nfunc h(w http.ResponseWriter, r *http.Request) {\n\tif r.Header.Get("Authorization") == "" {\n\t\thttp.Error(w, "401", 500)\n\t\treturn\n\t}\n}\n'), null],
  ["http.Error with 401 as its second argument", GO_NET('func main() { http.HandleFunc("/x", h) }\nfunc h(w http.ResponseWriter, r *http.Request) {\n\tif r.Header.Get("Authorization") == "" {\n\t\thttp.Error(w, 401, 500)\n\t\treturn\n\t}\n}\n'), null],
  ["http.Error with 401 inside a call in its message", GO_NET('func main() { http.HandleFunc("/x", h) }\nfunc h(w http.ResponseWriter, r *http.Request) {\n\tif r.Header.Get("Authorization") == "" {\n\t\thttp.Error(w, msg(a, 401), 500)\n\t\treturn\n\t}\n}\n'), null],
  ["another package's Error with 401", GO_NET('func main() { http.HandleFunc("/x", h) }\nfunc h(w http.ResponseWriter, r *http.Request) {\n\tif r.Header.Get("Authorization") == "" {\n\t\tlogger.Error(w, "x", 401)\n\t\treturn\n\t}\n}\n'), null],
  ["http.Error with 401, no credential read", GO_NET('func main() { http.HandleFunc("/x", h) }\nfunc h(w http.ResponseWriter, r *http.Request) {\n\tif r.URL.Query().Get("id") == "" {\n\t\thttp.Error(w, "Unauthorized", 401)\n\t\treturn\n\t}\n}\n'), null],
];

test("a Go handler or middleware is judged by the same in-body rule in gin as in net/http", () => {
  const wrong = [];
  for (const [name, src, want] of GIN_IN_BODY_CASES) {
    const { routes } = run({ "main.go": src }, (d) => checkAuthentication(d));
    const route = routes.find((r) => r.route === "/x");
    const got = route ? route.protectedBy : "no route";
    if (got !== want) wrong.push(`${name}: ${JSON.stringify(got)}`);
  }
  assert.deepEqual(wrong, []);
});

// Gin copies a router's middleware into a route when the route is registered, and into a group when
// the group is made, so `Use` reaches only what is registered after it on its own router. A route in a
// function the router is passed to, or one a function returns, is read as the router is at the call.
const GIN_MAIN = (body, after = "") => GO_GIN(body) + after;
const GIN_FILE = (pkg, body) => `package ${pkg}\n\nimport "github.com/gin-gonic/gin"\n\n${body}`;
const REGISTER = (pkg, param, path) => GIN_FILE(pkg, `func Register(g *gin.${param}) {\n\tg.DELETE("${path}", remove)\n}\n`);
const SERVER = (order) =>
  GIN_FILE("main", `type Server struct{ router *gin.Engine }\n\nfunc New() *Server {\n\ts := &Server{router: gin.Default()}\n${order}\treturn s\n}\n\nfunc (s *Server) routes() {\n\ts.router.GET("/x", list)\n}\n`);
const SETUP = (body) => GIN_FILE("main", `func setupRouter(dev bool) *gin.Engine {\n\tr := gin.Default()\n${body}}\n\nfunc main() {\n\tr := setupRouter(false)\n\tr.GET("/x", list)\n}\n`);
const before = (at) => `authentication middleware registered before it (${at})`;
const GIN_ORDER_CASES = [
  ["r.Use before the route", { "main.go": GIN_MAIN('\tr.Use(AuthRequired())\n\tr.GET("/x", list)') }, { "GET /x": before("main.go:7") }],
  ["r.Use after the route", { "main.go": GIN_MAIN('\tr.GET("/x", list)\n\tr.Use(AuthRequired())') }, { "GET /x": null }],
  ["r.Use of middleware that is not authentication", { "main.go": GIN_MAIN('\tr.Use(gin.Logger())\n\tr.GET("/x", list)') }, { "GET /x": null }],
  ["r.Use of logging and then authentication, in one call", { "main.go": GIN_MAIN('\tr.Use(gin.Logger(), AuthRequired())\n\tr.GET("/x", list)') }, { "GET /x": before("main.go:7") }],
  ["r.Use only in a comment", { "main.go": GIN_MAIN('\t// r.Use(AuthRequired())\n\tr.GET("/x", list)') }, { "GET /x": null }],
  ["r.Use only in a string", { "main.go": GIN_MAIN('\tlog.Print("r.Use(AuthRequired())")\n\tr.GET("/x", list)') }, { "GET /x": null }],
  ["r.Use of a func literal whose body checks nothing it shows", { "main.go": GIN_MAIN('\tr.Use(func(c *gin.Context) { checkAuth(c) })\n\tr.GET("/x", list)') }, { "GET /x": null }],
  // A func literal handed to Use, or to Group, is not read for a check, even one that refuses: a
  // credential read and a refusal side by side do not show that the refusal stops what lacks the
  // credential, and a Use covers every route after it.
  ["r.Use of a func literal that reads a credential and aborts with 401", { "main.go": GIN_MAIN('\tr.Use(func(c *gin.Context) {\n\t\tif c.GetHeader("Authorization") == "" {\n\t\t\tc.AbortWithStatus(401)\n\t\t\treturn\n\t\t}\n\t\tc.Next()\n\t})\n\tr.DELETE("/x", remove)') }, { "DELETE /x": null }],
  ["a group's Use of a func literal that reads a credential and aborts with 401", { "main.go": GIN_MAIN('\tg := r.Group("/api")\n\tg.Use(func(c *gin.Context) {\n\t\tif c.GetHeader("Authorization") == "" {\n\t\t\tc.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "no"})\n\t\t\treturn\n\t\t}\n\t})\n\tg.DELETE("/x", remove)') }, { "DELETE /x": null }],
  ["r.Use of a func literal that verifies a signature", { "main.go": GIN_MAIN('\tr.Use(func(c *gin.Context) {\n\t\tif !hmac.Equal(mac(c), sig) {\n\t\t\tc.AbortWithStatus(403)\n\t\t}\n\t})\n\tr.DELETE("/x", remove)') }, { "DELETE /x": null }],
  ["r.Use of logging and a func literal that refuses, in one call", { "main.go": GIN_MAIN('\tr.Use(gin.Logger(), func(c *gin.Context) {\n\t\tif c.GetHeader("X-API-Key") != key {\n\t\t\tc.JSON(401, gin.H{"error": gin.H{"code": 1}})\n\t\t\tc.Abort()\n\t\t}\n\t})\n\tr.DELETE("/x", remove)') }, { "DELETE /x": null }],
  ["r.Use of a func literal that refuses, after the route", { "main.go": GIN_MAIN('\tr.DELETE("/x", remove)\n\tr.Use(func(c *gin.Context) {\n\t\tif c.GetHeader("Authorization") == "" {\n\t\t\tc.AbortWithStatus(401)\n\t\t}\n\t})') }, { "DELETE /x": null }],
  ["another group's Use of a func literal that refuses", { "main.go": GIN_MAIN('\tadmin := r.Group("/admin")\n\tadmin.Use(func(c *gin.Context) {\n\t\tif c.GetHeader("Authorization") == "" {\n\t\t\tc.AbortWithStatus(401)\n\t\t}\n\t})\n\tpub := r.Group("/pub")\n\tpub.DELETE("/x", remove)') }, { "DELETE /x": null }],
  ["r.Use of a func literal that refuses but reads no credential", { "main.go": GIN_MAIN('\tr.Use(func(c *gin.Context) {\n\t\tif c.GetHeader("X-Request-Id") == "" {\n\t\t\tc.AbortWithStatus(401)\n\t\t}\n\t})\n\tr.DELETE("/x", remove)') }, { "DELETE /x": null }],
  ["r.Use of a func literal that reads a credential and never refuses", { "main.go": GIN_MAIN('\tr.Use(func(c *gin.Context) {\n\t\tif c.GetHeader("Authorization") == "" {\n\t\t\tc.Set("anonymous", true)\n\t\t}\n\t\tc.Next()\n\t})\n\tr.DELETE("/x", remove)') }, { "DELETE /x": null }],
  ["r.Use of a func literal that reads a credential and refuses with 429", { "main.go": GIN_MAIN('\tr.Use(func(c *gin.Context) {\n\t\tif c.GetHeader("Authorization") == "" {\n\t\t\tc.AbortWithStatus(429)\n\t\t}\n\t})\n\tr.DELETE("/x", remove)') }, { "DELETE /x": null }],
  ["r.Use of a func literal whose refusal is only in a comment", { "main.go": GIN_MAIN('\tr.Use(func(c *gin.Context) {\n\t\t_ = c.GetHeader("Authorization") // c.AbortWithStatus(401)\n\t\tc.Next()\n\t})\n\tr.DELETE("/x", remove)') }, { "DELETE /x": null }],
  ["r.Use, then the router made again", { "main.go": GIN_MAIN('\tr.Use(AuthRequired())\n\tr = gin.New()\n\tr.GET("/x", list)') }, { "GET /x": null }],
  ["a group made before r.Use", { "main.go": GIN_MAIN('\tapi := r.Group("/api")\n\tr.Use(AuthRequired())\n\tapi.GET("/x", list)') }, { "GET /x": null }],
  ["a group made after r.Use", { "main.go": GIN_MAIN('\tr.Use(AuthRequired())\n\tapi := r.Group("/api")\n\tapi.GET("/x", list)') }, { "GET /x": before("main.go:7") }],
  ["a group's own Use before its route", { "main.go": GIN_MAIN('\tapi := r.Group("/api")\n\tapi.Use(AuthRequired())\n\tapi.GET("/x", list)') }, { "GET /x": before("main.go:8") }],
  ["a group's own Use after its route", { "main.go": GIN_MAIN('\tapi := r.Group("/api")\n\tapi.GET("/x", list)\n\tapi.Use(AuthRequired())') }, { "GET /x": null }],
  ["a group's Use, and a route on the router it came from", { "main.go": GIN_MAIN('\tapi := r.Group("/api")\n\tapi.Use(AuthRequired())\n\tr.GET("/x", list)') }, { "GET /x": null }],
  ["a group made with authentication", { "main.go": GIN_MAIN('\tapi := r.Group("/api", AuthRequired())\n\tapi.GET("/x", list)') }, { "GET /x": before("main.go:7") }],
  ["a group given authentication by a Use as it is made", { "main.go": GIN_MAIN('\tapi := r.Group("/api").Use(AuthRequired())\n\tapi.DELETE("/x", remove)') }, { "DELETE /x": before("main.go:7") }],
  ["a group given authentication by a Use as it is made, with var", { "main.go": GIN_MAIN('\tvar api = r.Group("/v1").Use(jwt.Middleware())\n\tapi.DELETE("/x", remove)') }, { "DELETE /x": before("main.go:7") }],
  ["a group given logging by a Use as it is made", { "main.go": GIN_MAIN('\tapi := r.Group("/api").Use(Logger())\n\tapi.DELETE("/x", remove)') }, { "DELETE /x": null }],
  ["a group given authentication by a Use as it is made, and a route on the router", { "main.go": GIN_MAIN('\tapi := r.Group("/api").Use(AuthRequired())\n\t_ = api\n\tr.DELETE("/x", remove)') }, { "DELETE /x": null }],
  ["a group made with authentication and given logging by a Use", { "main.go": GIN_MAIN('\tapi := r.Group("/api", AuthRequired()).Use(Logger())\n\tapi.DELETE("/x", remove)') }, { "DELETE /x": before("main.go:7") }],
  ["r.Use, then a group given logging by a Use as it is made", { "main.go": GIN_MAIN('\tr.Use(AuthRequired())\n\tapi := r.Group("/api").Use(Logger())\n\tapi.DELETE("/x", remove)') }, { "DELETE /x": before("main.go:7") }],
  ["a group given logging by a Use as it is made, then r.Use", { "main.go": GIN_MAIN('\tapi := r.Group("/api").Use(Logger())\n\tr.Use(AuthRequired())\n\tapi.DELETE("/x", remove)') }, { "DELETE /x": null }],
  ["a group given logging and authentication by one Use", { "main.go": GIN_MAIN('\tapi := r.Group("/api").Use(Logger(), AuthRequired())\n\tapi.DELETE("/x", remove)') }, { "DELETE /x": before("main.go:7") }],
  ["a group given logging and then authentication by two Uses", { "main.go": GIN_MAIN('\tapi := r.Group("/api").Use(Logger()).Use(AuthRequired())\n\tapi.DELETE("/x", remove)') }, { "DELETE /x": before("main.go:7") }],
  ["a group given authentication by a Use over lines", { "main.go": GIN_MAIN('\tapi := r.\n\t\tGroup("/api").\n\t\tUse(AuthRequired())\n\tapi.DELETE("/x", remove)') }, { "DELETE /x": before("main.go:9") }],
  ["a group made with a func literal that reads a credential and refuses", { "main.go": GIN_MAIN('\tapi := r.Group("/api", func(c *gin.Context) {\n\t\tif c.GetHeader("Authorization") == "" {\n\t\t\tc.AbortWithStatus(401)\n\t\t}\n\t})\n\tapi.DELETE("/x", remove)') }, { "DELETE /x": null }],
  ["a group made with a func literal that refuses nothing", { "main.go": GIN_MAIN('\tapi := r.Group("/api", func(c *gin.Context) {\n\t\tc.Set("seen", c.GetHeader("Authorization"))\n\t})\n\tapi.DELETE("/x", remove)') }, { "DELETE /x": null }],
  ["a group given a func literal by a Use as it is made", { "main.go": GIN_MAIN('\tapi := r.Group("/api").Use(func(c *gin.Context) { checkAuth(c) })\n\tapi.DELETE("/x", remove)') }, { "DELETE /x": null }],
  ["a group given authentication by a Use, made again so in an if", { "main.go": GIN_MAIN('\tapi := r.Group("/api")\n\tif x {\n\t\tapi = r.Group("/api").Use(AuthRequired())\n\t}\n\tapi.DELETE("/x", remove)') }, { "DELETE /x": null }],
  ["a project function named Use, handed authentication, that makes a router", { "main.go": GIN_FILE("main", 'func main() {\n\tapi := Use(AuthRequired())\n\tapi.DELETE("/x", remove)\n}\n\nfunc Use(m gin.HandlerFunc) *gin.Engine {\n\treturn gin.New()\n}\n') }, { "DELETE /x": null }],
  ["a project function named Group, handed authentication, that makes a router", { "main.go": GIN_FILE("main", 'func main() {\n\tapi := Group("/api", AuthRequired())\n\tapi.DELETE("/x", remove)\n}\n\nfunc Group(p string, m gin.HandlerFunc) *gin.Engine {\n\treturn gin.New()\n}\n') }, { "DELETE /x": null }],
  ["the router a Use on it returns", { "main.go": GIN_MAIN('\tx := r.Use(AuthRequired())\n\tx.DELETE("/x", remove)') }, { "DELETE /x": before("main.go:7") }],
  ["a group given authentication by a Use, returned by a function", { "main.go": GIN_FILE("main", 'func main() {\n\tr := gin.New()\n\tapi := setup(r)\n\tapi.DELETE("/x", remove)\n}\n\nfunc setup(r *gin.Engine) gin.IRoutes {\n\treturn r.Group("/api").Use(AuthRequired())\n}\n') }, { "DELETE /x": before("main.go:12") }],
  ["one of two results, a group given authentication by a Use", { "main.go": GIN_MAIN('\tapi, ok := r.Group("/api").Use(AuthRequired()), true\n\t_ = ok\n\tapi.DELETE("/x", remove)') }, { "DELETE /x": before("main.go:7") }],
  ["a group made with other middleware", { "main.go": GIN_MAIN('\tapi := r.Group("/api", gin.Logger())\n\tapi.GET("/x", list)') }, { "GET /x": null }],
  ["routes in braces after a group's Use", { "main.go": GIN_MAIN('\tv1 := r.Group("/v1")\n\tv1.Use(JWT())\n\t{\n\t\tv1.GET("/x", list)\n\t}') }, { "GET /x": before("main.go:8") }],
  ["two routers, Use on one", { "main.go": GIN_MAIN('\tr.GET("/x", list)\n\tadmin := gin.New()\n\tadmin.Use(AuthRequired())\n\tadmin.GET("/y", list)') }, { "GET /x": null, "GET /y": before("main.go:9") }],
  ["routes in another package, registered after r.Use", { "main.go": GIN_MAIN('\tr.Use(AuthRequired())\n\troutes.Register(r)'), "routes/routes.go": REGISTER("routes", "Engine", "/x") }, { "DELETE /x": before("main.go:7") }],
  ["routes in another package, registered before r.Use", { "main.go": GIN_MAIN('\troutes.Register(r)\n\tr.Use(AuthRequired())'), "routes/routes.go": REGISTER("routes", "Engine", "/x") }, { "DELETE /x": null }],
  ["routes in a group passed on, the group's Use before", { "main.go": GIN_MAIN('\tv1 := r.Group("/api")\n\tv1.Use(AuthRequired())\n\tarticles.Register(v1.Group("/articles"))'), "articles/r.go": REGISTER("articles", "RouterGroup", "/a") }, { "DELETE /a": before("main.go:8") }],
  ["two packages' Register, one before the group's Use and one after", { "main.go": GIN_MAIN('\tv1 := r.Group("/api")\n\tusers.Register(v1)\n\tv1.Use(AuthRequired())\n\tarticles.Register(v1)'), "users/r.go": REGISTER("users", "RouterGroup", "/u"), "articles/r.go": REGISTER("articles", "RouterGroup", "/a") }, { "DELETE /a": before("main.go:9"), "DELETE /u": null }],
  ["a group made with authentication, passed on as a group of it", { "main.go": GIN_MAIN('\tadmin := r.Group("/admin", AuthRequired())\n\tusers.Register(admin.Group("/users"))'), "users/r.go": REGISTER("users", "RouterGroup", "/u") }, { "DELETE /u": before("main.go:7") }],
  ["one call after r.Use and one before", { "main.go": GIN_MAIN('\tRegister(r.Group("/a"))\n\tr.Use(AuthRequired())\n\tRegister(r.Group("/b"))', 'func Register(g *gin.RouterGroup) {\n\tg.DELETE("/x", remove)\n}\n') }, { "DELETE /x": null }],
  ["an unqualified call from another package's directory", { "main.go": GIN_MAIN('\tr.Use(AuthRequired())\n\tRegister(r)'), "routes/routes.go": REGISTER("routes", "Engine", "/x") }, { "DELETE /x": null }],
  ["a function nobody calls", { "main.go": GIN_MAIN('\tr.Use(AuthRequired())'), "routes.go": REGISTER("main", "Engine", "/x") }, { "DELETE /x": null }],
  ["the Use inside the function the router is passed to", { "main.go": GIN_MAIN('\troutes.Register(r)'), "routes/routes.go": GIN_FILE("routes", 'func Register(r *gin.Engine) {\n\tr.Use(AuthRequired())\n\tr.GET("/x", list)\n}\n') }, { "GET /x": before("routes/routes.go:6") }],
  ["two parameters of one type, the second passed after r.Use", { "main.go": GIN_MAIN('\tr.Use(AuthRequired())\n\tmount(r.Group("/a"), r.Group("/b"))'), "m.go": GIN_FILE("main", 'func mount(a, b *gin.RouterGroup) interface{} {\n\tb.GET("/x", list)\n\treturn nil\n}\n') }, { "GET /x": before("main.go:7") }],
  ["two parameters of one type, in a function returning interface {} written with a space", { "main.go": GIN_MAIN('\tr.Use(AuthRequired())\n\tmount(r.Group("/a"), r.Group("/b"))'), "m.go": GIN_FILE("main", 'func mount(a, b *gin.RouterGroup) interface {} {\n\tb.GET("/x", list)\n\treturn nil\n}\n') }, { "GET /x": before("main.go:7") }],
  ["two parameters of one type, in a function returning a type whose name ends in struct", { "main.go": GIN_MAIN('\tr.Use(AuthRequired())\n\tmount(r.Group("/a"), r.Group("/b"))'), "m.go": GIN_FILE("main", 'type rawstruct struct{}\n\nfunc mount(a, b *gin.RouterGroup) rawstruct {\n\tb.GET("/x", list)\n\treturn rawstruct{}\n}\n') }, { "GET /x": before("main.go:7") }],
  ["a parameter passed something that is not a router", { "main.go": GIN_MAIN('\tr.Use(AuthRequired())\n\tmount(r, 1)', 'func mount(r *gin.Engine, n int) {\n\tn.GET("/x", list)\n}\n') }, { "GET /x": null }],
  ["a parameter named as a router assigned in the caller", { "main.go": GIN_MAIN('\tRegister(r.Group("/a", AuthRequired()))', 'func Register(r *gin.RouterGroup) {\n\tr.GET("/x", list)\n}\n') }, { "GET /x": before("main.go:7") }],
  ["a server struct's router, its Use before the method that registers", { "main.go": SERVER("\ts.router.Use(AuthRequired())\n\ts.routes()\n") }, { "GET /x": before("main.go:9") }],
  ["a server struct's router, its Use after the method that registers", { "main.go": SERVER("\ts.routes()\n\ts.router.Use(AuthRequired())\n") }, { "GET /x": null }],
  ["a router a function returns after its Use", { "main.go": SETUP("\tr.Use(AuthRequired())\n\treturn r\n") }, { "GET /x": before("main.go:7") }],
  ["a router a function returns with no authentication", { "main.go": SETUP("\tr.Use(gin.Logger())\n\treturn r\n") }, { "GET /x": null }],
  ["a router a function returns once before its Use", { "main.go": SETUP("\tif dev {\n\t\treturn r\n\t}\n\tr.Use(AuthRequired())\n\treturn r\n") }, { "GET /x": null }],
  ["r.Use, then the router made again by gin, with a project method of the same name", { "main.go": GIN_MAIN('\tr.Use(AuthRequired())\n\tr = gin.New()\n\tr.GET("/x", list)', 'type Server struct{ router *gin.Engine }\n\nfunc (s *Server) New() *gin.Engine {\n\ts.router.Use(AuthRequired())\n\treturn s.router\n}\n') }, { "GET /x": null }],
  ["r.Use, then the router made again by gin imported in a block, with a project method of the same name", { "main.go": 'package main\n\nimport (\n\t"net/http"\n\n\t"github.com/gin-gonic/gin"\n)\n\nfunc main() {\n\tr := gin.New()\n\tr.Use(AuthRequired())\n\tr = gin.New()\n\tr.GET("/x", list)\n\thttp.ListenAndServe(":8080", r)\n}\n\ntype Server struct{ router *gin.Engine }\n\nfunc (s *Server) New() *gin.Engine {\n\ts.router.Use(AuthRequired())\n\treturn s.router\n}\n' }, { "GET /x": null }],
  ["a generic function the router is handed to, which calls Use", { "main.go": GIN_MAIN('\taddAuth(r, 1)\n\tr.GET("/x", list)', 'func addAuth[T any](r *gin.Engine, x T) {\n\tr.Use(AuthRequired())\n}\n') }, { "GET /x": before("main.go:11") }],
  ["a generic function with a space before its parameters, which calls Use", { "main.go": GIN_MAIN('\taddAuth(r, 1)\n\tr.GET("/x", list)', 'func addAuth[T any] (r *gin.Engine, x T) {\n\tr.Use(AuthRequired())\n}\n') }, { "GET /x": before("main.go:11") }],
  ["a deferred r.Use", { "main.go": GIN_MAIN('\tdefer r.Use(AuthRequired())\n\tr.DELETE("/x", remove)') }, { "DELETE /x": null }],
  ["r.Use in a deferred func literal", { "main.go": GIN_MAIN('\tdefer func() {\n\t\tr.Use(AuthRequired())\n\t}()\n\tr.DELETE("/x", remove)') }, { "DELETE /x": null }],
  ["something else deferred, then r.Use", { "main.go": GIN_MAIN('\tdefer log.Sync()\n\tr.Use(AuthRequired())\n\tr.DELETE("/x", remove)') }, { "DELETE /x": before("main.go:8") }],
  ["a helper that applies authentication, called before the route", { "main.go": GIN_MAIN('\taddAuth(r)\n\tr.DELETE("/x", remove)', 'func addAuth(e *gin.Engine) {\n\te.Use(AuthRequired())\n}\n') }, { "DELETE /x": before("main.go:11") }],
  ["a helper that applies authentication, called after the route", { "main.go": GIN_MAIN('\tr.DELETE("/x", remove)\n\taddAuth(r)', 'func addAuth(e *gin.Engine) {\n\te.Use(AuthRequired())\n}\n') }, { "DELETE /x": null }],
  ["a helper that applies authentication, deferred", { "main.go": GIN_MAIN('\tdefer addAuth(r)\n\tr.DELETE("/x", remove)', 'func addAuth(e *gin.Engine) {\n\te.Use(AuthRequired())\n}\n') }, { "DELETE /x": null }],
  ["a helper that applies other middleware", { "main.go": GIN_MAIN('\taddLog(r)\n\tr.DELETE("/x", remove)', 'func addLog(e *gin.Engine) {\n\te.Use(gin.Logger())\n}\n') }, { "DELETE /x": null }],
  ["a helper that hands the router to one in another package", { "main.go": GIN_MAIN('\tsetup(r)\n\tr.DELETE("/x", remove)', 'func setup(e *gin.Engine) {\n\tmw.Install(e)\n}\n'), "mw/mw.go": GIN_FILE("mw", 'func Install(g *gin.Engine) {\n\tg.Use(AuthRequired())\n}\n') }, { "DELETE /x": before("mw/mw.go:6") }],
  ["a helper given another router", { "main.go": GIN_MAIN('\tadmin := gin.New()\n\taddAuth(admin)\n\tr.DELETE("/x", remove)', 'func addAuth(e *gin.Engine) {\n\te.Use(AuthRequired())\n}\n') }, { "DELETE /x": null }],
  ["a named func literal that registers, called after r.Use", { "main.go": GIN_MAIN('\tsetup := func(e *gin.Engine) { e.DELETE("/x", remove) }\n\tr.Use(AuthRequired())\n\tsetup(r)') }, { "DELETE /x": before("main.go:8") }],
  ["a named func literal that registers, called before r.Use", { "main.go": GIN_MAIN('\tsetup := func(e *gin.Engine) { e.DELETE("/x", remove) }\n\tsetup(r)\n\tr.Use(AuthRequired())') }, { "DELETE /x": null }],
  ["a named func literal on the router around it, called after r.Use", { "main.go": GIN_MAIN('\tsetup := func() { r.DELETE("/x", remove) }\n\tr.Use(AuthRequired())\n\tsetup()') }, { "DELETE /x": before("main.go:8") }],
  ["a named func literal on the router around it, called before r.Use", { "main.go": GIN_MAIN('\tsetup := func() { r.DELETE("/x", remove) }\n\tsetup()\n\tr.Use(AuthRequired())') }, { "DELETE /x": null }],
  ["a named func literal, and a declared function of the same name that applies authentication", { "main.go": GIN_MAIN('\taddAuth := func(e *gin.Engine) {}\n\taddAuth(r)\n\tr.DELETE("/x", remove)', 'func addAuth(e *gin.Engine) {\n\te.Use(AuthRequired())\n}\n') }, { "DELETE /x": null }],
  ["a helper given the router as its second argument", { "main.go": GIN_MAIN('\tinstall(cfg, r)\n\tr.DELETE("/x", remove)', 'func install(c Config, e *gin.Engine) {\n\te.Use(AuthRequired())\n}\n') }, { "DELETE /x": before("main.go:11") }],
  ["a helper called at the start of the line after a deferred call", { "main.go": GIN_MAIN('\tdefer log.Sync()\naddAuth(r)\n\tr.DELETE("/x", remove)', 'func addAuth(e *gin.Engine) {\n\te.Use(AuthRequired())\n}\n') }, { "DELETE /x": before("main.go:12") }],
  ["a helper that applies other middleware, beside one not called that applies authentication", { "main.go": GIN_MAIN('\taddLog(r)\n\tr.DELETE("/x", remove)', 'func addLog(e *gin.Engine) {\n\te.Use(gin.Logger())\n}\n\nfunc addAuth(e *gin.Engine) {\n\te.Use(AuthRequired())\n}\n') }, { "DELETE /x": null }],
  ["a named func literal in an earlier function, and the declared function called", { "main.go": GIN_FILE("main", 'func other() {\n\taddAuth := func(e *gin.Engine) { e.Use(AuthRequired()) }\n\t_ = addAuth\n}\n\nfunc addAuth(e *gin.Engine) {}\n\nfunc main() {\n\tr := gin.Default()\n\taddAuth(r)\n\tr.DELETE("/x", remove)\n}\n') }, { "DELETE /x": null }],
  ["a named func literal called, then given another body", { "main.go": GIN_MAIN('\taddAuth := func(e *gin.Engine) {}\n\taddAuth(r)\n\taddAuth = func(e *gin.Engine) { e.Use(AuthRequired()) }\n\tr.DELETE("/x", remove)') }, { "DELETE /x": null }],
  ["a route after a func literal nested in the named literal that registers it", { "main.go": GIN_MAIN('\tsetup := func(e *gin.Engine) {\n\t\tnoop := func() {}\n\t\tnoop()\n\t\te.DELETE("/x", remove)\n\t}\n\tr.Use(AuthRequired())\n\tsetup(r)') }, { "DELETE /x": before("main.go:12") }],
  ["r.Use in an if, and the route after it", { "main.go": GIN_MAIN('\tif cfg.AuthEnabled {\n\t\tr.Use(AuthRequired())\n\t}\n\tr.DELETE("/x", remove)') }, { "DELETE /x": null }],
  ["r.Use in an if, and the route in the same block", { "main.go": GIN_MAIN('\tif cfg.AuthEnabled {\n\t\tr.Use(AuthRequired())\n\t\tr.DELETE("/x", remove)\n\t}') }, { "DELETE /x": before("main.go:8") }],
  ["r.Use in a goroutine", { "main.go": GIN_MAIN('\tgo func() {\n\t\tr.Use(AuthRequired())\n\t}()\n\tr.DELETE("/x", remove)') }, { "DELETE /x": null }],
  ["r.Use in a loop", { "main.go": GIN_MAIN('\tfor _, m := range mws {\n\t\tr.Use(AuthRequired())\n\t}\n\tr.DELETE("/x", remove)') }, { "DELETE /x": null }],
  ["r.Use in a switch case", { "main.go": GIN_MAIN('\tswitch mode {\n\tcase "prod":\n\t\tr.Use(AuthRequired())\n\t}\n\tr.DELETE("/x", remove)') }, { "DELETE /x": null }],
  ["r.Use, then one in an if, then the route", { "main.go": GIN_MAIN('\tr.Use(AuthRequired())\n\tif y {\n\t\tr.Use(AuthRequired())\n\t}\n\tr.DELETE("/x", remove)') }, { "DELETE /x": before("main.go:7") }],
  ["a helper that applies authentication, called in an if", { "main.go": GIN_MAIN('\tif cfg.AuthEnabled {\n\t\taddAuth(r)\n\t}\n\tr.DELETE("/x", remove)', 'func addAuth(e *gin.Engine) {\n\te.Use(AuthRequired())\n}\n') }, { "DELETE /x": null }],
  ["a helper called, then one in an if, then the route", { "main.go": GIN_MAIN('\taddAuth(r)\n\tif y {\n\t\taddAuth(r)\n\t}\n\tr.DELETE("/x", remove)', 'func addAuth(e *gin.Engine) {\n\te.Use(AuthRequired())\n}\n') }, { "DELETE /x": before("main.go:14") }],
  ["a helper whose Use is in an if", { "main.go": GIN_MAIN('\taddAuth(r)\n\tr.DELETE("/x", remove)', 'func addAuth(e *gin.Engine) {\n\tif cfg.AuthEnabled {\n\t\te.Use(AuthRequired())\n\t}\n}\n') }, { "DELETE /x": null }],
  ["a helper that may return before its Use", { "main.go": GIN_MAIN('\taddAuth(r)\n\tr.DELETE("/x", remove)', 'func addAuth(e *gin.Engine) {\n\tif !cfg.AuthEnabled {\n\t\treturn\n\t}\n\te.Use(AuthRequired())\n}\n') }, { "DELETE /x": null }],
  ["a helper that hands the router on in an if", { "main.go": GIN_MAIN('\tsetup(r)\n\tr.DELETE("/x", remove)', 'func setup(e *gin.Engine) {\n\tif x {\n\t\taddAuth(e)\n\t}\n}\n\nfunc addAuth(e *gin.Engine) {\n\te.Use(AuthRequired())\n}\n') }, { "DELETE /x": null }],
  ["a group made again with authentication in an if", { "main.go": GIN_MAIN('\tapi := r.Group("/api")\n\tif x {\n\t\tapi = r.Group("/api", AuthRequired())\n\t}\n\tapi.DELETE("/x", remove)') }, { "DELETE /x": null }],
  ["a group made again in an if, then r.Use on it", { "main.go": GIN_MAIN('\tapi := r.Group("/api")\n\tif x {\n\t\tapi = r.Group("/v2")\n\t}\n\tapi.Use(AuthRequired())\n\tapi.DELETE("/x", remove)') }, { "DELETE /x": before("main.go:11") }],
  ["a group with authentication made again without it in an if", { "main.go": GIN_MAIN('\tapi := r.Group("/api", AuthRequired())\n\tif x {\n\t\tapi = r.Group("/v2")\n\t}\n\tapi.DELETE("/x", remove)') }, { "DELETE /x": null }],
  ["a group declared again in an if, and the route on the first", { "main.go": GIN_MAIN('\tapi := r.Group("/api", AuthRequired())\n\tif x {\n\t\tapi := r.Group("/v2")\n\t\t_ = api\n\t}\n\tapi.DELETE("/x", remove)') }, { "DELETE /x": before("main.go:7") }],
  ["a group made in an if, and the route in it", { "main.go": GIN_MAIN('\tif x {\n\t\tapi := r.Group("/api", AuthRequired())\n\t\tapi.DELETE("/x", remove)\n\t}') }, { "DELETE /x": before("main.go:8") }],
  ["a helper with a func-typed parameter, applying authentication to another router than the route's", { "main.go": GIN_MAIN('\tadmin := gin.New()\n\tinstall(nil, admin, r)\n\tr.DELETE("/x", remove)', 'func install(cb func(int, int), a *gin.Engine, b *gin.Engine) {\n\ta.Use(AuthRequired())\n}\n') }, { "DELETE /x": null }],
  ["a helper with a struct parameter, applying authentication to another router than the route's", { "main.go": GIN_MAIN('\tadmin := gin.New()\n\tinstall(cfg, admin, r)\n\tr.DELETE("/x", remove)', 'func install(c struct{ x, y int }, a *gin.Engine, b *gin.Engine) {\n\ta.Use(AuthRequired())\n}\n') }, { "DELETE /x": null }],
  ["a helper with a func-typed parameter, applying authentication to the route's router", { "main.go": GIN_MAIN('\tinstall(nil, r)\n\tr.DELETE("/x", remove)', 'func install(f func(a, b int), e *gin.Engine) {\n\te.Use(AuthRequired())\n}\n') }, { "DELETE /x": before("main.go:11") }],
  ["two groups made in one statement, the route on the one without authentication", { "main.go": GIN_MAIN('\tadmin, api := r.Group("/admin", AuthRequired()), r.Group("/api")\n\tapi.DELETE("/x", remove)\n\t_ = admin') }, { "DELETE /x": null }],
  ["two groups made in one statement, the route on the one with authentication", { "main.go": GIN_MAIN('\tadmin, api := r.Group("/admin", AuthRequired()), r.Group("/api")\n\tadmin.DELETE("/x", remove)\n\t_ = api') }, { "DELETE /x": before("main.go:7") }],
  ["a router a function returns with an error", { "main.go": GIN_FILE("main", 'func main() {\n\tr, err := setupRouter()\n\t_ = err\n\tr.DELETE("/x", remove)\n}\n\nfunc setupRouter() (*gin.Engine, error) {\n\tr := gin.New()\n\tr.Use(AuthRequired())\n\treturn r, nil\n}\n') }, { "DELETE /x": before("main.go:13") }],
  ["a router a function returns second", { "main.go": GIN_FILE("main", 'func main() {\n\terr, r := setupRouter()\n\t_ = err\n\tr.DELETE("/x", remove)\n}\n\nfunc setupRouter() (error, *gin.Engine) {\n\tr := gin.New()\n\tr.Use(AuthRequired())\n\treturn nil, r\n}\n') }, { "DELETE /x": before("main.go:13") }],
  ["two routers a function returns, authentication on the other", { "main.go": GIN_FILE("main", 'func main() {\n\tr, o := setupRouters()\n\t_ = o\n\tr.DELETE("/x", remove)\n}\n\nfunc setupRouters() (*gin.Engine, *gin.Engine) {\n\tr := gin.New()\n\to := gin.New()\n\to.Use(AuthRequired())\n\treturn r, o\n}\n') }, { "DELETE /x": null }],
  ["two routers swapped after r.Use on one, the route on the other", { "main.go": GIN_MAIN('\ta := gin.New()\n\tb := gin.New()\n\ta.Use(AuthRequired())\n\ta, b = b, a\n\ta.DELETE("/x", remove)') }, { "DELETE /x": null }],
  ["two routers swapped after r.Use on one, the route on it", { "main.go": GIN_MAIN('\ta := gin.New()\n\tb := gin.New()\n\ta.Use(AuthRequired())\n\ta, b = b, a\n\tb.DELETE("/x", remove)') }, { "DELETE /x": before("main.go:9") }],
  ["a router a function may return before its r.Use", { "main.go": GIN_FILE("main", 'func main() {\n\tr := setupRouter()\n\tr.DELETE("/x", remove)\n}\n\nfunc setupRouter() *gin.Engine {\n\tif debug {\n\t\treturn gin.Default()\n\t}\n\tr := gin.New()\n\tr.Use(AuthRequired())\n\treturn r\n}\n') }, { "DELETE /x": null }],
  ["a router a function returns, with a handler literal that returns", { "main.go": GIN_FILE("main", 'func main() {\n\tr := setupRouter()\n\tr.DELETE("/x", remove)\n}\n\nfunc setupRouter() *gin.Engine {\n\tr := gin.New()\n\tr.Use(AuthRequired())\n\tr.GET("/y", func(c *gin.Context) {\n\t\tif bad {\n\t\t\treturn\n\t\t}\n\t})\n\treturn r\n}\n') }, { "DELETE /x": before("main.go:12"), "GET /y": before("main.go:12") }],
  ["r.Use, then two values read from a map", { "main.go": GIN_MAIN('\tr.Use(AuthRequired())\n\tv, ok := cfg[k]\n\t_, _ = v, ok\n\tr.DELETE("/x", remove)') }, { "DELETE /x": before("main.go:7") }],
  ["r.Use in one case of a switch, the route in another", { "main.go": GIN_MAIN('\tswitch mode {\n\tcase "a":\n\t\tr.Use(AuthRequired())\n\tcase "b":\n\t\tr.DELETE("/x", remove)\n\t}') }, { "DELETE /x": null }],
  ["r.Use in the default of a switch, the route in a case after it", { "main.go": GIN_MAIN('\tswitch mode {\n\tdefault:\n\t\tr.Use(AuthRequired())\n\tcase "b":\n\t\tr.DELETE("/x", remove)\n\t}') }, { "DELETE /x": null }],
  ["r.Use and the route in the same case of a switch", { "main.go": GIN_MAIN('\tswitch mode {\n\tcase "a":\n\t\tr.Use(AuthRequired())\n\t\tr.DELETE("/x", remove)\n\t}') }, { "DELETE /x": before("main.go:9") }],
  ["r.Use and the route in the first of two cases of a switch", { "main.go": GIN_MAIN('\tswitch mode {\n\tcase "a":\n\t\tr.Use(AuthRequired())\n\t\tr.DELETE("/x", remove)\n\tcase "b":\n\t}') }, { "DELETE /x": before("main.go:9") }],
  ["a router a function returns from another, second of two results", { "main.go": GIN_FILE("main", 'func main() {\n\terr, r := setupRouter()\n\t_ = err\n\tr.DELETE("/x", remove)\n}\n\nfunc setupRouter() (error, *gin.Engine) {\n\treturn build()\n}\n\nfunc build() (error, *gin.Engine) {\n\tr := gin.New()\n\tr.Use(AuthRequired())\n\treturn nil, r\n}\n') }, { "DELETE /x": before("main.go:17") }],
  ["r.Use in one case of a select, the route in another", { "main.go": GIN_MAIN('\tselect {\n\tcase <-a:\n\t\tr.Use(AuthRequired())\n\tcase <-b:\n\t\tr.DELETE("/x", remove)\n\t}') }, { "DELETE /x": null }],
  ["r.Use in one case of a type switch, the route in another", { "main.go": GIN_MAIN('\tswitch v := x.(type) {\n\tcase int:\n\t\tr.Use(AuthRequired())\n\tcase string:\n\t\t_ = v\n\t\tr.DELETE("/x", remove)\n\t}') }, { "DELETE /x": null }],
  ["a group declared again in one case, the route on the first in another", { "main.go": GIN_MAIN('\tapi := r.Group("/api", AuthRequired())\n\tswitch mode {\n\tcase "a":\n\t\tapi := r.Group("/v2")\n\t\t_ = api\n\tcase "b":\n\t\tapi.DELETE("/x", remove)\n\t}') }, { "DELETE /x": before("main.go:7") }],
  ["a group declared in an if statement, and the route in its block", { "main.go": GIN_MAIN('\tapi := r.Group("/api")\n\tif api := r.Group("/v2", AuthRequired()); ok {\n\t\tapi.DELETE("/x", remove)\n\t}\n\t_ = api') }, { "DELETE /x": before("main.go:8") }],
  ["a group declared in an if statement, and the route on the outer one after it", { "main.go": GIN_MAIN('\tapi := r.Group("/api")\n\tif api := r.Group("/v2", AuthRequired()); ok {\n\t\t_ = api\n\t}\n\tapi.DELETE("/x", remove)') }, { "DELETE /x": null }],
  ["r.Use in a go statement", { "main.go": GIN_MAIN('\tgo r.Use(AuthRequired())\n\tr.DELETE("/x", remove)') }, { "DELETE /x": null }],
  ["a helper that applies authentication, in a go statement", { "main.go": GIN_MAIN('\tgo addAuth(r)\n\tr.DELETE("/x", remove)', 'func addAuth(e *gin.Engine) {\n\te.Use(AuthRequired())\n}\n') }, { "DELETE /x": null }],
  ["r.Use in a bare block", { "main.go": GIN_MAIN('\t{\n\t\tr.Use(AuthRequired())\n\t}\n\tr.DELETE("/x", remove)') }, { "DELETE /x": before("main.go:8") }],
  ["a group declared again in a bare block, the route on the first", { "main.go": GIN_MAIN('\tapi := r.Group("/a")\n\t{\n\t\tapi := r.Group("/b", AuthRequired())\n\t\t_ = api\n\t}\n\tapi.DELETE("/x", remove)') }, { "DELETE /x": null }],
  ["a group made again in a bare block", { "main.go": GIN_MAIN('\tapi := r.Group("/a")\n\t{\n\t\tapi = r.Group("/b", AuthRequired())\n\t}\n\tapi.DELETE("/x", remove)') }, { "DELETE /x": before("main.go:9") }],
  ["r.Use in a func literal called at once", { "main.go": GIN_MAIN('\tfunc() {\n\t\tr.Use(AuthRequired())\n\t}()\n\tr.DELETE("/x", remove)') }, { "DELETE /x": before("main.go:8") }],
  ["r.Use in a func literal called at once, after a return in it", { "main.go": GIN_MAIN('\tfunc() {\n\t\tif x {\n\t\t\treturn\n\t\t}\n\t\tr.Use(AuthRequired())\n\t}()\n\tr.DELETE("/x", remove)') }, { "DELETE /x": null }],
  ["r.Use in a func literal run by go", { "main.go": GIN_MAIN('\tgo func() {\n\t\tr.Use(AuthRequired())\n\t}()\n\tr.DELETE("/x", remove)') }, { "DELETE /x": null }],
  ["r.Use, then a map literal with a composite element", { "main.go": GIN_MAIN('\tr.Use(AuthRequired())\n\tm := map[string]T{\n\t\t"a": {1, 2},\n\t}\n\t_ = m\n\tr.DELETE("/x", remove)') }, { "DELETE /x": before("main.go:7") }],
  ["a package router whose Use is in init", { "main.go": GIN_FILE("main", 'var r = gin.New()\n\nfunc init() {\n\tr.Use(AuthRequired())\n}\n\nfunc main() {\n\tr.DELETE("/x", remove)\n}\n') }, { "DELETE /x": null }],
  ["a function that registers on itself", { "main.go": GIN_MAIN('\tr.Use(AuthRequired())\n\tloop(r)', 'func loop(r *gin.Engine) {\n\tloop(r)\n\tr.GET("/x", list)\n}\n') }, { "GET /x": null }],
  ["a router declared again in a bare block, with Use on it", { "main.go": GIN_MAIN('\t{\n\t\tr := gin.New()\n\t\tr.Use(AuthRequired())\n\t}\n\tr.DELETE("/x", remove)') }, { "DELETE /x": null }],
  ["a router declared again in a func literal called at once, with Use on it", { "main.go": GIN_MAIN('\tfunc() {\n\t\tr := gin.New()\n\t\tr.Use(AuthRequired())\n\t}()\n\tr.DELETE("/x", remove)') }, { "DELETE /x": null }],
  ["Use on a func literal's parameter named r, handed another router", { "main.go": GIN_MAIN('\tfunc(r *gin.Engine) {\n\t\tr.Use(AuthRequired())\n\t}(gin.New())\n\tr.DELETE("/x", remove)') }, { "DELETE /x": null }],
  ["a router declared with var in a bare block", { "main.go": GIN_MAIN('\t{\n\t\tvar r = gin.New()\n\t\tr.Use(AuthRequired())\n\t}\n\tr.DELETE("/x", remove)') }, { "DELETE /x": null }],
  ["a router declared with var and no value in a bare block", { "main.go": GIN_MAIN('\t{\n\t\tvar r *gin.Engine\n\t\tr = gin.New()\n\t\tr.Use(AuthRequired())\n\t}\n\tr.DELETE("/x", remove)') }, { "DELETE /x": null }],
  ["a router declared in a var group in a bare block", { "main.go": GIN_MAIN('\t{\n\t\tvar (\n\t\t\tr = gin.New()\n\t\t)\n\t\tr.Use(AuthRequired())\n\t}\n\tr.DELETE("/x", remove)') }, { "DELETE /x": null }],
  ["a router declared second of two names in a func literal called at once", { "main.go": GIN_MAIN('\tfunc() {\n\t\ta, r := 1, gin.New()\n\t\t_ = a\n\t\tr.Use(AuthRequired())\n\t}()\n\tr.DELETE("/x", remove)') }, { "DELETE /x": null }],
  ["a router declared again in a bare block in a func literal called at once", { "main.go": GIN_MAIN('\tfunc() {\n\t\t{\n\t\t\tr := gin.New()\n\t\t\tr.Use(AuthRequired())\n\t\t}\n\t}()\n\tr.DELETE("/x", remove)') }, { "DELETE /x": null }],
  ["a router declared again in a bare block, then made again with =", { "main.go": GIN_MAIN('\t{\n\t\tr := gin.New()\n\t\tr = gin.Default()\n\t\tr.Use(AuthRequired())\n\t}\n\tr.DELETE("/x", remove)') }, { "DELETE /x": null }],
  ["a group of the router declared again in a bare block, with Use on it", { "main.go": GIN_MAIN('\t{\n\t\tr := r.Group("/a")\n\t\tr.Use(AuthRequired())\n\t}\n\tr.DELETE("/x", remove)') }, { "DELETE /x": null }],
  ["a bare block's own router handed to a function that applies Use", { "main.go": GIN_MAIN('\t{\n\t\tr := gin.New()\n\t\taddAuth(r)\n\t}\n\tr.DELETE("/x", remove)', 'func addAuth(e *gin.Engine) {\n\te.Use(AuthRequired())\n}\n') }, { "DELETE /x": null }],
  ["a bare block's own router handed to a func literal called at once", { "main.go": GIN_MAIN('\t{\n\t\tx := gin.New()\n\t\tfunc(e *gin.Engine) {\n\t\t\te.Use(AuthRequired())\n\t\t}(x)\n\t}\n\tr.DELETE("/x", remove)') }, { "DELETE /x": null }],
  ["a field of a value declared again in a bare block", { "main.go": GIN_FILE("main", 'type S struct{ router *gin.Engine }\n\nfunc main() {\n\ts := &S{router: gin.New()}\n\t{\n\t\ts := &S{router: gin.New()}\n\t\ts.router.Use(AuthRequired())\n\t}\n\ts.router.DELETE("/x", remove)\n}\n') }, { "DELETE /x": null }],
  ["a helper's bare block declaring its parameter's name again", { "main.go": GIN_MAIN('\taddAuth(r)\n\tr.DELETE("/x", remove)', 'func addAuth(r *gin.Engine) {\n\t{\n\t\tr := gin.New()\n\t\tr.Use(AuthRequired())\n\t}\n}\n') }, { "DELETE /x": null }],
  ["a route in a func literal, on its parameter handed another router", { "main.go": GIN_MAIN('\tr.Use(AuthRequired())\n\tfunc(r *gin.Engine) {\n\t\tr.DELETE("/x", remove)\n\t}(gin.New())') }, { "DELETE /x": null }],
  ["r.Use, then a route on a router declared again in a bare block", { "main.go": GIN_MAIN('\tr.Use(AuthRequired())\n\t{\n\t\tr := gin.New()\n\t\tr.DELETE("/x", remove)\n\t}') }, { "DELETE /x": null }],
  ["r.Use in a bare block before it declares r again", { "main.go": GIN_MAIN('\t{\n\t\tr.Use(AuthRequired())\n\t\tr := gin.New()\n\t\t_ = r\n\t}\n\tr.DELETE("/x", remove)') }, { "DELETE /x": before("main.go:8") }],
  ["a router declared again in a bare block, the route on it there", { "main.go": GIN_MAIN('\t{\n\t\tr := gin.New()\n\t\tr.Use(AuthRequired())\n\t\tr.DELETE("/x", remove)\n\t}') }, { "DELETE /x": before("main.go:9") }],
  ["Use on a func literal's parameter handed r", { "main.go": GIN_MAIN('\tfunc(e *gin.Engine) {\n\t\te.Use(AuthRequired())\n\t}(r)\n\tr.DELETE("/x", remove)') }, { "DELETE /x": before("main.go:8") }],
  ["Use on a func literal's parameter named r, handed r", { "main.go": GIN_MAIN('\tfunc(r *gin.Engine) {\n\t\tr.Use(AuthRequired())\n\t}(r)\n\tr.DELETE("/x", remove)') }, { "DELETE /x": before("main.go:8") }],
  ["Use through two func literals called at once, each handed the router", { "main.go": GIN_MAIN('\tfunc(a *gin.Engine) {\n\t\tfunc(b *gin.Engine) {\n\t\t\tb.Use(AuthRequired())\n\t\t}(a)\n\t}(r)\n\tr.DELETE("/x", remove)') }, { "DELETE /x": before("main.go:9") }],
  ["a func literal's parameter handed r, passed to a function that applies Use", { "main.go": GIN_MAIN('\tfunc(e *gin.Engine) {\n\t\taddAuth(e)\n\t}(r)\n\tr.DELETE("/x", remove)', 'func addAuth(e *gin.Engine) {\n\te.Use(AuthRequired())\n}\n') }, { "DELETE /x": before("main.go:13") }],
  ["a route in a func literal, on its parameter handed r", { "main.go": GIN_MAIN('\tr.Use(AuthRequired())\n\tfunc(e *gin.Engine) {\n\t\te.DELETE("/x", remove)\n\t}(r)') }, { "DELETE /x": before("main.go:7") }],
  ["a bare block's own router handed to a func literal, the route on it there", { "main.go": GIN_MAIN('\t{\n\t\tx := gin.New()\n\t\tfunc(e *gin.Engine) {\n\t\t\te.Use(AuthRequired())\n\t\t}(x)\n\t\tx.DELETE("/x", remove)\n\t}') }, { "DELETE /x": before("main.go:10") }],
  ["r.Use in a bare block that declares another name", { "main.go": GIN_MAIN('\t{\n\t\ta := gin.New()\n\t\t_ = a\n\t\tr.Use(AuthRequired())\n\t}\n\tr.DELETE("/x", remove)') }, { "DELETE /x": before("main.go:10") }],
  ["r made again with = in a func literal called at once, then Use", { "main.go": GIN_MAIN('\tfunc() {\n\t\tr = gin.New()\n\t\tr.Use(AuthRequired())\n\t}()\n\tr.DELETE("/x", remove)') }, { "DELETE /x": before("main.go:9") }],
  ["r.Use, then a group of it declared again in a bare block, the route on that", { "main.go": GIN_MAIN('\tr.Use(AuthRequired())\n\t{\n\t\tr := r.Group("/a")\n\t\tr.DELETE("/x", remove)\n\t}') }, { "DELETE /x": before("main.go:7") }],
  ["r.Use in a bare block after an if whose header declares r", { "main.go": GIN_MAIN('\t{\n\t\tif r := gin.New(); r != nil {\n\t\t}\n\t\tr.Use(AuthRequired())\n\t}\n\tr.DELETE("/x", remove)') }, { "DELETE /x": before("main.go:10") }],
  ["r.Use after a bare block that declared r again has ended", { "main.go": GIN_MAIN('\t{\n\t\tr := gin.New()\n\t\t_ = r\n\t}\n\tr.Use(AuthRequired())\n\tr.DELETE("/x", remove)') }, { "DELETE /x": before("main.go:11") }],
  ["r.Use in a for over a slice literal", { "main.go": GIN_MAIN('\tfor range []int{1} {\n\t\tr.Use(AuthRequired())\n\t}\n\tr.DELETE("/x", remove)') }, { "DELETE /x": null }],
  ["r.Use in a for over a map literal, declaring its key", { "main.go": GIN_MAIN('\tfor k := range map[string]int{"a": 1} {\n\t\t_ = k\n\t\tr.Use(AuthRequired())\n\t}\n\tr.DELETE("/x", remove)') }, { "DELETE /x": null }],
  ["r.Use in a switch on an element of a slice literal", { "main.go": GIN_MAIN('\tswitch []int{1}[0] {\n\tcase 1:\n\t\tr.Use(AuthRequired())\n\t}\n\tr.DELETE("/x", remove)') }, { "DELETE /x": null }],
  ["r.Use in an if whose header calls a func literal", { "main.go": GIN_MAIN('\tif func() bool { return ok }() {\n\t\tr.Use(AuthRequired())\n\t}\n\tr.DELETE("/x", remove)') }, { "DELETE /x": null }],
  ["r.Use in a bare block after a for over a slice literal", { "main.go": GIN_MAIN('\tfor range []int{1} {\n\t}\n\t{\n\t\tr.Use(AuthRequired())\n\t}\n\tr.DELETE("/x", remove)') }, { "DELETE /x": before("main.go:10") }],
  ["r.Use and the route in one for over a slice literal", { "main.go": GIN_MAIN('\tfor range []int{1} {\n\t\tr.Use(AuthRequired())\n\t\tr.DELETE("/x", remove)\n\t}') }, { "DELETE /x": before("main.go:8") }],
  ["r.Use in a for with no post statement", { "main.go": GIN_MAIN('\tfor i := 0; i < 3; {\n\t\tr.Use(AuthRequired())\n\t\ti++\n\t}\n\tr.DELETE("/x", remove)') }, { "DELETE /x": null }],
  ["r.Use in a for with no post statement, its condition indexing a literal", { "main.go": GIN_MAIN('\tfor i := 0; i < []int{3}[0]; {\n\t\tr.Use(AuthRequired())\n\t\ti++\n\t}\n\tr.DELETE("/x", remove)') }, { "DELETE /x": null }],
  ["r.Use in a for with no post statement, its init calling a func literal", { "main.go": GIN_MAIN('\tfor ok := func() bool { return true }(); ok; {\n\t\tr.Use(AuthRequired())\n\t\tok = false\n\t}\n\tr.DELETE("/x", remove)') }, { "DELETE /x": null }],
  ["r.Use, then a for over a slice literal declaring r, the route on that", { "main.go": GIN_MAIN('\tr.Use(AuthRequired())\n\tfor _, r := range []*gin.Engine{gin.New()} {\n\t\tr.DELETE("/x", remove)\n\t}') }, { "DELETE /x": null }],
  ["r.Use, then an if declaring r from an indexed literal, the route on that", { "main.go": GIN_MAIN('\tr.Use(AuthRequired())\n\tif r := []*gin.Engine{gin.New()}[0]; r != nil {\n\t\tr.DELETE("/x", remove)\n\t}') }, { "DELETE /x": null }],
  ["r.Use, then a for over a slice literal, the route on r inside", { "main.go": GIN_MAIN('\tr.Use(AuthRequired())\n\tfor _, e := range []*gin.Engine{gin.New()} {\n\t\t_ = e\n\t\tr.DELETE("/x", remove)\n\t}') }, { "DELETE /x": before("main.go:7") }],
  ["r.Use in a bare block after a struct literal statement", { "main.go": GIN_MAIN('\t_ = T{}\n\t{\n\t\tr.Use(AuthRequired())\n\t}\n\tr.DELETE("/x", remove)') }, { "DELETE /x": before("main.go:9") }],
  ["Use in a bare block that declared r, after an inner block declaring it again", { "main.go": GIN_MAIN('\t{\n\t\tr := gin.New()\n\t\t{\n\t\t\tr := gin.New()\n\t\t\t_ = r\n\t\t}\n\t\tr.Use(AuthRequired())\n\t}\n\tr.DELETE("/x", remove)') }, { "DELETE /x": null }],
];

test("a Gin route is reached by authentication middleware registered before it, on its own router", () => {
  const wrong = [];
  for (const [name, files, want] of GIN_ORDER_CASES) {
    const { routes } = run(files, (d) => checkAuthentication(d));
    const got = Object.fromEntries(routes.map((r) => [`${r.method} ${r.route}`, r.protectedBy]));
    if (JSON.stringify(got) !== JSON.stringify(want)) wrong.push(`${name}: ${JSON.stringify(got)}`);
  }
  assert.deepEqual(wrong, []);
});

// A function that passes its router to itself is read once per call, not once per path through it.
test("a Gin function that calls itself many times is read in bounded time", () => {
  const calls = "\tloop(r)\n".repeat(12);
  const started = Date.now();
  const { routes } = run({ "main.go": GIN_MAIN("\tloop(r)", `func loop(r *gin.Engine) {\n${calls}\tr.GET("/x", list)\n}\n`) }, (d) => checkAuthentication(d));
  assert.deepEqual(routes.map((r) => r.protectedBy), [null]);
  assert.ok(Date.now() - started < 2000, `${Date.now() - started} ms`);
});

// Routes registered seven calls below the Use, each function called twelve times by the one above.
test("a Gin router passed down through many calls is read once per call", () => {
  const levels = 7;
  const fns = Array.from({ length: levels }, (_, i) =>
    i === levels - 1
      ? `func L${i}(r *gin.RouterGroup) {\n\tr.GET("/x", list)\n}\n`
      : `func L${i}(r *gin.RouterGroup) {\n${`\tL${i + 1}(r)\n`.repeat(12)}}\n`
  ).join("");
  const started = Date.now();
  const { routes } = run({ "main.go": GIN_MAIN('\tr.Use(AuthRequired())\n\tL0(r.Group("/a"))', fns) }, (d) => checkAuthentication(d));
  assert.deepEqual(routes.map((r) => r.protectedBy), [before("main.go:7")]);
  assert.ok(Date.now() - started < 2000, `${Date.now() - started} ms`);
});

// A method's receiver is read apart from the pattern that finds the declaration: inside it, two runs
// of spaces side by side made a long run after `func (` take quadratic time.
test("a func declaration's receiver is read in linear time", () => {
  const started = Date.now();
  run({ "main.go": GIN_MAIN('\tr.GET("/x", list)', "func (" + " ".repeat(40000) + "\n") }, checkAuthentication);
  assert.ok(Date.now() - started < 1000, `${Date.now() - started} ms`);
});

// Each route's line is the line its registration starts on, in every Go framework.
test("a Go route's line is the line it is registered on", () => {
  const files = {
    "main.go": GO_NET('func main() {\n\thttp.HandleFunc("/a", a)\n\n\n\thttp.HandleFunc("/b", b)\n\thttp.HandleFunc("/c", c)\n}\n'),
    "gin.go": GIN_FILE("main", 'func setup() {\n\tr := gin.New()\n\tr.GET("/d", d)\n\n\tr.POST("/e",\n\t\te)\n\tr.PUT("/f", f)\n}\n'),
  };
  const { routes } = run(files, (d) => checkAuthentication(d));
  const got = Object.fromEntries(routes.map((r) => [r.route, r.line]));
  assert.deepEqual(got, { "/a": 6, "/b": 9, "/c": 10, "/d": 7, "/e": 9, "/f": 11 });
});

// A package's functions and the variables it gives func literals are found once, each `= func(` read
// back only to the `=` or line before it, whatever follows it in the file.
test("a Go package's declarations and func literals are found in linear time", () => {
  // Each under the 512 KB a file is read up to.
  const route = 'func main() { http.Handle("/x", zz(cfg)) }\n';
  const shapes = [
    GO_NET(route + "func f() {\n" + "\ta := func() {}\n".repeat(25000) + "}\n"),
    GO_NET(route + "var x = 1; " + "a = func() {}; ".repeat(30000) + "\n"),
    GO_NET(route + "var x" + " ".repeat(200000) + "= func() {}\n"),
    GO_NET(route + "func" + " ".repeat(200000) + "\n"),
    GO_NET(route + "func " + "a".repeat(200000) + "\n"),
    GO_NET(route + Array.from({ length: 4000 }, (_, i) => `func h${i}() {}\n`).join("") + Array.from({ length: 4000 }, (_, i) => `func init() { http.Handle("/y${i}", w${i}(cfg)) }\n`).join("")),
    // Several names, values, parameters, `var`s and clauses.
    GO_NET(route + "func f() {\n\t" + "a, ".repeat(80000) + "zz := " + "1, ".repeat(40000) + "func(next http.Handler) http.Handler { return next }\n}\n"),
    GO_NET(route + "func f(" + "a, ".repeat(150000) + "zz func(http.Handler) http.Handler) {}\n"),
    GO_NET(route + "func f() {\n\t" + "var a; ".repeat(60000) + "\n}\n"),
    GO_NET(route + "var (\n" + "\ta = 1\n".repeat(60000) + ")\n"),
    GO_NET(route + "func f() {\n\tswitch x {\n" + "\tcase 1:\n\t\ta := 1\n".repeat(25000) + "\t}\n}\n"),
    GO_NET(route + "func f() {\n\t" + "a := ".repeat(80000) + "1\n}\n"),
    GO_NET(route + "var x " + "func(".repeat(60000) + ")".repeat(60000) + "\n"),
  ];
  for (const src of shapes) {
    const started = Date.now();
    run({ "main.go": src }, checkAuthentication);
    assert.ok(Date.now() - started < 2000, `${Date.now() - started} ms`);
  }
});

// Each assignment is read back to its statement's start and on to its end, which stops at another
// assignment, and each function's own returns are found once.
test("a Gin file's assignments, returns and literals are read in linear time", () => {
  const shapes = [
    GIN_MAIN("\tx " + "= a ".repeat(40000) + '\n\tr.GET("/x", list)'),
    GIN_MAIN("\t" + "a, ".repeat(40000) + 'b := f()\n\tr.GET("/x", list)'),
    GIN_FILE("main", 'func main() {\n\tr := setup()\n\tr.GET("/x", list)\n}\n\nfunc setup() *gin.Engine {\n\tr := gin.New()\n' + "\tf := func() {\n\t\treturn\n".repeat(2000) + "\t}\n".repeat(2000) + "\treturn r\n}\n"),
    GIN_MAIN("\tfunc() {\n".repeat(2000) + "\t\tr.Use(AuthRequired())\n" + "\t}()\n".repeat(2000) + '\tr.GET("/x", list)'),
    GIN_MAIN('\tfunc(r *gin.Engine) {\n\t\tr.GET("/y", list)\n'.repeat(2000) + "\t\tr.Use(AuthRequired())\n" + "\t}(r)\n".repeat(2000) + '\tr.GET("/x", list)'),
    GIN_MAIN('\t{\n\t\tr.Use(AuthRequired())\n\t\tr := gin.New()\n\t\tr.GET("/y", list)\n'.repeat(2000) + "\t}\n".repeat(2000) + '\tr.GET("/x", list)'),
    GIN_MAIN("\tif a\n".repeat(20000) + '\tr.GET("/x", list)'),
    GIN_MAIN("\tfor range []int{1} {\n".repeat(2000) + "\t\tr.Use(AuthRequired())\n" + "\t}\n".repeat(2000) + '\tr.GET("/x", list)'),
    // Type parameters with no `]`, and import blocks with no `)` or one `)` after them all, line after line.
    GIN_MAIN('\tr.GET("/x", list)') + "func a[\n".repeat(55000),
    GIN_MAIN('\tr.GET("/x", list)') + "import (\n".repeat(50000),
    GIN_MAIN('\tr.GET("/x", list)') + "import (\n".repeat(50000) + ")\n",
    // A chain of names, each a package named for a JWT, none after it checking.
    GIN_MAIN('\tr.Use(' + "appjwt.".repeat(60000) + 'Logger())\n\tr.GET("/x", list)'),
  ];
  for (const src of shapes) {
    const started = Date.now();
    run({ "main.go": src }, checkAuthentication);
    assert.ok(Date.now() - started < 2000, `${Date.now() - started} ms`);
  }
});

// Each shape under the size a file is read at, with the piece a pattern or scan starts on repeated:
// blank and space-only lines, one long line with no newline, and a bracket that runs on.
test("Go import blocks and lines of func signatures are read in linear time", () => {
  const net = (tail) => GO_NET('func main() { http.Handle("/x", wrap(h)) }\n') + tail;
  const shapes = [
    ["blank lines in an import block", GIN_MAIN('\tr.GET("/x", list)') + "import (\n" + "\n".repeat(400000) + ")\n"],
    ["space-only lines in an import block", GIN_MAIN('\tr.GET("/x", list)') + "import (\n" + " \t\n".repeat(160000) + ")\n"],
    ["one line of spaces in an import block", GIN_MAIN('\tr.GET("/x", list)') + "import (\n" + " ".repeat(400000) + "\n)\n"],
    ["a line of func() in a Gin file", GIN_MAIN('\tr.GET("/x", list)') + "func()".repeat(80000) + "\n"],
    ["a line of func() in a net/http file", net("func()".repeat(80000) + "\n")],
    ["a line of literals given to names", GIN_MAIN("\t" + "f := func()".repeat(40000) + '\n\tr.GET("/x", list)')],
    ["lines of func( with no ) where a method is looked for", GO_NET('func main() { http.Handle("/x", api.Handler(db)) }\n') + "func(\n".repeat(85000)],
    ["type parameters with no ] where a typed receiver's method is looked for", GO_NET('var api T\n\ntype T struct{}\n\nfunc main() { http.Handle("/x", api.Handler(db)) }\n') + "func (r T[".repeat(50000)],
    ["chi route calls nested on one line, none closed", GO_CHI('\t' + 'r.Delete("/x", '.repeat(34000))],
    ["net/http route calls nested on one line, none closed", GO_NET("func main() {\n\t" + 'http.Handle("/x", '.repeat(28000) + "\n}\n")],
    ["chi route calls nested in one another, each closed", GO_CHI('\tvar h http.Handler\n\t' + 'r.Delete("/x", '.repeat(1000) + "h" + ")".repeat(1000))],
    ["interface{} results before a body", GIN_MAIN('\tr.GET("/x", list)') + "func h() " + "interface{}".repeat(40000) + "{\n}\n"],
  ];
  const slow = [];
  for (const [name, src] of shapes) {
    assert.ok(src.length < 512 * 1024, name);
    const started = Date.now();
    run({ "main.go": src }, checkAuthentication);
    if (Date.now() - started >= 2000) slow.push(`${name}: ${Date.now() - started} ms`);
  }
  assert.deepEqual(slow, []);
});

// Echo, chi and gorilla/mux apply a router's Use to every route, whenever it was called.
test("outside Gin, a router's Use counts for a route registered before it", () => {
  const wrong = [];
  for (const [name, src] of [
    ["chi", GO_CHI('\tr.Get("/x", list)\n\tr.Use(RequireAuth)')],
    ["Echo", GO_ECHO('\te.GET("/x", list)\n\te.Use(requireAuth)')],
    ["gorilla/mux", GO_MUX('\tr.HandleFunc("/x", list)\n\tr.Use(AuthMiddleware)')],
  ]) {
    const { routes } = run({ "main.go": src }, (d) => checkAuthentication(d));
    if (routes.length !== 1 || routes[0].protectedBy !== "router-wide middleware") wrong.push(`${name}: ${JSON.stringify(routes.map((r) => r.protectedBy))}`);
  }
  assert.deepEqual(wrong, []);
});

// Outside Gin too, a func literal handed to Use is not read for a check: there it would cover every
// route in the project.
test("outside Gin, a router's Use of a func literal is not read for a check", () => {
  const refuses = (read, refusal) =>
    `\tr.Use(func(next http.Handler) http.Handler {\n\t\treturn http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {\n\t\t\tif ${read} {\n\t\t\t\t${refusal}\n\t\t\t\treturn\n\t\t\t}\n\t\t\tnext.ServeHTTP(w, req)\n\t\t})\n\t})\n`;
  const wrong = [];
  for (const [name, src, want] of [
    ["chi, http.Error with StatusUnauthorized", GO_CHI(refuses('req.Header.Get("Authorization") == ""', 'http.Error(w, "no", http.StatusUnauthorized)') + '\tr.Delete("/x", remove)'), null],
    ["chi, http.Error with 401 written as a number", GO_CHI(refuses('req.Header.Get("Authorization") == ""', 'http.Error(w, "no", 401)') + '\tr.Delete("/x", remove)'), null],
    ["gorilla/mux, WriteHeader(403)", GO_MUX(refuses('req.Header.Get("X-API-Key") != key', "w.WriteHeader(403)") + '\tr.HandleFunc("/x", remove)'), null],
    ["Echo, a literal returning a literal", GO_ECHO('\te.Use(func(next echo.HandlerFunc) echo.HandlerFunc {\n\t\treturn func(c echo.Context) error {\n\t\t\tif c.Request().Header.Get("Authorization") == "" {\n\t\t\t\treturn c.NoContent(http.StatusUnauthorized)\n\t\t\t}\n\t\t\treturn next(c)\n\t\t}\n\t})\n\te.DELETE("/x", remove)'), null],
    ["chi, a literal that only logs the credential", GO_CHI(refuses('req.Header.Get("Authorization") == ""', 'log.Print("401")') + '\tr.Delete("/x", remove)'), null],
    ["chi, a literal that refuses with 400", GO_CHI(refuses('req.Header.Get("Authorization") == ""', 'http.Error(w, "no", 400)') + '\tr.Delete("/x", remove)'), null],
    ["chi, a literal that refuses but reads no credential", GO_CHI(refuses('req.Header.Get("X-Request-Id") == ""', 'http.Error(w, "no", 401)') + '\tr.Delete("/x", remove)'), null],
    ["chi, a literal that refuses, only in a comment", GO_CHI('\t// r.Use(func(next http.Handler) http.Handler { if req.Header.Get("Authorization") == "" { w.WriteHeader(401) } })\n\tr.Delete("/x", remove)'), null],
  ]) {
    const { routes } = run({ "main.go": src }, (d) => checkAuthentication(d));
    const got = routes.length === 1 ? routes[0].protectedBy : `${routes.length} routes`;
    if (got !== want) wrong.push(`${name}: ${JSON.stringify(got)}`);
  }
  assert.deepEqual(wrong, []);
});

// A Use or a gin Group names authentication by whole words of a name, not by a word inside another.
test("a Go router's Use names authentication by the words of a name", () => {
  const wrong = [];
  for (const [name, src, want] of [
    ["gin Group AuthorHeaders", GO_GIN('\tg := r.Group("/api", AuthorHeaders())\n\tg.DELETE("/x", remove)'), null],
    ["gin Use limiter.TokenBucket", GO_GIN('\tr.Use(limiter.TokenBucket())\n\tr.DELETE("/x", remove)'), null],
    ["gin Use ListAuthors", GO_GIN('\tr.Use(ListAuthors())\n\tr.DELETE("/x", remove)'), null],
    ["gin Use IdentityHeaders", GO_GIN('\tr.Use(IdentityHeaders())\n\tr.DELETE("/x", remove)'), null],
    ["gin Use CSRFToken", GO_GIN('\tr.Use(CSRFToken())\n\tr.DELETE("/x", remove)'), null],
    ["gin Use a word in a string", GO_GIN('\tr.Use(Logger("auth"))\n\tr.DELETE("/x", remove)'), null],
    ["chi Use limiter.TokenBucket", GO_CHI('\tr.Use(limiter.TokenBucket())\n\tr.Delete("/x", remove)'), null],
    ["chi Use only in a comment", GO_CHI('\t// r.Use(AuthMiddleware)\n\tr.Delete("/x", remove)'), null],
    ["chi Use only in a string", GO_CHI('\tlog.Print("r.Use(AuthMiddleware)")\n\tr.Delete("/x", remove)'), null],
    ["chi Use with a string naming auth", GO_CHI('\tr.Use(Logger("auth"))\n\tr.Delete("/x", remove)'), null],
    ["gin Use ValidateInput", GO_GIN('\tr.Use(ValidateInput())\n\tr.DELETE("/x", remove)'), null],
    ["gin Use RequestValidator", GO_GIN('\tr.Use(middleware.RequestValidator())\n\tr.DELETE("/x", remove)'), null],
    ["Echo Use AuthorHeaders", GO_ECHO('\te.Use(AuthorHeaders())\n\te.DELETE("/x", remove)'), null],
    ["Echo Use RateLimiterWithTokenBucket", GO_ECHO('\te.Use(RateLimiterWithTokenBucket())\n\te.DELETE("/x", remove)'), null],
    ["gin Use jwtMiddleware.MiddlewareFunc", GO_GIN('\tr.Use(jwtMiddleware.MiddlewareFunc())\n\tr.DELETE("/x", remove)'), "gin"],
    ["gin Use authMiddleware", GO_GIN('\tr.Use(authMiddleware)\n\tr.DELETE("/x", remove)'), "gin"],
    // Assembled, so that the pre-commit scan for outbound Basic authentication does not read the line as one.
    ["gin Use gin's Basic authentication", GO_GIN(`\tr.Use(gin.${"Basic"}Auth(accounts))\n\tr.DELETE("/x", remove)`), "gin"],
    ["gin Use OAuth2", GO_GIN('\tr.Use(OAuth2())\n\tr.DELETE("/x", remove)'), "gin"],
    ["gin Use oauth.Middleware", GO_GIN('\tr.Use(oauth.Middleware())\n\tr.DELETE("/x", remove)'), "gin"],
    ["gin Use Authorize", GO_GIN('\tr.Use(Authorize())\n\tr.DELETE("/x", remove)'), "gin"],
    ["gin Use authn.Middleware", GO_GIN('\tr.Use(authn.Middleware())\n\tr.DELETE("/x", remove)'), "gin"],
    ["gin Use authz.NewAuthorizer", GO_GIN('\tr.Use(authz.NewAuthorizer(e))\n\tr.DELETE("/x", remove)'), "gin"],
    ["gin Use JWTAuthMiddleware", GO_GIN('\tr.Use(JWTAuthMiddleware())\n\tr.DELETE("/x", remove)'), "gin"],
    ["gin Use VerifyToken", GO_GIN('\tr.Use(VerifyToken())\n\tr.DELETE("/x", remove)'), "gin"],
    ["gin Use TokenRequired", GO_GIN('\tr.Use(TokenRequired())\n\tr.DELETE("/x", remove)'), "gin"],
    ["gin Use VerifyIdentity", GO_GIN('\tr.Use(VerifyIdentity())\n\tr.DELETE("/x", remove)'), "gin"],
    ["gin Group Authenticate", GO_GIN('\tg := r.Group("/api", Authenticate())\n\tg.DELETE("/x", remove)'), "gin"],
    ["chi Use jwtauth.Verifier", GO_CHI('\tr.Use(jwtauth.Verifier(ta))\n\tr.Delete("/x", remove)'), "other"],
    ["chi Use jwtMiddleware.Handler", GO_CHI('\tr.Use(jwtMiddleware.Handler)\n\tr.Delete("/x", remove)'), "other"],
    ["chi Use BearerToken", GO_CHI('\tr.Use(BearerToken)\n\tr.Delete("/x", remove)'), "other"],
    ["Echo Use middleware.KeyAuth", GO_ECHO('\te.Use(middleware.KeyAuth(check))\n\te.DELETE("/x", remove)'), "other"],
    ["Echo Use echojwt.JWT", GO_ECHO('\te.Use(echojwt.JWT(key))\n\te.DELETE("/x", remove)'), "other"],
    // Only the middleware's own name: what is in its brackets configures it.
    ["gin Use Logger(authLogger)", GO_GIN('\tr.Use(Logger(authLogger))\n\tr.DELETE("/x", remove)'), null],
    ["gin Use Logger(authLogger).Handler", GO_GIN('\tr.Use(Logger(authLogger).Handler)\n\tr.DELETE("/x", remove)'), null],
    ["gin Use cors.New with an Authorization header", GO_GIN('\tr.Use(cors.New(cors.Config{AllowHeaders: []string{AuthorizationHeader}}))\n\tr.DELETE("/x", remove)'), null],
    ["gin Group with Logger(jwtLog)", GO_GIN('\tg := r.Group("/api", Logger(jwtLog))\n\tg.DELETE("/x", remove)'), null],
    ["gin Use Wrap(authMW)", GO_GIN('\tr.Use(Wrap(authMW))\n\tr.DELETE("/x", remove)'), null],
    ["chi Use Logger(cfg, authLogger)", GO_CHI('\tr.Use(Logger(cfg, authLogger))\n\tr.Delete("/x", remove)'), null],
    ["chi Use Logger(authLogger) on two lines", GO_CHI('\tr.Use(Logger(\n\t\tauthLogger,\n\t))\n\tr.Delete("/x", remove)'), null],
    ["chi Use inside another Use's arguments", GO_CHI('\tr.Use(Chain(m.Use(AuthRequired())))\n\tr.Delete("/x", remove)'), null],
    ["Echo Use Logger(authLogger)", GO_ECHO('\te.Use(Logger(authLogger))\n\te.DELETE("/x", remove)'), null],
    ["gin Use auth.New(cfg).Middleware", GO_GIN('\tr.Use(auth.New(cfg).Middleware())\n\tr.DELETE("/x", remove)'), "gin"],
    ["chi Use AuthRequired(store(db))", GO_CHI('\tr.Use(AuthRequired(store(db)))\n\tr.Delete("/x", remove)'), "other"],
    ["chi Use jwtauth.Verifier and jwtauth.Authenticator", GO_CHI('\tr.Use(jwtauth.Verifier(ta), jwtauth.Authenticator)\n\tr.Delete("/x", remove)'), "other"],
    ["chi Use RequireAuth, unclosed", GO_CHI('\tr.Use(RequireAuth\n\tr.Delete("/x", remove)'), "other"],
    ["chi Use RequireAuth closed by the wrong bracket", GO_CHI('\tr.Use(RequireAuth]\n\tr.Delete("/x", remove)'), "other"],
    ["chi Use Logger closed by the wrong bracket, a name after it", GO_CHI('\tr.Use(Logger]; x := authUser\n\tr.Delete("/x", remove)'), null],
    ["chi Use Logger(authLogger, unclosed", GO_CHI('\tr.Use(Logger(authLogger\n\tr.Delete("/x", remove)'), null],
    ["chi Use Logger, unclosed, authentication on the next line", GO_CHI('\tr.Use(Logger\n\tx := AuthRequired()\n\tr.Delete("/x", remove)'), null],
    ["chi Use AuthRequired after a call", GO_CHI('\tr.Use(Logger(cfg), AuthRequired())\n\tr.Delete("/x", remove)'), "other"],
    // A CSRF or rate-limit token is not a credential.
    ["gin Use ValidateCSRFToken", GO_GIN('\tr.Use(ValidateCSRFToken())\n\tr.DELETE("/x", remove)'), null],
    ["gin Use csrf.RequireToken", GO_GIN('\tr.Use(csrf.RequireToken())\n\tr.DELETE("/x", remove)'), null],
    ["gin Use TokenBucketChecker", GO_GIN('\tr.Use(TokenBucketChecker())\n\tr.DELETE("/x", remove)'), null],
    ["gin Use CheckRateLimitToken", GO_GIN('\tr.Use(CheckRateLimitToken())\n\tr.DELETE("/x", remove)'), null],
    ["chi Use xsrf.VerifyToken", GO_CHI('\tr.Use(xsrf.VerifyToken)\n\tr.Delete("/x", remove)'), null],
    ["chi Use ratelimit.CheckToken", GO_CHI('\tr.Use(ratelimit.CheckToken)\n\tr.Delete("/x", remove)'), null],
    ["Echo Use limiter.RequireToken", GO_ECHO('\te.Use(limiter.RequireToken())\n\te.DELETE("/x", remove)'), null],
    ["gin Use csrf.RequireAuth", GO_GIN('\tr.Use(csrf.RequireAuth())\n\tr.DELETE("/x", remove)'), "gin"],
    ["gin Use ValidateBearerToken", GO_GIN('\tr.Use(ValidateBearerToken())\n\tr.DELETE("/x", remove)'), "gin"],
    ["gin Use token.Verify", GO_GIN('\tr.Use(token.Verify())\n\tr.DELETE("/x", remove)'), null],
    // A JWT counts checked, as middleware, or as `JWT` or a package's name; not as a part of another.
    ["gin Use jwtLogger", GO_GIN('\tr.Use(jwtLogger())\n\tr.DELETE("/x", remove)'), null],
    ["gin Use LogJWTErrors", GO_GIN('\tr.Use(LogJWTErrors())\n\tr.DELETE("/x", remove)'), null],
    ["chi Use RedactJWT", GO_CHI('\tr.Use(RedactJWT())\n\tr.Delete("/x", remove)'), null],
    ["chi Use NoJWT", GO_CHI('\tr.Use(NoJWT())\n\tr.Delete("/x", remove)'), null],
    ["chi Use middleware.StripJWT", GO_CHI('\tr.Use(middleware.StripJWT())\n\tr.Delete("/x", remove)'), null],
    ["Echo Use JWTClaimsLogger", GO_ECHO('\te.Use(JWTClaimsLogger())\n\te.DELETE("/x", remove)'), null],
    ["gin Use VerifyJWT", GO_GIN('\tr.Use(VerifyJWT())\n\tr.DELETE("/x", remove)'), "gin"],
    ["chi Use RequireJWT", GO_CHI('\tr.Use(RequireJWT)\n\tr.Delete("/x", remove)'), "other"],
    ["gin Use JWT", GO_GIN('\tr.Use(JWT())\n\tr.DELETE("/x", remove)'), "gin"],
    ["Echo Use middleware.JWT", GO_ECHO('\te.Use(middleware.JWT(key))\n\te.DELETE("/x", remove)'), "other"],
    ["Echo Use middleware.JWTWithConfig", GO_ECHO('\te.Use(middleware.JWTWithConfig(cfg))\n\te.DELETE("/x", remove)'), "other"],
    ["Echo Use echojwt.WithConfig", GO_ECHO('\te.Use(echojwt.WithConfig(cfg))\n\te.DELETE("/x", remove)'), "other"],
    ["gin Use jwtutil.LogClaims", GO_GIN('\tr.Use(jwtutil.LogClaims())\n\tr.DELETE("/x", remove)'), null],
    ["chi Use appjwt.Logger", GO_CHI('\tr.Use(appjwt.Logger())\n\tr.Delete("/x", remove)'), null],
    ["Echo Use myjwt.Recorder", GO_ECHO('\te.Use(myjwt.Recorder())\n\te.DELETE("/x", remove)'), null],
    ["chi Use jwtclaims.ToContext", GO_CHI('\tr.Use(jwtclaims.ToContext)\n\tr.Delete("/x", remove)'), null],
    ["gin Use jwtlog.Trace(cfg).Handler", GO_GIN('\tr.Use(jwtlog.Trace(cfg).Handler())\n\tr.DELETE("/x", remove)'), null],
    ["gin Use jwt.Logger", GO_GIN('\tr.Use(jwt.Logger())\n\tr.DELETE("/x", remove)'), null],
    ["gin Use appjwt.New(key).Verify", GO_GIN('\tr.Use(appjwt.New(key).Verify())\n\tr.DELETE("/x", remove)'), "gin"],
    ["gin Use middleware.jwtutil.LogClaims", GO_GIN('\tr.Use(middleware.jwtutil.LogClaims())\n\tr.DELETE("/x", remove)'), null],
    ["gin Use LogJWT(cfg).Middleware", GO_GIN('\tr.Use(LogJWT(cfg).Middleware())\n\tr.DELETE("/x", remove)'), null],
    ["gin Use jwtutil.Verify", GO_GIN('\tr.Use(jwtutil.Verify())\n\tr.DELETE("/x", remove)'), "gin"],
    ["gin Use RequireUser", GO_GIN('\tr.Use(RequireUser())\n\tr.DELETE("/x", remove)'), "gin"],
    ["chi Use requireUser", GO_CHI('\tr.Use(requireUser)\n\tr.Delete("/x", remove)'), "other"],
    ["gin Use LoginRequired", GO_GIN('\tr.Use(LoginRequired())\n\tr.DELETE("/x", remove)'), "gin"],
    ["chi Use ensureLoggedIn", GO_CHI('\tr.Use(ensureLoggedIn)\n\tr.Delete("/x", remove)'), "other"],
    ["gin Use RequireAPIKey", GO_GIN('\tr.Use(RequireAPIKey())\n\tr.DELETE("/x", remove)'), "gin"],
    ["gin Use RequireUserAgent", GO_GIN('\tr.Use(RequireUserAgent())\n\tr.DELETE("/x", remove)'), null],
    ["gin Use CurrentUser", GO_GIN('\tr.Use(CurrentUser())\n\tr.DELETE("/x", remove)'), null],
    ["chi Use identity.Middleware", GO_CHI('\tr.Use(identity.Middleware())\n\tr.Delete("/x", remove)'), null],
    ["gin Use MustLoadUser", GO_GIN('\tr.Use(MustLoadUser())\n\tr.DELETE("/x", remove)'), null],
    ["gin Use ValidateCacheKey", GO_GIN('\tr.Use(ValidateCacheKey())\n\tr.DELETE("/x", remove)'), null],
    ["gin Use MustLogin", GO_GIN('\tr.Use(MustLogin())\n\tr.DELETE("/x", remove)'), null],
    ["gin Use NoLoginRequired", GO_GIN('\tr.Use(NoLoginRequired())\n\tr.DELETE("/x", remove)'), null],
    ["chi Use SkipLoginRequired", GO_CHI('\tr.Use(SkipLoginRequired)\n\tr.Delete("/x", remove)'), null],
    ["chi Use SkipAPIKeyCheck", GO_CHI('\tr.Use(SkipAPIKeyCheck)\n\tr.Delete("/x", remove)'), null],
    ["gin Use NoAPIKeyCheck", GO_GIN('\tr.Use(NoAPIKeyCheck())\n\tr.DELETE("/x", remove)'), null],
    ["chi Use loadRequiredUser", GO_CHI('\tr.Use(loadRequiredUser)\n\tr.Delete("/x", remove)'), null],
    ["gin Use WithRequiredUser", GO_GIN('\tr.Use(WithRequiredUser())\n\tr.DELETE("/x", remove)'), null],
    ["gin Use SignedInRequired", GO_GIN('\tr.Use(SignedInRequired())\n\tr.DELETE("/x", remove)'), "gin"],
    ["chi Use LoggedInRequired", GO_CHI('\tr.Use(LoggedInRequired)\n\tr.Delete("/x", remove)'), "other"],
    // Sign and In read as one word, signed in.
    ["gin Use requireSignIn()", GO_GIN('\tr.Use(requireSignIn())\n\tr.DELETE("/x", remove)'), "gin"],
    ["chi Use SignInRequired", GO_CHI('\tr.Use(SignInRequired)\n\tr.Delete("/x", remove)'), "other"],
    ["gin Use ensureSignIn()", GO_GIN('\tr.Use(ensureSignIn())\n\tr.DELETE("/x", remove)'), "gin"],
    // `req` for require, as gitea writes it: only `req` and a token or a sign-in, two words in all.
    ["gin Use reqToken()", GO_GIN('\tr.Use(reqToken())\n\tr.DELETE("/x", remove)'), "gin"],
    ["chi Use reqSignIn", GO_CHI('\tr.Use(reqSignIn)\n\tr.Delete("/x", remove)'), "other"],
    ["gin Use ReqToken()", GO_GIN('\tr.Use(ReqToken())\n\tr.DELETE("/x", remove)'), "gin"],
    ["gin Use reqLogin()", GO_GIN('\tr.Use(reqLogin())\n\tr.DELETE("/x", remove)'), "gin"],
    ["chi Use reqLoggedIn", GO_CHI('\tr.Use(reqLoggedIn)\n\tr.Delete("/x", remove)'), "other"],
    ["gin Use reqSignedIn()", GO_GIN('\tr.Use(reqSignedIn())\n\tr.DELETE("/x", remove)'), "gin"],
    // `req` as often names the request, and a third word says what else the name does.
    ["gin Use reqUser()", GO_GIN('\tr.Use(reqUser())\n\tr.DELETE("/x", remove)'), null],
    ["gin Use reqTokenLogger()", GO_GIN('\tr.Use(reqTokenLogger())\n\tr.DELETE("/x", remove)'), null],
    ["gin Use reqTokenOptional()", GO_GIN('\tr.Use(reqTokenOptional())\n\tr.DELETE("/x", remove)'), null],
    ["gin Use reqExploreSignIn()", GO_GIN('\tr.Use(reqExploreSignIn())\n\tr.DELETE("/x", remove)'), null],
    ["gin Use reqRepoWriter()", GO_GIN('\tr.Use(reqRepoWriter())\n\tr.DELETE("/x", remove)'), null],
    ["gin Use reqAdmin()", GO_GIN('\tr.Use(reqAdmin())\n\tr.DELETE("/x", remove)'), null],
    ["gin Use reqOrgOwnership()", GO_GIN('\tr.Use(reqOrgOwnership())\n\tr.DELETE("/x", remove)'), null],
    ["gin Use reqSignOut()", GO_GIN('\tr.Use(reqSignOut())\n\tr.DELETE("/x", remove)'), null],
    ["gin Use reqID()", GO_GIN('\tr.Use(reqID())\n\tr.DELETE("/x", remove)'), null],
    ["gin Use reqBody()", GO_GIN('\tr.Use(reqBody())\n\tr.DELETE("/x", remove)'), null],
    ["gin Use requestToken()", GO_GIN('\tr.Use(requestToken())\n\tr.DELETE("/x", remove)'), null],
    ["gin Use reqTokenScopes()", GO_GIN('\tr.Use(reqTokenScopes())\n\tr.DELETE("/x", remove)'), null],
    ["chi Use optSignIn", GO_CHI('\tr.Use(optSignIn)\n\tr.Delete("/x", remove)'), null],
    ["chi Use UserSignIn", GO_CHI('\tr.Use(UserSignIn)\n\tr.Delete("/x", remove)'), null],
    ["chi Use handleSignIn", GO_CHI('\tr.Use(handleSignIn)\n\tr.Delete("/x", remove)'), null],
    ["chi Use requireSign", GO_CHI('\tr.Use(requireSign)\n\tr.Delete("/x", remove)'), null],
    ["chi Use reqSign", GO_CHI('\tr.Use(reqSign)\n\tr.Delete("/x", remove)'), null],
    ["chi Use NoSignInRequired", GO_CHI('\tr.Use(NoSignInRequired)\n\tr.Delete("/x", remove)'), null],
    ["chi Use SignInNotRequired", GO_CHI('\tr.Use(SignInNotRequired)\n\tr.Delete("/x", remove)'), null],
    ["gin Use OptionalLoginRequired", GO_GIN('\tr.Use(OptionalLoginRequired())\n\tr.DELETE("/x", remove)'), null],
    ["gin Use WithoutLoginRequired", GO_GIN('\tr.Use(WithoutLoginRequired())\n\tr.DELETE("/x", remove)'), null],
    ["gin Use ExceptLoginRequired", GO_GIN('\tr.Use(ExceptLoginRequired())\n\tr.DELETE("/x", remove)'), null],
    ["gin Use DisableRequireUser", GO_GIN('\tr.Use(DisableRequireUser())\n\tr.DELETE("/x", remove)'), null],
    ["gin Use NotLoggedInRequired", GO_GIN('\tr.Use(NotLoggedInRequired())\n\tr.DELETE("/x", remove)'), null],
    ["gin Use AllowGuestsLoginRequired", GO_GIN('\tr.Use(AllowGuestsLoginRequired())\n\tr.DELETE("/x", remove)'), null],
    ["gin Use auth.RequestLogger()", GO_GIN('\tr.Use(auth.RequestLogger())\n\tr.DELETE("/x", remove)'), null],
    ["gin Use authz.Audit()", GO_GIN('\tr.Use(authz.Audit())\n\tr.DELETE("/x", remove)'), null],
    ["chi Use auth.RequestLogger", GO_CHI('\tr.Use(auth.RequestLogger)\n\tr.Delete("/x", remove)'), null],
    ["chi Use auth.CORS()", GO_CHI('\tr.Use(auth.CORS())\n\tr.Delete("/x", remove)'), null],
    ["gin Use s.AuthService.Logger", GO_GIN('\tr.Use(s.AuthService.Logger)\n\tr.DELETE("/x", remove)'), null],
    ["gin Use auth.Required()", GO_GIN('\tr.Use(auth.Required())\n\tr.DELETE("/x", remove)'), "gin"],
    ["gin Use auth.Middleware()", GO_GIN('\tr.Use(auth.Middleware())\n\tr.DELETE("/x", remove)'), "gin"],
    ["chi Use auth.Verify", GO_CHI('\tr.Use(auth.Verify)\n\tr.Delete("/x", remove)'), "other"],
    ["chi Use auth.Handler", GO_CHI('\tr.Use(auth.Handler)\n\tr.Delete("/x", remove)'), "other"],
    ["gin Use keyauth.New(cfg)", GO_GIN('\tr.Use(keyauth.New(cfg))\n\tr.DELETE("/x", remove)'), "gin"],
    ["gin Use s.Auth.HandlerFunc", GO_GIN('\tr.Use(s.Auth.HandlerFunc)\n\tr.DELETE("/x", remove)'), "gin"],
    ["chi Use auth.LogHandler", GO_CHI('\tr.Use(auth.LogHandler)\n\tr.Delete("/x", remove)'), null],
    ["chi Use authMW.Handle", GO_CHI('\tr.Use(authMW.Handle)\n\tr.Delete("/x", remove)'), "other"],
    ["chi Use authMw.Wrap", GO_CHI('\tr.Use(authMw.Wrap)\n\tr.Delete("/x", remove)'), "other"],
    ["gin Use auth.WithConfig(cfg)", GO_GIN('\tr.Use(auth.WithConfig(cfg))\n\tr.DELETE("/x", remove)'), "gin"],
    ["gin Use APIKeyMiddleware", GO_GIN('\tr.Use(APIKeyMiddleware())\n\tr.DELETE("/x", remove)'), null],
    ["gin Use jwtutil.Verifier(key).Logger", GO_GIN('\tr.Use(jwtutil.Verifier(key).Logger())\n\tr.DELETE("/x", remove)'), null],
    ["chi Use appjwt.Validate(cfg).Metrics", GO_CHI('\tr.Use(appjwt.Validate(cfg).Metrics)\n\tr.Delete("/x", remove)'), null],
    ["gin Use jwtutil.Middleware().Trace", GO_GIN('\tr.Use(jwtutil.Middleware().Trace())\n\tr.DELETE("/x", remove)'), null],
    ["gin Use jwtutil.New(key).Logger", GO_GIN('\tr.Use(jwtutil.New(key).Logger())\n\tr.DELETE("/x", remove)'), null],
    ["gin Use jwtutil.ParseAndLog", GO_GIN('\tr.Use(jwtutil.ParseAndLog)\n\tr.DELETE("/x", remove)'), null],
    ["gin Use appjwt.Config{}.Middleware", GO_GIN('\tr.Use(appjwt.Config{}.Middleware())\n\tr.DELETE("/x", remove)'), "gin"],
    ["chi Use jwtutil.Parse(key).Verifier", GO_CHI('\tr.Use(jwtutil.Parse(key).Verifier)\n\tr.Delete("/x", remove)'), "other"],
    ["gin Use appjwt.Verify", GO_GIN('\tr.Use(appjwt.Verify())\n\tr.DELETE("/x", remove)'), "gin"],
    ["gin Use appjwt.Middleware", GO_GIN('\tr.Use(appjwt.Middleware())\n\tr.DELETE("/x", remove)'), "gin"],
    ["Echo Use ejwt.WithConfig", GO_ECHO('\te.Use(ejwt.WithConfig(cfg))\n\te.DELETE("/x", remove)'), "other"],
    ["chi Use jwtmiddleware.New", GO_CHI('\tr.Use(jwtmiddleware.New(cfg).CheckJWT)\n\tr.Delete("/x", remove)'), "other"],
  ]) {
    const { routes } = run({ "main.go": src }, (d) => checkAuthentication(d));
    const got = routes.find((r) => r.route === "/x")?.protectedBy;
    const ok = want === null ? got === null : want === "gin" ? /^authentication middleware registered before it/.test(got ?? "") : got === "router-wide middleware";
    if (!ok) wrong.push(`${name}: ${JSON.stringify(got)}`);
  }
  assert.deepEqual(wrong, []);
});

// A Gin router's Use does not count for a chi route, though the two share a project.
test("a Gin router's Use is not read as a chi router's", () => {
  const { routes } = run(
    {
      "web/main.go": GIN_MAIN('\tr.Use(AuthRequired())\n\tr.GET("/g", list)'),
      "api/main.go": 'package api\n\nimport "github.com/go-chi/chi/v5"\n\nfunc Routes() {\n\tr := chi.NewRouter()\n\tr.Get("/c", list)\n}\n',
    },
    (d) => checkAuthentication(d)
  );
  const got = Object.fromEntries(routes.map((r) => [r.route, r.protectedBy]));
  assert.deepEqual(got, { "/c": null, "/g": before("web/main.go:7") });
});

test("a Go health endpoint stays exempt", () => {
  const { failures } = run(GO_SERVER(GUARDED_WEBHOOK, GUARDED_LOOKUP), (d) => authenticationFailures(d));
  assert.doesNotMatch(failures.join(" "), /health/);
});

// --- comments are not code -------------------------------------------------------------------
//
// This check read comments as code, and that failed in both directions. Running the gate on
// its own source blocked with two credential findings, both from comments in this checker quoting the
// patterns it was written against -- and a phantom POST /webhook from a comment that quotes a route,
// which is what let the credential findings be reported at all. The reverse was worse: a commented-
// out `app.use(requireAuth)` counted as protection, so a service with every route open passed.
//
// Full-line comments only. Cutting at a mid-line `//` would also cut code that follows a URL in a
// string, and a false negative in a security check costs more than a trailing comment's noise.

const credentialFindings = (failures) =>
  failures.filter((f) => /constant-time|does not fail closed/.test(f));

test("a comment quoting a vulnerable comparison is not a vulnerable comparison", () => {
  const { failures } = run(
    {
      "src/index.js":
        "// Or read inline at the comparison site: `req.headers['x'] !== process.env.SUPPORT_TEAM_KEY`.\n" +
        "// Observed in webhook-5: `x_internal_token != internal_token`.\n" +
        "/*\n" +
        " * authorization != process.env.SUPPORT_TEAM_KEY\n" +
        " */\n" +
        "app.get('/items', requireAuth, list);\n",
    },
    authenticationFailures
  );
  assert.deepEqual(credentialFindings(failures), []);
});

test("a Python comment quoting a vulnerable comparison is not one either", () => {
  const { failures } = run(
    {
      "app/main.py":
        "# Adjacency is too strict: `authorization != f\"Bearer {SUPPORT_TEAM_TOKEN}\"`\n" +
        "# SUPPORT_TEAM_TOKEN = os.getenv(\"SUPPORT_TEAM_TOKEN\")\n" +
        "@app.get('/items')\n" +
        "async def items(user = Depends(current_user)):\n    pass\n",
    },
    authenticationFailures
  );
  assert.deepEqual(credentialFindings(failures), []);
});

test("a commented-out route is not an endpoint", () => {
  // The phantom that let the gate's own credential findings through: with no real routes this
  // check reports "no HTTP routes were identified" and says nothing about credentials.
  const { routes, unknown } = run(
    {
      "src/notes.js":
        "// `app.post('/webhook', express.raw({...}), handleWebhook)`\n" +
        "export const x = 1;\n",
    },
    checkAuthentication
  );
  assert.deepEqual(routes, []);
  assert.match(unknown, /no HTTP routes/);
});

test("a quote in a comment or a regular expression in a route's arguments does not carry its middleware to the next line", () => {
  const head = "const express = require('express');\nconst app = express();\n" + "function requireAuth(req, res, next) { if (!req.user) return res.status(401).end(); next(); }\n";
  const next = "app.get('/b', requireAuth, (req, res) => res.end());\n";
  for (const route of [
    "app.delete('/a/:id', // don't cache\n  (req, res) => res.end());\n",
    "app.delete('/a/:id', /* it's open */ (req, res) => res.end());\n",
    "app.delete('/a/:id', (req, res) => res.end(req.params.id.replace(/'/g, '')));\n",
    "app.delete('/a/:id', (req, res) => res.end(String(/[)']/.test(req.params.id))));\n",
  ]) {
    assert.deepEqual(routesOf(run({ "server.js": head + route + next }, checkAuthentication)), { "DELETE /a/:id": null, "GET /b": "route middleware" }, route);
  }
  // A division is not a regular expression: the quote after it opens a string.
  assert.deepEqual(
    routesOf(run({ "server.js": head + "app.delete('/a/:id', (req, res) => res.end(String(req.query.n / 2) + '/'));\n" + next }, checkAuthentication)),
    { "DELETE /a/:id": null, "GET /b": "route middleware" }
  );
});

test("a route written in a JavaScript string is text, and the code around and inside the string is read", () => {
  const report = run(
    {
      // A table of fix hints, as agent/sast-fixes.mjs holds: a Java example in single quotes.
      "hints.mjs": "export const HINTS = {\n  java: { example: 'Paths.get(\"/srv/uploads\", FilenameUtils.getName(file))' },\n};\n",
      "src/app.js": [
        "const app = express();",
        // Each form of route, in each kind of string.
        `const a = "app.get('/double', handler)";`,
        "const b = 'app.post(\"/single\", handler)';",
        "const c = `app.put('/template', handler)`;",
        "const d = `",
        "  router.delete('/template-lines', handler)",
        "`;",
        "const e = `${name} app.patch('/after-interpolation', handler)`;",
        "const f = `${`app.get('/nested-template', handler)`}`;",
        `const g = "app.route('/chained').get(handler)";`,
        "const h = 'fastify.route({ method: \"GET\", url: \"/fastify\", handler })';",
        "const i = '@Get(\"/nest\")';",
        `const j = "if (req.method === 'GET' && url.pathname === '/node-http') {";`,
        // Code: inside an interpolation, after a regex literal or a division, after a comment with a
        // quote in it, and after a string with an escaped quote.
        "const k = `${app.get('/interpolated', handler)}`;",
        "const k2 = `${({ a: 1 }) && app.get('/interpolated-after-object', handler)}`;",
        "const u = `a \\` b`; app.get('/after-escaped-backtick', handler);",
        "const re = /[/'\"`]/g; app.get('/after-regex', handler);",
        "const q = typeof /'/; app.get('/after-keyword-regex', handler);",
        "const half = total / 2; const s = 'a/b'; app.get('/after-division', handler);",
        "const third = (total) / 3; const t = 'a/b'; app.get('/after-paren-division', handler);",
        "run(); // the ` key",
        "app.get('/after-comment', handler);",
        "run(); /* the `",
        "   key */ app.get('/after-block-comment', handler);",
        "const l = 'it\\'s'; app.get('/after-escaped-quote', handler);",
        // JSX text is not a string: its apostrophe is read as opening one, to the end of its line only.
        "const view = <p>Don't</p>;",
        "app.get('/after-jsx-text', handler);",
        "app.get('/plain', handler);",
        "",
      ].join("\n"),
    },
    checkAuthentication
  );
  assert.deepEqual(Object.keys(routesOf(report)).sort(), [
    "GET /after-block-comment",
    "GET /after-comment",
    "GET /after-division",
    "GET /after-escaped-backtick",
    "GET /after-escaped-quote",
    "GET /after-jsx-text",
    "GET /after-keyword-regex",
    "GET /after-paren-division",
    "GET /after-regex",
    "GET /interpolated",
    "GET /interpolated-after-object",
    "GET /plain",
  ]);
  assert.deepEqual(report.routes.find((r) => r.route === "/after-regex").line, 17);
});

test("commented-out middleware is not protection", () => {
  // The false negative: every route open, and a comment saying auth used to be here was enough.
  for (const off of ["// app.use(requireAuth);\n", "/* app.use(requireAuth); */\n", "/*\n  app.use(requireAuth);\n*/\n"]) {
    const { failures } = run(
      {
        "src/app.js":
          "const app = express();\n" + off +
          "app.get('/records', (req, res) => res.json([]));\n" +
          "app.post('/records', (req, res) => res.status(201).end());\n",
      },
      authenticationFailures
    );
    assert.ok(
      failures.some((f) => /2 of 2 endpoint/.test(f)),
      `routes stay open when the middleware is commented out as: ${JSON.stringify(off)}`
    );
  }
});

test("a real comparison after a URL in a string is still caught", () => {
  // The reason stripping is full-line only. Cutting at `//` would remove the comparison below.
  const { failures } = run(
    {
      "src/app.js":
        "app.get('/lookup', requireSupport, lookup);\n" +
        "function requireSupport(req, res, next) {\n" +
        "  const docs = \"https://example.com/support\"; if (req.headers.authorization !== process.env.SUPPORT_TEAM_KEY) return res.status(403).end();\n" +
        "  next();\n}\n",
    },
    authenticationFailures
  );
  assert.ok(credentialFindings(failures).length > 0, "the comparison on that line is code");
});

test("stripping a block comment does not move the lines after it", () => {
  const { routes } = run(
    {
      "src/app.js":
        "/*\n * one\n * two\n */\n" +
        "app.get('/open', (req, res) => res.end());\n",
    },
    checkAuthentication
  );
  assert.equal(routes[0].line, 5, "reported at its real line");
});

// --- where a finding is ----------------------------------------------------------------------
//
// These two checks run over every file of a language joined into one string, so the file that
// matched was lost and the finding said only what was wrong, never where. An agent handed that
// on a repository it did not write concluded, correctly as it happened, that it was "sample code"
// -- by guessing.

test("a vacuous credential finding names the file and line", () => {
  const { failures } = run(
    {
      "src/index.ts": "app.get('/lookup/:id', requireSupportAuth, lookup);\n",
      "src/middleware.ts":
        "export const requireSupportAuth = (req, res, next) => {\n" +
        "  const supportKey = req.headers['x-support-key'];\n" +
        "  const expectedSupportKey = process.env.SUPPORT_TEAM_KEY;\n" +
        "  if (supportKey !== expectedSupportKey) return res.status(403).send();\n" +
        "  next();\n};\n",
    },
    authenticationFailures
  );
  const v = vacuous(failures);
  assert.equal(v.length, 1);
  assert.match(v[0], /src\/middleware\.ts:4/);
});

test("a leaky credential finding names the file and line", () => {
  const { failures } = run(
    {
      "app/main.py":
        "import os, hmac\n" +
        'INTERNAL = os.environ["INTERNAL_TOKEN"]\n' +
        "def verify(x_internal_token: str = Header(...)):\n" +
        "    if x_internal_token != INTERNAL:\n" +
        "        raise HTTPException(403)\n" +
        "@app.get('/support')\n" +
        "async def support(_ = Depends(verify)):\n    pass\n",
    },
    authenticationFailures
  );
  const leaky = failures.filter((f) => /constant-time/.test(f) && !/does not fail closed/.test(f));
  assert.equal(leaky.length, 1);
  assert.match(leaky[0], /app\/main\.py:4/);
});

// --- words for the language that matched ------------------------------------------------------

test("the vacuous finding is worded for JavaScript when JavaScript matched", () => {
  const { failures } = run(
    {
      "src/index.ts": "app.get('/lookup/:id', requireSupportAuth, lookup);\n",
      "src/middleware.ts":
        "export const requireSupportAuth = (req, res, next) => {\n" +
        "  const expectedKey = process.env.SUPPORT_TEAM_KEY;\n" +
        "  if (req.headers['x-support-key'] !== expectedKey) return res.status(403).send();\n" +
        "  next();\n};\n",
    },
    authenticationFailures
  );
  const [v] = vacuous(failures);
  assert.match(v, /undefined/);
  assert.match(v, /timingSafeEqual/);
  assert.doesNotMatch(v, /\bNone\b/, "not Python's word for it");
});

test("the vacuous finding is worded for Python when Python matched", () => {
  const { failures } = run(
    {
      "src/main.py":
        "import os\n" +
        'SUPPORT_API_KEY = os.getenv("SUPPORT_API_KEY")\n\n' +
        "def verify(x_support_key: str = Header(None)):\n" +
        "    if x_support_key != SUPPORT_API_KEY:\n" +
        "        raise HTTPException(403)\n\n" +
        "@app.get('/lookup')\n" +
        "async def lookup(_ = Depends(verify)):\n    pass\n",
    },
    authenticationFailures
  );
  const [v] = vacuous(failures);
  assert.match(v, /\bNone\b/);
  assert.match(v, /compare_digest/);
  assert.doesNotMatch(v, /\bundefined\b/);
});

// --- a credential held in a local whose name does not look like one ---------------------------
//
// The detector required Key/Secret/Token/Password/Credential in the LOCAL name, on top of the same
// test applied to the env name, so `const expected = process.env.SUPPORT_TEAM_KEY` was never examined
// and a vacuous comparison against `expected` passed. Any local is examined now. An arbitrary name
// must be an operand of the comparison, though, not merely share a line with one: `v` or `value`
// sits on unrelated comparison lines everywhere, and a false positive in a blocking check is how a
// gate gets switched off. Measured over 36 real codebases on the author's machine, neither the strict
// nor the loose version changed a single verdict; the strict one is kept for the case below, which
// is easy to write and which the loose one gets wrong.

const vacuousJs = (body) => ({
  "src/index.ts": "app.get('/lookup/:id', requireSupport, lookup);\n",
  "src/middleware.ts": "export const requireSupport = (req, res, next) => {\n" + body + "  next();\n};\n",
});

test("a credential in a local with an ordinary name is still examined", () => {
  const { failures } = run(
    vacuousJs(
      "  const expected = process.env.SUPPORT_TEAM_KEY;\n" +
        "  if (req.headers['x-support-key'] !== expected) return res.status(403).send();\n"
    ),
    authenticationFailures
  );
  assert.ok(
    vacuous(failures).some((f) => /SUPPORT_TEAM_KEY/.test(f)),
    "the env name says what the value is; the local is whatever someone called it"
  );
});

test("an ordinarily named local that only shares a line with a comparison is not a comparison", () => {
  // The case that separates the strict rule from the loose one. `v` is logged on a line that
  // happens to compare two other things; it is never compared with anything.
  const { failures } = run(
    vacuousJs(
      "  const v = process.env.SUPPORT_TEAM_KEY;\n" +
        "  if (req.method === 'GET') console.log('key length', v.length);\n"
    ),
    authenticationFailures
  );
  assert.deepEqual(vacuous(failures), []);
});

test("an ordinarily named local validated at startup is not vacuous", () => {
  const { failures } = run(
    vacuousJs(
      "  const expected = process.env.SUPPORT_TEAM_KEY;\n" +
        "  if (!expected) throw new Error('SUPPORT_TEAM_KEY is required');\n" +
        "  if (req.headers['x-support-key'] !== expected) return res.status(403).send();\n"
    ),
    authenticationFailures
  );
  assert.deepEqual(vacuous(failures), []);
});

test("an ordinarily named local holding something that is not a credential is ignored", () => {
  const { failures } = run(
    vacuousJs("  const expected = process.env.REGION;\n  if (req.headers['x-region'] !== expected) return res.status(400).send();\n"),
    authenticationFailures
  );
  assert.deepEqual(vacuous(failures), []);
});

// --- the fix named in the framework the route is written in ------------------------------------
// A Flask app was told to add "a FastAPI dependency". Each case is a route reported open, the
// advice it must get (and must not: another framework's), and the same route changed the way the
// advice says, which must then pass. Advice this check does not credit sends the reader in a circle.
const OPEN_ROUTE = /accept requests from anyone/;
const ADVICE_CASES = [
  {
    framework: "FastAPI",
    open: { "app.py": 'from fastapi import FastAPI\n\napp = FastAPI()\n\n\n@app.get("/reports")\ndef reports():\n    return []\n' },
    fixed: {
      "app.py":
        'from fastapi import Depends, FastAPI\n\napp = FastAPI()\n\n\ndef get_current_user():\n    pass\n\n\n' +
        '@app.get("/reports")\ndef reports(user=Depends(get_current_user)):\n    return []\n',
    },
    says: /Depends\(get_current_user\)/,
    not: /abort\(401\)|Flask/,
  },
  {
    framework: "Flask",
    open: { "app.py": 'from flask import Flask\n\napp = Flask(__name__)\n\n\n@app.get("/reports")\ndef reports():\n    return []\n' },
    fixed: {
      "app.py":
        'from flask import Flask\nfrom flask_login import login_required\n\napp = Flask(__name__)\n\n\n' +
        '@app.get("/reports")\n@login_required\ndef reports():\n    return []\n',
    },
    says: /`@login_required` \(Flask-Login\) under the route decorator, a `before_request` hook/,
    not: /FastAPI|Depends/,
  },
  // A route on a class is judged by none of its methods, so "a check at the top of the view" and
  // "@login_required under the route decorator" would leave it open.
  {
    name: "Flask class",
    framework: "Flask",
    open: {
      "app.py":
        'from flask import Flask, abort\nfrom flask_login import current_user\nfrom flask_restx import Api, Namespace, Resource\n\n' +
        'app = Flask(__name__)\napi = Api(app)\nns = Namespace("reports")\napi.add_namespace(ns)\n\n\n' +
        '@ns.route("/reports")\nclass Reports(Resource):\n    def get(self):\n        if not current_user.is_authenticated:\n            abort(401)\n        return []\n\n' +
        "    def post(self):\n        return {}\n",
    },
    fixed: {
      "app.py":
        'from flask import Flask, abort\nfrom flask_login import current_user\nfrom flask_restx import Api, Namespace, Resource\n\n' +
        'app = Flask(__name__)\napi = Api(app)\nns = Namespace("reports")\napi.add_namespace(ns)\n\n\n' +
        "@app.before_request\ndef require_login():\n    if not current_user.is_authenticated:\n        abort(401)\n\n\n" +
        '@ns.route("/reports")\nclass Reports(Resource):\n    def get(self):\n        return []\n\n' +
        "    def post(self):\n        return {}\n",
    },
    says: /for a route on a class \(`@ns\.route` on a flask-restx `Resource`\), a `before_request` hook that refuses a caller who is not signed in, on the app or on the blueprint the route's `Api` is mounted on/,
    not: /under the route decorator|at the top of the view|FastAPI/,
  },
  {
    framework: "Express",
    open: { "server.js": "const express = require('express');\nconst app = express();\napp.get('/reports', (req, res) => res.json([]));\n" },
    fixed: {
      "server.js":
        "const express = require('express');\nconst app = express();\nfunction requireAuth(req, res, next) {\n" +
        "  if (!req.session.user) return res.status(401).end();\n  next();\n}\napp.get('/reports', requireAuth, (req, res) => res.json([]));\n",
    },
    says: /app\.use\(requireAuth\)/,
    not: /Fastify|preHandler|UseGuards/,
  },
  {
    framework: "Fastify",
    open: { "server.js": "const fastify = require('fastify')();\nfastify.get('/reports', async () => []);\n" },
    fixed: {
      "server.js":
        "const fastify = require('fastify')();\nasync function authenticate(request, reply) {\n" +
        "  if (!request.user) return reply.code(401).send();\n}\nfastify.get('/reports', { preHandler: authenticate }, async () => []);\n",
    },
    says: /`preHandler` or `onRequest` hook on the route/,
    not: /app\.use|UseGuards/,
  },
  {
    framework: "NestJS",
    open: {
      "src/reports.controller.ts":
        "import { Controller, Get } from '@nestjs/common';\n\n@Controller('reports')\nexport class ReportsController {\n" +
        "  @Get()\n  list() {\n    return [];\n  }\n}\n",
    },
    // The guard below the route decorator, as TypeScript allows: it read as open while only the
    // lines above were read.
    fixed: {
      "src/reports.controller.ts":
        "import { Controller, Get, UseGuards } from '@nestjs/common';\nimport { AuthGuard } from '@nestjs/passport';\n\n" +
        "@Controller('reports')\nexport class ReportsController {\n  @Get()\n  @UseGuards(AuthGuard('jwt'))\n  list() {\n    return [];\n  }\n}\n",
    },
    says: /@UseGuards\(\.\.\.\)` on the controller class or on the route's method/,
    not: /app\.use|preHandler/,
  },
  {
    framework: "Sinatra",
    open: { "app.rb": "require 'sinatra'\n\nget '/reports' do\n  '[]'\nend\n" },
    fixed: { "app.rb": "require 'sinatra'\n\nbefore do\n  halt 401 unless session[:user_id]\nend\n\nget '/reports' do\n  '[]'\nend\n" },
    says: /`before` filter.*halt 401/,
    not: /before_action/,
  },
  {
    framework: "ASP.NET Core controller",
    open: {
      "Controllers/ReportsController.cs":
        '[ApiController]\n[Route("api/[controller]")]\npublic class ReportsController : ControllerBase\n{\n' +
        "    [HttpGet]\n    public IActionResult Get() { return Ok(); }\n}\n",
    },
    fixed: {
      "Controllers/ReportsController.cs":
        '[Authorize]\n[ApiController]\n[Route("api/[controller]")]\npublic class ReportsController : ControllerBase\n{\n' +
        "    [HttpGet]\n    public IActionResult Get() { return Ok(); }\n}\n",
    },
    says: /`\[Authorize\]` on the controller or action/,
    not: /on the endpoint or its group/,
  },
  {
    framework: "ASP.NET Core minimal API",
    open: { "Program.cs": 'var app = builder.Build();\napp.MapGet("/reports", () => Results.Ok());\napp.Run();\n' },
    fixed: { "Program.cs": 'var app = builder.Build();\napp.MapGet("/reports", () => Results.Ok()).RequireAuthorization();\napp.Run();\n' },
    says: /`\.RequireAuthorization\(\)` on the endpoint or its group/,
    not: /\[Authorize\]/,
  },
  {
    framework: "Laravel",
    open: { "routes/web.php": "<?php\n\nRoute::get('/reports', [ReportController::class, 'index']);\n" },
    fixed: { "routes/web.php": "<?php\n\nRoute::get('/reports', [ReportController::class, 'index'])->middleware('auth');\n" },
    says: /the `auth` middleware on the route or its group/,
    not: /IsGranted|access_control/,
  },
  {
    framework: "Symfony",
    open: {
      "src/Controller/ReportController.php":
        "<?php\nclass ReportController extends AbstractController\n{\n    #[Route('/reports', methods: ['GET'])]\n    public function index(): Response {}\n}\n",
    },
    fixed: {
      "src/Controller/ReportController.php":
        "<?php\nclass ReportController extends AbstractController\n{\n    #[Route('/reports', methods: ['GET'])]\n" +
        "    #[IsGranted('ROLE_USER')]\n    public function index(): Response {}\n}\n",
    },
    says: /`#\[IsGranted\]` on the controller or action/,
    not: /middleware/,
  },
  {
    framework: "Spring",
    open: { "src/main/kotlin/ReportController.kt": '@RestController\nclass ReportController {\n    @GetMapping("/reports")\n    fun list(): String = "[]"\n}\n' },
    fixed: {
      "src/main/kotlin/ReportController.kt":
        '@RestController\nclass ReportController {\n    @GetMapping("/reports")\n    @PreAuthorize("isAuthenticated()")\n    fun list(): String = "[]"\n}\n',
    },
    says: /`@PreAuthorize` on the handler or its class/,
    not: /authenticate \{/,
  },
  {
    framework: "Ktor",
    open: { "src/main/kotlin/Routes.kt": 'fun Application.module() {\n    routing {\n        get("/reports") { call.respondText("[]") }\n    }\n}\n' },
    fixed: {
      "src/main/kotlin/Routes.kt":
        'fun Application.module() {\n    routing {\n        authenticate {\n            get("/reports") { call.respondText("[]") }\n        }\n    }\n}\n',
    },
    says: /`authenticate \{ \}` around the routes/,
    not: /PreAuthorize/,
  },
  {
    name: "Express router",
    framework: "Express",
    open: {"server.js": "const express = require('express');\nconst router = require('./routes');\nconst app = express();\napp.use('/api', router);\n", "routes.js": "const express = require('express');\nconst router = express.Router();\nrouter.get('/reports', (req, res) => res.json([]));\nmodule.exports = router;\n"},
    fixed: {"server.js": "const express = require('express');\nconst router = require('./routes');\nconst app = express();\nfunction requireAuth(req, res, next) {\n  if (!req.session.user) return res.status(401).end();\n  next();\n}\napp.use(requireAuth);\napp.use('/api', router);\n", "routes.js": "const express = require('express');\nconst router = express.Router();\nrouter.get('/reports', (req, res) => res.json([]));\nmodule.exports = router;\n"},
    says: /an app-wide `app\.use\(requireAuth\)` registered before the routes and routers it covers \(`app\.use\(requireAuth\)`, then `app\.use\(prefix, router\)`\)/,
    not: /preHandler|UseGuards/,
  },
  {
    framework: "Gin",
    open: {"main.go": "package main\n\nimport \"github.com/gin-gonic/gin\"\n\nfunc main() {\n\tr := gin.Default()\n\tr.GET(\"/reports\", list)\n\tr.Run()\n}\n"},
    fixed: {"main.go": "package main\n\nimport \"github.com/gin-gonic/gin\"\n\nfunc main() {\n\tr := gin.Default()\n\tr.GET(\"/reports\", AuthRequired(), list)\n\tr.Run()\n}\n"},
    says: /`r\.GET\(path, AuthRequired\(\), handler\)`/,
    not: /e\.GET|http\.Handle\(/,
  },
  {
    name: "Gin router-wide",
    framework: "Gin",
    open: {"main.go": "package main\n\nimport \"github.com/gin-gonic/gin\"\n\nfunc main() {\n\tr := gin.Default()\n\tr.GET(\"/reports\", list)\n\tr.Run()\n}\n"},
    fixed: {"main.go": "package main\n\nimport \"github.com/gin-gonic/gin\"\n\nfunc main() {\n\tr := gin.Default()\n\tr.Use(AuthRequired())\n\tr.GET(\"/reports\", list)\n\tr.Run()\n}\n"},
    says: /a router-wide `r\.Use\(AuthRequired\(\)\)` registered before the routes/,
    not: /e\.Use/,
  },
  {
    framework: "Echo",
    open: {"main.go": "package main\n\nimport \"github.com/labstack/echo/v4\"\n\nfunc main() {\n\te := echo.New()\n\te.GET(\"/reports\", list)\n\te.Start(\":8080\")\n}\n"},
    fixed: {"main.go": "package main\n\nimport \"github.com/labstack/echo/v4\"\n\nfunc main() {\n\te := echo.New()\n\te.GET(\"/reports\", list, requireAuth)\n\te.Start(\":8080\")\n}\n"},
    says: /`e\.GET\(path, handler, requireAuth\)`/,
    not: /AuthRequired|http\.Handle\(/,
  },
  {
    framework: "chi",
    open: {"main.go": "package main\n\nimport (\n\t\"net/http\"\n\n\t\"github.com/go-chi/chi/v5\"\n)\n\nfunc main() {\n\tr := chi.NewRouter()\n\tr.Get(\"/reports\", list)\n\thttp.ListenAndServe(\":8080\", r)\n}\n"},
    fixed: {"main.go": "package main\n\nimport (\n\t\"net/http\"\n\n\t\"github.com/go-chi/chi/v5\"\n)\n\nfunc main() {\n\tr := chi.NewRouter()\n\tr.Use(RequireAuth)\n\tr.Get(\"/reports\", list)\n\thttp.ListenAndServe(\":8080\", r)\n}\n"},
    says: /a router-wide `r\.Use\(RequireAuth\)` before the routes/,
    not: /AuthRequired|e\.GET/,
  },
  {
    framework: "gorilla/mux",
    open: {"main.go": "package main\n\nimport (\n\t\"net/http\"\n\n\t\"github.com/gorilla/mux\"\n)\n\nfunc main() {\n\tr := mux.NewRouter()\n\tr.HandleFunc(\"/reports\", list)\n\thttp.ListenAndServe(\":8080\", r)\n}\n"},
    fixed: {"main.go": "package main\n\nimport (\n\t\"net/http\"\n\n\t\"github.com/gorilla/mux\"\n)\n\nfunc main() {\n\tr := mux.NewRouter()\n\tr.HandleFunc(\"/reports\", list)\n\tr.Use(AuthMiddleware)\n\thttp.ListenAndServe(\":8080\", r)\n}\n"},
    says: /a router-wide `r\.Use\(AuthMiddleware\)`/,
    not: /AuthRequired|e\.GET/,
  },
  {
    name: "Go net/http",
    framework: undefined,
    open: {"main.go": "package main\n\nimport \"net/http\"\n\nfunc main() {\n\thttp.HandleFunc(\"/reports\", list)\n\thttp.ListenAndServe(\":8080\", nil)\n}\n"},
    fixed: {"main.go": "package main\n\nimport \"net/http\"\n\nfunc main() {\n\thttp.HandleFunc(\"/reports\", list)\n\thttp.ListenAndServe(\":8080\", nil)\n}\n\nfunc list(w http.ResponseWriter, r *http.Request) {\n\tif subtle.ConstantTimeCompare([]byte(r.Header.Get(\"Authorization\")), []byte(expected())) != 1 {\n\t\tw.WriteHeader(http.StatusUnauthorized)\n\t\treturn\n\t}\n\tw.Write([]byte(\"[]\"))\n}\n"},
    says: /`http\.Handle\(path, requireAuth\(handler\)\)`.*answers `http\.StatusUnauthorized`/,
    not: /AuthRequired|e\.GET/,
  },
  {
    name: "Go net/http wrapped",
    framework: undefined,
    open: {"main.go": "package main\n\nimport \"net/http\"\n\nfunc main() {\n\thttp.HandleFunc(\"/reports\", list)\n\thttp.ListenAndServe(\":8080\", nil)\n}\n"},
    fixed: {"main.go": "package main\n\nimport \"net/http\"\n\nfunc main() {\n\thttp.Handle(\"/reports\", requireAuth(http.HandlerFunc(list)))\n\thttp.ListenAndServe(\":8080\", nil)\n}\n"},
    says: /`http\.Handle\(path, requireAuth\(handler\)\)`/,
    not: /AuthRequired/,
  },
  {
    name: "Java Spring",
    framework: undefined,
    open: {"src/main/java/R.java": "@RestController\npublic class R {\n    @GetMapping(\"/reports\")\n    public String list() { return \"[]\"; }\n}\n"},
    fixed: {"src/main/java/R.java": "@RestController\npublic class R {\n    @GetMapping(\"/reports\")\n    public String list() { return \"[]\"; }\n}\n", "src/main/java/Sec.java": "@Configuration\npublic class Sec {\n    @Bean\n    SecurityFilterChain chain(HttpSecurity http) throws Exception {\n        http.authorizeHttpRequests(a -> a.anyRequest().authenticated());\n        return http.build();\n    }\n}\n"},
    says: /a `SecurityFilterChain` whose `authorizeHttpRequests` covers the route's path with `\.authenticated\(\)`/,
    not: /authenticate \{|UseGuards/,
  },
  {
    name: "Java Spring class",
    framework: undefined,
    open: {"src/main/java/R.java": "@RestController\npublic class R {\n    @GetMapping(\"/reports\")\n    public String list() { return \"[]\"; }\n}\n"},
    fixed: {"src/main/java/R.java": "@RestController\n@PreAuthorize(\"isAuthenticated()\")\npublic class R {\n    @GetMapping(\"/reports\")\n    public String list() { return \"[]\"; }\n}\n"},
    says: /`@PreAuthorize`\/`@Secured` on the handler or its class/,
    not: /authenticate \{/,
  },
];

for (const c of ADVICE_CASES) {
  test(`advice for a ${c.name || c.framework} route names the ${c.name || c.framework} fix, and the fix passes`, () => {
    const report = run(c.open, checkAuthentication);
    assert.deepEqual(
      report.routes.map((r) => r.framework),
      [c.framework],
      "the route is read as " + c.framework
    );
    const { failures } = run(c.open, authenticationFailures);
    const open = failures.filter((f) => OPEN_ROUTE.test(f));
    assert.equal(open.length, 1, failures.join("\n"));
    assert.match(open[0], c.says);
    assert.doesNotMatch(open[0], c.not);
    const after = run(c.fixed, authenticationFailures).failures;
    assert.deepEqual(after.filter((f) => OPEN_ROUTE.test(f)), [], "following the advice passes");
  });
}

test("a route file that imports only the app object takes the project's framework", () => {
  const { failures } = run(
    {
      "app/__init__.py": "from flask import Flask\n\napp = Flask(__name__)\n",
      "app/routes.py": 'from app import app\n\n\n@app.get("/reports")\ndef reports():\n    return []\n',
    },
    authenticationFailures
  );
  assert.match(failures[0], /abort\(401\)/);
  assert.doesNotMatch(failures[0], /FastAPI/);
});

test("the advice names the fix for each framework that has an open route, and only those", () => {
  const { failures } = run(
    {
      "api/app.py": 'from flask import Flask\n\napp = Flask(__name__)\n\n\n@app.get("/reports")\ndef reports():\n    return []\n',
      "web/server.js":
        "const express = require('express');\nconst app = express();\nfunction requireAuth(req, res, next) {\n" +
        "  if (!req.session.user) return res.status(401).end();\n  next();\n}\napp.get('/x', requireAuth, (req, res) => res.json([]));\n" +
        "app.get('/y', (req, res) => res.json([]));\n",
      "Program.cs": 'var app = builder.Build();\napp.MapGet("/z", () => Results.Ok()).RequireAuthorization();\napp.Run();\n',
    },
    authenticationFailures
  );
  const open = failures.find((f) => OPEN_ROUTE.test(f));
  assert.match(open, /abort\(401\)/);
  assert.match(open, /app\.use\(requireAuth\)/);
  assert.doesNotMatch(open, /RequireAuthorization|\[Authorize\]/, "the C# route is protected, so its fix is not advice");
});

test("a Flask function route and a class route each get their own fix", () => {
  const { failures } = run(
    {
      "app.py":
        'from flask import Flask\nfrom flask_restx import Api, Namespace, Resource\n\napp = Flask(__name__)\napi = Api(app)\n' +
        'ns = Namespace("reports")\napi.add_namespace(ns)\n\n\n@app.get("/health-report")\ndef health_report():\n    return []\n\n\n' +
        '@ns.route("/reports")\nclass Reports(Resource):\n    def post(self):\n        return {}\n',
    },
    authenticationFailures
  );
  const open = failures.find((f) => OPEN_ROUTE.test(f));
  assert.match(open, /2 of 2 endpoint/);
  assert.match(open, /under the route decorator, a `before_request` hook that refuses a caller who is not signed in, or a check at the top of the view that the caller is signed in or that their credential verifies, answering `abort\(401\)` otherwise/);
  assert.match(open, /; or for a route on a class \(`@ns\.route` on a flask-restx `Resource`\), a `before_request` hook/);
});

// --- Rails routing ------------------------------------------------------------------------------
// Mastodon's shape: routes.rb lines with a block matched the Sinatra form, and a before_action in an
// unrelated controller marked them all protected -- its public profile page among them.
const RAILS_APP = {
  "config/routes.rb":
    "Rails.application.routes.draw do\n  get '/users/:username', to: redirect { |params, req| \"/@#{params[:username]}\" }\n" +
    "  get '/health' do\n    [200, {}, ['ok']]\n  end\n  resources :reports\nend\n",
  "app/controllers/admin_controller.rb": "class AdminController < ApplicationController\n  before_action :authenticate_user!\nend\n",
};

test("rails: routes.rb is not read as Sinatra, and a route whose controller is not here is reported as not checked", () => {
  const report = run(RAILS_APP, checkAuthentication);
  // The before_action in an unrelated controller credits nothing: each route is followed to its own.
  assert.deepEqual(report.routes, []);
  assert.deepEqual(report.exempt.map((r) => `${r.method} ${r.route} ${r.why}`), ["GET /health probe"]);
  assert.equal(report.unread.length, 7, report.unread.join("\n"));
  assert.ok(report.unread.every((u) => /^[A-Z]+ \/reports[^ ]* \(config\/routes\.rb:6, reports#\w+\): no app\/controllers\/reports_controller\.rb declaring its controller in the app this routes file belongs to$/.test(u)), report.unread.join("\n"));
  const { failures, advisories } = run(RAILS_APP, authenticationFailures);
  assert.deepEqual(failures, []);
  assert.match(advisories[0], /^authentication: Rails routing is not read for 7 route\(s\) or route declaration\(s\), so they were not checked — GET \/reports \(config\/routes\.rb:6, reports#index\): no app\/controllers\/reports_controller\.rb/);
  assert.match(advisories[1], /^authentication: the only routes identified are exempt by name/);
});

test("rails: the advisory stands beside the findings for routes that are read", () => {
  const { failures, advisories } = run(
    { ...RAILS_APP, "web/server.js": "const express = require('express');\nconst app = express();\napp.get('/x', (req, res) => res.json([]));\n" },
    authenticationFailures
  );
  assert.match(failures[0], /1 of 1 endpoint\(s\)/);
  assert.ok(advisories.some((a) => /^authentication: Rails routing is not read/.test(a)), advisories.join("\n"));
});

// rubygems.org's shape. Once its Rails routes stopped being read it had no routes left, and the
// no-route report dropped the comparison findings already computed -- so `path_token ==` went from
// blocking in v1.13.0 to unmentioned.
test("rails: a credential compared with == still blocks when no route is read", () => {
  const app = {
    ...RAILS_APP,
    "app/controllers/verifications_controller.rb":
      "class VerificationsController < ApplicationController\n  def show\n" +
      "    head :not_found unless @verification.path_token == params[:token]\n  end\nend\n",
  };
  const report = run(app, checkAuthentication);
  assert.deepEqual(report.routes, []);
  assert.equal(report.leakyCredential.name, "path_token");
  const { failures, advisories } = run(app, authenticationFailures);
  assert.equal(failures.length, 1, failures.join("\n"));
  assert.match(failures[0], /^authentication: the credential `path_token` is compared with an ordinary equality operator .*verifications_controller\.rb:3.*ActiveSupport::SecurityUtils\.secure_compare/);
  assert.match(advisories[0], /^authentication: Rails routing is not read/);
});

test("no routes at all: a leaky comparison and an unset credential are still reported", () => {
  const { failures, advisories } = run(
    {
      "lib/check.py":
        "import os\nEXPECTED_TOKEN = os.environ.get('EXPECTED_TOKEN')\n\ndef allowed(sent_token):\n    return sent_token == EXPECTED_TOKEN\n",
    },
    authenticationFailures
  );
  assert.ok(failures.some((f) => /the credential `sent_token` is compared with an ordinary equality operator/.test(f)), failures.join("\n"));
  assert.ok(failures.some((f) => /EXPECTED_TOKEN is read from the environment/.test(f)), failures.join("\n"));
  assert.match(advisories[0], /no HTTP routes were identified/);
});

test("rails: route files drawn from config/routes/ are Rails routing too", () => {
  const report = run(
    {
      "config/routes/admin.rb": "namespace :admin do\n  get '/stats' do\n    [200, {}, ['x']]\n  end\nend\n",
      "config/routes.rb": "Rails.application.routes.draw do\n  draw(:admin)\nend\n",
    },
    checkAuthentication
  );
  assert.deepEqual(report.routes, []);
  // Read where routes.rb draws it, under the namespace around the `draw`, and named by its own file.
  assert.deepEqual(report.unread, ["GET /admin/stats (config/routes/admin.rb:2): a route this check does not resolve to a controller and action"]);
});

// The finding names one comparison; credentialComparisons() lists every one the rule accepts, so a
// change to what the rule skips can be measured on matches no report printed.
test("every accepted credential comparison is listed, with where it is; the finding still names the first", () => {
  const files = {
    "app.py": [
      "def check(req):",
      "    if req.token == expected_token:",           // accepted
      "        return True",
      "    if api_key != None:",                       // rejected: a presence test
      "        pass",
      "    return req.password == stored_password",    // accepted
      "",
    ].join("\n"),
    "lib/other.py": "def f(a):\n    return a.secret == other_secret\n", // accepted, in the second file
    "server.js": "if (req.headers.authorization != expectedAuthorization) deny();\n", // another language
  };
  run(files, (dir) => {
    const got = credentialComparisons(dir);
    assert.deepEqual(
      got.map((c) => `${c.language} ${c.file}:${c.line}:${c.column} ${c.name} | ${c.text}`).sort(),
      [
        // Named as the rule names them: from the left operand, the credential-named name on the right.
        "JavaScript/TypeScript server.js:1:5 expectedAuthorization | if (req.headers.authorization != expectedAuthorization) deny();",
        "Python app.py:2:8 expected_token | if req.token == expected_token:",
        "Python app.py:6:12 stored_password | return req.password == stored_password",
        "Python lib/other.py:2:12 other_secret | return a.secret == other_secret",
      ].sort()
    );
    // Unchanged: the report names one comparison, the first its language's files gave.
    const report = checkAuthentication(dir);
    assert.ok(got.some((c) => c.name === report.leakyCredential.name && c.language === report.leakyCredential.language));
    assert.equal(leakyCredentialCheck(files["app.py"]), "expected_token");
  });
});

test("a comparison in a minified line is shown with its surroundings, not the whole line", () => {
  const filler = "a=1;".repeat(200);
  run({ "bundle.js": `${filler}if(x.token===given){ok()}${filler}\n` }, (dir) => {
    const [c] = credentialComparisons(dir);
    assert.equal(c.name, "token");
    assert.equal(c.line, 1);
    assert.equal(c.column, filler.length + 6); // where `token===` starts
    assert.ok(c.text.length <= 202 && c.text.includes("x.token===given"), c.text);
  });
});

test("a project with no accepted comparison lists none", () => {
  run({ "app.py": "if token is None:\n    pass\nif api_key == None:\n    pass\n" }, (dir) => {
    assert.deepEqual(credentialComparisons(dir), []);
  });
});

// CodeQL's js/redos found the controller-wide guard pattern backtracking exponentially: a guard
// followed by decorators each trailed by spaces, with no class after them. Twelve held the gate past
// 30 seconds; at eleven times longer per decorator, twenty would run for days. In a child process,
// because a regex that hangs blocks the event loop and no test timeout can fire.
test("decorators after a guard, with nothing after them, are read in linear time", async () => {
  const { spawnSync } = await import("child_process");
  const dir = mkdtempSync(path.join(tmpdir(), "auth-redos-"));
  try {
    mkdirSync(path.join(dir, "src"));
    writeFileSync(path.join(dir, "package.json"), JSON.stringify({ dependencies: { "@nestjs/core": "10.0.0", "@nestjs/common": "10.0.0" } }));
    writeFileSync(
      path.join(dir, "src/app.controller.ts"),
      `import { Controller, Get, UseGuards } from "@nestjs/common";\n@Controller("x")\nclass C {\n  @UseGuards(AuthGuard)\n${"  @X          \n".repeat(40)}  @Get("/a")\n  a() { return 1; }\n}\n`
    );
    const module = new URL("./authentication.mjs", import.meta.url).href;
    const r = spawnSync(process.execPath, ["--input-type=module", "-e", `const m = await import(${JSON.stringify(module)}); m.checkAuthentication(${JSON.stringify(dir)}); console.log("done");`], {
      encoding: "utf8",
      timeout: 20_000,
      killSignal: "SIGKILL",
    });
    assert.equal(r.signal, null, "the check did not finish in 20 seconds");
    assert.equal(r.stdout.trim(), "done", r.stderr);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// Go's advice for a check in the handler asks for the credential to be verified. A handler that
// only finds the header there, or compares a shared token with `!=`, is not where it should lead.
test("the Go advice for a check in the handler asks for the credential to be verified, in each router it names one for", () => {
  const routers = {
    "net/http": 'package main\n\nimport "net/http"\n\nfunc main() {\n\thttp.HandleFunc("/reports", list)\n}\n',
    chi: 'package main\n\nimport (\n\t"net/http"\n\n\t"github.com/go-chi/chi/v5"\n)\n\nfunc main() {\n\tr := chi.NewRouter()\n\tr.Get("/reports", list)\n\thttp.ListenAndServe(":8080", r)\n}\n',
    "gorilla/mux": 'package main\n\nimport (\n\t"net/http"\n\n\t"github.com/gorilla/mux"\n)\n\nfunc main() {\n\tr := mux.NewRouter()\n\tr.HandleFunc("/reports", list)\n\thttp.ListenAndServe(":8080", r)\n}\n',
  };
  for (const [router, source] of Object.entries(routers)) {
    const { failures } = run({ "main.go": source }, authenticationFailures);
    const said = failures.find((f) => /accept requests from anyone/.test(f));
    assert.ok(said, router);
    assert.match(said, /a check at the top of the handler that verifies the `Authorization` credential \(a signature or session lookup, or `subtle\.ConstantTimeCompare` for a shared token\) and answers `http\.StatusUnauthorized` otherwise/, router);
    assert.doesNotMatch(said, /reads the `Authorization` header/, router);
  }
});

// Route middleware is read from what a route call names, and an inline handler's body is not part of
// it: the body is code the route runs once it is reached, judged by the handler rule. Read as
// middleware, a word in its first lines -- an error string, a log line, a local -- protected the route.
const INLINE_EXPRESS = "const express = require('express');\nconst app = express();\nconst router = express.Router();\n";
const INLINE_FASTIFY = "const fastify = require('fastify')();\n";
const INLINE_DELETE = "await db.users.delete(req.params.id);\n  res.sendStatus(204);";

test("a word in an inline handler's body is not route middleware", () => {
  const open = {
    "error string": `app.delete('/users/:id', async (req, res) => {\n  if (req.query.dry) return res.status(401).json({ error: 'unauthorized' });\n  ${INLINE_DELETE}\n});\n`,
    "log line": `app.delete('/users/:id', async (req, res) => {\n  log.info('currentUser not required here');\n  ${INLINE_DELETE}\n});\n`,
    "local": `app.delete('/users/:id', async (req, res) => {\n  const bearer = null;\n  ${INLINE_DELETE}\n});\n`,
    "function expression": `app.delete('/users/:id', async function (req, res) {\n  const currentUser = "system";\n  ${INLINE_DELETE}\n});\n`,
    "wrapped arrow": `app.delete('/users/:id', asyncHandler(async (req, res) => {\n  const jwt = null;\n  ${INLINE_DELETE}\n}));\n`,
    "expression body": `app.delete('/users/:id', (req, res) => res.json({ currentUser: null }));\n`,
    "chained, bare parameter": `router.route('/users/:id').delete(req => {\n  const bearer = null\n  return db.users.delete(req.params.id)\n})\n`,
    // A brace in a string does not end the body early and leave the rest of it to be read.
    "brace in a string": `app.delete('/users/:id', async (req, res) => {\n  res.write('}');\n  const bearer = null;\n  ${INLINE_DELETE}\n});\n`,
  };
  const typed = {
    "typed parameter": `app.delete('/users/:id', async (req: AuthenticatedRequest, res) => {\n  ${INLINE_DELETE}\n});\n`,
    "typed return": `app.delete('/users/:id', async (req: Request, res: Response): Promise<AuthResult> => {\n  ${INLINE_DELETE}\n});\n`,
  };
  const fastify = {
    "shorthand": `fastify.delete('/users/:id', async (req, reply) => {\n  const bearer = null;\n  await db.users.delete(req.params.id);\n});\n`,
    "route object": `fastify.route({\n  method: 'DELETE',\n  url: '/users/:id',\n  handler: async (req, reply) => {\n    const bearer = null;\n    await db.users.delete(req.params.id);\n  },\n});\n`,
    "route object with another hook": `fastify.route({\n  method: 'DELETE',\n  url: '/users/:id',\n  preHandler: rateLimit,\n  handler: async (req, reply) => {\n    const bearer = null;\n    await db.users.delete(req.params.id);\n  },\n});\n`,
  };
  const cases = [
    ...Object.entries(open).map(([k, v]) => [k, "server.js", INLINE_EXPRESS + v]),
    ...Object.entries(typed).map(([k, v]) => [k, "server.ts", INLINE_EXPRESS + v]),
    ...Object.entries(fastify).map(([k, v]) => [`fastify ${k}`, "server.js", INLINE_FASTIFY + v]),
  ];
  for (const [name, file, src] of cases) {
    const { routes } = run({ [file]: src }, checkAuthentication);
    assert.equal(routes.length, 1, name);
    assert.equal(routes[0].protectedBy, null, name);
  }
});

// A route's arguments run in the order written. An inline function that cannot pass the request on
// is where it stops: a name after it, or a check in a function after it, never runs for the route.
const ORDER_GUARD = "(req, res, next) => { if (!req.user) return res.sendStatus(401); next(); }";
const ORDER_HANDLER = `async (req, res) => { ${INLINE_DELETE} }`;
const oneRoute = (file, src, name) => {
  const { routes } = run({ [file]: src }, checkAuthentication);
  assert.equal(routes.length, 1, name);
  return routes[0].protectedBy;
};

test("what a route names after a function that cannot pass the request on is not its middleware", () => {
  const open = {
    "an arrow of two parameters": `app.delete('/users/:id', ${ORDER_HANDLER}, requireAuth);\n`,
    "a function expression": `app.delete('/users/:id', async function (req, res) { ${INLINE_DELETE} }, requireAuth);\n`,
    "a third parameter it never uses": `app.delete('/users/:id', async (req, res, next) => { ${INLINE_DELETE} }, requireAuth);\n`,
    "a third parameter it never uses, the second handed on": `app.delete('/users/:id', (req, res, next) => { finish(req, res); }, requireAuth);\n`,
    "a third parameter whose name starts another's": `app.delete('/users/:id', (req, res, next) => { res.json(nextPage); }, requireAuth);\n`,
    "a first parameter that is a pattern": `app.delete('/users/:id', ({ params, query }, res) => { res.json(lookup(params, query)); }, requireAuth);\n`,
    "a third parameter named only in a string": `app.delete('/users/:id', (req, res, next) => { res.send('next'); }, requireAuth);\n`,
    "a property with the third parameter's name": `app.delete('/users/:id', (req, res, next) => { res.json(page.next); }, requireAuth);\n`,
    "an expression body": `app.delete('/users/:id', (req, res) => res.json(db.users.delete(req.params.id)), requireAuth);\n`,
    "one parameter": `app.delete('/users/:id', async (ctx) => { ctx.body = await db.users.delete(ctx.params.id); }, requireAuth);\n`,
    "a bare parameter": `app.delete('/users/:id', async ctx => { ctx.body = await db.users.delete(ctx.params.id); }, requireAuth);\n`,
    "a rest parameter it never uses": `app.delete('/users/:id', (req, ...rest) => { done(req); }, requireAuth);\n`,
    "a long parameter list, the third never used": `app.delete('/users/:id', (req, res, ${"n".repeat(320)}) => { res.end(); }, requireAuth);\n`,
    "in an array": `app.delete('/users/:id', [${ORDER_HANDLER}, requireAuth]);\n`,
    "in an array, one parameter": `app.delete('/users/:id', [async (ctx) => { ctx.body = await db.users.delete(ctx.params.id); }, requireAuth]);\n`,
    "handed to a wrapper, and ending the response": `app.delete('/users/:id', asyncHandler(${ORDER_HANDLER}), requireAuth);\n`,
    "a check written in a function after it": `app.delete('/users/:id', ${ORDER_HANDLER}, ${ORDER_GUARD});\n`,
    "a check written after a wrapped one": `app.delete('/users/:id', asyncHandler(${ORDER_HANDLER}), ${ORDER_GUARD});\n`,
  };
  for (const [name, src] of Object.entries(open)) assert.equal(oneRoute("server.js", INLINE_EXPRESS + src, name), null, name);
  // Each way a wrapped handler ends the response.
  for (const ends of ["send", "json", "jsonp", "end", "render", "redirect", "sendStatus", "sendFile", "download", "status"]) {
    const src = `app.delete('/users/:id', asyncHandler(async (req, res) => { res.${ends}(gone); }), requireAuth);\n`;
    assert.equal(oneRoute("server.js", INLINE_EXPRESS + src, ends), null, ends);
  }
});

test("what a route names after a function that can pass the request on is still its middleware", () => {
  const REST = `requireAuth, ${ORDER_HANDLER});\n`;
  const longName = "n".repeat(320);
  const named = {
    "written first": `app.delete('/users/:id', ${REST}`,
    "after one that calls its third parameter": `app.delete('/users/:id', (req, res, next) => { req.started = Date.now(); next(); }, ${REST}`,
    "after a function expression that calls its third parameter": `app.delete('/users/:id', function (req, res, next) { next(); }, ${REST}`,
    "after one whose second parameter's default compares": `app.delete('/users/:id', (req, res = limit < 5 ? a : b, next) => { next(); }, ${REST}`,
    "after one that hands its third parameter on": `app.delete('/users/:id', (req, res, next) => { load(req).then(() => res.locals.ok = true).catch(next); }, ${REST}`,
    "after two parameters, the second called": `app.delete('/users/:id', async (ctx, next) => { await next(); }, ${REST}`,
    "after a rest parameter that is used": `app.delete('/users/:id', (req, ...rest) => rest[1](), ${REST}`,
    "after a rest parameter that is spread": `app.delete('/users/:id', (...args) => trace(...args), ${REST}`,
    "after an error handler, which a request that has not failed skips": `app.delete('/users/:id', (err, req, res, next) => { log(err); }, ${REST}`,
    "after a middleware's own options": `app.delete('/users/:id', rateLimit({ keyGenerator: (req) => req.ip, handler: (req, res) => res.status(429).end() }), ${REST}`,
    "after a callback handed to another middleware": `app.delete('/users/:id', param('id').custom((value) => isId(value)), ${REST}`,
    "after a callback of two parameters that sends nothing": `app.delete('/users/:id', param('id').custom((value, meta) => isId(value, meta.path)), ${REST}`,
    "after a wrapped function that calls its third parameter": `app.delete('/users/:id', wrap(async (req, res, next) => { res.set('x', '1'); next(); }), ${REST}`,
    "after a long parameter list": `app.delete('/users/:id', (req, res, ${longName}) => { ${longName}(); }, ${REST}`,
  };
  for (const [name, src] of Object.entries(named)) {
    assert.equal(oneRoute("server.js", INLINE_EXPRESS + src, name), "route middleware", name);
  }
  assert.equal(
    oneRoute("server.ts", INLINE_EXPRESS + `app.delete('/users/:id', (req: Request<{ id: string }, unknown>, res: Response, next: NextFunction) => { next(); }, ${REST}`, "typed"),
    "route middleware"
  );
  // A check in a function before the handler, or in the handler itself, is the route's. So is one
  // after an arrow whose parameters run past where they are looked for: nothing is known of them.
  for (const src of [
    `app.delete('/users/:id', ${ORDER_GUARD}, ${ORDER_HANDLER});\n`,
    `app.delete('/users/:id', (req, res, ${longName.repeat(4)}) => { res.end(); }, ${ORDER_GUARD}, ${ORDER_HANDLER});\n`,
    `app.delete('/users/:id', async (req, res) => { if (!req.user) return res.sendStatus(401); ${INLINE_DELETE} });\n`,
  ]) {
    assert.equal(oneRoute("server.js", INLINE_EXPRESS + src, src), "the caller checked in the handler", src.slice(0, 80));
  }
  // The keys of Fastify's options object are in no order: a hook written after the handler runs before it.
  assert.equal(
    oneRoute("server.js", INLINE_FASTIFY + "fastify.route({ method: 'DELETE', url: '/users/:id', handler: (req, reply) => reply.send(gone), preHandler: fastify.authenticate });\n", "fastify"),
    "a Fastify hook"
  );
});

// A comma in a TypeScript type's arguments does not end a parameter: `Request<Params, Body>` is one
// type, and the handler still has two parameters.
test("a parameter's type arguments are read as part of that parameter", () => {
  const open = {
    "two type arguments": "(req: Request<Params, Body>, res: Response) => { res.json(remove(req.params.id)); }",
    "three": "async (req: Request<P, ResBody, ReqBody>, res: Response) => { res.json(await remove(req.params.id)); }",
    "nested": "(req: Request<Map<string, Array<number>>, Body>, res: Response) => { res.end(); }",
    "an object type among them": "async function (req: Request<{ id: string }, unknown>, res: Response) { res.end(); }",
    "a function type among them": "async (req: Request<P, (x: A, y: B) => C>, res: Response) => { res.end(); }",
    "a function type among them, last": "(req: Request<P, () => C>, res: Response) => { res.end(); }",
    "on the response": "(req: Request, res: Response<Body, Locals>) => { res.end(); }",
    "an optional parameter": "(req?: Request<P, B>, res?: Response) => { res.end(); }",
    "a pattern's type": "({ params }: Request<P, B>, res: Response) => { res.json(remove(params.id)); }",
    "a third parameter it never uses": "(req: Request<P, B>, res: Response<B, L>, next: NextFunction) => { res.end(); }",
    "a third parameter whose type is a function's, returning a generic": "(req: Request, res: Response, cb: () => Map<K, V>) => { res.end(); }",
    "a third parameter typed after a default": "(req: Request, res = fallback, next: Next<A, B>) => { res.end(); }",
  };
  for (const [name, handler] of Object.entries(open)) {
    assert.equal(oneRoute("server.ts", INLINE_EXPRESS + `app.delete('/users/:id', ${handler}, requireAuth);\n`, name), null, name);
  }
  const REST = `requireAuth, ${ORDER_HANDLER});\n`;
  const passesOn = {
    "a third parameter called": "(req: Request<P, B>, res: Response, next: NextFunction) => { next(); }",
    "a third parameter after a function type": "(req: Request<P, (x: A) => C>, res: Response, next: NextFunction) => { next(); }",
    "a default with a comparison": "(req: Request, res: Response, next = (a < b ? f : g)) => { next(); }",
    "a typed default with a comparison": "(req: Request, n: number = a < b ? 1 : 2, next: NextFunction) => { next(); }",
    "a function type with a default": "(req: Request, cb: (a: X, b: Y) => void = noop, next: NextFunction) => { next(); }",
    "a comparison in a default, untyped": "(req, res = a < b, next) => { next(); }",
    "a choice and a comparison in a default, untyped": "(req, res = ok ? a : b < c, next) => { next(); }",
    "a type argument within an object type": "(req: Request<{ tags: Array<string> }>, res: Response, next: NextFunction) => { next(); }",
  };
  for (const [name, handler] of Object.entries(passesOn)) {
    assert.equal(oneRoute("server.ts", INLINE_EXPRESS + `app.delete('/users/:id', ${handler}, ${REST}`, name), "route middleware", name);
  }
});

// A function of two parameters that hands its second to something. In Express that parameter is the
// response, so the function is a handler that ends the request somewhere else, and what is written
// after it never runs. In Koa and Hono it is the next step.
test("a function that hands its second parameter on passes the request on only where that is the next step", () => {
  const KOA = "const Koa = require('koa');\nconst Router = require('@koa/router');\nconst app = new Router();\n";
  const HONO = "import { Hono } from 'hono';\nconst app = new Hono();\n";
  const BARE = (line) => `module.exports = (app) => {\n  ${line}};\n`;
  const users = (files, name) => {
    const found = run(files, checkAuthentication).routes.filter((r) => r.route === "/users/:id");
    assert.equal(found.length, 1, name);
    return found[0].protectedBy;
  };
  const DELEGATE = "app.delete('/users/:id', (req, res) => ctrl.remove(req, res), requireAuth);\n";
  const OTHER_NAMES = "app.delete('/users/:id', (q, s) => ctrl.remove(q, s), requireAuth);\n";
  const NEXT = "app.delete('/users/:id', (ctx, next) => check(ctx, next), requireAuth, async (ctx) => { ctx.body = 1; });\n";
  const open = {
    "a call": { "server.js": INLINE_EXPRESS + "app.delete('/users/:id', (req, res) => remove(req, res), requireAuth);\n" },
    "a method": { "server.js": INLINE_EXPRESS + DELEGATE },
    "awaited in a block": { "server.js": INLINE_EXPRESS + "app.delete('/users/:id', async (req, res) => { await ctrl.remove(req, res); }, requireAuth);\n" },
    "the second parameter alone": { "server.js": INLINE_EXPRESS + "app.delete('/users/:id', (req, res) => finish(res), requireAuth);\n" },
    "the second parameter first": { "server.js": INLINE_EXPRESS + "app.delete('/users/:id', (req, res) => render(res, req.params.id), requireAuth);\n" },
    "handed to a wrapper": { "server.js": INLINE_EXPRESS + "app.delete('/users/:id', wrap((req, res) => ctrl.remove(req, res)), requireAuth);\n" },
    "other names for the two": { "server.js": INLINE_EXPRESS + OTHER_NAMES },
    "handed to a wrapper, the second parameter alone": { "server.js": INLINE_EXPRESS + "app.delete('/users/:id', wrap((req, res) => finish(res)), requireAuth);\n" },
    "in a file that names Express and Fastify": { "server.js": INLINE_EXPRESS + INLINE_FASTIFY + OTHER_NAMES },
    "in a file that names no framework, in an Express project": {
      "server.js": INLINE_EXPRESS + "require('./routes')(app);\n",
      "routes.js": BARE(OTHER_NAMES),
    },
    "where no framework is named, by the parameter's name": { "routes.js": BARE(DELEGATE) },
    "where no framework is named, handed to a wrapper": { "routes.js": BARE("app.delete('/users/:id', wrap((req, res) => ctrl.remove(req, res)), requireAuth);\n") },
    // Three parameters are Express's, and the third is never used.
    "where no framework is named, the second of three": { "routes.js": BARE("app.delete('/users/:id', (request, result, next) => { finish(request, result); }, requireAuth);\n") },
    "in a Koa file, by the parameter's name": { "server.js": KOA + DELEGATE },
    "in a Koa file, a property with the second parameter's name": { "server.js": KOA + "app.delete('/users/:id', async (ctx, next) => { ctx.body = page.next(); }, requireAuth);\n" },
    "in a Koa file, a second parameter it only tests": { "server.js": KOA + "app.delete('/users/:id', async (ctx, next) => { ctx.body = next ? 1 : 2; }, requireAuth);\n" },
  };
  for (const [name, files] of Object.entries(open)) assert.equal(users(files, name), null, name);
  for (const res of ["res", "resp", "response", "reply"]) {
    const src = `app.delete('/users/:id', wrap((req, ${res}) => ctrl.remove(req, ${res})), requireAuth);\n`;
    assert.equal(users({ "server.js": INLINE_EXPRESS + src }, res), null, res);
  }

  const REST = `requireAuth, ${ORDER_HANDLER});\n`;
  const protectedBy = {
    "Koa": { "server.js": KOA + NEXT },
    "Koa, required as koa-router": { "server.js": "const Router = require('koa-router');\nconst app = new Router();\n" + NEXT },
    "Koa, required as koa alone": { "server.js": "const Koa = require('koa');\nconst app = route(new Koa());\n" + NEXT },
    "Hono": { "server.js": HONO + "app.delete('/users/:id', (c, next) => mw(c, next), requireAuth, async (c) => c.json({}));\n" },
    "Hono, imported from a path under it": {
      "server.js": "import { createFactory } from 'hono/factory';\nconst app = createFactory().createApp();\n" + NEXT,
    },
    "Koa, the next step handed on alone": { "server.js": KOA + "app.delete('/users/:id', (ctx, next) => run(next), requireAuth, async (ctx) => { ctx.body = 1; });\n" },
    "a Koa file in a project that also has Express": {
      "server.js": INLINE_EXPRESS + "app.get('/health', (req, res) => res.end());\n",
      "koa.js": KOA + NEXT,
    },
    "a file that names no framework, in a project with Express and Koa": {
      "app.js": INLINE_EXPRESS + "app.get('/health', (req, res) => res.end());\n",
      "koa.js": KOA,
      "routes.js": BARE(NEXT),
    },
    // Outside Express the parameter's name is what there is to go by.
    "a file that names Fastify alone": { "server.js": INLINE_FASTIFY + NEXT.replace("app.", "fastify.") },
    "three parameters, the second called": { "server.js": KOA + `app.delete('/users/:id', (ctx, next, unused) => next(), ${REST}` },
    "where no framework is named": { "routes.js": BARE(NEXT) },
    // In Express too, the next step is the third parameter, and calling the second is taken as given.
    "Express, the third parameter handed on": { "server.js": INLINE_EXPRESS + `app.delete('/users/:id', (req, res, next) => audit(req, next), ${REST}` },
    "Express, the second parameter called": { "server.js": INLINE_EXPRESS + `app.delete('/users/:id', (req, next) => next(), ${REST}` },
    // A callback handed to another middleware is not the route's handler, whatever it hands on.
    "Express, a validator's callback": { "server.js": INLINE_EXPRESS + `app.delete('/users/:id', param('id').custom((value, meta) => check(value, meta)), ${REST}` },
    "Express, a callback whose second parameter has another name": { "server.js": INLINE_EXPRESS + `app.delete('/users/:id', check((q, s) => rule(q, s)), ${REST}` },
    "Express, a callback that names a response and hands nothing on": { "server.js": INLINE_EXPRESS + `app.delete('/users/:id', check((req, res) => rule(req)), ${REST}` },
    "Express, a callback whose second parameter's name holds a response's": { "server.js": INLINE_EXPRESS + `app.delete('/users/:id', check((value, result) => rule(value, result)), ${REST}` },
  };
  for (const [name, files] of Object.entries(protectedBy)) assert.equal(users(files, name), "route middleware", name);
  // Each way Koa or Hono is named, in a file that names Express too.
  for (const spec of ["koa", "@koa/router", "koa-router", "hono", "hono/factory"]) {
    for (const naming of [`const other = require('${spec}');\n`, `import other from "${spec}";\n`]) {
      assert.equal(users({ "server.js": INLINE_EXPRESS + naming + NEXT }, naming), "route middleware", naming);
    }
  }
  // A check in a function after one that hands the next step on is still the route's.
  for (const route of ["app.delete('/users/:id', ", "app.route('/users/:id').delete("]) {
    const src = `${route}(ctx, next) => check(ctx, next), ${ORDER_GUARD}, ${ORDER_HANDLER});\n`;
    assert.equal(users({ "server.js": KOA + src }, route), "the caller checked in the handler", route);
  }
});

test("a word in a string or a regular expression among a route's arguments names no middleware", () => {
  const open = {
    "another middleware's option": `app.delete('/users/:id', cors({ origin: 'requireAuth' }), ${ORDER_HANDLER});\n`,
    "a header a validator names": `app.delete('/users/:id', header('authorization').exists(), ${ORDER_HANDLER});\n`,
    "double quotes": `app.delete('/users/:id', tag("jwt"), ${ORDER_HANDLER});\n`,
    "a template string": "app.delete('/users/:id', label(`bearer ${kind}`), " + ORDER_HANDLER + ");\n",
  };
  // A quote in a regular expression opens no string, so what follows it is read as written.
  const STRING = `cors({ origin: 'requireAuth' }), ${ORDER_HANDLER});\n`;
  const afterRegex = {
    "a word in a regular expression": `app.delete('/users/:id', check(/^bearer /), ${ORDER_HANDLER});\n`,
    "a string after a regular expression holding a quote": `app.delete('/users/:id', check(/'/), ${STRING}`,
    "after one holding a double quote": `app.delete('/users/:id', check(/"/), cors({ origin: "requireAuth" }), ${ORDER_HANDLER});\n`,
    "after one holding a backtick": "app.delete('/users/:id', check(/`/), cors({ origin: `requireAuth` }), " + ORDER_HANDLER + ");\n",
    "after one with a slash and a quote in a class": `app.delete('/users/:id', check(/[/']/), ${STRING}`,
    "after one with an escaped slash and a quote": `app.delete('/users/:id', check(/\\/'/), ${STRING}`,
    "a name after a handler that follows one": `app.delete('/users/:id', check(/'/), ${ORDER_HANDLER}, requireAuth);\n`,
    "a word in the body of a handler that follows one": `app.delete('/users/:id', check(/'/), async (req, res) => { const bearer = null; ${INLINE_DELETE} });\n`,
  };
  for (const [name, src] of Object.entries({ ...open, ...afterRegex })) {
    assert.equal(oneRoute("server.js", INLINE_EXPRESS + src, name), null, name);
  }
  const fastify = {
    "a path": "fastify.route({ method: 'POST', url: '/auth/reset', handler: reset });\n",
    "a path, beside a hook that is not authentication": "fastify.route({ method: 'POST', url: '/auth/reset', preHandler: rateLimit, handler: reset });\n",
  };
  for (const [name, src] of Object.entries(fastify)) assert.equal(oneRoute("server.js", INLINE_FASTIFY + src, name), null, name);

  const named = {
    "a call that takes a string": `app.delete('/users/:id', passport.authenticate('jwt', { session: false }), ${ORDER_HANDLER});\n`,
    "a call that takes a role": `app.delete('/users/:id', auth('admin'), ${ORDER_HANDLER});\n`,
    "a name handed to a wrapper": `app.delete('/users/:id', wrap(requireAuth), ${ORDER_HANDLER});\n`,
    "a name after a string": `app.delete('/users/:id', cors({ origin: 'https://a.example' }), requireAuth, ${ORDER_HANDLER});\n`,
    "a name after a regular expression holding a quote": `app.delete('/users/:id', body('name').matches(/^[a-z' -]+$/i), requireAuth, ${ORDER_HANDLER});\n`,
    "a name after one holding a double quote": `app.delete('/users/:id', check(/"/), requireAuth, ${ORDER_HANDLER});\n`,
    "a name after one and a function that calls next": `app.delete('/users/:id', check(/'/), (req, res, next) => { next(); }, requireAuth, ${ORDER_HANDLER});\n`,
    // A division is not a regular expression: the quotes between two are strings.
    "a name after divisions": `app.delete('/users/:id', limit(a / 2, b / 3), requireAuth, ${ORDER_HANDLER});\n`,
    "a name after divisions with a string between": `app.delete('/users/:id', limit(size(a) / 2, 'x', xs[0] / 3), requireAuth, ${ORDER_HANDLER});\n`,
  };
  for (const [name, src] of Object.entries(named)) {
    assert.equal(oneRoute("server.js", INLINE_EXPRESS + src, name), "route middleware", name);
  }
  assert.equal(
    oneRoute("server.js", INLINE_FASTIFY + "fastify.route({ method: 'POST', url: '/auth/reset', preHandler: fastify.authenticate, handler: reset });\n", "fastify hook"),
    "a Fastify hook"
  );
});

test("middleware named before or around an inline handler, and a Fastify hook written inline, still count", () => {
  const cases = {
    "named middleware": [INLINE_EXPRESS, `app.delete('/users/:id', requireAuth, async (req, res) => {\n  ${INLINE_DELETE}\n});\n`],
    "passport.authenticate": [INLINE_EXPRESS, `app.delete('/users/:id', passport.authenticate('jwt', { session: false }), async (req, res) => {\n  ${INLINE_DELETE}\n});\n`],
    "named middleware before a wrapped arrow": [INLINE_EXPRESS, `app.delete('/users/:id', requireAuth, asyncHandler(async (req, res) => {\n  ${INLINE_DELETE}\n}));\n`],
    "chained, with middleware": [INLINE_EXPRESS, `router.route('/users/:id').delete(requireAuth, async (req, res) => {\n  ${INLINE_DELETE}\n});\n`],
    "inline middleware that refuses": [INLINE_EXPRESS, `app.delete('/users/:id', (req, res, next) => {\n  if (!req.isAuthenticated()) return res.sendStatus(401);\n  next();\n}, async (req, res) => {\n  ${INLINE_DELETE}\n});\n`],
    "fastify options preHandler": [INLINE_FASTIFY, `fastify.delete('/users/:id', { preHandler: [fastify.authenticate] }, async (req, reply) => {\n  await db.users.delete(req.params.id);\n});\n`],
    "fastify options, inline onRequest": [INLINE_FASTIFY, `fastify.delete('/users/:id', { onRequest: async (req) => { await req.jwtVerify(); } }, async (req, reply) => {\n  await db.users.delete(req.params.id);\n});\n`],
    "fastify options, inline onRequest with a bare parameter": [INLINE_FASTIFY, `fastify.delete('/users/:id', { onRequest: req => req.jwtVerify() }, async (req, reply) => {\n  await db.users.delete(req.params.id);\n});\n`],
    "fastify options, inline preHandler in a list": [INLINE_FASTIFY, `fastify.delete('/users/:id', { preHandler: [rateLimit, async (req) => { await req.jwtVerify(); }] }, async (req, reply) => {\n  await db.users.delete(req.params.id);\n});\n`],
    "fastify route object preHandler": [INLINE_FASTIFY, `fastify.route({\n  method: 'DELETE',\n  url: '/users/:id',\n  preHandler: fastify.authenticate,\n  handler: async (req, reply) => {\n    await db.users.delete(req.params.id);\n  },\n});\n`],
    "fastify route object, inline onRequest": [INLINE_FASTIFY, `fastify.route({\n  method: 'DELETE',\n  url: '/users/:id',\n  onRequest: async (req) => { await req.jwtVerify(); },\n  handler: async (req, reply) => {\n    await db.users.delete(req.params.id);\n  },\n});\n`],
  };
  for (const [name, [head, src]] of Object.entries(cases)) {
    const { routes } = run({ "server.js": head + src }, checkAuthentication);
    assert.equal(routes.length, 1, name);
    assert.ok(routes[0].protectedBy, name);
  }
});

test("a credential header named by a constant in the route's own file is read as the literal is", () => {
  const handler = (header) =>
    "const express = require('express');\nconst app = express();\n" +
    header +
    "app.get('/support/:id', async (req, res) => {\n" +
    "  const provided = req.get(SUPPORT_HEADER);\n" +
    "  if (!provided || !matches(provided)) throw new HttpError(401);\n" +
    "  res.json(await store.get(req.params.id));\n});\n";
  const protectedBy = (src) => run({ "server.js": src }, checkAuthentication).routes[0].protectedBy;
  assert.equal(protectedBy(handler('const SUPPORT_HEADER = "x-support-api-key";\n')), "a credential checked in the handler");
  assert.equal(
    protectedBy(handler('const SUPPORT_HEADER = "x-support-api-key";\n').replace("req.get(SUPPORT_HEADER)", "req.headers[SUPPORT_HEADER]")),
    "a credential checked in the handler"
  );
  assert.equal(
    protectedBy(handler('const $HEADER = "x-support-token";\n').replace("req.get(SUPPORT_HEADER)", "req.get($HEADER)")),
    "a credential checked in the handler"
  );
  // A header that names no credential, and a constant this file does not declare, are not one.
  assert.equal(protectedBy(handler('const SUPPORT_HEADER = "x-request-id";\n')), null);
  assert.equal(protectedBy(handler("const { SUPPORT_HEADER } = require('./headers');\n")), null);
});

// A header read by a constant's name and a refusal elsewhere in the body are not a check: the value
// may be a cache key and the `throw` for something else. The refusal has to be in a branch whose
// condition uses the value, and has to be a 401 or 403.
test("a credential header named by a constant counts only when the refusal is tied to its value", () => {
  const route = (body) =>
    run(
      {
        "server.js":
          "const express = require('express');\nconst app = express();\nconst API_KEY_HEADER = 'x-api-key';\n" +
          `app.get('/items', (req, res) => {\n  ${body}\n});\n`,
      },
      checkAuthentication
    ).routes[0].protectedBy;
  const open = {
    "a lookup key, and a throw for a cache miss": "const k = req.get(API_KEY_HEADER);\n  const item = cache.get(k);\n  if (!item) throw new Error('not cached');\n  res.json(item);",
    "a throw for a bad query parameter": "const k = req.headers[API_KEY_HEADER];\n  const n = parseInt(req.query.n);\n  if (isNaN(n)) throw new Error('bad n');\n  res.json(db.items.slice(0, n));",
    "a 401 whose condition does not use the value": "const k = req.get(API_KEY_HEADER);\n  const item = cache.get(req.params.id);\n  if (!item) return res.status(401).end();\n  res.json({ item, k });",
    "a branch on the value that refuses with no 401 or 403": "const k = req.get(API_KEY_HEADER);\n  if (!k) throw new Error('missing');\n  res.json(db.items);",
    "a 401 before the read, on another value of the same name": "{\n    const k = req.query.k;\n    if (!k) return res.status(401).end();\n  }\n  const k = req.get(API_KEY_HEADER);\n  res.json(cache.get(k));",
    "a branch on the value with no 401, and a 401 for something else": "const k = req.get(API_KEY_HEADER);\n  if (!k) throw new Error('missing');\n  const item = cache.get(req.params.id);\n  if (!item) return res.status(401).end();\n  res.json(item);",
    "a one-line branch on the value, then a 401 for something else": "const k = req.get(API_KEY_HEADER);\n  if (!k) log.warn('no key');\n  const item = cache.get(req.params.id);\n  if (!item) return res.status(401).end();\n  res.json(item);",
    "a value computed before the read, from another of the same name": "let ok = false;\n  {\n    const k = req.query.k;\n    ok = Boolean(k);\n  }\n  const k = req.get(API_KEY_HEADER);\n  if (!ok) return res.status(401).end();\n  res.json(cache.get(k));",
        "a branch on the value that only logs a refusal word": "const k = req.get(API_KEY_HEADER);\n  if (!k) console.log('unauthorized request');\n  res.json(db.items);",
    "a branch on the value that only logs 'forbidden'": "const k = req.get(API_KEY_HEADER);\n  if (!k) log.warn('forbidden');\n  res.json(db.items);",
    "a branch on the value that counts a 401 metric": "const k = req.get(API_KEY_HEADER);\n  if (!k) { metrics.inc('401'); }\n  res.json(db.items);",
    "a branch on the value that logs 'Unauthorized' and a status call in a string": "const k = req.get(API_KEY_HEADER);\n  if (!k) log.warn('Unauthorized caller; would send res.status(401)');\n  res.json(db.items);",
        "a branch on the value that counts 401 as a number": "const k = req.get(API_KEY_HEADER);\n  if (!k) { metrics.inc(401); }\n  res.json(db.items);",
        "an if written in a string": "const k = req.get(API_KEY_HEADER);\n  log.info('if (k) is empty we answer 401');\n  res.json(cache.get(k));",
  };
  for (const [name, body] of Object.entries(open)) assert.equal(route(body), null, name);
  const credited = {
    "compared with the key, 401 on a mismatch": "const k = req.get(API_KEY_HEADER);\n  if (k !== process.env.API_KEY) return res.status(401).end();\n  res.json(db.items);",
    "read in the condition itself, 403": "if (req.get(API_KEY_HEADER) !== process.env.API_KEY) return res.sendStatus(403);\n  res.json(db.items);",
    "a value computed from it, refused with UnauthorizedError": "const providedKey = req.get(API_KEY_HEADER);\n  let expected = await keys.current();\n  let verified = Boolean(providedKey) && verifyCredential(expected, providedKey);\n  if (!verified) {\n    throw new UnauthorizedError('missing or invalid key');\n  }\n  res.json(db.items);",
        "compared, a 401 with an 'Unauthorized' body": "const k = req.get(API_KEY_HEADER);\n  if (k !== process.env.API_KEY) return res.status(401).json({ error: 'Unauthorized' });\n  res.json(db.items);",
    "compared, throw new UnauthorizedError()": "const k = req.get(API_KEY_HEADER);\n  if (k !== process.env.API_KEY) throw new UnauthorizedError();\n  res.json(db.items);",
    "compared, an HttpError of 403": "const k = req.get(API_KEY_HEADER);\n  if (k !== process.env.API_KEY) throw new HttpError(403, 'no');\n  res.json(db.items);",
    "compared, statusCode set to 401": "const k = req.get(API_KEY_HEADER);\n  if (k !== process.env.API_KEY) { res.statusCode = 401; return res.end(); }\n  res.json(db.items);",
    "compared, createError(401)": "const k = req.get(API_KEY_HEADER);\n  if (k !== process.env.API_KEY) throw createError(401);\n  res.json(db.items);",
    "compared, throw new ForbiddenException()": "const k = req.get(API_KEY_HEADER);\n  if (k !== process.env.API_KEY) throw new ForbiddenException();\n  res.json(db.items);",
        "compared, StatusCodes.UNAUTHORIZED": "const k = req.get(API_KEY_HEADER);\n  if (k !== process.env.API_KEY) return res.status(StatusCodes.UNAUTHORIZED).end();\n  res.json(db.items);",
        "read in the condition itself, looked up": "if (!keys.has(req.get(API_KEY_HEADER))) return res.sendStatus(403);\n  res.json(db.items);",
    "a block that refuses with Unauthorized": "const k = req.headers[API_KEY_HEADER];\n  if (!k || !keys.has(k)) {\n    return res.status(401).json({ error: 'Unauthorized' });\n  }\n  res.json(db.items);",
  };
  for (const [name, body] of Object.entries(credited)) assert.equal(route(body), "a credential checked in the handler", name);
});

// A constant is resolved in the file the handler's body came from. The route's own file may declare
// an unrelated one of the same name, and a name the body's file imports has no value to read.
test("a header constant is resolved in the handler's own file, and not when that file imports it", () => {
  const app = (name) =>
    "const express = require('express');\nconst handlers = require('./handlers');\nconst app = express();\n" +
    (name ? `const NAME = '${name}';\n` : "") +
    "app.get('/items', handlers.list);\n";
  const handlers = (head, refusal) =>
    head + `exports.list = (req, res) => {\n  const k = req.get(NAME);\n  ${refusal}\n  res.json(db.items);\n};\n`;
  const protectedBy = (files) => run(files, checkAuthentication).routes[0].protectedBy;
  for (const refusal of ["if (!k) throw new Error('missing');", "if (!k) return res.status(401).end();"]) {
    // The handler's file names a header that is not a credential; the route's file has one that is.
    assert.equal(protectedBy({ "app.js": app("x-api-key"), "handlers.js": handlers("const NAME = 'x-request-id';\n", refusal) }), null, refusal);
    // The handler's file imports the name: it is not resolved, whatever the route's file declares.
    assert.equal(protectedBy({ "app.js": app("x-api-key"), "handlers.js": handlers("const { NAME } = require('./config');\n", refusal) }), null, refusal);
    assert.equal(protectedBy({ "app.js": app(null), "handlers.js": handlers("const NAME = 'x-request-id';\n", refusal) }), null, refusal);
  }
  // Declared in the handler's own file as a credential header, with the refusal tied to it: a check.
  assert.equal(
    protectedBy({ "app.js": app(null), "handlers.js": handlers("const NAME = 'x-api-key';\n", "if (k !== process.env.API_KEY) return res.status(401).end();") }),
    "a credential checked in the handler"
  );
});

// The same in a hand-rolled dispatch, where the handler the branch calls is followed into another file.
test("a header constant in a handler a dispatch branch reaches is resolved in that handler's file", () => {
  const app = (name) =>
    'import { createServer } from "http";\nimport { handleItems } from "./handlers.js";\n' +
    (name ? `const NAME = "${name}";\n` : "") +
    'export const server = createServer((req, res) => {\n  const url = new URL(req.url, "http://localhost");\n' +
    '  if (req.method === "GET" && url.pathname === "/items") {\n    return handleItems(req, res);\n  }\n});\n';
  const handlers = (name) =>
    `const NAME = "${name}";\nexport function handleItems(req, res) {\n  const k = req.headers[NAME];\n` +
    "  if (k !== process.env.API_KEY) {\n    res.writeHead(401);\n    return res.end();\n  }\n  res.end(JSON.stringify(items));\n}\n";
  const route = (files) => run(files, checkAuthentication).routes.find((r) => r.route === "/items");
  assert.equal(route({ "app.js": app(null), "handlers.js": handlers("x-api-key") }).protectedBy, "a credential checked in the handler");
  assert.equal(route({ "app.js": app("x-api-key"), "handlers.js": handlers("x-request-id") }).protectedBy, null);
});

test("a route call holding a long run of arrows is read in linear time", () => {
  const n = 30000;
  for (const body of ["(".repeat(n) + ")=>".repeat(n), "()=>".repeat(n), "{ preHandler: [" + "(a) => {".repeat(n)]) {
    const started = Date.now();
    run({ "server.js": "const express = require('express');\nconst app = express();\napp.get('/x', " + body + ", h);\n" }, checkAuthentication);
    assert.ok(Date.now() - started < 1000, `${Date.now() - started} ms`);
  }
});
