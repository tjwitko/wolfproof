// Which routes a `.use(...)` authentication middleware reaches, by where it is registered. Express,
// Koa and Hono run middleware in registration order, so a route declared, or a router mounted, before
// `app.use(requireAuth)` answers without it. Each case states what every route is credited with.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, mkdirSync, rmSync } from "fs";
import { tmpdir } from "os";
import path from "path";
import { spawnSync } from "child_process";

import { checkAuthentication } from "./authentication.mjs";
import { bracketCloses, jsChainLinks, jsCodeOnly, middlewareIndex, normalPrefix, prefixCovers, splitArgs } from "./js-middleware-order.mjs";

/** Each route as "METHOD /path" -> what protects it, or null. */
function credits(files) {
  const dir = mkdtempSync(path.join(tmpdir(), "mw-order-"));
  try {
    for (const [rel, text] of Object.entries(files)) {
      mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
      writeFileSync(path.join(dir, rel), text);
    }
    const { routes } = checkAuthentication(dir);
    return Object.fromEntries(routes.map((r) => [`${r.method} ${r.route}`, r.protectedBy || null]));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

const before = (at) => `authentication middleware registered before it (${at})`;
const REQUIRE_AUTH = "function requireAuth(req, res, next) { if (!req.user) return res.status(401).end(); next(); }\n";
const router = (route) =>
  "const express = require('express');\nconst router = express.Router();\n" +
  `router.get('${route}', (req, res) => res.json([]));\nmodule.exports = router;\n`;
const server = (lines) =>
  "const express = require('express');\nconst a = require('./a');\nconst b = require('./b');\nconst app = express();\n" +
  REQUIRE_AUTH + lines.join("\n") + "\n";

test("a router mounted before app.use(requireAuth) is not reached by it", () => {
  assert.deepEqual(credits({ "server.js": server(["app.use('/a', a);", "app.use(requireAuth);"]), "a.js": router("/ra"), "b.js": "" }), {
    "GET /ra": null,
  });
});

test("a router mounted after app.use(requireAuth) is reached by it, and the credit says where", () => {
  assert.deepEqual(credits({ "server.js": server(["app.use(requireAuth);", "app.use('/a', a);"]), "a.js": router("/ra"), "b.js": "" }), {
    "GET /ra": before("server.js:6"),
  });
});

// The export is found however its line ends: a trailing comment, a block comment, a carriage return.
// Each shape is protected when mounted after app.use(requireAuth) and open when mounted before it.
test("a router export followed by a comment, or in a CRLF file, is still the router that is mounted", () => {
  const body = "const express = require('express');\nconst router = express.Router();\nrouter.get('/ra', (req, res) => res.json([]));\n";
  const crlf = (t) => t.replace(/\n/g, "\r\n");
  const shapes = {
    plain: body + "module.exports = router;\n",
    "line comment": body + "module.exports = router; // the routes\n",
    "block comment": body + "module.exports = router; /* v2 */\n",
    "block comment, no semicolon": body + "module.exports = router /* v2 */\n",
    "spaces and a tab around the semicolon": body + "module.exports = router \t ;\t // the routes\n",
    "trailing spaces, no semicolon": body + "module.exports = router  \t \n",
    "block comment over lines": body + "module.exports = router; /* the routes,\n   all of them */\n",
    CRLF: crlf(body + "module.exports = router;\n"),
    "CRLF and a comment": crlf(body + "module.exports = router; // the routes\n"),
    "ES module, block comment": body.replace("const express = require('express');", "import express from 'express';") + "export default router; /* v2 */\n",
  };
  for (const [name, a] of Object.entries(shapes)) {
    const mount = (lines) => (name.startsWith("CRLF") ? crlf(server(lines)) : server(lines));
    assert.deepEqual(credits({ "server.js": mount(["app.use(requireAuth);", "app.use('/a', a);"]), "a.js": a, "b.js": "" }), { "GET /ra": before("server.js:6") }, `${name}: after`);
    assert.deepEqual(credits({ "server.js": mount(["app.use('/a', a);", "app.use(requireAuth);"]), "a.js": a, "b.js": "" }), { "GET /ra": null }, `${name}: before`);
  }
  // A name exported with code after it on the line is not the name alone.
  const notAlone = body + "module.exports = router /* v2 */ .other;\n";
  assert.deepEqual(credits({ "server.js": server(["app.use(requireAuth);", "app.use('/a', a);"]), "a.js": notAlone, "b.js": "" }), { "GET /ra": null });
});

test("a router exported by name, followed by a comment or in a CRLF file, is still the router that is mounted", () => {
  const body = "const express = require('express');\nconst router = express.Router();\nrouter.get('/ra', (req, res) => res.json([]));\n";
  const srv = (lines) =>
    "const express = require('express');\nconst { api } = require('./a');\nconst app = express();\n" + REQUIRE_AUTH + lines.join("\n") + "\n";
  for (const [name, a] of Object.entries({
    plain: body + "exports.api = router;\n",
    "line comment": body + "exports.api = router; // the routes\n",
    "block comment": body + "module.exports.api = router; /* v2 */\n",
    "spaces around the semicolon": body + "exports.api = router  ;  \n",
    "trailing spaces, no semicolon": body + "exports.api = router \t \n",
    CRLF: (body + "exports.api = router;\n").replace(/\n/g, "\r\n"),
  })) {
    assert.deepEqual(credits({ "server.js": srv(["app.use(requireAuth);", "app.use('/a', api);"]), "a.js": a }), { "GET /ra": before("server.js:5") }, `${name}: after`);
    assert.deepEqual(credits({ "server.js": srv(["app.use('/a', api);", "app.use(requireAuth);"]), "a.js": a }), { "GET /ra": null }, `${name}: before`);
  }
});

test("between two mounts, the first router is open and the second is protected", () => {
  assert.deepEqual(
    credits({ "server.js": server(["app.use('/a', a);", "app.use(requireAuth);", "app.use('/b', b);"]), "a.js": router("/ra"), "b.js": router("/rb") }),
    { "GET /ra": null, "GET /rb": before("server.js:7") }
  );
});

test("authentication written before the router in its own mount covers that router only", () => {
  assert.deepEqual(
    credits({ "server.js": server(["app.use('/a', requireAuth, a);", "app.use('/b', b);"]), "a.js": router("/ra"), "b.js": router("/rb") }),
    { "GET /ra": before("server.js:6"), "GET /rb": null }
  );
});

test("router.use(requireAuth) inside the router file covers the routes declared after it", () => {
  const a =
    "const express = require('express');\nconst router = express.Router();\n" + REQUIRE_AUTH +
    "router.get('/open', (req, res) => res.json([]));\nrouter.use(requireAuth);\nrouter.get('/closed', (req, res) => res.json([]));\nmodule.exports = router;\n";
  assert.deepEqual(credits({ "server.js": server(["app.use('/a', a);"]), "a.js": a, "b.js": "" }), {
    "GET /open": null,
    "GET /closed": before("a.js:5"),
  });
});

test("in one file, a route declared before app.use(requireAuth) is open and one after is not", () => {
  const text =
    "const express = require('express');\nconst app = express();\n" + REQUIRE_AUTH +
    "app.get('/early', (req, res) => res.json([]));\napp.use(requireAuth);\napp.get('/late', (req, res) => res.json([]));\n";
  assert.deepEqual(credits({ "server.js": text }), { "GET /early": null, "GET /late": before("server.js:5") });
});

// The route's own middleware is read between its path and the end of its call. It was a window of
// four lines, which reached the `app.use(requireAuth)` on the next line and credited the route with it.
test("the line after a route is not that route's middleware", () => {
  const text =
    "const express = require('express');\nconst app = express();\n" +
    "app.get('/early', (req, res) => res.json([]));\napp.use(requireAuth);\n";
  assert.deepEqual(credits({ "server.js": text }), { "GET /early": null });
});

test("app.use(path, requireAuth) covers the routes under that path and no others", () => {
  const text =
    "const express = require('express');\nconst app = express();\n" + REQUIRE_AUTH +
    "app.use('/admin', requireAuth);\napp.get('/admin/users', (req, res) => res.json([]));\napp.get('/public', (req, res) => res.json([]));\n";
  assert.deepEqual(credits({ "server.js": text }), { "GET /admin/users": before("server.js:4"), "GET /public": null });
});

test("authentication another module registers on the app counts from where it is called", () => {
  const auth = "const passport = require('passport');\nmodule.exports = function (app) {\n  app.use(passport.authenticate('jwt', { session: false }));\n};\n";
  const app = (order) =>
    "const express = require('express');\nconst setupAuth = require('./auth');\nconst a = require('./a');\nconst app = express();\n" + order.join("\n") + "\n";
  assert.deepEqual(credits({ "server.js": app(["setupAuth(app);", "app.use('/a', a);"]), "auth.js": auth, "a.js": router("/ra") }), {
    "GET /ra": before("auth.js:3"),
  });
  assert.deepEqual(credits({ "server.js": app(["app.use('/a', a);", "setupAuth(app);"]), "auth.js": auth, "a.js": router("/ra") }), {
    "GET /ra": null,
  });
});

test("a .use, a setup call or a NestJS app written in a string registers nothing", () => {
  const app = (order) => "const express = require('express');\nconst app = express();\n" + REQUIRE_AUTH + order.join("\n") + "\n";
  const route = "app.get('/records', (req, res) => res.json([]));";
  for (const [name, text] of [
    ["double quotes", 'const doc = "app.use(requireAuth);";'],
    ["single quotes", "const doc = 'app.use(requireAuth);';"],
    ["template lines", "const doc = `\napp.use(requireAuth);\n`;"],
    ["after an interpolation", "const doc = `${name} app.use(requireAuth);`;"],
  ]) {
    assert.deepEqual(credits({ "server.js": app([text, route]) }), { "GET /records": null }, name);
  }
  // An interpolation is code, and so is what follows the string.
  assert.deepEqual(credits({ "server.js": app(["const doc = `${app.use(requireAuth)}`;", route]) }), { "GET /records": before("server.js:4") });
  assert.deepEqual(credits({ "server.js": app(["const doc = 'it\\'s'; app.use(requireAuth);", route]) }), { "GET /records": before("server.js:4") });
  // A name used as a router or registered on in a string is still middleware in code.
  for (const text of ["const doc = \"requireAuth.get('/x', h)\";", "const doc = 'requireAuth.use(x)';"]) {
    assert.deepEqual(credits({ "server.js": app([text, "app.use(requireAuth);", route]) }), { "GET /records": before("server.js:5") }, text);
  }
  // A setup function called with the app in a string is not called.
  const auth = "const passport = require('passport');\nmodule.exports = function (app) {\n  app.use(passport.authenticate('jwt', { session: false }));\n};\n";
  const setup = (order) => "const express = require('express');\nconst setupAuth = require('./auth');\nconst a = require('./a');\nconst app = express();\n" + order.join("\n") + "\n";
  assert.deepEqual(credits({ "server.js": setup(["const doc = 'setupAuth(app);';", "app.use('/a', a);"]), "auth.js": auth, "a.js": router("/ra") }), { "GET /ra": null });
  assert.deepEqual(credits({ "server.js": setup(["setupAuth(app);", "app.use('/a', a);"]), "auth.js": auth, "a.js": router("/ra") }), { "GET /ra": before("auth.js:3") });
  // NestJS: a listen in a string does not start the app, and an app made in a string is not one.
  const ctl = "import { Controller, Get } from '@nestjs/common';\n@Controller('items')\nexport class ItemsController {\n  @Get()\n  list() { return []; }\n}\n";
  const use = "  app.use(passport.authenticate('jwt', { session: false }));\n";
  const nest = "import { NestFactory } from '@nestjs/core';\nasync function bootstrap() {\n  const app = await NestFactory.create(AppModule);\n";
  assert.deepEqual(
    Object.values(credits({ "src/main.ts": nest + "  const doc = 'app.listen(3000)';\n" + use + "  await app.listen(3000);\n}\nbootstrap();\n", "src/items.controller.ts": ctl })),
    ["app-wide authentication middleware"]
  );
  const made = "import { NestFactory } from '@nestjs/core';\nconst doc = 'const server = await NestFactory.create(AppModule);';\n";
  assert.deepEqual(Object.values(credits({ "src/main.ts": made + use.replace("app.", "server."), "src/items.controller.ts": ctl })), [null]);
});

test("routes another module registers on the app are placed where it is called", () => {
  const routes = "module.exports = (app) => {\n  app.get('/reports', (req, res) => res.json([]));\n};\n";
  const app = (order) => "const express = require('express');\nconst app = express();\n" + REQUIRE_AUTH + order.join("\n") + "\n";
  assert.deepEqual(credits({ "server.js": app(["app.use(requireAuth);", "require('./routes')(app);"]), "routes.js": routes }), {
    "GET /reports": before("server.js:4"),
  });
  assert.deepEqual(credits({ "server.js": app(["require('./routes')(app);", "app.use(requireAuth);"]), "routes.js": routes }), {
    "GET /reports": null,
  });
});

test("Koa: a router whose routes() are used before app.use(requireAuth) is not reached by it", () => {
  const r = "const Router = require('@koa/router');\nconst router = new Router();\nrouter.get('/items', (ctx) => { ctx.body = []; });\nmodule.exports = router;\n";
  const app = (order) => "const Koa = require('koa');\nconst router = require('./router');\nconst app = new Koa();\n" + order.join("\n") + "\n";
  assert.deepEqual(credits({ "server.js": app(["app.use(router.routes());", "app.use(requireAuth);"]), "router.js": r }), { "GET /items": null });
  assert.deepEqual(credits({ "server.js": app(["app.use(requireAuth);", "app.use(router.routes());"]), "router.js": r }), {
    "GET /items": before("server.js:4"),
  });
});

test("Hono: basicAuth and bearerAuth under a path cover that path, after they are registered", () => {
  const text =
    "import { Hono } from 'hono';\nimport { basicAuth } from 'hono/basic-auth';\nimport { bearerAuth } from 'hono/bearer-auth';\nconst app = new Hono();\n" +
    "app.get('/api/early', (c) => c.text('ok'));\n" +
    "app.use('/auth/*', basicAuth({ username: 'u', password: process.env.P }));\n" +
    "app.use('/api/*', bearerAuth({ token: process.env.T }));\n" +
    "app.get('/auth/page', (c) => c.text('ok'));\napp.get('/api/page', (c) => c.text('ok'));\napp.get('/open', (c) => c.text('ok'));\nexport default app;\n";
  assert.deepEqual(credits({ "index.ts": text }), {
    "GET /api/early": null,
    "GET /auth/page": before("index.ts:6"),
    "GET /api/page": before("index.ts:7"),
    "GET /open": null,
  });
});

test("an ES module router imported and mounted after app.use(requireAuth) is reached by it", () => {
  assert.deepEqual(
    credits({
      "server.ts": "import express from 'express';\nimport api from './api';\nconst app = express();\napp.use(requireAuth);\napp.use('/api', api);\n",
      "api.ts": "import { Router } from 'express';\nconst api = Router();\napi.get('/things', (req, res) => res.json([]));\nexport default api;\n",
    }),
    { "GET /things": before("server.ts:4") }
  );
});

test("a router mounted at /auth is a router, not authentication middleware", () => {
  assert.deepEqual(
    credits({
      "server.js": "const express = require('express');\nconst auth = require('./auth');\nconst app = express();\napp.use('/auth', auth);\napp.get('/data', (req, res) => res.json([]));\n",
      "auth.js": "const express = require('express');\nconst router = express.Router();\nrouter.post('/login', (req, res) => res.json({}));\nmodule.exports = router;\n",
    })["GET /data"],
    null
  );
});

test("an app exported by one file: its own routes run before an importer's app.use", () => {
  assert.deepEqual(
    credits({
      "app.js": "const express = require('express');\nconst app = express();\napp.get('/x', (req, res) => res.json([]));\nmodule.exports = app;\n",
      "server.js": "const app = require('./app');\napp.use(requireAuth);\napp.listen(3000);\n",
    }),
    { "GET /x": null }
  );
  assert.deepEqual(
    credits({
      "app.js": "const express = require('express');\nconst app = express();\napp.use(requireAuth);\nmodule.exports = app;\n",
      "routes.js": "const app = require('./app');\napp.get('/x', (req, res) => res.json([]));\n",
    }),
    { "GET /x": before("app.js:3") }
  );
});

// Unless the creating file loads the importing one before its app.use: then the importer's routes
// are registered first. A file it loads that loads the importer counts too; a static import runs
// before the file's own code; a dynamic import() runs after it.
test("an app's creating file that loads an importer before its app.use leaves that importer's routes open", () => {
  const APP = "const express = require('express');\nconst app = express();\nmodule.exports = app;\n" + REQUIRE_AUTH;
  const routes = { "routes.js": "const app = require('./app');\napp.delete('/users/:id', (req, res) => res.end());\n" };
  const cases = [
    ["required before", "require('./routes');\napp.use(requireAuth);\n", {}, null],
    ["required after", "app.use(requireAuth);\nrequire('./routes');\n", {}, before("app.js:5")],
    ["required through another file before", "require('./setup');\napp.use(requireAuth);\n", { "setup.js": "require('./routes');\n" }, null],
    ["another file required before, which does not load it", "require('./setup');\napp.use(requireAuth);\nrequire('./routes');\n", { "setup.js": "module.exports = 1;\n" }, before("app.js:6")],
    ["imported", "app.use(requireAuth);\nimport './routes';\n", {}, null],
    ["imported by name", "app.use(requireAuth);\nimport { x } from './routes';\n", {}, null],
    ["imported by import(), which runs later", "app.use(requireAuth);\nimport('./routes');\n", {}, before("app.js:5")],
  ];
  for (const [name, tail, more, want] of cases) {
    assert.deepEqual(credits({ "app.js": APP + tail, ...routes, ...more }), { "DELETE /users/:id": want }, name);
  }
});

test("a router whose mount is not read gets no credit from app.use elsewhere", () => {
  assert.deepEqual(
    credits({
      "server.js":
        "const express = require('express');\nconst path = require('path');\nconst app = express();\n" + REQUIRE_AUTH +
        "app.use(requireAuth);\nfor (const f of ['a']) app.use(require(path.join(__dirname, f)));\n",
      "a.js": router("/ra"),
    }),
    { "GET /ra": null }
  );
});

test("a router mounted twice is covered only if both mounts are", () => {
  assert.deepEqual(
    credits({ "server.js": server(["app.use('/v1', a);", "app.use(requireAuth);", "app.use('/v2', a);"]), "a.js": router("/ra"), "b.js": "" }),
    { "GET /ra": null }
  );
  assert.deepEqual(
    credits({ "server.js": server(["app.use(requireAuth);", "app.use('/v1', a);", "app.use('/v2', a);"]), "a.js": router("/ra"), "b.js": "" }),
    { "GET /ra": before("server.js:6") }
  );
});

test("a router required in the mount call is placed there", () => {
  const app = (order) => "const express = require('express');\nconst app = express();\n" + REQUIRE_AUTH + order.join("\n") + "\n";
  assert.deepEqual(credits({ "server.js": app(["app.use('/a', require('./a'));", "app.use(requireAuth);"]), "a.js": router("/ra") }), { "GET /ra": null });
  assert.deepEqual(credits({ "server.js": app(["app.use(requireAuth);", "app.use('/a', require('./a'));"]), "a.js": router("/ra") }), {
    "GET /ra": before("server.js:4"),
  });
});

test("Koa: a router mounted with koa-mount is placed where it is mounted", () => {
  const r = "const Router = require('@koa/router');\nconst router = new Router();\nrouter.get('/items', (ctx) => { ctx.body = []; });\nmodule.exports = router;\n";
  const app = (order) => "const Koa = require('koa');\nconst mount = require('koa-mount');\nconst router = require('./router');\nconst app = new Koa();\n" + order.join("\n") + "\n";
  assert.deepEqual(credits({ "server.js": app(["app.use(mount('/v1', router.middleware()));", "app.use(requireAuth);"]), "router.js": r }), { "GET /items": null });
  assert.deepEqual(credits({ "server.js": app(["app.use(requireAuth);", "app.use(mount('/v1', router.middleware()));"]), "router.js": r }), {
    "GET /items": before("server.js:5"),
  });
});

test("Hono: a sub-app attached with app.route is placed where it is attached, under its path", () => {
  const sub = "import { Hono } from 'hono';\nconst books = new Hono();\nbooks.get('/list', (c) => c.text('ok'));\nexport default books;\n";
  const app = (order) => "import { Hono } from 'hono';\nimport { bearerAuth } from 'hono/bearer-auth';\nimport books from './books';\nconst app = new Hono();\n" + order.join("\n") + "\nexport default app;\n";
  assert.deepEqual(credits({ "index.ts": app(["app.route('/books', books);", "app.use('*', bearerAuth({ token: process.env.T }));"]), "books.ts": sub }), {
    "GET /list": null,
  });
  assert.deepEqual(credits({ "index.ts": app(["app.use('/books/*', bearerAuth({ token: process.env.T }));", "app.route('/books', books);"]), "books.ts": sub }), {
    "GET /list": before("index.ts:5"),
  });
  assert.deepEqual(credits({ "index.ts": app(["app.use('/admin/*', bearerAuth({ token: process.env.T }));", "app.route('/books', books);"]), "books.ts": sub }), {
    "GET /list": null,
  });
});

// Each link of a chain, on the object it is registered on: the name a router being made is given,
// past a type; none where it is compared or handed on, and then where it is made.
test("jsChainLinks reads each link on the object its chain begins with", () => {
  const links = (text) => jsChainLinks(text).map((l) => [l.object, l.method, l.args]);
  assert.deepEqual(links("app.get('/a', h).delete('/u', h2).listen(3);"), [["app", "delete", "'/u', h2"], ["app", "listen", "3"]]);
  assert.deepEqual(links("export const api: Hono<Env> = new Hono<{ Bindings: Env }>()\n  .get('/t', a)"), [["api", "get", "'/t', a"]]);
  assert.deepEqual(links("const { Router } = require('express');\nconst router = Router().get('/a', h);"), [["router", "get", "'/a', h"]]);
  assert.deepEqual(links("let r = express.Router().get('/a', h);"), [["r", "get", "'/a', h"]]);
  assert.deepEqual(links("if (x == new Hono().get('/a', h)) {}"), [["chain$9", "get", "'/a', h"]]);
  assert.deepEqual(links("f(new Hono().get('/a', h));"), [["chain$2", "get", "'/a', h"]]);
  // A bracket in a regular expression literal or a string does not close the call it is in.
  assert.deepEqual(links("app.get('/a', (q) => /\\(/.test(q)).post('/b', h);"), [["app", "post", "'/b', h"]]);
  assert.deepEqual(links("app.get('/a', ')').post('/b', h);"), [["app", "post", "'/b', h"]]);
  // A link that never closes is the last; its first lines are its arguments.
  assert.deepEqual(links("app.get('/a', h).delete('/b', x\n.post('/c', y)"), [["app", "delete", "'/b', x\n.post('/c', y)"]]);
  assert.deepEqual(links("app.get('/a', h"), []);
  // A route method handed no path begins no chain, and ends one.
  assert.deepEqual(links("cache.get(key).delete('/k', done); params.get('x').post('/y', cb);"), []);
  assert.deepEqual(links("app.get('/a', h).get(key).delete('/k', d);"), [["app", "get", "key"]]);
  assert.deepEqual(links("app.use(auth).get('/a', h);"), [["app", "get", "'/a', h"]]);
  // A route's first argument in any form, followed by another, begins and continues a chain on a
  // router the file makes. On another object only a path beginning with `/` does, even where the file
  // makes a route call or a `.use` with such a path on it.
  for (const first of ["A", "R . x", "/^\\/a(b)?$/", "['/a', '/b']", "'a'"]) {
    const chain = `app.get(${first} , h).delete(B, h).post('/c', h);`;
    const read = [["app", "delete", "B, h"], ["app", "post", "'/c', h"]];
    for (const made of ["const app = express();", "const app = require('express')();", "let app = require(\"express\") .Router ();", "const app = new Router();"])
      assert.deepEqual(links(made + "\n" + chain), read, `${made} ${first}`);
    assert.deepEqual(links(chain), [], first);
    assert.deepEqual(links("app.get('/z', h);\n" + chain), [], first);
    assert.deepEqual(links("app.use('/z', h);\n" + chain), [], first);
  }
  assert.deepEqual(links("export default new Hono().get(/^\\/a$/, h).delete('/b', h);"), [
    ["chain$15", "get", "/^\\/a$/, h"],
    ["chain$15", "delete", "'/b', h"],
  ]);
  // A path beginning with `/` heads a chain on any object, but a link with a name ends it there.
  for (const first of ["'/a'", "`/a/${v}`"])
    assert.deepEqual(links(`x.get(${first}, h).delete(B, h).post('/c', h);`), [["x", "delete", "B, h"]], first);
  assert.deepEqual(links("cache.get(keyOf(x), cb).delete('/k', d); cache.get(k (x), cb).delete('/k', d); p.get('a,b').post('/y', cb);"), []);
  assert.deepEqual([...bracketCloses("a(b[c], {d}); x = /(/; y = ')'; f()")], [[3, 5], [8, 10], [1, 11], [33, 34]]);
});

// A `.use` chained after a route, a `.use` or a router being made is registered on that object
// where it is written, so it covers the routes chained after it and not those before.
test("a use chained among routes covers the routes after it, on the same object", () => {
  const ex = (line) => "const express = require('express');\nconst app = express();\n" + REQUIRE_AUTH + line + "\n";
  assert.deepEqual(credits({ "server.js": ex("app.get('/a', list).use(requireAuth).delete('/b', remove);") }), { "GET /a": null, "DELETE /b": before("server.js:4") });
  assert.deepEqual(credits({ "server.js": ex("app.delete('/b', remove).use(requireAuth);") }), { "DELETE /b": null });
  assert.deepEqual(credits({ "server.js": ex("app.use(requireAuth).delete('/b', remove);") }), { "DELETE /b": before("server.js:4") });
  // A comment between links is no code: the link after it is still `app`'s, whatever the comment's
  // last word, and a `.use` on a router of that name does not cover it.
  for (const comment of ["// removes one", "// removes it.", "/* then */"]) {
    const chain = `app\n  .get('/a', list)\n  ${comment}\n  .delete('/b', remove);`;
    assert.deepEqual(credits({ "server.js": ex("app.use(requireAuth);\n" + chain) }), { "GET /a": before("server.js:4"), "DELETE /b": before("server.js:4") }, comment);
    assert.deepEqual(credits({ "server.js": ex("const one = express.Router();\none.use(requireAuth);\n" + chain) }), { "GET /a": null, "DELETE /b": null }, comment);
  }
  const hono = (body) => "import { Hono } from 'hono';\nimport { bearerAuth } from 'hono/bearer-auth';\n" + body + "\n";
  assert.deepEqual(
    credits({ "index.ts": hono("const app = new Hono()\n  .use('*', bearerAuth({ token: process.env.T }))\n  .delete('/u/:id', (c) => c.text('ok'));\nexport default app;") }),
    { "DELETE /u/:id": before("index.ts:4") }
  );
  assert.deepEqual(
    credits({
      "index.ts": hono(
        "const app = new Hono()\n  .get('/a', (c) => c.text('ok'))\n  .use('/api/*', bearerAuth({ token: process.env.T }))\n  .delete('/api/x', (c) => c.text('ok'))\n  .delete('/b', (c) => c.text('ok'));\nexport default app;"
      ),
    }),
    { "GET /a": null, "DELETE /api/x": before("index.ts:5"), "DELETE /b": null }
  );
  // A router made and never named: what its own chain registers still covers its routes.
  assert.deepEqual(credits({ "index.ts": hono("export default new Hono()\n  .use('*', bearerAuth({ token: process.env.T }))\n  .delete('/u/:id', (c) => c.text('ok'));") }), {
    "DELETE /u/:id": before("index.ts:4"),
  });
  // Another such router in the file is another object.
  assert.deepEqual(
    credits({ "index.ts": hono("export const a = new Hono().use('*', bearerAuth({ token: process.env.T })).get('/a', (c) => c.text('ok'));\nexport const b = new Hono().get('/b', (c) => c.text('ok'));") }),
    { "GET /a": before("index.ts:3"), "GET /b": null }
  );
});

test("Hono: a sub-app made as a chain is placed where app.route attaches it", () => {
  const sub = "import { Hono } from 'hono';\nconst books = new Hono()\n  .get('/list', (c) => c.text('ok'))\n  .delete('/:id', (c) => c.text('ok'));\nexport default books;\n";
  const app = (order) => "import { Hono } from 'hono';\nimport { bearerAuth } from 'hono/bearer-auth';\nimport books from './books';\nconst app = new Hono();\n" + order.join("\n") + "\nexport default app;\n";
  assert.deepEqual(credits({ "index.ts": app(["app.route('/books', books);", "app.use('*', bearerAuth({ token: process.env.T }));"]), "books.ts": sub }), {
    "GET /list": null,
    "DELETE /:id": null,
  });
  assert.deepEqual(credits({ "index.ts": app(["app.use('/books/*', bearerAuth({ token: process.env.T }));", "app.route('/books', books);"]), "books.ts": sub }), {
    "GET /list": before("index.ts:5"),
    "DELETE /:id": before("index.ts:5"),
  });
  // Mounted through a router that only mounts it, itself made as a chain.
  const through = "import { Hono } from 'hono';\nimport { bearerAuth } from 'hono/bearer-auth';\nimport books from './books';\nconst app = new Hono();\n" +
    "const api = new Hono().route('/books', books);\napp.use('*', bearerAuth({ token: process.env.T }));\napp.route('/api', api);\nexport default app;\n";
  assert.deepEqual(credits({ "index.ts": through, "books.ts": sub }), { "GET /list": before("index.ts:6"), "DELETE /:id": before("index.ts:6") });
  // Chained onto the app as well.
  assert.deepEqual(credits({ "index.ts": app(["app.use('/books/*', bearerAuth({ token: process.env.T })).route('/books', books);"]), "books.ts": sub }), {
    "GET /list": before("index.ts:5"),
    "DELETE /:id": before("index.ts:5"),
  });
});

test("Express's chained .route(path).get(...) is placed like any route", () => {
  const text = (order) => "const express = require('express');\nconst app = express();\n" + REQUIRE_AUTH + order.join("\n") + "\n";
  assert.deepEqual(credits({ "server.js": text(["app.route('/items').get((req, res) => res.json([]));", "app.use(requireAuth);"]) }), { "GET /items": null });
  assert.deepEqual(credits({ "server.js": text(["app.use(requireAuth);", "app.route('/items').get((req, res) => res.json([]));"]) }), {
    "GET /items": before("server.js:4"),
  });
});

// An inline middleware is read as far as its parameter list, as the check always read `.use`: the
// faux-authentication example in Express's own repository assigns a user and checks nothing.
test("an inline middleware whose body mentions authentication is not authentication middleware", () => {
  const text =
    "const express = require('express');\nconst app = express();\n" +
    "app.use(function (req, res, next) {\n  req.authenticatedUser = users[0];\n  next();\n});\n" +
    "app.use(async (ctx, next) => { ctx.set('WWW-Authenticate', 'Bearer'); await next(); });\n" +
    "app.get('/user/:id', (req, res) => res.send('ok'));\n";
  assert.deepEqual(credits({ "server.js": text }), { "GET /user/:id": null });
});

test("passport.initialize() and passport.session() turn no one away; passport.authenticate(...) does", () => {
  const E = "const express = require('express');\nconst app = express();\n";
  assert.deepEqual(
    credits({ "server.js": E + "app.use(passport.initialize());\napp.use(passport.session());\napp.get('/open', (req, res) => res.json([]));\n" }),
    { "GET /open": null }
  );
  assert.deepEqual(
    credits({ "server.js": E + "app.use(passport.authenticate('jwt', { session: false }));\napp.get('/closed', (req, res) => res.json([]));\n" }),
    { "GET /closed": before("server.js:3") }
  );
});

test("a path this cannot read covers no route; one it can read covers its own", () => {
  const E = "const express = require('express');\nconst app = express();\n" + REQUIRE_AUTH;
  const routes = "app.get('/admin/x', (req, res) => res.json([]));\napp.get('/public', (req, res) => res.json([]));\n";
  for (const use of [
    "app.use(/^\\/admin/, requireAuth);",
    "app.use('admin', requireAuth);",
    "app.use(`${base}/admin`, requireAuth);",
    "app.use(ADMIN_PATH, requireAuth);",
    "app.use(config.adminPrefix, requireAuth);",
  ]) {
    assert.deepEqual(credits({ "server.js": E + "const base = process.env.BASE;\n" + use + "\n" + routes }), { "GET /admin/x": null, "GET /public": null }, use);
  }
  assert.deepEqual(credits({ "server.js": E + "app.use(['/admin', '/billing'], requireAuth);\n" + routes }), {
    "GET /admin/x": before("server.js:4"),
    "GET /public": null,
  });
  assert.deepEqual(credits({ "server.js": E + "const ADMIN = '/admin';\napp.use(ADMIN, requireAuth);\n" + routes }), {
    "GET /admin/x": before("server.js:5"),
    "GET /public": null,
  });
  // A router mounted under a path this cannot read is reached by middleware with no path, and by no
  // scoped middleware.
  const a = "const express = require('express');\nconst router = express.Router();\nrouter.get('/x', (req, res) => res.json([]));\nmodule.exports = router;\n";
  assert.deepEqual(credits({ "server.js": E + "const a = require('./a');\napp.use(requireAuth);\napp.use(API_PREFIX, a);\n", "a.js": a }), { "GET /x": before("server.js:5") });
  assert.deepEqual(credits({ "server.js": E + "const a = require('./a');\napp.use('/api', requireAuth);\napp.use(API_PREFIX, a);\n", "a.js": a }), { "GET /x": null });
});

test("a name like a path's first in a .use is middleware when it is a router, a function another file exports, or authentication middleware in more than one word", () => {
  const head = "const express = require('express');\nconst app = express();\nconst router = express.Router();\n" + REQUIRE_AUTH;
  const ROUTE = "router.get('/users/:id', (req, res) => res.json({}));\n";
  // On its own, `app.use(X, router)`; after a `.use` scoped to `/users`, which reaches the router only
  // when X is not a path.
  const read = (def, X, extra = {}) => [
    credits({ ...extra, "server.js": head + def + ROUTE + `app.use(${X}, router);\n` })["GET /users/:id"],
    credits({ ...extra, "server.js": head + def + ROUTE + "app.use('/users', requireAuth);\n" + `app.use(${X}, router);\n` })["GET /users/:id"],
  ];
  // Authentication middleware: the route is protected by it.
  assert.deepEqual(read("const { requireJwt } = require('./auth');\nconst JWT_AUTH = requireJwt();\n", "JWT_AUTH", { "auth.js": "exports.requireJwt = () => (req, res, next) => next();\n" }), [before("server.js:8"), before("server.js:9")]);
  assert.deepEqual(read("const passport = require('passport');\nconst AUTH_GUARD = passport.authenticate('jwt', { session: false });\n", "AUTH_GUARD"), [before("server.js:8"), before("server.js:9")]);
  assert.deepEqual(read("const { REQUIRE_AUTH } = require('@corp/auth');\n", "REQUIRE_AUTH"), [before("server.js:7"), before("server.js:8")]);
  const guards = { "guards.js": "export function AUTH_GUARD(req, res, next) { if (!req.user) return res.status(401).end(); next(); }\n" };
  assert.deepEqual(read("import { AUTH_GUARD } from './guards';\n", "AUTH_GUARD", guards), [before("server.js:7"), before("server.js:8")]);
  // Other middleware, or a router: the router is mounted where the scoped `.use` reaches it.
  assert.deepEqual(read("import { CORS_OPTIONS } from './cors';\n", "CORS_OPTIONS", { "cors.js": "export function CORS_OPTIONS(req, res, next) { next(); }\n" }), [null, before("server.js:7")]);
  assert.deepEqual(read("const V1_ROUTER = express.Router();\nV1_ROUTER.get('/v', (req, res) => res.json({}));\n", "V1_ROUTER"), [null, before("server.js:8")]);
  assert.deepEqual(read("const adminRoute = express.Router();\nadminRoute.get('/r', (req, res) => res.json({}));\n", "adminRoute"), [null, before("server.js:8")]);
  // A path, or one word in capitals, or a constant made by middleware that is not authentication:
  // read as a path, which the scoped `.use` does not reach.
  for (const [def, X, extra] of [
    ["const API_PREFIX = process.env.PREFIX;\n", "API_PREFIX"],
    ["const AUTH_PATH = process.env.AUTH_PATH;\n", "AUTH_PATH"],
    ["const config = require('./config');\nconst AUTH = config.authPath;\n", "AUTH", { "config.js": "module.exports = { authPath: '/users' };\n" }],
    ["const { JWT } = require('@corp/paths');\n", "JWT"],
    ["const { AUTH_PREFIX } = require('@corp/paths');\n", "AUTH_PREFIX"],
    ["const AUTH_TOKEN = getToken();\n", "AUTH_TOKEN"],
    ["const AUTH_LOGGER = makeLogger();\n", "AUTH_LOGGER"],
    ["const session = require('express-session');\nconst AUTH_GUARD = session({ secret: process.env.S });\n", "AUTH_GUARD"],
  ]) {
    assert.deepEqual(read(def, X, extra), [null, null], X);
  }
});

test("a bare name is middleware by what it is bound to", () => {
  const app = (head, use) => "import express from 'express';\n" + head + "const app = express();\n" + use + "\napp.get('/auth/me', (req, res) => res.json({}));\napp.get('/data', (req, res) => res.json([]));\n";
  // Routers by an alias this cannot follow: not middleware, whatever their name says.
  for (const [head, use] of [
    ["import auth from '@/routes/auth';\n", "app.use('/auth', auth);"],
    ["import jwt from '@/routes/jwt';\n", "app.use(jwt);"],
    ["import authenticationRoutes from '@/routes/auth';\n", "app.use(authenticationRoutes);"],
    ["const auth = require('@/routes/auth');\n", "app.use('/auth', auth);"],
    ["const jwt = require('@/routes/jwt');\n", "app.use(jwt);"],
    ["", "const auth = express.Router();\napp.use(auth);"],
  ]) {
    assert.deepEqual(credits({ "server.ts": app(head, use) }), { "GET /auth/me": null, "GET /data": null }, use);
  }
  // Middleware: a name that says so, a function of the project's, a value made by a middleware call.
  for (const [head, use] of [
    ["import { requireAuth } from '@/middleware/auth';\n", "app.use(requireAuth);"],
    ["function auth(req, res, next) { if (!req.user) return res.sendStatus(401); next(); }\n", "app.use(auth);"],
    ["import { expressjwt } from 'express-jwt';\nconst guard = expressjwt({ secret: process.env.KEY, algorithms: ['HS256'] });\n", "app.use(guard);"],
  ]) {
    const got = credits({ "server.ts": app(head, use) });
    assert.ok(got["GET /data"] && got["GET /auth/me"], `${use}: ${JSON.stringify(got)}`);
  }
});

// Every file of a project is read, minified and generated ones included, so no reading may backtrack
// over a long run of whitespace. Each input is read through a file that requires it, which is what
// makes its imports and exports read at all.
test("a long run of whitespace after import, export or a call is read in linear time", () => {
  const sp = " ".repeat(20000);
  const nl = "\n".repeat(20000);
  for (const text of [
    "import" + sp, "import a" + sp, "import a," + sp, "import a" + sp + "," + sp + "{b}" + sp, "import" + nl,
    "export default" + sp + "(" + sp, "module.exports =" + sp + "function" + sp, "export const a" + sp + ":" + sp,
    "exports.a =" + sp + "(" + sp, "module.exports = a" + sp, "app.use(" + sp, "x(" + sp + "y" + sp,
    "module.exports = a;" + sp + "/*" + "*".repeat(20000), "exports.a = a" + sp + "//" + sp, "module.exports = a /*" + " *".repeat(20000),
  ]) {
    const started = Date.now();
    middlewareIndex([{ rel: "a.js", text }, { rel: "b.js", text: "const a = require('./a');\na(app);\napp.use(a);\n" }]);
    assert.ok(Date.now() - started < 1000, `${JSON.stringify(text.slice(0, 30))}: ${Date.now() - started} ms`);
  }
  // An export line that is not the name alone, with a long run of spaces before what follows it.
  const wide = " ".repeat(40000);
  for (const text of ["module.exports = a" + wide + "x", "exports.a = a" + wide + "x", "module.exports = a;" + wide + "x", "export default a" + wide + "x"]) {
    const started = Date.now();
    middlewareIndex([{ rel: "a.js", text }, { rel: "b.js", text: "const a = require('./a');\na(app);\napp.use(a);\n" }]);
    assert.ok(Date.now() - started < 1000, `${JSON.stringify(text.slice(0, 20))}: ${Date.now() - started} ms`);
  }
});

// NestJS applies `app.use` middleware in main.ts before every route its controllers map.
test("NestJS: app.use in main.ts covers the controllers' routes", () => {
  const nest = credits({
    "src/main.ts": "import { NestFactory } from '@nestjs/core';\nconst app = await NestFactory.create(AppModule);\napp.use(passport.authenticate('jwt', { session: false }));\n",
    "src/items.controller.ts": "import { Controller, Get } from '@nestjs/common';\n@Controller('items')\nexport class ItemsController {\n  @Get()\n  list() { return []; }\n}\n",
  });
  assert.deepEqual(Object.values(nest), ["app-wide authentication middleware"]);
});

// Nest maps the controllers' routes when the app starts serving, at `listen` or `init`: a `.use` after
// that runs after every route, and protects none. Another object's `listen` is not the app's.
test("NestJS: app.use after the app's listen or init covers no route", () => {
  const ctl = "import { Controller, Get } from '@nestjs/common';\n@Controller('items')\nexport class ItemsController {\n  @Get()\n  list() { return []; }\n}\n";
  const head = "import { NestFactory } from '@nestjs/core';\nasync function bootstrap() {\n  const app = await NestFactory.create(AppModule);\n";
  const use = "  app.use(passport.authenticate('jwt', { session: false }));\n";
  for (const [name, body, want] of [
    ["before listen", use + "  await app.listen(3000);\n", ["app-wide authentication middleware"]],
    ["after listen", "  await app.listen(3000);\n" + use, [null]],
    ["after init", "  await app.init();\n" + use, [null]],
    ["after another object's listen", "  myapp.listen(3001);\n  metrics.app.listen(3002);\n" + use + "  await app.listen(3000);\n", ["app-wide authentication middleware"]],
  ]) {
    const got = credits({ "src/main.ts": head + body + "}\nbootstrap();\n", "src/items.controller.ts": ctl });
    assert.deepEqual(Object.values(got), want, name);
  }
  // Only a listen after the app is made: one on an earlier object of the same name is not its.
  const earlier = "import express from 'express';\nfunction health() {\n  const app = express();\n  app.listen(9000);\n}\n";
  const got = credits({ "src/main.ts": earlier + head.replace("import { NestFactory } from '@nestjs/core';\n", "") + use + "  await app.listen(3000);\n}\nbootstrap();\n", "src/items.controller.ts": ctl });
  assert.deepEqual(Object.values(got), ["app-wide authentication middleware"], "an earlier app's listen");
  // A file that imports the app runs after the file that makes it: after its listen, if it has one.
  const made = "import { NestFactory } from '@nestjs/core';\nexport const app = await NestFactory.create(AppModule);\n";
  const other = "import { app } from './main';\n" + use;
  for (const [name, main, want] of [
    ["imported, after its listen", made + "await app.listen(3000);\n", [null]],
    ["imported, with no listen", made, ["app-wide authentication middleware"]],
  ]) {
    const got = credits({ "src/main.ts": main, "src/other.ts": other, "src/items.controller.ts": ctl });
    assert.deepEqual(Object.values(got), want, name);
  }
});

test("prefixes: a trailing /* or / is the same prefix, and / or * covers everything", () => {
  assert.equal(normalPrefix("/api/*"), "/api");
  assert.equal(normalPrefix("/api/"), "/api");
  assert.ok(prefixCovers("/api/*", "/api/x"));
  assert.ok(prefixCovers("/api", "/api"));
  assert.ok(!prefixCovers("/api", "/apix"));
  assert.ok(prefixCovers("/", "/anything"));
  assert.ok(prefixCovers("*", "/anything"));
  assert.deepEqual(splitArgs("'/a', fn(1, 2), [x, y], `s,t`"), ["'/a'", "fn(1, 2)", "[x, y]", "`s,t`"]);
});

test("middleware imported from where this cannot follow, before a router in the same call, is middleware and not a path", () => {
  const E = "import express from 'express';\nimport { requireAuth, authMiddleware } from '@/middleware/auth';\nimport api from './api';\nconst app = express();\n";
  const api = "import express from 'express';\nconst router = express.Router();\nrouter.get('/items', (req, res) => res.json([]));\nexport default router;\n";
  for (const use of ["app.use(requireAuth, api);", "app.use(authMiddleware, api);"]) {
    assert.deepEqual(credits({ "server.ts": E + use + "\n", "api.ts": api }), { "GET /items": before("server.ts:5") }, use);
  }
});

test("a value made by session middleware, or named for a session or token, is not authentication middleware", () => {
  const E = "const express = require('express');\nconst passport = require('passport');\nconst session = require('express-session');\nconst app = express();\n";
  const del = "app.delete('/users/:id', (req, res) => res.sendStatus(204));\n";
  for (const use of [
    "const authSession = session({ secret: process.env.S });\napp.use(authSession);",
    "const passportSession = passport.session();\napp.use(passportSession);",
    "const requireAuth = session({ secret: process.env.S });\napp.use(requireAuth);",
    "const requireAuth = passport.initialize();\napp.use(requireAuth);",
  ]) {
    assert.deepEqual(credits({ "server.js": E + use + "\n" + del }), { "DELETE /users/:id": null }, use);
  }
  // A value made by a check still counts, by its name or by what made it.
  for (const use of ["const requireAuth = passport.authenticate('jwt');\napp.use(requireAuth);", "const guard = passport.authenticate('jwt');\napp.use(guard);"]) {
    assert.deepEqual(credits({ "server.js": E + use + "\n" + del }), { "DELETE /users/:id": before("server.js:6") }, use);
  }
});

test("a member named for authentication on an object that gathers routers is a router, not middleware", () => {
  const E = "const express = require('express');\nconst app = express();\n";
  const del = "app.delete('/users/:id', (req, res) => res.sendStatus(204));\n";
  const index = "module.exports = { auth: require('./auth') };\n";
  const auth = "const express = require('express');\nconst router = express.Router();\nrouter.post('/login', (req, res) => res.end());\nmodule.exports = router;\n";
  for (const [name, use] of [["routes", "app.use(routes.auth);"], ["controllers", "app.use(controllers.auth);"], ["v1", "app.use(v1.auth);"], ["api", "app.use(api.auth);"]]) {
    assert.deepEqual(credits({ "server.js": E + `const ${name} = require('./routes');\n` + use + "\n" + del, "routes/index.js": index, "routes/auth.js": auth }), { "DELETE /users/:id": null }, use);
  }
  // A module of middleware still names it.
  assert.deepEqual(
    credits({ "server.js": E + "const middlewares = require('./middlewares');\napp.use(middlewares.auth);\n" + del }),
    { "DELETE /users/:id": before("server.js:4") }
  );
});

test("callArgs steps over comments and regular expressions, which come back as spaces, and a division is not one", async () => {
  const { callArgs } = await import("./js-middleware-order.mjs");
  for (const [text, args] of [
    ["f(a, // don't\n b)", ["a", "b"]],
    ["f(a, /* it's */ b)", ["a", "b"]],
    ["f(/[)']/g, b)", ["/    /g", "b"]],
    ["f(/'/, b)", ["/ /", "b"]],
    ["f(/[/']/, b)", ["/    /", "b"]],
    ["f((a) / 2, b[0] / 4, '/')", ["(a) / 2", "b[0] / 4", "'/'"]],
    ["f(x / 2, 'a)b')", ["x / 2", "'a)b'"]],
    ["f(typeof /'/, b)", ["typeof / /", "b"]],
    ["f(a, 'it\\'s', b)", ["a", "'it\\'s'", "b"]],
  ]) {
    const body = callArgs(text, 1);
    assert.notEqual(body, null, text);
    assert.equal(body.length, text.length - 3, text);
    assert.deepEqual(splitArgs(body), args, text);
  }
  assert.equal(callArgs("f(a, // x'\n b /* y' */)", 1), "a,      \n b         ");
  assert.equal(callArgs("f(a /* x'\ny */, b)", 1), "a      \n    , b");
  // A quote ends at its line's end: the call closes on the next line.
  assert.equal(callArgs("f(it's\n)", 1), "it's\n");
  assert.equal(callArgs("f(a, b", 1), null);
});

test("a .use whose arguments hold a comment with a quote is read", () => {
  const api = "const express = require('express');\nconst router = express.Router();\nrouter.get('/items', (req, res) => res.json([]));\nmodule.exports = router;\n";
  const server = "const express = require('express');\nconst api = require('./api');\nconst app = express();\n" + REQUIRE_AUTH;
  for (const use of ["app.use(requireAuth, // don't skip\n  api);", "app.use(requireAuth, /* it's needed */ api);"]) {
    assert.deepEqual(credits({ "server.js": server + use + "\n", "api.js": api }), { "GET /items": before("server.js:5") }, use);
  }
});

test("a name made elsewhere, first in a .use of two or more, is a path this cannot read unless it is middleware, and a common one only from a package that exports it", () => {
  const head = "import express from 'express';\n";
  const tail = "const app = express();\n" + REQUIRE_AUTH;
  const del = "app.delete('/users/:id', (req, res) => res.sendStatus(204));\n";
  // A path: what follows it covers only that path.
  for (const [imports, use, extra] of [
    ["import { admin } from './config';\n", "app.use(admin, requireAuth);", { "config.ts": "export const admin = '/admin';\n" }],
    ["import { admin } from '@/config';\n", "app.use(admin, requireAuth);", {}],
    ["import cfg from './cfg';\n", "const { scope } = cfg;\napp.use(scope, requireAuth);", { "cfg.ts": "export default { scope: '/admin' };\n" }],
    // Named like middleware everyone uses, and bound to a path of the project's or a path alias.
    ["const { cors } = require('./paths');\n", "app.use(cors, requireAuth);", { "paths.js": "module.exports = { cors: '/cors' };\n" }],
    ["import { helmet } from './paths';\n", "app.use(helmet, requireAuth);", { "paths.ts": "export const helmet = '/helmet';\n" }],
    ["import cors from './cors';\n", "app.use(cors, requireAuth);", { "cors.ts": "export default '/cors';\n" }],
    ["import cors from '@/cors';\n", "app.use(cors, requireAuth);", {}],
    ["import cors from '/srv/app/cors';\n", "app.use(cors, requireAuth);", {}],
    ["import admin from 'site-config';\n", "app.use(admin, requireAuth);", {}],
    // A common name, or a call of one, from a package that does not export that middleware.
    ["import cors from 'site-config';\n", "app.use(cors, requireAuth);", {}],
    ["import cors from '@app/paths';\n", "app.use(cors, requireAuth);", {}],
    ["", "app.use(express.mountPath, requireAuth);", {}],
    ["import { helmet } from '@app/paths';\n", "app.use(helmet(), requireAuth);", {}],
    ["import cors from './cors';\n", "app.use(cors(), requireAuth);", { "cors.ts": "export default function cors() { return '/cors'; }\n" }],
    ["const bodyParser = require('./parsers');\n", "app.use(bodyParser.json(), requireAuth);", { "parsers.js": "module.exports = { json: () => '/json' };\n" }],
    ["import cfg from './cfg';\n", "const { cors } = cfg;\napp.use(cors, requireAuth);", { "cfg.ts": "export default { cors: '/cors' };\n" }],
  ]) {
    assert.deepEqual(credits({ "server.ts": head + imports + tail + use + "\n" + del, ...extra }), { "DELETE /users/:id": null }, use);
  }
  // Middleware: a function another file exports, middleware everyone uses, authentication middleware.
  for (const [imports, use, extra] of [
    ["import { logRequests } from './log';\n", "app.use(logRequests, requireAuth);", { "log.ts": "export function logRequests(req, res, next) { console.log(req.url); next(); }\n" }],
    ["import cors from 'cors';\n", "app.use(cors, requireAuth);", {}],
    ["const cors = require('cors');\n", "app.use(cors, requireAuth);", {}],
    ["import cors from '@koa/cors';\n", "app.use(cors, requireAuth);", {}],
    ["import helmet, { contentSecurityPolicy } from 'helmet';\n", "app.use(helmet, requireAuth);", {}],
    ["import { cors } from 'hono/cors';\n", "app.use(cors(), requireAuth);", {}],
    ["const bodyParser = require('body-parser');\n", "app.use(bodyParser.json(), requireAuth);", {}],
    ["", "app.use(express.json(), requireAuth);", {}],
    ["import rateLimit from 'express-rate-limit';\n", "app.use(rateLimit({ windowMs: 1000 }), requireAuth);", {}],
    ["import { authMiddleware } from '@/middleware/auth';\nimport { rateLimiter } from '@/middleware/limits';\n", "app.use(authMiddleware, rateLimiter);", {}],
  ]) {
    const at = `server.ts:${(head + imports + tail).split("\n").length + use.split("\n").length - 1}`;
    assert.deepEqual(credits({ "server.ts": head + imports + tail + use + "\n" + del, ...extra }), { "DELETE /users/:id": before(at) }, use);
  }
});

test("a member that sets authentication up is not authentication middleware, on passport by another name or a wrapper", () => {
  const E = "const express = require('express');\nconst app = express();\n";
  const del = "app.delete('/users/:id', (req, res) => res.sendStatus(204));\n";
  for (const [head, use] of [
    ["const auth = require('passport');\n", "app.use(auth.initialize());\napp.use(auth.session());"],
    ["const auth = require('./auth');\n", "app.use(auth.setup());"],
    ["const auth = require('./auth');\n", "app.use(auth.init());"],
    ["const jwt = require('./jwt');\n", "app.use(jwt.initialise());"],
  ]) {
    assert.deepEqual(credits({ "server.js": E + head + use + "\n" + del }), { "DELETE /users/:id": null }, use);
  }
  // A member that checks, and express-unless's check with paths excepted, still count.
  for (const [head, use] of [
    ["const auth = require('passport');\n", "app.use(auth.authenticate('jwt'));"],
    ["const auth = require('./auth');\n", "app.use(auth.required);"],
    ["const auth = require('./auth');\n", "app.use(auth.unless({ path: ['/login'] }));"],
  ]) {
    assert.deepEqual(credits({ "server.js": E + head + use + "\n" + del }), { "DELETE /users/:id": before("server.js:4") }, use);
  }
});

test("a string inside a .use argument does not name it: cors, static files and packages are not authentication", () => {
  const E = "const express = require('express');\nconst path = require('path');\nconst cors = require('cors');\n";
  for (const [head, use] of [
    ["", "app.use(cors({ origin: 'https://auth.example.com' }));"],
    ["", "app.use(express.static(path.join(__dirname, 'auth')));"],
    ["const authRouter = require('auth-routes');\n", "app.use(authRouter);"],
    ["const sessionStore = require('auth-session-store');\n", "app.use(sessionStore);"],
    ["const authRoutes = authenticationRoutes(config);\n", "app.use(authRoutes);"],
  ]) {
    assert.deepEqual(
      credits({ "server.js": E + head + "const app = express();\n" + use + "\napp.post('/admin/users/:id/delete', (req, res) => res.sendStatus(204));\n" }),
      { "POST /admin/users/:id/delete": null },
      use
    );
  }
  // What it is bound to still counts: a project's middleware module by the name it is imported under.
  assert.deepEqual(
    credits({
      "server.js": E + "const requireAuth = require('./middleware/requireAuth');\nconst app = express();\napp.use(requireAuth);\napp.get('/me', (req, res) => res.json({}));\n",
      "middleware/requireAuth.js": "module.exports = function (req, res, next) { if (!req.user) return res.sendStatus(401); next(); };\n",
    }),
    { "GET /me": before("server.js:6") }
  );
});

test("NestJS: passport.initialize() and passport.session() in main.ts do not cover the controllers' routes", () => {
  const got = credits({
    "src/main.ts": "import { NestFactory } from '@nestjs/core';\nconst app = await NestFactory.create(AppModule);\napp.use(passport.initialize());\napp.use(passport.session());\n",
    "src/items.controller.ts": "import { Controller, Get } from '@nestjs/common';\n@Controller('items')\nexport class ItemsController {\n  @Get()\n  list() { return []; }\n}\n",
  });
  assert.deepEqual(Object.values(got), [null]);
});

test("a file that imports express as well as Fastify or NestJS is read as the Fastify or NestJS file it is", () => {
  // A .use limited to the route's path, before it: Express credits it; Fastify and NestJS read only a .use with no path.
  const body = "function requireAuth(req, res, next) { if (!req.user) return res.status(401).end(); next(); }\nserver.use('/x', requireAuth);\nserver.get('/x', (req, res) => res.send('ok'));\n";
  for (const head of [
    "const server = require('fastify')();\n",
    "import { NestFactory } from '@nestjs/core';\nconst server = await NestFactory.create(AppModule);\n",
  ]) {
    const alone = credits({ "server.js": head + body });
    const mixed = credits({ "server.js": head + "const express = require('express');\n" + body });
    assert.deepEqual(mixed, alone, head);
    assert.notDeepEqual(alone, credits({ "server.js": "const server = require('express')();\n" + body }), head);
  }
});

test("app.use('*', requireAuth) covers every route after it, as app.use(requireAuth) does", () => {
  const E = "const express = require('express');\nconst app = express();\n" + REQUIRE_AUTH;
  for (const p of ["'*'", "'/*'", "'/'"]) {
    assert.deepEqual(
      credits({ "server.js": E + "app.get('/before', (req, res) => res.json([]));\napp.use(" + p + ", requireAuth);\napp.get('/after', (req, res) => res.json([]));\n" }),
      { "GET /before": null, "GET /after": before("server.js:5") },
      p
    );
  }
  const hono = "import { Hono } from 'hono';\nimport { bearerAuth } from 'hono/bearer-auth';\nconst app = new Hono();\napp.use('*', bearerAuth({ token: process.env.API_TOKEN }));\napp.get('/items', (c) => c.json([]));\n";
  assert.deepEqual(credits({ "src/index.ts": hono }), { "GET /items": before("src/index.ts:4") });
});

// NestJS and Fastify routes are credited by a `.use` only where that framework runs it: NestJS the
// `.use` of the app NestFactory.create makes, for every route; Fastify the `.use` of the route's own
// instance, in its own file, before it.
const FASTIFY_ROUTE = "const fastify = require('fastify')();\n";
const DELETE_ROUTE = "fastify.post('/admin/users/:id/delete', async (req, reply) => { await db.users.delete(req.params.id); });\n";
const NEST_CONTROLLER = "import { Controller, Post } from '@nestjs/common';\n@Controller('admin')\nexport class AdminController {\n  @Post('users/:id/delete')\n  remove() { return db.users.delete(); }\n}\n";
const nestMain = (use, create = "NestFactory.create(AppModule)") =>
  `import { NestFactory } from '@nestjs/core';\nasync function bootstrap() {\n  const app = await ${create};\n  ${use}\n  await app.listen(3000);\n}\nbootstrap();\n`;
const JWT = "passport.authenticate('jwt', { session: false })";

test("a .use on another app, another instance or another object does not cover a NestJS or Fastify route", () => {
  const cases = {
    "fastify, and an express file nothing loads": { "server.js": FASTIFY_ROUTE + DELETE_ROUTE, "scripts/old-express.js": "const express = require('express');\nconst app = express();\n" + REQUIRE_AUTH + "app.use(requireAuth);\n" },
    "fastify, and another instance": { "server.js": FASTIFY_ROUTE + DELETE_ROUTE, "other.js": "const other = require('fastify')();\n" + REQUIRE_AUTH + "other.use(requireAuth);\n" },
    "fastify, another object in the route's file": { "server.js": FASTIFY_ROUTE + REQUIRE_AUTH + "const helper = makeHelper();\nhelper.use(requireAuth);\n" + DELETE_ROUTE },
    "fastify, the route's instance, after it": { "server.js": FASTIFY_ROUTE + REQUIRE_AUTH + DELETE_ROUTE + "fastify.use(requireAuth);\n" },
    "fastify, the route's instance, limited to a path": { "server.js": FASTIFY_ROUTE + REQUIRE_AUTH + "fastify.use('/admin', requireAuth);\n" + DELETE_ROUTE },
    "nest, and an express file nothing loads": { "src/admin.controller.ts": NEST_CONTROLLER, "src/main.ts": nestMain("app.enableCors();"), "scripts/old-express.js": `const express = require('express');\nconst app = express();\napp.use(${JWT});\n` },
    "nest, a .use limited to a path": { "src/admin.controller.ts": NEST_CONTROLLER, "src/main.ts": nestMain(`app.use('/health', ${JWT});`) },
    "nest file, a route on the express server before the .use": { "src/main.ts": "import { NestFactory } from '@nestjs/core';\nconst express = require('express');\nconst server = express();\nserver.post('/admin/users/:id/delete', (req, res) => res.end());\nconst app = await NestFactory.create(AppModule, new ExpressAdapter(server));\napp.use(" + JWT + ");\n" },
    "nest, a .use on another object": { "src/admin.controller.ts": NEST_CONTROLLER, "src/main.ts": nestMain(`const legacy = express();\n  legacy.use(${JWT});`) },
  };
  for (const [name, files] of Object.entries(cases)) {
    assert.deepEqual(Object.values(credits(files)), [null], name);
  }
});

test("NestJS: an authentication .use with no path on the app NestFactory.create makes covers every route", () => {
  for (const [name, main] of [
    ["in bootstrap()", nestMain(`app.use(${JWT});`)],
    ["a typed create", nestMain(`app.use(${JWT});`, "NestFactory.create<NestExpressApplication>(AppModule)")],
    ["a declared type", nestMain(`app.use(${JWT});`).replace("const app = await", "const app: INestApplication = await")],
    ["'*'", nestMain(`app.use('*', ${JWT});`)],
  ]) {
    assert.deepEqual(Object.values(credits({ "src/admin.controller.ts": NEST_CONTROLLER, "src/main.ts": main })), ["app-wide authentication middleware"], name);
  }
});

test("NestJS: an app a test makes, in a file named for one, is not an app that must have the authentication", () => {
  const main = nestMain(`app.use(${JWT});`);
  const testApp = "import { NestFactory } from '@nestjs/core';\nit('boots', async () => {\n  const app = await NestFactory.create(AppModule);\n  await app.init();\n});\n";
  // Nest's own scaffold, read as the check reads a project.
  assert.deepEqual(Object.values(credits({ "src/admin.controller.ts": NEST_CONTROLLER, "src/main.ts": main, "test/app.e2e-spec.ts": testApp })), ["app-wide authentication middleware"]);
  assert.deepEqual(Object.values(credits({ "src/admin.controller.ts": NEST_CONTROLLER, "src/main.ts": main, "test/create-app.ts": testApp })), [null]);
  // Each name, given to the index with the app's main.ts.
  const counted = (name) => middlewareIndex([{ rel: "src/main.ts", text: main }, { rel: name, text: testApp }]).nestWide() === null;
  for (const name of ["test/app.e2e-spec.ts", "test/app-spec.ts", "src/app.e2e-test.js", "src/app.spec.ts", "src/app.test.mjs", "src/app-spec.cts", "src/app-test.jsx", "test/APP.E2E-SPEC.TS"]) {
    assert.equal(counted(name), false, name);
  }
  // A file in test/ not named for a test, or named like one only in part, is an app like any other.
  for (const name of ["test/create-app.ts", "test/app.e2e.ts", "src/specs.ts", "src/app-spec.json.ts", "src/app-spec.ts.bak.ts", "src/contest.ts", "src/app_spec.ts"]) {
    assert.equal(counted(name), true, name);
  }
});

test("Fastify: an authentication .use with no path on the route's own instance, before it, covers it", () => {
  assert.deepEqual(credits({ "server.js": FASTIFY_ROUTE + REQUIRE_AUTH + "fastify.use(requireAuth);\n" + DELETE_ROUTE }), {
    "POST /admin/users/:id/delete": before("server.js:3"),
  });
  // The instance created in one file and its routes declared in another that imports it.
  assert.deepEqual(
    credits({
      "app.js": FASTIFY_ROUTE + REQUIRE_AUTH + "fastify.use(requireAuth);\nmodule.exports = fastify;\n",
      "routes.js": "const fastify = require('./app');\n" + DELETE_ROUTE,
    }),
    { "POST /admin/users/:id/delete": before("app.js:3") }
  );
  // A plugin's own instance is its parameter, and is not followed to where it is registered.
  assert.deepEqual(
    credits({
      "server.js": FASTIFY_ROUTE + REQUIRE_AUTH + "fastify.use(requireAuth);\nfastify.register(require('./admin'));\n",
      "admin.js": "module.exports = async function (fastify) {\n  " + DELETE_ROUTE + "};\n",
    }),
    { "POST /admin/users/:id/delete": null }
  );
  const object = "const fastify = require('fastify')();\n" + REQUIRE_AUTH + "fastify.use(requireAuth);\nfastify.route({ method: 'POST', url: '/admin/users/:id/delete', handler: async () => db.users.delete() });\n";
  assert.deepEqual(credits({ "server.js": object }), { "POST /admin/users/:id/delete": before("server.js:3") });
});

// The first of two or more `.use` arguments is a path or middleware. One this cannot read as either
// is a path built at run time, and what follows it covers only what that path covers.
test("a .use whose first argument may be a path built at run time covers no later route", () => {
  const app = (use, extra = "") =>
    "const express = require('express');\nconst path = require('path');\nconst config = require('config');\nconst settings = require('./settings');\nconst app = express();\n" +
    REQUIRE_AUTH + extra + use + "\napp.delete('/users/:id', (req, res) => res.end());\n";
  for (const use of [
    "app.use(path.join('/', 'admin'), requireAuth);",
    "app.use(getPrefix(), requireAuth);",
    "app.use(config.get('adminPrefix'), requireAuth);",
    "app.use(settings.admin, requireAuth);",
  ]) {
    assert.deepEqual(credits({ "server.js": app(use, "function getPrefix() { return '/admin'; }\n") }), { "DELETE /users/:id": null }, use);
  }
  assert.deepEqual(credits({ "server.js": app("app.use(p, requireAuth);", "const p = path.join('/', 'admin');\n") }), { "DELETE /users/:id": null }, "a variable holding one");
  // Middleware first: the authentication after it covers every later route.
  for (const [use, extra] of [
    ["app.use(cors(), requireAuth);", "const cors = require('cors');\n"],
    ["app.use(express.json(), requireAuth);", ""],
    ["app.use((req, res, next) => next(), requireAuth);", ""],
    ["app.use(logRequests, requireAuth);", "function logRequests(req, res, next) { next(); }\n"],
    ["app.use(limiter, requireAuth);", "const rateLimit = require('express-rate-limit');\nconst limiter = rateLimit({ windowMs: 60000 });\n"],
    ["app.use(requireAuth, express.json());", ""],
  ]) {
    assert.deepEqual(credits({ "server.js": app(use, extra) }), { "DELETE /users/:id": before("server.js:" + (7 + extra.split("\n").length - 1)) }, use);
  }
  // Two middlewares neither of which authenticates leave the route as it was.
  assert.deepEqual(credits({ "server.js": app("app.use(cors(), helmet());", "const cors = require('cors');\nconst helmet = require('helmet');\n") }), { "DELETE /users/:id": null });
});

// A project function is authentication middleware by name only when an authentication word starts one
// of its words, and it is not an error handler or a logger.
test("a project function named for authentication is middleware; one named for its failure, its errors or its logging is not", () => {
  const app = (fn) =>
    "const express = require('express');\nconst app = express();\n" + fn + "\n" +
    `app.use(${/function (\w+)/.exec(fn)[1]});\napp.delete('/users/:id', (req, res) => res.end());\n`;
  for (const fn of [
    "function handleUnauthorized(req, res, next) { if (!req.user) return res.status(401).end(); next(); }",
    "function jwtErrorHandler(err, req, res, next) { res.status(401).end(); }",
    "function logAuthenticationAttempts(req, res, next) { console.log(req.path); next(); }",
    "function authGuard(err, req, res, next) { res.status(401).end(); }",
  ]) {
    assert.deepEqual(credits({ "server.js": app(fn) }), { "DELETE /users/:id": null }, fn);
  }
  for (const fn of [
    "function requireAuth(req, res, next) { if (!req.user) return res.status(401).end(); next(); }",
    "function authenticate(req, res, next) { if (!req.user) return res.status(401).end(); next(); }",
    "function ensureAuthenticated(req, res, next) { if (!req.user) return res.status(401).end(); next(); }",
  ]) {
    assert.deepEqual(credits({ "server.js": app(fn) }), { "DELETE /users/:id": before("server.js:4") }, fn);
  }
});

test("authName: an authentication word, with only a verb asking for it, a kind of credential and a word for middleware", async () => {
  const { authName } = await import("./js-middleware-order.mjs");
  for (const n of [
    "requireAuth", "authenticate", "ensureAuthenticated", "isAuthenticated", "checkAuth", "authMiddleware", "authRequired", "jwtAuth",
    "basicAuth", "bearerAuth", "apiKeyAuth", "JWTAuth", "verifyJWT", "checkJwt", "jwtCheck", "AUTH_GUARD", "require_auth", "verifyToken",
    "validateSession", "requireauth", "authorize", "requireAuthorization", "authenticateToken", "authorizeRoles", "authenticationMiddleware",
    "sessionAuth", "tokenAuth", "verifyAuthToken", "requireAuthSession", "authTokenGuard", "authSessionRequired", "jwtTokenCheck",
  ]) {
    assert.equal(authName(n), true, n);
  }
  for (const n of [
    "handleUnauthorized", "unauthorized", "jwtErrorHandler", "logAuthenticationAttempts", "authErrors", "author", "authorList", "coauthor",
    "oauthCallback", "auditAuth", "notFound", "authLimiter", "authRateLimit", "attachAuthUser", "loadAuthUser", "populateAuthContext",
    "jwtChallenges", "updateAuthenticatedUsers", "requireToken", "authenticatelimiter", "softAuth", "middlewareAuthLogger", "authenticateErrorHandler",
    "authSession", "passportSession", "authToken", "jwtToken", "authApiKey", "authSessionMiddleware", "authTokenMw",
  ]) {
    assert.equal(authName(n), false, n);
  }
});

// A name that says it does something else with authentication is not authentication middleware:
// rate limiters for the sign-in routes, and functions that read who is signed in and turn no one away.
test("a .use whose name says it limits or reads authentication, and does not check it, leaves later routes open", () => {
  const head = "const express = require('express');\nconst app = express();\n";
  const tail = "app.delete('/users/:id', (req, res) => res.end());\n";
  const pass = (name) => `function ${name}(req, res, next) { next(); }\napp.use(${name});\n`;
  for (const use of [
    "const rateLimit = require('express-rate-limit');\nconst authLimiter = rateLimit({ windowMs: 60000, max: 5 });\napp.use(authLimiter);\n",
    pass("authRateLimit"), pass("attachAuthUser"), pass("loadAuthUser"), pass("populateAuthContext"),
  ]) {
    assert.deepEqual(credits({ "server.js": head + use + tail }), { "DELETE /users/:id": null }, use);
  }
  for (const name of ["authMiddleware", "authRequired", "jwtAuth"]) {
    const lines = head + pass(name);
    assert.deepEqual(credits({ "server.js": lines + tail }), { "DELETE /users/:id": before("server.js:4") }, name);
  }
});

test("authentication or a router first in a .use of two arguments is middleware, not a path", () => {
  const tail = "\napp.delete('/users/:id', (req, res) => res.end());\n";
  const passportFirst =
    "const express = require('express');\nconst passport = require('passport');\nconst app = express();\n" +
    "app.use(passport.authenticate('jwt', { session: false }), express.json());" + tail;
  assert.deepEqual(credits({ "server.js": passportFirst }), { "DELETE /users/:id": before("server.js:4") });
  const koa =
    "const Koa = require('koa');\nconst Router = require('@koa/router');\nconst app = new Koa();\n" + REQUIRE_AUTH +
    "const router = new Router();\nrouter.get('/items', (ctx) => { ctx.body = []; });\napp.use(router, requireAuth);" + tail.replace("app.delete('/users/:id', (req, res) => res.end())", "app.use((ctx) => { ctx.body = 'x'; })");
  // The router's own route is mounted before requireAuth runs; nothing after it is a route of the app.
  assert.deepEqual(credits({ "server.js": koa }), { "GET /items": null });
  const koaAfter =
    "const express = require('express');\nconst app = express();\n" + REQUIRE_AUTH +
    "const router = new express.Router();\nrouter.get('/items', (req, res) => res.json([]));\napp.use(router, requireAuth);" + tail;
  assert.deepEqual(credits({ "server.js": koaAfter }), { "GET /items": null, "DELETE /users/:id": before("server.js:6") });
});

test("a name for failure, errors or logging is not authentication middleware however it is bound", () => {
  const tail = "\napp.delete('/users/:id', (req, res) => res.end());\n";
  const head = "const express = require('express');\nconst morgan = require('morgan');\nconst app = express();\n";
  // Imported from a package this cannot follow.
  for (const n of ["handleUnauthorized", "jwtErrorHandler", "logAuthenticationAttempts"]) {
    const s = head + `const { ${n} } = require('@acme/http');\napp.use(${n});` + tail;
    assert.deepEqual(credits({ "server.js": s }), { "DELETE /users/:id": null }, `package: ${n}`);
  }
  // A value made here.
  const value = head + "const logAuthenticationAttempts = morgan('combined');\napp.use(logAuthenticationAttempts);" + tail;
  assert.deepEqual(credits({ "server.js": value }), { "DELETE /users/:id": null }, "value");
  // A function another file of the project exports.
  for (const [n, params] of [["handleUnauthorized", "req, res, next"], ["jwtErrorHandler", "err, req, res, next"], ["authGuard", "err, req, res, next"]]) {
    const s = head + `const { ${n} } = require('./mw');\napp.use(${n});` + tail;
    const mw = `exports.${n} = function (${params}) { res.status(401).end(); };\n`;
    assert.deepEqual(credits({ "server.js": s, "mw.js": mw }), { "DELETE /users/:id": null }, `project export: ${n}`);
  }
  // The same, named for authentication, is.
  const ok = head + "const { requireAuth } = require('./mw');\napp.use(requireAuth);" + tail;
  assert.deepEqual(credits({ "server.js": ok, "mw.js": "exports.requireAuth = function (req, res, next) { next(); };\n" }), { "DELETE /users/:id": before("server.js:5") });
});

test("a call or member in .use is authentication by what it calls, not by a word anywhere in it", () => {
  const tail = "\napp.delete('/users/:id', (req, res) => res.end());\n";
  const head = "const express = require('express');\nconst app = express();\n";
  const factory = (n) => `function ${n}() { return (req, res, next) => { console.log(req.path); next(); }; }\napp.use(${n}());`;
  for (const n of ["logAuthenticationAttempts", "unauthorizedHandler", "jwtErrorHandler", "extractJwt", "optionalAuth"]) {
    assert.deepEqual(credits({ "server.js": head + factory(n) + tail }), { "DELETE /users/:id": null }, `${n}()`);
  }
  for (const use of [
    "const audit = require('./audit');\napp.use(audit.logAuthorization());",
    "const auth = require('./auth');\napp.use(auth.optional);",
    "const passport = require('passport');\napp.use(passport.initialize());",
    "const { mcpAuthRouter } = require('./router');\napp.use(mcpAuthRouter({ issuer: 'x' }));",
  ]) {
    assert.deepEqual(credits({ "server.js": head + use + tail }), { "DELETE /users/:id": null }, use);
  }
  // Each of these turns a request without credentials away, and stays credited.
  const guard = "function requireAuth() { return (req, res, next) => { if (!req.user) return res.status(401).end(); next(); }; }\napp.use(requireAuth());";
  assert.deepEqual(credits({ "server.js": head + guard + tail }), { "DELETE /users/:id": before("server.js:4") }, "requireAuth()");
  for (const use of [
    "const passport = require('passport');\napp.use(passport.authenticate('jwt', { session: false }));",
    "const { expressjwt } = require('express-jwt');\napp.use(expressjwt({ secret: process.env.S, algorithms: ['HS256'] }));",
    "const jwt = require('express-jwt');\napp.use(jwt({ secret: process.env.S }));",
    "const auth = require('./auth');\napp.use(auth.required);",
  ]) {
    assert.deepEqual(credits({ "server.js": head + use + tail }), { "DELETE /users/:id": before("server.js:4") }, use);
  }
});

test("authCallee: the last name, or the object for a member that names no action", async () => {
  const { authCallee } = await import("./js-middleware-order.mjs");
  for (const c of ["jwt", "expressjwt", "expressJwt", "passport.authenticate", "passport . authenticate", "requireAuth", "basicAuth", "bearerAuth", "verifyToken", "auth.required", "this.auth.required", "auth.verify", "apiKeys.auth", "auth.unless", "auth.authenticate", "auth.sessionRequired", "auth.verifySession", "middlewares.auth", "new AuthGuard", "new jwt"]) {
    assert.equal(authCallee(c), true, c);
  }
  for (const c of ["extractJwt", "decodeJwt", "auth.optional", "optionalAuth", "passport.initialize", "passport.session", "auth.initialize", "auth.initialise", "auth.init", "auth.session", "auth.setup", "this.auth.setup", "jwt.init", "audit.logAuthorization", "unauthorizedHandler", "jwtErrorHandler", "authRouter.routes", "auth.routes", "mcpAuthRouter", "routes.auth", "route.auth", "controllers.auth", "controller.requireAuth", "api.auth", "apis.auth", "router.auth", "authRoutes.requireAuth", "v1.auth", "V2.auth", "authController.protect", "cors", "router.use", "newsAuthor", "auth[0]"]) {
    assert.equal(authCallee(c), false, c);
  }
});

// A setup function that calls itself with its own app, or two that call each other, once made the
// reading of setup calls loop until it ran out of memory. Each case is run in a child with a time and
// heap limit, so a loop fails the test rather than the suite.
function creditsBounded(files) {
  const src = `import { checkAuthentication } from ${JSON.stringify(new URL("./authentication.mjs", import.meta.url).href)};
import { mkdtempSync, writeFileSync, mkdirSync, rmSync } from "fs";
import { tmpdir } from "os";
import path from "path";
const files = ${JSON.stringify(files)};
const dir = mkdtempSync(path.join(tmpdir(), "mw-cycle-"));
try {
  for (const [rel, text] of Object.entries(files)) { mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true }); writeFileSync(path.join(dir, rel), text); }
  const { routes } = checkAuthentication(dir);
  process.stdout.write(JSON.stringify(Object.fromEntries(routes.map((r) => [r.method + " " + r.route, r.protectedBy || null]))));
} finally { rmSync(dir, { recursive: true, force: true }); }`;
  const r = spawnSync(process.execPath, ["--max-old-space-size=256", "--input-type=module", "-e", src], { encoding: "utf8", timeout: 20_000 });
  assert.equal(r.status, 0, `did not finish: ${r.signal || r.error?.code || r.stderr.slice(0, 300)}`);
  return JSON.parse(r.stdout);
}

test("a setup function that calls itself with its own app finishes, and credits what it registers", () => {
  const head = "const express = require('express');\nconst app = express();\n";
  const routes =
    REQUIRE_AUTH +
    "module.exports = function (app) {\n  app.get('/before/:id', (req, res) => res.end());\n  app.use(requireAuth);\n  app.delete('/users/:id', (req, res) => res.end());\n" +
    "  require('./routes')(app);\n};\n";
  assert.deepEqual(creditsBounded({ "server.js": head + "require('./routes')(app);\n", "routes.js": routes }), {
    "GET /before/:id": null,
    "DELETE /users/:id": before("routes.js:4"),
  });
  // The same, through the name it is imported by in its own file.
  const named = "const routes = require('./routes');\n" + routes.replace("require('./routes')(app);", "routes(app);");
  assert.deepEqual(creditsBounded({ "server.js": head + "require('./routes')(app);\n", "routes.js": named }), {
    "GET /before/:id": null,
    "DELETE /users/:id": before("routes.js:5"),
  });
});

test("two setup functions that call each other finish, and are credited by the call that reaches them from the app", () => {
  const a = "module.exports = function (app) {\n  app.get('/a/:id', (req, res) => res.end());\n  require('./b')(app);\n};\n";
  const b = "module.exports = function (app) {\n  app.get('/b/:id', (req, res) => res.end());\n  require('./a')(app);\n};\n";
  const server = (lines) => "const express = require('express');\nconst app = express();\n" + REQUIRE_AUTH + lines.join("\n") + "\n";
  // Authentication before the app's call reaches both; the call each makes of the other adds no way in.
  assert.deepEqual(creditsBounded({ "server.js": server(["app.use(requireAuth);", "require('./a')(app);"]), "a.js": a, "b.js": b }), {
    "GET /a/:id": before("server.js:4"),
    "GET /b/:id": before("server.js:4"),
  });
  // After it, neither.
  assert.deepEqual(creditsBounded({ "server.js": server(["require('./a')(app);", "app.use(requireAuth);"]), "a.js": a, "b.js": b }), {
    "GET /a/:id": null,
    "GET /b/:id": null,
  });
  // Called from nowhere but each other: no way in, so no credit.
  assert.deepEqual(creditsBounded({ "server.js": server(["app.use(requireAuth);"]), "a.js": a, "b.js": b }), {
    "GET /a/:id": null,
    "GET /b/:id": null,
  });
});

// A chain of setup functions across three files: the app's file calls a's, which calls b's, which
// registers the authentication. The files are read in name order, so the four namings read the chain
// in each order there is.
test("a .use registered two setup calls away is credited whatever order the files are read in", () => {
  const chain = ([s, a, b], { after = false, use = "app.use(requireAuth);" } = {}) => {
    const call = `const setupA = require('./${a.replace(/\.js$/, "")}');\nsetupA(app);\n`;
    const route = "app.delete('/users/:id', (req, res) => res.end());\n";
    return {
      [s]: "const express = require('express');\nconst app = express();\n" + (after ? route + call : call + route),
      [a]: `const setupB = require('./${b.replace(/\.js$/, "")}');\nmodule.exports = function setupA(app) { setupB(app); };\n`,
      [b]: REQUIRE_AUTH + `module.exports = function setupB(app) { ${use} };\n`,
    };
  };
  for (const names of [["server.js", "a.js", "b.js"], ["a-server.js", "z-a.js", "m-b.js"], ["z-server.js", "a-a.js", "b-b.js"], ["z-server.js", "b-a.js", "a-b.js"]]) {
    assert.deepEqual(credits(chain(names)), { "DELETE /users/:id": before(`${names[2]}:2`) }, names.join(" "));
    // The chain called after the route, or with no authentication at its end, credits nothing.
    assert.deepEqual(credits(chain(names, { after: true })), { "DELETE /users/:id": null }, names.join(" ") + ", after");
    assert.deepEqual(credits(chain(names, { use: "app.use(express.json());" })), { "DELETE /users/:id": null }, names.join(" ") + ", no authentication");
    // Registered on two paths at once, each is carried to the call.
    assert.deepEqual(credits(chain(names, { use: "app.use(['/admin', '/users'], requireAuth);" })), { "DELETE /users/:id": before(`${names[2]}:2`) }, names.join(" ") + ", two paths");
  }
});

// A comment is not code wherever it starts on its line: a `.use`, a route or a route's middleware in
// one after code, or in a block comment opened mid-line, registers nothing.
test("a .use, a route or a word in a comment after code on its line is not read", () => {
  const app = "const express = require('express');\nconst app = express();\n" + REQUIRE_AUTH;
  const del = "app.delete('/users/:id', (req, res) => res.end());\n";
  for (const [name, lines, expected] of [
    ["a line comment after a call", "setupRoutes(); // app.use(requireAuth);\n", null],
    ["a block comment opened mid-line, closed lines later", "setupRoutes(); /* disabled:\napp.use(requireAuth);\n*/\n", null],
    ["a block comment on one line after a call", "setupRoutes(); /* app.use(requireAuth); */\n", null],
    ["a .use after a block comment closes", "/* every route */ app.use(requireAuth);\n", before("server.js:4")],
    ["a .use with a comment after it", "app.use(requireAuth); // every route\n", before("server.js:4")],
    ["a .use after a string holding //", "const u = 'http://x'; app.use(requireAuth);\n", before("server.js:4")],
    ["a .use after a regular expression holding //", "const re = /\\/\\//g; app.use(requireAuth);\n", before("server.js:4")],
    ["a .use after a template holding //", "const u = `//${host}//`; app.use(requireAuth);\n", before("server.js:4")],
  ]) {
    assert.deepEqual(credits({ "server.js": app + lines + del }), { "DELETE /users/:id": expected }, name);
  }
  // A route written in a comment after code is not a route.
  assert.deepEqual(credits({ "server.js": app + "app.use(requireAuth);\nsetup(); // app.get('/ghost/:id', (req, res) => res.end());\n" + del }), { "DELETE /users/:id": before("server.js:4") });
  // A word in a comment in a route's handler is not middleware: Express's own test of a URL rewrite.
  assert.deepEqual(credits({ "server.js": app + "app.get('/account/edit', function (req, res, next) {\n  req.user = { id: 12 }; // faux authenticated user\n  next();\n});\n" }), { "GET /account/edit": null });
  // jsCodeOnly turns each comment to spaces and keeps its line breaks, and leaves `//` in a string,
  // a regular expression or a template.
  assert.equal(jsCodeOnly("a; // x\nb /* y\nz */ c"), "a;     \nb     \n     c");
  const code = "u = \"http://x\"; re = /\\/\\//g; t = `//${h}//`; x = 1 / 2;";
  assert.equal(jsCodeOnly(code + " // end"), code + "       ");
  assert.equal(jsCodeOnly("// x\r\ny"), "     \ny");
});

// Two objects of one name in one file: a `router` made in each of two functions, an `app` parameter
// of each of two setup functions. A `.use` on one credits only routes in the same declaration's span.
test("two objects of one name in one file are told apart by the declaration in scope", () => {
  const head = "const express = require('express');\nconst { Router } = express;\n" + REQUIRE_AUTH;
  const routers =
    head +
    "function admin() { const router = Router(); router.use(requireAuth); router.delete('/users/:id', (q, s) => s.end()); return router; }\n" +
    "function pub() { const router = Router(); router.delete('/open/:id', (q, s) => s.end()); return router; }\n" +
    "const app = express();\napp.use('/a', admin());\napp.use('/p', pub());\n";
  assert.deepEqual(credits({ "server.js": routers }), { "DELETE /users/:id": before("server.js:4"), "DELETE /open/:id": null });
  const setups =
    REQUIRE_AUTH +
    "exports.secure = function (app) { app.use(requireAuth); app.delete('/users/:id', (q, s) => s.end()); };\n" +
    "exports.open = function (app) { app.delete('/open/:id', (q, s) => s.end()); };\n";
  const server = "const express = require('express');\nconst r = require('./routes');\nconst a = express();\nr.secure(a);\nconst b = express();\nr.open(b);\n";
  assert.deepEqual(credits({ "routes.js": setups, "server.js": server }), { "DELETE /users/:id": before("routes.js:2"), "DELETE /open/:id": null });
  // Authentication on the app before each call still reaches both functions' routes.
  const both = "const express = require('express');\nconst { secure, open } = require('./routes');\nconst app = express();\n" + REQUIRE_AUTH + "app.use(requireAuth);\nsecure(app);\nopen(app);\n";
  assert.deepEqual(credits({ "routes.js": setups, "server.js": both }), { "DELETE /users/:id": before("routes.js:2"), "DELETE /open/:id": before("server.js:5") });
  // One router per file, as before.
  const admin = "const { Router } = require('express');\n" + REQUIRE_AUTH + "const router = Router();\nrouter.use(requireAuth);\nrouter.delete('/users/:id', (q, s) => s.end());\nmodule.exports = router;\n";
  const pub = "const { Router } = require('express');\nconst router = Router();\nrouter.delete('/open/:id', (q, s) => s.end());\nmodule.exports = router;\n";
  const app = "const express = require('express');\nconst app = express();\napp.use('/a', require('./admin'));\napp.use('/p', require('./pub'));\n";
  assert.deepEqual(credits({ "admin.js": admin, "pub.js": pub, "server.js": app }), { "DELETE /users/:id": before("admin.js:4"), "DELETE /open/:id": null });
  // An app and a setup function's parameter of the same name: a .use in the function covers its own
  // routes, not the app's in the file around it.
  const nested =
    "const express = require('express');\n" + REQUIRE_AUTH +
    "function setup(app) { app.use(requireAuth); app.delete('/inner/:id', (q, s) => s.end()); }\n" +
    "const app = express();\napp.delete('/outer/:id', (q, s) => s.end());\n";
  assert.deepEqual(credits({ "server.js": nested }), { "DELETE /inner/:id": before("server.js:3"), "DELETE /outer/:id": null });
});

test("declarationsOf: each const, let or var to the next, and each function a parameter of the name begins, over its body", async () => {
  const { declarationsOf } = await import("./js-middleware-order.mjs");
  const spans = (text, name) => declarationsOf(text, name).map((d) => text.slice(d.start, d.end).trim());
  assert.deepEqual(spans("let a = 1;\nvar a = 2;\nconst ab = 3;\n", "a"), ["let a = 1;", "var a = 2;\nconst ab = 3;"]);
  assert.deepEqual(spans("x(function (app) { app.get(); });\n", "app"), ["function (app) { app.get(); }"]);
  assert.deepEqual(spans("const f = (app, b) => { app.use(); };\n", "app"), ["(app, b) => { app.use(); }"]);
  assert.deepEqual(spans("const g = app => app.get('/x');\nnext();\n", "app"), ["app => app.get('/x');"]);
  // Calls with the name as their argument are not declarations.
  assert.deepEqual(spans("setup(app);\nrequire('./r')(app);\n(app);\nobj.app => 1;\n", "app"), []);
});

test("an object's declaration in scope decides where it is mounted, what reaches it from its caller, and which NestJS or Fastify instance it is", () => {
  const h = "(q, s) => s.end()";
  // A router in each of two setup functions, each mounted on its function's app.
  const routes =
    "const { Router } = require('express');\n" + REQUIRE_AUTH +
    `exports.a = function (app) { const router = Router(); router.delete('/x/:id', ${h}); app.use('/a', requireAuth, router); };\n` +
    `exports.b = function (app) { const router = Router(); router.delete('/y/:id', ${h}); app.use('/b', router); };\n`;
  const server = "const express = require('express');\nconst { a, b } = require('./routes');\nconst app = express();\na(app);\nb(app);\n";
  assert.deepEqual(credits({ "routes.js": routes, "server.js": server }), { "DELETE /x/:id": before("routes.js:3"), "DELETE /y/:id": null });
  // A caller's app of one name in each of two functions: what one registers does not reach the other's call.
  const setups =
    REQUIRE_AUTH +
    `exports.secure = function (app) { app.delete('/users/:id', ${h}); };\n` +
    `exports.open = function (app) { app.delete('/open/:id', ${h}); };\n`;
  const two = "const { secure, open } = require('./routes');\n" + REQUIRE_AUTH + "function startA(app) { app.use(requireAuth); secure(app); }\nfunction startB(app) { open(app); }\n";
  assert.deepEqual(credits({ "routes.js": setups, "server.js": two }), { "DELETE /users/:id": before("server.js:3"), "DELETE /open/:id": null });
  // A setup function inside the span of an app of the same name: its parameter is its own.
  const nested =
    "const express = require('express');\nconst app = express();\n" + REQUIRE_AUTH +
    `function setup(app) { app.use(requireAuth); app.delete('/inner/:id', ${h}); }\n` +
    `app.delete('/outer/:id', ${h});\n`;
  assert.deepEqual(credits({ "server.js": nested }), { "DELETE /inner/:id": before("server.js:4"), "DELETE /outer/:id": null });
  // An app imported from the file that makes it is that file's object, whatever else this file names app.
  const made = "const express = require('express');\nconst app = express();\n" + REQUIRE_AUTH + "app.use(requireAuth);\nmodule.exports = app;\n";
  const user = `const app = require('./app');\nfunction helper(app) { return app; }\napp.delete('/x/:id', ${h});\n`;
  assert.deepEqual(credits({ "app.js": made, "routes.js": user }), { "DELETE /x/:id": before("app.js:4") });
  // NestJS: the apps NestFactory.create makes, in two functions that each make one. Which app serves
  // a controller is not read, so the authentication counts only when every app has it.
  const nest = (second) =>
    "import { NestFactory } from '@nestjs/core';\n" +
    `async function bootstrap() {\n  const app = await NestFactory.create(AppModule);\n  app.use(${JWT});\n  await app.listen(3000);\n}\n` +
    `async function worker() {\n  const app = await NestFactory.create(AppModule);\n${second}  await app.listen(3001);\n}\nbootstrap();\n`;
  assert.deepEqual(Object.values(credits({ "src/admin.controller.ts": NEST_CONTROLLER, "src/main.ts": nest("") })), [null]);
  assert.deepEqual(Object.values(credits({ "src/admin.controller.ts": NEST_CONTROLLER, "src/main.ts": nest(`  app.use(${JWT});\n`) })), ["app-wide authentication middleware"]);
  // In two files, one with the authentication and one without.
  const one = (use) => `import { NestFactory } from '@nestjs/core';\nasync function bootstrap() {\n  const app = await NestFactory.create(AppModule);\n${use}  await app.listen(3000);\n}\nbootstrap();\n`;
  assert.deepEqual(Object.values(credits({ "src/admin.controller.ts": NEST_CONTROLLER, "src/main.ts": one(`  app.use(${JWT});\n`), "src/worker.ts": one("") })), [null]);
  assert.deepEqual(Object.values(credits({ "src/admin.controller.ts": NEST_CONTROLLER, "src/main.ts": one(`  app.use(${JWT});\n`) })), ["app-wide authentication middleware"]);
  // Fastify: two instances of one name in two functions; the .use on one covers its own routes.
  const fastify =
    REQUIRE_AUTH +
    "function admin() {\n  const fastify = require('fastify')();\n  fastify.use(requireAuth);\n  fastify.post('/admin/users/:id/delete', async () => db.users.delete());\n}\n" +
    "function pub() {\n  const fastify = require('fastify')();\n  fastify.post('/open/:id/delete', async () => db.users.delete());\n}\n";
  assert.deepEqual(credits({ "server.js": fastify }), { "POST /admin/users/:id/delete": before("server.js:4"), "POST /open/:id/delete": null });
});
