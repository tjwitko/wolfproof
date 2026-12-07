// Which routes an authentication middleware registered with `.use(...)` reaches, by where it is
// registered. Express, Koa (with its router) and Hono run middleware in the order it was added: a
// router mounted, or a route declared, before `app.use(requireAuth)` answers without it ever running.
//
// What is read, per file and per object (`app`, `router`, `api`):
// - `X.use(fn)` where fn names authentication, and `X.use(path, fn)` for a path: it reaches the
//   routes declared on X after it in the file (under that path), and the routers mounted on X after
//   it (under that path).
// - A router is mounted by `X.use([path,] ..., R)`, `X.use([path,] R.routes())`, koa-mount's
//   `X.use(mount(path, R))`, or Hono's `X.route(path, R)`, where R is an object in the same file or
//   one imported from a project file (`require`, `import`), resolved to the object that file exports.
//   Authentication written before R in the same call (`app.use(prefix, requireAuth, router)`) covers it.
// - A function a file exports and another calls with its app (`require("./routes")(app)`,
//   `setupAuth(app)`): what that function registers on its parameter is placed at the call.
// A router's route counts as covered only when every mount of it that was read is. One whose mount
// is not read -- a router loaded by a computed path, a loop over a directory -- is not covered by
// middleware anywhere else, and is judged by its own route's middleware and handler.
//
// Not read here, and judged as before: NestJS and Fastify routes, and routes with no object to place
// them on (a hand-rolled `http.createServer` dispatch). See jsAdapter in authentication.mjs.
import path from "path";

// The names taken for authentication middleware: the list this check has always used, with Hono's
// `basicAuth` and `bearerAuth` (and express-basic-auth's `basicAuth`), which it read before only when
// the path they were registered under said "auth".
export const AUTH_USE_ARG = /(authenticat|authoriz|requireAuth|ensureAuth|isAuthenticated|checkAuth|jwt|passport|verifyToken|authMiddleware|basicAuth|bearerAuth|\bauth\b)/i;

const IDENT = "[A-Za-z_$][\\w$]*";
const EXTS = [".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx"];

/** The text between the parenthesis at `open` and its match, skipping strings and nesting; null if unmatched. */
export function callArgs(text, open) {
  let depth = 0;
  for (let i = open; i < text.length; i++) {
    const c = text[i];
    if (c === "'" || c === '"' || c === "`") {
      i = skipString(text, i);
      continue;
    }
    if (c === "(" || c === "[" || c === "{") depth++;
    else if (c === ")" || c === "]" || c === "}") {
      depth--;
      if (depth === 0) return text.slice(open + 1, i);
    }
  }
  return null;
}

function skipString(text, i) {
  const q = text[i];
  for (let j = i + 1; j < text.length; j++) {
    if (text[j] === "\\") j++;
    else if (text[j] === q) return j;
  }
  return text.length;
}

// An argument as far as its first `)`, at most 160 characters: `passport.authenticate('jwt'`, not an
// inline function's body. `app.use((req, res, next) => { req.authenticatedUser = users[0]; ... })`
// assigns a user and checks nothing, and its body is not read for the name.
const calleeText = (arg) => {
  const close = arg.indexOf(")");
  return arg.slice(0, Math.min(close === -1 ? arg.length : close, 160));
};

/** Top-level arguments of a call, trimmed. */
export function splitArgs(s) {
  const out = [];
  let depth = 0;
  let start = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (c === "'" || c === '"' || c === "`") {
      i = skipString(s, i);
      continue;
    }
    if (c === "(" || c === "[" || c === "{") depth++;
    else if (c === ")" || c === "]" || c === "}") depth--;
    else if (c === "," && depth === 0) {
      out.push(s.slice(start, i).trim());
      start = i + 1;
    }
  }
  const last = s.slice(start).trim();
  if (last) out.push(last);
  return out;
}

const PATH_ARG = /^(['"`])(\/[^'"`]*)\1$/;

/** `/api/*`, `/api/` and `/api` are one prefix; `/`, `*` and `/*` are everything. */
export function normalPrefix(p) {
  const s = String(p || "").replace(/\/?\*+$/, "").replace(/\/+$/, "");
  return s;
}

export function prefixCovers(prefix, route) {
  const p = normalPrefix(prefix);
  if (!p) return true;
  return route === p || route.startsWith(`${p}/`);
}

function joinPath(prefix, route) {
  const p = normalPrefix(prefix);
  if (!p) return route;
  return route === "/" ? p : `${p}${route}`;
}

function lineAt(text, index) {
  return text.slice(0, index).split("\n").length;
}

/** Import bindings: name -> { spec, imported } where imported is "default", "*" or a name. */
function importsOf(text) {
  const out = new Map();
  const add = (name, spec, imported) => {
    if (name && spec.startsWith(".")) out.set(name, { spec, imported });
  };
  let m;
  const req = new RegExp(`(?:const|let|var)\\s+(${IDENT})\\s*=\\s*require\\s*\\(\\s*(['"])([^'"]+)\\2\\s*\\)(\\.default)?`, "g");
  while ((m = req.exec(text))) add(m[1], m[3], "default");
  const reqNamed = /(?:const|let|var)\s*\{([^}]+)\}\s*=\s*require\s*\(\s*(['"])([^'"]+)\2\s*\)/g;
  while ((m = reqNamed.exec(text))) {
    for (const part of m[1].split(",")) {
      const [orig, alias] = part.split(":").map((x) => x.trim());
      if (orig) add(alias || orig, m[3], orig);
    }
  }
  const imp = /import\s+([\w$]+)?\s*,?\s*(?:\{([^}]*)\})?\s*(?:\*\s*as\s+([\w$]+))?\s*from\s*(['"])([^'"]+)\4/g;
  while ((m = imp.exec(text))) {
    if (m[1]) add(m[1], m[5], "default");
    if (m[3]) add(m[3], m[5], "*");
    for (const part of (m[2] || "").split(",")) {
      const [orig, alias] = part.split(/\s+as\s+/).map((x) => x.trim());
      if (orig) add(alias || orig, m[5], orig);
    }
  }
  return out;
}

/** What a file exports: "default" and names -> the object or the function's first parameter. */
function exportsOf(text) {
  const objects = new Map(); // export name -> object name in this file
  const functions = new Map(); // export name -> its first parameter
  let m;
  const fnParam = `(?:async\\s+)?(?:function\\s*(?:${IDENT})?\\s*\\(\\s*(${IDENT})|\\(\\s*(${IDENT})\\s*(?:[:,)][^)]*)?\\)\\s*(?::[^=]*)?=>|(${IDENT})\\s*=>)`;
  const fnDefault = new RegExp(`(?:module\\.exports|export\\s+default)\\s*=?\\s*${fnParam}`, "g");
  while ((m = fnDefault.exec(text))) functions.set("default", m[1] || m[2] || m[3]);
  const fnNamed = new RegExp(`(?:(?:module\\.)?exports\\.(${IDENT})\\s*=\\s*|export\\s+(?:const|let|var)\\s+(${IDENT})\\s*(?::[^=]*)?=\\s*)${fnParam}`, "g");
  while ((m = fnNamed.exec(text))) functions.set(m[1] || m[2], m[3] || m[4] || m[5]);
  const fnDecl = new RegExp(`export\\s+(default\\s+)?(?:async\\s+)?function\\s*(${IDENT})?\\s*\\(\\s*(${IDENT})`, "g");
  while ((m = fnDecl.exec(text))) functions.set(m[1] ? "default" : m[2], m[3]);
  const objDefault = new RegExp(`(?:module\\.exports\\s*=|export\\s+default)\\s*(${IDENT})\\s*;?\\s*(?:\\n|$)`, "g");
  while ((m = objDefault.exec(text))) objects.set("default", m[1]);
  const objNamed = new RegExp(`(?:module\\.)?exports\\.(${IDENT})\\s*=\\s*(${IDENT})\\s*;?\\s*(?:\\n|$)`, "g");
  while ((m = objNamed.exec(text))) objects.set(m[1], m[2]);
  const objConst = new RegExp(`export\\s+(?:const|let|var)\\s+(${IDENT})\\s*=`, "g");
  while ((m = objConst.exec(text))) if (!functions.has(m[1])) objects.set(m[1], m[1]);
  const objList = /export\s*\{([^}]+)\}(?!\s*from)/g;
  while ((m = objList.exec(text))) {
    for (const part of m[1].split(",")) {
      const [orig, alias] = part.split(/\s+as\s+/).map((x) => x.trim());
      if (orig) objects.set(alias || orig, orig);
    }
  }
  return { objects, functions };
}

const ROUTE_OBJECT_RE = new RegExp(`\\b(${IDENT})\\s*\\.\\s*(?:get|post|put|patch|delete|all|head|options|route)\\s*\\(\\s*['"\`]\\/`, "g");

/**
 * The index for one project's JavaScript files: what each `.use` registers, on which object, where.
 * `files` is [{ rel, text }].
 */
export function middlewareIndex(files) {
  const byRel = new Map(files.map((f) => [f.rel, f]));
  const resolve = (fromRel, spec) => {
    const base = path.posix.join(path.posix.dirname(fromRel), spec);
    const stem = base.replace(/\.(m|c)?js$/, "");
    const tries = [base, ...EXTS.map((e) => base + e), ...EXTS.map((e) => stem + e), ...EXTS.map((e) => `${base}/index${e}`)];
    return tries.find((t) => byRel.has(t)) || null;
  };
  const info = new Map();
  const infoOf = (rel) => {
    if (!info.has(rel)) {
      const text = byRel.get(rel).text;
      info.set(rel, { imports: importsOf(text), ...exportsOf(text) });
    }
    return info.get(rel);
  };

  // A name in a file, as the object it denotes: an import resolved to what that file exports, or a
  // local object.
  const objectOf = (rel, name, member = null) => {
    const imp = infoOf(rel).imports.get(name);
    if (imp) {
      const target = resolve(rel, imp.spec);
      if (!target) return null;
      const exported = imp.imported === "*" ? member : imp.imported;
      const obj = exported && infoOf(target).objects.get(exported);
      return obj ? `${target}\0${obj}` : null;
    }
    return `${rel}\0${name}`;
  };

  // The object a name denotes, or the name in its own file when that is not known: `app` imported
  // from app.js is app.js's `app`, wherever `.use` or a route is called on it.
  const keyOf = (rel, name) => objectOf(rel, name) || `${rel}\0${name}`;

  const routeObjects = new Set();
  for (const f of files) {
    ROUTE_OBJECT_RE.lastIndex = 0;
    let m;
    while ((m = ROUTE_OBJECT_RE.exec(f.text))) routeObjects.add(keyOf(f.rel, m[1]));
  }

  const uses = new Map(); // key -> [{ rel, offset, prefix, at }] authentication registered on key
  const mounts = new Map(); // key -> [{ parent, rel, offset, prefix, inlineAuth, at }]
  const push = (map, key, v) => {
    if (!map.has(key)) map.set(key, []);
    map.get(key).push(v);
  };
  const registered = new Set(); // keys something is registered on

  // First pass: every object something is registered on (routes, `.use`), so a bare name in a later
  // `.use` can be told apart -- a router, or a middleware function.
  const USE_RE = new RegExp(`\\b(${IDENT})\\s*\\.\\s*(use|route)\\s*\\(`, "g");
  for (const f of files) {
    USE_RE.lastIndex = 0;
    let m;
    while ((m = USE_RE.exec(f.text))) registered.add(keyOf(f.rel, m[1]));
  }

  // A `.use`/`.route` argument as a router: `R`, `R.routes()`, `R.middleware()`, `R.router`,
  // `require("./r")`, `mount(path, R)`.
  const routerArg = (rel, arg) => {
    let m;
    if ((m = new RegExp(`^mount\\s*\\(\\s*(['"\`])(\\/[^'"\`]*)\\1\\s*,\\s*([\\s\\S]+)\\)$`).exec(arg))) {
      const inner = routerArg(rel, m[3].trim());
      return inner ? { ...inner, prefix: m[2] } : null;
    }
    if ((m = /^require\s*\(\s*(['"])([^'"]+)\1\s*\)(?:\.default)?$/.exec(arg))) {
      const target = m[2].startsWith(".") ? resolve(rel, m[2]) : null;
      const obj = target && infoOf(target).objects.get("default");
      return obj ? { key: `${target}\0${obj}` } : null;
    }
    if ((m = new RegExp(`^(${IDENT})(?:\\.(${IDENT}))?(?:\\s*\\(\\s*\\))?$`).exec(arg))) {
      const [, name, member] = m;
      // `router.routes()` is the router; `routes.users` is a member of a namespace import.
      const viaMember = member && /^(routes|middleware|router)$/.test(member);
      const key = objectOf(rel, name, viaMember ? null : member);
      if (key && (routeObjects.has(key) || registered.has(key))) return { key };
      return null;
    }
    return null;
  };

  for (const f of files) {
    USE_RE.lastIndex = 0;
    let m;
    while ((m = USE_RE.exec(f.text))) {
      const open = m.index + m[0].length - 1;
      const body = callArgs(f.text, open);
      if (body === null) continue;
      const args = splitArgs(body);
      const parent = keyOf(f.rel, m[1]);
      const at = `${f.rel}:${lineAt(f.text, m.index)}`;
      const p = args[0] && PATH_ARG.exec(args[0]);
      const prefix = p ? p[2] : "";
      const handlers = p ? args.slice(1) : args;
      if (m[2] === "route") {
        // Hono: `app.route(path, sub)`. Express's `.route(path)` takes no second argument.
        const target = p && handlers[0] && routerArg(f.rel, handlers[0]);
        if (target) push(mounts, target.key, { parent, rel: f.rel, offset: m.index, prefix: joinPath(prefix, target.prefix || ""), inlineAuth: null, at });
        continue;
      }
      let authSoFar = null;
      for (const h of handlers) {
        const target = routerArg(f.rel, h);
        if (target) {
          push(mounts, target.key, { parent, rel: f.rel, offset: m.index, prefix: joinPath(prefix, target.prefix || ""), inlineAuth: authSoFar, at });
        } else if (AUTH_USE_ARG.test(calleeText(h))) {
          authSoFar = authSoFar || at;
          push(uses, parent, { rel: f.rel, offset: m.index, prefix, at });
        }
      }
    }
  }

  // A function another file exports and this one calls with its app: what it registers on its
  // parameter happens at the call. `require("./routes")(app)`, `routes(app)`, `setup.auth(app)`.
  const CALL_RE = new RegExp(`(?:\\brequire\\s*\\(\\s*(['"])([^'"]+)\\1\\s*\\)(?:\\.default)?|\\b(${IDENT})(?:\\.(${IDENT}))?)\\s*\\(\\s*(${IDENT})\\s*[,)]`, "g");
  for (const f of files) {
    CALL_RE.lastIndex = 0;
    let m;
    while ((m = CALL_RE.exec(f.text))) {
      let target = null;
      let fn = null;
      if (m[2]) {
        target = m[2].startsWith(".") ? resolve(f.rel, m[2]) : null;
        fn = "default";
      } else {
        const imp = infoOf(f.rel).imports.get(m[3]);
        if (!imp) continue;
        target = resolve(f.rel, imp.spec);
        fn = imp.imported === "*" ? m[4] : m[4] ? null : imp.imported;
      }
      if (!target || !fn) continue;
      const param = infoOf(target).functions.get(fn);
      if (!param) continue;
      const inner = `${target}\0${param}`;
      const parent = keyOf(f.rel, m[5]);
      const at = `${f.rel}:${lineAt(f.text, m.index)}`;
      push(mounts, inner, { parent, rel: f.rel, offset: m.index, prefix: "", inlineAuth: null, at });
      // Authentication the function registers is, for what comes after the call, registered here.
      for (const u of uses.get(inner) || []) push(uses, parent, { rel: f.rel, offset: m.index, prefix: u.prefix, at: u.at });
    }
  }
  for (const list of uses.values()) list.sort((a, b) => a.offset - b.offset);

  // Whether a `.use` in file u.rel runs before a registration at `offset` in `rel`, both on `key`. In
  // one file, by position. Across files, by require order: the file that creates the object runs
  // when it is first required, before anything a file importing it does with it. Between two files
  // that both import it, the order is not read, and the `.use` is not taken to come first.
  const home = (key) => key.slice(0, key.indexOf("\0"));
  const runsBefore = (u, key, rel, offset) => {
    if (u.rel === rel) return u.offset < offset;
    return u.rel === home(key);
  };
  const authBefore = (key, rel, offset, route) =>
    (uses.get(key) || []).find((u) => runsBefore(u, key, rel, offset) && prefixCovers(u.prefix, route)) || null;

  // Where authentication registered before `offset` on `key` reaches `route`, or null. Through every
  // mount of key: covered only if each one is.
  const creditAt = (key, rel, offset, route, seen = new Set()) => {
    const own = authBefore(key, rel, offset, route);
    if (own) return own.at;
    if (seen.has(key)) return null;
    const ms = mounts.get(key) || [];
    if (!ms.length) return null;
    const next = new Set(seen).add(key);
    let first = null;
    for (const mt of ms) {
      const where = mt.inlineAuth || creditAt(mt.parent, mt.rel, mt.offset, joinPath(mt.prefix, route), next);
      if (!where) return null;
      first = first || where;
    }
    return first;
  };

  return {
    /** For a route on `object` in `rel` at `offset`, where the authentication reaching it was registered. */
    creditFor(rel, object, offset, route) {
      return creditAt(keyOf(rel, object), rel, offset, route);
    },
    uses,
    mounts,
  };
}
