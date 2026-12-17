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
// Express, Koa and Hono routes are placed. The others are credited by `.use` in two ways only:
// - NestJS applies the `.use` of the app `NestFactory.create(...)` makes to every route it maps, so an
//   authentication `.use` with no path on that app covers every NestJS route (nestWide).
// - Fastify runs a `.use` (through @fastify/middie) for the routes of the instance it is called on and
//   of the plugins below it. Plugins are not followed: an authentication `.use` with no path covers a
//   route declared on the same instance after it -- in one file by position, across files when the
//   `.use` is in the file that creates the instance (sameInstance). Routes in a file that imports
//   NestJS or Fastify as well as express are read the same way.
// A `.use` on any other object, in a file nothing loads, or on an app of another framework covers none.
import path from "path";

// A name that ends in "router", "routes", "controller", "api" or "app" is a router or an app, and
// never middleware unless it is a function of the project's.
const ROUTER_NAME = /(?:router|routes?|controller|api|app)$/i;

// A name imported from where this cannot follow (a package, a path alias) is middleware only when it
// says so in more than one word: `requireAuth`, `authMiddleware`. A bare `auth` or `jwt` is as often a
// router of sign-in routes.
const unresolvedMiddleware = (name) =>
  authName(name) && !/^(?:auth|jwt|authentication|authorization)$/i.test(name) && !ROUTER_NAME.test(name);

// A bare name is authentication middleware by name when it says it checks a request, and says
// nothing else: an authentication word, with at most a verb asking for it before it (`requireAuth`,
// `ensureAuthenticated`, `isAuthenticated`, `checkJwt`), a kind of credential beside it (`basicAuth`,
// `bearerAuth`, `jwtAuth`, `apiKeyAuth`) and a word for middleware after it (`authMiddleware`,
// `authRequired`, `AUTH_GUARD`, `jwtCheck`); a name starting with authenticate or authorize, which is
// the check itself (`authenticate`, `authenticateToken`, `authorizeRoles`); or a token or session
// verified (`verifyToken`). A kind of credential after the authentication word names the credential
// (`authSession`, `authToken`). Any other word says it does something else with authentication:
// `authLimiter` and `authRateLimit` limit sign-in attempts, and `attachAuthUser`, `loadAuthUser` and
// `populateAuthContext` read who is signed in and turn no one away. So does `handleUnauthorized`. And
// an error handler or a logger that mentions authentication never is one, whatever else it says:
// `jwtErrorHandler`, `logAuthenticationAttempts` turn no one away, `extractJwt`, `decodeToken` read a
// token without checking it, and `optionalAuth`, `auth.optional` let a request without one through.
const AUTH_WORD = /^(?:auth|authn|authz|authenticated|authentication|authorized|authorization|jwt|passport)$/;
const AUTH_VERB = /^(?:authenticate|authorize)$/;
const GUARD_VERB = /^(?:require|ensure|check|is|verify|validate|enforce)$/;
const CREDENTIAL_WORD = /^(?:basic|bearer|api|key|apikey|token|session)$/;
const MIDDLEWARE_WORD = /^(?:middleware|mw|guard|required|check)$/;
const NOT_A_GUARD_WORD = /^(?:err|errors?|log|logs|logger|logging|audit|extract\w*|decode\w*|optional)$/;
const wordsOf = (name) =>
  name
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .replace(/([A-Z]+)([A-Z][a-z])/g, "$1 $2")
    .split(/[\s_$]+/)
    .filter(Boolean)
    .map((w) => w.toLowerCase());
export function authName(name) {
  const words = wordsOf(name);
  if (words.some((w) => NOT_A_GUARD_WORD.test(w))) return false;
  // One lowercase word: an authentication word, alone or between a verb and a word for middleware.
  if (words.length === 1) return /^(?:require|ensure|check|is|verify)?(?:auth(?:n|z|enticat(?:e|ed|ion)|oriz(?:e|ed|ation))?|jwt)(?:middleware|guard|required|check)?$/.test(words[0]);
  if (AUTH_VERB.test(words[0])) return true;
  const verb = GUARD_VERB.test(words[0]) ? words[0] : null;
  let end = words.length;
  while (end > 1 && MIDDLEWARE_WORD.test(words[end - 1])) end--;
  const core = words.slice(verb ? 1 : 0, end);
  if (!core.length || !core.every((w) => AUTH_WORD.test(w) || CREDENTIAL_WORD.test(w))) return false;
  // A kind of credential after the authentication word names the credential, not a check of it
  // (`authSession`, `passportSession`, `authToken`), unless a verb or a word for a guard says so.
  if (!verb && !AUTH_WORD.test(core[core.length - 1]) && !words.slice(end).some((w) => /^(?:guard|required|check)$/.test(w))) return false;
  return core.some((w) => AUTH_WORD.test(w)) || /^(?:verify|check|validate)$/.test(verb || "");
}

// A call or member, by what it calls (`passport.authenticate`, `auth.required`, `requireAuth`): its
// last name is authentication middleware by authName, or names no action of its own and the object it
// is on does (`auth.required`, `jwt.protect`). A name that ends like a router's is never one
// (`mcpAuthRouter(...)`, `authRouter.routes()`), nor is a member of a router or of an object that
// gathers routers (`routes.auth`, `controllers.auth`, `api.auth`, `v1.auth`), which is the sign-in
// router as often as not. Nothing in it may be an error, log, audit or extraction word
// (`audit.logAuthorization()`). Of passport only `passport.authenticate` turns anyone away:
// `passport.initialize()` and `passport.session()` set it up. Hono's and express-basic-auth's
// `basicAuth` and `bearerAuth` are named by authName; express-jwt's `expressjwt` is one word that
// names it. A member that sets authentication up names no check, on any object: `auth.initialize()`,
// `auth.init()`, `auth.session()`, `auth.setup()`, whether `auth` is passport by another name or a
// project's own wrapper. express-unless's `auth.unless({ path })` is the check with paths excepted, and
// counts.
const SETUP_MEMBER = /^(?:initiali[sz]e|init|session|setup)$/i;
const ROUTERS_OBJECT = /(?:routers?|routes?|controllers?|apis?)$|^v\d+$/i;
export function authCallee(callee) {
  const parts = callee.replace(/^\s*new\s+/, "").replace(/\s+/g, "").split(".");
  if (parts.some((p) => wordsOf(p).some((w) => NOT_A_GUARD_WORD.test(w)))) return false;
  const last = parts[parts.length - 1];
  if (/^passport$/i.test(parts[0])) return parts.length === 2 && last === "authenticate";
  if (/^expressjwt$/i.test(last)) return true;
  if (ROUTER_NAME.test(last)) return false;
  if (parts.length > 1 && ROUTERS_OBJECT.test(parts[parts.length - 2])) return false;
  if (authName(last)) return true;
  if (parts.length < 2) return false;
  const on = parts[parts.length - 2];
  return authName(on) && !ROUTER_NAME.test(on) && !SETUP_MEMBER.test(last);
}

// A first parameter named for an error: `(err, req, res, next)` is Express's error handler, which runs
// only after something failed and turns no one away.
const ERROR_PARAM = /^(?:err|error|e|ex|exception)$/i;

const IDENT = "[A-Za-z_$][\\w$]*";
const EXTS = [".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx"];

/**
 * The text between the parenthesis at `open` and its match, skipping strings, comments, regular
 * expression literals and nesting; null if unmatched. A comment, and the inside of a regular
 * expression literal, come back as spaces (line breaks kept), so the text is as long as the source's
 * and a quote in either opens nothing for whoever reads the arguments. A quoted string ends at its
 * line's end as well as at its quote, as in jsStringSpans.
 */
export function callArgs(text, open) {
  const n = text.length;
  const blank = [];
  let depth = 0;
  let valueBefore = false;
  for (let i = open; i < n; i++) {
    const c = text[i];
    if (c === "/" && (text[i + 1] === "/" || text[i + 1] === "*")) {
      const close = text[i + 1] === "/" ? text.indexOf("\n", i) : text.indexOf("*/", i + 2);
      const end = close < 0 ? n : text[i + 1] === "/" ? close : close + 2;
      blank.push([i, end]);
      i = end - 1;
      continue;
    }
    if (c === "/" && !valueBefore) {
      let j = i + 1;
      let inClass = false;
      for (; j < n && text[j] !== "\n"; j++) {
        if (text[j] === "\\") j++;
        else if (text[j] === "[") inClass = true;
        else if (text[j] === "]") inClass = false;
        else if (text[j] === "/" && !inClass) break;
      }
      if (j < n && text[j] === "/") {
        blank.push([i + 1, j]);
        i = j;
        valueBefore = true;
        continue;
      }
    }
    if (c === "'" || c === '"') {
      let j = i + 1;
      for (; j < n && text[j] !== c && text[j] !== "\n"; j++) if (text[j] === "\\") j++;
      i = j;
      valueBefore = true;
      continue;
    }
    if (c === "`") {
      i = skipString(text, i);
      valueBefore = true;
      continue;
    }
    if (/[\w$]/.test(c)) {
      let j = i + 1;
      while (j < n && /[\w$]/.test(text[j])) j++;
      valueBefore = !JS_KEYWORD_BEFORE_EXPRESSION.test(text.slice(i, j));
      i = j - 1;
      continue;
    }
    if (c === "(" || c === "[" || c === "{") depth++;
    else if (c === ")" || c === "]" || c === "}") {
      depth--;
      if (depth === 0) {
        let out = text.slice(open + 1, i);
        for (let k = blank.length - 1; k >= 0; k--) {
          const [from, to] = [blank[k][0] - open - 1, blank[k][1] - open - 1];
          out = out.slice(0, from) + out.slice(from, to).replace(/[^\n]/g, " ") + out.slice(to);
        }
        return out;
      }
    }
    if (!/\s/.test(c)) valueBefore = c === ")" || c === "]";
  }
  return null;
}

// Where a file's string text is, as [start, end) runs: a route written in a string, such as a Java
// example in a table of fix hints, is text and not a route. A template's `${...}` is code. Comments
// and regular-expression literals are stepped over so a quote in them opens nothing. A quoted string
// ends at its line's end as well as at its quote, and a template at its backtick, so a misread (a
// quote in JSX text) costs at most the rest of its line: a route taken for text is a route not
// checked.
const JS_KEYWORD_BEFORE_EXPRESSION = /^(?:return|typeof|instanceof|in|of|new|delete|void|throw|case|do|else|yield|await)$/;

export function jsStringSpans(text, comments = null, regexes = null) {
  const spans = [];
  const n = text.length;
  const interpolations = []; // the brace depth outside each open `${`
  let depth = 0;
  let valueBefore = false; // what precedes a `/`: a value means division, anything else a regex
  const templateText = (from) => {
    for (let j = from; j < n; j++) {
      if (text[j] === "\\") { j++; continue; }
      if (text[j] === "`") { spans.push([from, j]); return j + 1; }
      if (text[j] === "$" && text[j + 1] === "{") {
        spans.push([from, j]);
        interpolations.push(depth);
        depth = 0;
        return j + 2;
      }
    }
    spans.push([from, n]);
    return n;
  };
  let i = 0;
  while (i < n) {
    const c = text[i];
    if (c === "/" && text[i + 1] === "/") {
      const nl = text.indexOf("\n", i);
      const end = nl < 0 ? n : nl;
      if (comments) comments.push([i, end]);
      i = end;
      continue;
    }
    if (c === "/" && text[i + 1] === "*") {
      const close = text.indexOf("*/", i + 2);
      const end = close < 0 ? n : close + 2;
      if (comments) comments.push([i, end]);
      i = end;
      continue;
    }
    if (c === "/" && !valueBefore) {
      let j = i + 1;
      let inClass = false;
      for (; j < n && text[j] !== "\n"; j++) {
        if (text[j] === "\\") j++;
        else if (text[j] === "[") inClass = true;
        else if (text[j] === "]") inClass = false;
        else if (text[j] === "/" && !inClass) break;
      }
      if (j < n && text[j] === "/") {
        if (regexes) regexes.push([i + 1, j]);
        i = j + 1;
        while (i < n && /[a-z]/i.test(text[i])) i++;
        valueBefore = true;
        continue;
      }
    }
    if (c === "'" || c === '"') {
      let j = i + 1;
      for (; j < n && text[j] !== c && text[j] !== "\n"; j++) if (text[j] === "\\") j++;
      spans.push([i + 1, j]);
      i = j + 1;
      valueBefore = true;
      continue;
    }
    if (c === "`") {
      i = templateText(i + 1);
      valueBefore = true;
      continue;
    }
    if (c === "}" && depth === 0 && interpolations.length) {
      depth = interpolations.pop();
      i = templateText(i + 1);
      valueBefore = true;
      continue;
    }
    if (/[\w$]/.test(c)) {
      let j = i + 1;
      while (j < n && /[\w$]/.test(text[j])) j++;
      valueBefore = !JS_KEYWORD_BEFORE_EXPRESSION.test(text.slice(i, j));
      i = j;
      continue;
    }
    if (c === "{") depth++;
    else if (c === "}") depth--;
    if (!/\s/.test(c)) valueBefore = c === ")" || c === "]";
    i++;
  }
  return spans;
}

/**
 * A JavaScript file's text with each comment's characters turned to spaces, its line breaks kept, so
 * every offset and line number stays where it was. A comment anywhere on a line, not only one that
 * starts it, is not code: `setup(); // app.use(requireAuth)` registers nothing. Comments are found as
 * jsStringSpans finds them, so `//` in a string or a regular expression opens none.
 */
export function jsCodeOnly(text) {
  const comments = [];
  jsStringSpans(text, comments);
  let out = "";
  let at = 0;
  for (const [from, to] of comments) {
    out += text.slice(at, from) + text.slice(from, to).replace(/[^\n]/g, " ");
    at = to;
  }
  return out + text.slice(at);
}

/** Whether `index` falls in one of the runs jsStringSpans gives, which are in order. */
export function inSpans(spans, index) {
  let lo = 0;
  let hi = spans.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if (index < spans[mid][0]) hi = mid - 1;
    else if (index >= spans[mid][1]) lo = mid + 1;
    else return true;
  }
  return false;
}

function skipString(text, i) {
  const q = text[i];
  for (let j = i + 1; j < text.length; j++) {
    if (text[j] === "\\") j++;
    else if (text[j] === q) return j;
  }
  return text.length;
}

// What an argument calls, as far as its first `(`, at most 160 characters: `passport.authenticate`,
// `jwt`, `auth.required`. Neither its arguments nor an inline function's body is read for the name:
// `app.use((req, res, next) => { req.authenticatedUser = users[0]; ... })` assigns a user and checks
// nothing, and `cors({ origin: 'https://auth.example.com' })` is not authentication.
const calleeText = (arg) => {
  const open = arg.indexOf("(");
  return arg.slice(0, Math.min(open === -1 ? arg.length : open, 160));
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

// A path the call names but this cannot read: a regex, a computed string, a variable. Registered
// under it, middleware covers no route and a router's routes are under no path a scoped middleware
// covers; middleware registered with no path still covers them.
const UNREAD = "\0unread";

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
  if (route.startsWith("\0")) return route;
  return route === "/" ? p : `${p}${route}`;
}

function lineAt(text, index) {
  return text.slice(0, index).split("\n").length;
}

/** Import bindings: name -> { spec, imported } where imported is "default", "*" or a name. */
function importsOf(text, packages = false) {
  const out = new Map();
  const add = (name, spec, imported) => {
    if (name && (packages || spec.startsWith("."))) out.set(name, { spec, imported });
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
  // `import <clause> from "spec"`, read from a bounded window after each `import` and split in code:
  // one pattern for the whole clause, with its optional parts side by side, backtracked
  // polynomially over a run of whitespace.
  const head = /\bimport\s/g;
  while ((m = head.exec(text))) {
    const f = /^([^'"`;()]{0,300}?)\bfrom\s*(['"])([^'"\n]{1,300})\2/.exec(text.slice(m.index + 6, m.index + 700));
    if (!f) continue;
    const clause = f[1].trim().replace(/^type\s+/, "");
    const spec = f[3];
    const def = /^([A-Za-z_$][\w$]*)/.exec(clause);
    if (def) add(def[1], spec, "default");
    const ns = /\*\s*as\s+([A-Za-z_$][\w$]*)/.exec(clause);
    if (ns) add(ns[1], spec, "*");
    const named = /\{([^}]*)\}/.exec(clause);
    for (const part of (named ? named[1] : "").split(",")) {
      const [orig, alias] = part.replace(/^\s*type\s+/, "").split(/\s+as\s+/).map((x) => x.trim());
      if (orig) add(alias || orig, spec, orig);
    }
  }
  return out;
}

/** What a file exports: "default" and names -> the object or the function's first parameter. */
function exportsOf(text) {
  const objects = new Map(); // export name -> object name in this file
  const functions = new Map(); // export name -> its first parameter
  const paramAt = new Map(); // export name -> where that parameter is written
  let m;
  // Bounded, and with no two optional whitespace runs side by side, so no run of spaces is split many
  // ways (agent/js-middleware-order.test.mjs times each against one).
  const fnParam = `(?:async\\s+)?(?:function\\b\\s*(?:${IDENT}\\s*)?\\(\\s*(${IDENT})|\\(\\s*(${IDENT})\\b[^)]{0,200}\\)\\s*(?::[^=;{]{0,100})?=>|(${IDENT})\\s*=>)`;
  const fnDefault = new RegExp(`(?:module\\.exports\\s*=|export\\s+default)\\s*${fnParam}`, "g");
  while ((m = fnDefault.exec(text))) {
    functions.set("default", m[1] || m[2] || m[3]);
    paramAt.set("default", text.indexOf(m[1] || m[2] || m[3], m.index + m[0].indexOf("(") + 1 || m.index));
  }
  const fnNamed = new RegExp(`(?:(?:module\\.)?exports\\.(${IDENT})\\s*=\\s*|export\\s+(?:const|let|var)\\s+(${IDENT})\\s*(?::[^=;]{0,100})?=\\s*)${fnParam}`, "g");
  while ((m = fnNamed.exec(text))) {
    functions.set(m[1] || m[2], m[3] || m[4] || m[5]);
    paramAt.set(m[1] || m[2], m.index + m[0].lastIndexOf(m[3] || m[4] || m[5]));
  }
  const fnDecl = new RegExp(`export\\s+(default\\s+)?(?:async\\s+)?function\\b\\s*(?:(${IDENT})\\s*)?\\(\\s*(${IDENT})`, "g");
  while ((m = fnDecl.exec(text))) {
    functions.set(m[1] ? "default" : m[2], m[3]);
    paramAt.set(m[1] ? "default" : m[2], m.index + m[0].lastIndexOf(m[3]));
  }
  // The name alone on the rest of its line, which may end in a comment or a carriage return:
  // `module.exports = router; // routes`, `export default router; /* v2 */`, a CRLF file.
  const endOfLine = `[ \\t]*(?:;[ \\t]*)?(?:\\/\\/[^\\n]*|\\/\\*(?:[^*\\n]|\\*(?!\\/))*(?:\\*\\/[ \\t]*)?)?\\r?(?:\\n|$)`;
  const objDefault = new RegExp(`(?:module\\.exports\\s*=|export\\s+default)\\s*(${IDENT})${endOfLine}`, "g");
  while ((m = objDefault.exec(text))) objects.set("default", m[1]);
  const objNamed = new RegExp(`(?:module\\.)?exports\\.(${IDENT})\\s*=\\s*(${IDENT})${endOfLine}`, "g");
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
  return { objects, functions, paramAt };
}

/**
 * Where `name` is declared in a file: each `const`, `let` or `var`, from it to the name's next such
 * declaration, and each function whose first parameter it is, over that function's body. Two objects
 * of one name in one file (a `router` in each of two functions, an `app` parameter of each of two setup
 * functions) are told apart by this, and nothing finer: a `.use` on the name counts for routes in the
 * same declaration's span only.
 */
export function declarationsOf(text, name) {
  const n = name.replace(/\$/g, "\\$");
  const out = [];
  let m;
  const VAR_RE = new RegExp(`(?:^|[^\\w$.])(?:const|let|var)\\s+${n}(?![\\w$])`, "g");
  while ((m = VAR_RE.exec(text))) out.push({ start: m.index, end: null });
  // A function's own parameter list, then its body: `function f(app) {`, `(app) => {`, `app => {`.
  const PARAM_RE = new RegExp(`\\bfunction\\b\\s*(?:\\*\\s*)?(?:${IDENT}\\s*)?\\(\\s*${n}(?![\\w$])|(?<![\\w$)\\]])\\(\\s*${n}(?![\\w$])|(?<![\\w$.])${n}\\s*=>`, "g");
  while ((m = PARAM_RE.exec(text))) {
    const open = text.indexOf("(", m.index);
    let after = m.index + m[0].length;
    if (open !== -1 && open < after) {
      const params = callArgs(text, open);
      if (params === null) continue;
      after = open + params.length + 2;
    }
    const rest = /^\s*(?::[^={;]{0,100})?(=>)?\s*/.exec(text.slice(after, after + 200));
    const arrow = Boolean(rest[1]) || /=>\s*$/.test(m[0]);
    if (!arrow && !/^function\b/.test(m[0])) continue; // `(app)` that is a call or a grouping
    const at = after + rest[0].length;
    if (text[at] === "{") {
      const body = callArgs(text, at);
      out.push({ start: m.index, end: body === null ? text.length : at + body.length + 2 });
    } else {
      const eol = text.indexOf("\n", at);
      out.push({ start: m.index, end: eol === -1 ? text.length : eol });
    }
  }
  out.sort((a, b) => a.start - b.start);
  const vars = out.filter((d) => d.end === null);
  for (const [i, d] of vars.entries()) d.end = i + 1 < vars.length ? vars[i + 1].start : text.length;
  return out;
}

const ROUTE_OBJECT_RE = new RegExp(`\\b(${IDENT})\\s*\\.\\s*(?:get|post|put|patch|delete|del|all|head|options|route)\\s*\\(\\s*['"\`]\\/`, "g");

// Where a chain can begin: a route call or a `.use` on a name, or a router being made (`new Hono()`,
// `new Router()`, `express.Router()`, `Router()`, `express()`, `require('express')()`). A route method's
// call begins one only when its first argument is followed by another (routeShaped), and that argument
// is a path beginning with `/` or the object is a router the file makes: `cache.get(key)`, `params.get('x')` and
// `m.get(k, d)` begin none, for what they return is no router.
const CHAIN_HEAD_RE = new RegExp(
  `\\b(${IDENT})\\s*\\.\\s*(get|post|put|patch|delete|del|all|head|options|use)\\s*\\(|\\bnew\\s+(?:Hono|OpenAPIHono|Router|KoaRouter)\\b|\\bexpress\\s*(?:\\.\\s*Router\\s*)?\\(|\\brequire\\s*\\(\\s*(['"])express\\3\\s*\\)\\s*(?:\\.\\s*Router\\s*)?\\(|(?<![\\w$.])Router\\s*\\(`,
  "g"
);
const CHAIN_ROUTE_LINK_RE = /^(?:get|post|put|patch|delete|del|all|head|options)$/;
// A route's first argument, a path in whatever form, and the comma after it: a string, a template, a
// regular expression, a name or a member of one, or an array (closed by `closes`). A call as the first
// argument, `get(keyOf(x), cb)`, is no route's: no comma follows its name. 2 for a string or template
// that begins with `/`, a route's on any object; 1 for any other form, a route's only on a router the
// file makes (jsChainLinks): `config.get('a.b', 1)` and `m.get(k, d)` are not.
const FIRST_ARG_RE = new RegExp(
  `\\s*(?:'(?:[^'\\\\\\n]|\\\\.)*'|"(?:[^"\\\\\\n]|\\\\.)*"|\`(?:[^\`\\\\]|\\\\.)*\`|\\/(?:[^/\\\\\\n[]|\\\\.|\\[(?:[^\\]\\\\\\n]|\\\\.)*\\])+\\/[a-z]*|${IDENT}(?:\\s*\\.\\s*${IDENT})*)`,
  "y"
);
function routeShaped(text, from, closes) {
  let i = from;
  while (/\s/.test(text[i] ?? "")) i++;
  const slash = /['"`]/.test(text[i] ?? "") && text[i + 1] === "/";
  if (text[i] === "[") {
    const close = closes.get(i);
    if (close === undefined) return 0;
    i = close + 1;
  } else {
    FIRST_ARG_RE.lastIndex = i;
    const m = FIRST_ARG_RE.exec(text);
    if (!m) return 0;
    i = m.index + m[0].length;
  }
  while (/\s/.test(text[i] ?? "")) i++;
  return text[i] !== "," ? 0 : slash ? 2 : 1;
}
const CHAIN_LINK_RE = new RegExp(`\\s*\\.\\s*(${IDENT})\\s*\\(`, "y");
const NAME_AT_END_RE = new RegExp(`(?:^|[^\\w$.])(${IDENT})\\s*$`);
// The name a router being made at `at` is given: `const app = new Hono()`, `export const api: Hono =`.
// Read back from `at` over a short stretch, so each head costs the same however many there are.
function chainTarget(text, at) {
  let i = at - 1;
  while (i >= 0 && /\s/.test(text[i])) i--;
  // After `==`, `!=`, `<=` or `+=` no name ends the text before the `=`.
  if (text[i] !== "=") return null;
  // A type after a colon, `api: Hono<Env> =`, is dropped up to its colon.
  const before = text.slice(Math.max(0, i - 120), i).replace(/\s*:\s*[\w$.<>[\], |&]+$/, "");
  return NAME_AT_END_RE.exec(before)?.[1] ?? null;
}

/**
 * Each bracket's match in `text`, `(`, `[` or `{` to its closing one at any depth, read in one pass
 * with strings, comments and regular-expression literals stepped over as callArgs steps over them.
 */
export function bracketCloses(text) {
  const comments = [];
  const regexes = [];
  const skip = [...jsStringSpans(text, comments, regexes), ...comments, ...regexes].sort((a, b) => a[0] - b[0]);
  const close = new Map();
  const open = [];
  for (let i = 0, s = 0; i < text.length; i++) {
    while (s < skip.length && skip[s][1] <= i) s++;
    if (s < skip.length && skip[s][0] <= i) {
      i = skip[s][1] - 1;
      continue;
    }
    const c = text[i];
    if (c === "(" || c === "[" || c === "{") open.push(i);
    else if ((c === ")" || c === "]" || c === "}") && open.length) close.set(open.pop(), i);
  }
  return close;
}

/**
 * The calls chained after a route call, a `.use`, or a router being made, each on the same object: a
 * route call and a `.use` return their app or router, in Express, Koa and Hono alike. So
 * `app.get('/a', h).delete('/u/:id', h2)` registers both routes on `app`, Hono's
 * `const app = new Hono().use(auth).get('/a', h)` registers the middleware and the route on `app`,
 * and Koa's `new Router().get(...).del(...)` both routes on its router. Each link is
 * `{ object, method, at, open, args, head }`: `at` is where its `.` is, `open` its `(`, `head` where
 * the chain begins. A router made and never named is `chain$` and where it is made. A link that is not closed
 * is the last, its `args` its first 300 characters. The head itself is not a link: a route call
 * there is the route pattern's.
 */
export function jsChainLinks(text) {
  const out = [];
  const closes = bracketCloses(text);
  // The routers the file makes, by the name it gives them; one made with no name is always one
  // (`chain$`). A route call on another object does not make it one: `client.get('/health', cb)`.
  const routers = new Set();
  let m;
  for (CHAIN_HEAD_RE.lastIndex = 0; (m = CHAIN_HEAD_RE.exec(text)); ) if (!m[1]) routers.add(chainTarget(text, m.index));
  const router = (object) => object.startsWith("chain$") || routers.has(object);
  const shaped = (object, from) => {
    const s = routeShaped(text, from, closes);
    return s === 2 || (s === 1 && router(object));
  };
  CHAIN_HEAD_RE.lastIndex = 0;
  while ((m = CHAIN_HEAD_RE.exec(text))) {
    let object = m[1] ?? null;
    let open = m.index + m[0].length - 1;
    if (!m[1]) {
      let i = m.index + m[0].length;
      if (text[i - 1] !== "(") {
        // `new Hono<{ Bindings: Env }>()`: its type arguments, then its own call.
        while (i < text.length && /\s/.test(text[i])) i++;
        if (text[i] === "<") {
          const stop = Math.min(text.length, i + 500);
          for (let depth = 0; i < stop; i++) {
            if (text[i] === "<") depth++;
            else if (text[i] === ">" && text[i - 1] !== "=" && --depth === 0) break;
          }
          i++;
          while (i < text.length && /\s/.test(text[i])) i++;
        }
        if (text[i] !== "(") continue;
        open = i;
      }
      // A router made and never named is named for where it is made, so that what its own chain
      // registers on it is found for its routes: `export default new Hono().use(auth).get(...)`.
      object = chainTarget(text, m.index) ?? `chain$${m.index}`;
    }
    if (m[2] && m[2] !== "use" && !shaped(object, open + 1)) continue;
    const close = closes.get(open);
    if (close === undefined) continue;
    let at = close + 1;
    let l;
    for (CHAIN_LINK_RE.lastIndex = at; (l = CHAIN_LINK_RE.exec(text)); CHAIN_LINK_RE.lastIndex = at) {
      const linkOpen = l.index + l[0].length - 1;
      const linkClose = closes.get(linkOpen);
      // A link that never closes is read from its first lines, as an unclosed `app.get(` is, and
      // ends the chain.
      const args = linkClose === undefined ? text.slice(linkOpen + 1, linkOpen + 301) : text.slice(linkOpen + 1, linkClose);
      out.push({ object, method: l[1], at: l.index + l[0].indexOf("."), open: linkOpen, args, head: m.index });
      // So does a route method handed one argument, `.get(key)`: what it returns is no router.
      if (linkClose === undefined || (CHAIN_ROUTE_LINK_RE.test(l[1]) && !shaped(object, linkOpen + 1))) break;
      at = linkClose + 1;
    }
  }
  return out;
}

/**
 * The index for one project's JavaScript files: what each `.use` registers, on which object, where.
 * `files` is [{ rel, text }].
 */
export function middlewareIndex(files) {
  const byRel = new Map(files.map((f) => [f.rel, f]));
  // A `.use`, a setup call or a route written in a string is text: it registers nothing.
  const spansOf = new Map();
  const quoted = (f, index) => {
    if (!spansOf.has(f.rel)) spansOf.set(f.rel, jsStringSpans(f.text));
    return inSpans(spansOf.get(f.rel), index);
  };
  // Where a match whose pattern opens with `(?:^|[^\w$.])` starts: after that character.
  const nameAt = (m) => m.index + (/^[^\w$]/.test(m[0]) ? 1 : 0);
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

  // The same, told apart from another object of that name in the file by the declaration in scope at
  // `offset` (declarationsOf), where the name is declared more than once. What is registered and
  // mounted is kept under this key; whether a name is a router at all asks keyOf.
  const decls = new Map();
  const declsIn = (rel, name) => {
    const k = `${rel}\0${name}`;
    if (!decls.has(k)) decls.set(k, declarationsOf(byRel.get(rel).text, name));
    return decls.get(k);
  };
  const scope = (rel, name, key, offset) => {
    if (key !== `${rel}\0${name}`) return key;
    const ds = declsIn(rel, name);
    if (ds.length < 2) return key;
    let at = -1;
    for (const [i, d] of ds.entries()) if (d.start <= offset && offset < d.end) at = i;
    return `${key}#${at}`;
  };
  const scopedKeyOf = (rel, name, offset) => scope(rel, name, keyOf(rel, name), offset);

  // The links of each file's chains (jsChainLinks), with a name to register them on.
  const chainsOf = new Map(files.map((f) => [f.rel, jsChainLinks(f.text).filter((l) => l.object)]));
  const routeObjects = new Set();
  for (const f of files) {
    ROUTE_OBJECT_RE.lastIndex = 0;
    let m;
    while ((m = ROUTE_OBJECT_RE.exec(f.text))) if (!quoted(f, m.index)) routeObjects.add(keyOf(f.rel, m[1]));
    for (const l of chainsOf.get(f.rel)) if (CHAIN_ROUTE_LINK_RE.test(l.method) && /^\s*['"`]\//.test(l.args)) routeObjects.add(keyOf(f.rel, l.object));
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
    while ((m = USE_RE.exec(f.text))) if (!quoted(f, m.index)) registered.add(keyOf(f.rel, m[1]));
    for (const l of chainsOf.get(f.rel)) if (l.method === "use" || l.method === "route") registered.add(keyOf(f.rel, l.object));
  }

  // The first parameter of the function a file defines as `name`, or null.
  const firstParamOf = (text, name) => {
    const n = name.replace(/\$/g, "\\$");
    const m =
      new RegExp(`(?:^|[^\\w$.])(?:async\\s+)?function\\b\\s*(?:\\*\\s*)?${n}\\s*\\(\\s*(${IDENT})`).exec(text) ||
      new RegExp(`(?:^|[^\\w$.])(?:const|let|var)\\s+${n}\\s*(?::[^=;]{0,100})?=\\s*(?:async\\s+)?(?:function\\b\\s*(?:${IDENT}\\s*)?\\(\\s*(${IDENT})|\\(\\s*(${IDENT})|(${IDENT})\\s*=>)`).exec(text);
    return m ? m[1] || m[2] || m[3] || m[4] || null : null;
  };

  // Where a file defines `name`: "function", { init } for a const, let or var, or null.
  const definitionOf = (text, name) => {
    const n = name.replace(/\$/g, "\\$");
    if (new RegExp(`(?:^|[^\\w$.])(?:async\\s+)?function\\b\\s*(?:\\*\\s*)?${n}\\s*\\(`).test(text)) return "function";
    const m = new RegExp(`(?:^|[^\\w$.])(?:const|let|var)\\s+${n}\\s*(?::[^=;]{0,100})?=\\s*([^;\\n]{1,300})`).exec(text);
    if (!m) return null;
    const init = m[1].trim();
    if (/^(?:async\b|function\b|\([^)]{0,200}\)\s*(?::[^=;{]{0,100})?=>|[A-Za-z_$][\w$]*\s*=>)/.test(init)) return "function";
    return { init };
  };

  // Whether a `.use` argument is authentication middleware. A call or a member is named by its text
  // (`passport.authenticate('jwt'`, `auth.required`); a bare name by what it is bound to: a function
  // of the project's by its own name, a value by its name or what made it (`const guard =
  // jwt({...})`), a router or app by nothing, and a name this cannot follow by unresolvedMiddleware.
  const isAuthMiddleware = (rel, arg, depth = 0) => {
    const bare = new RegExp(`^(${IDENT})$`).exec(arg);
    if (!bare) return authCallee(calleeText(arg));
    const name = bare[1];
    const def = definitionOf(byRel.get(rel).text, name);
    const fromValue = (d) => {
      if (ROUTER_NAME.test(name)) return false;
      if (/^(?:new\s|(?:[\w$]+\s*\.\s*)*(?:Router|express|createRouter|Koa|Hono)\s*\()/.test(d.init)) return false;
      // Made by middleware everyone uses, or by a member that sets authentication up, whatever its
      // name: `const authSession = session({ secret })`, `const requireAuth = passport.session()`.
      const made = calleeText(d.init).replace(/\s+/g, "");
      if (COMMON_MIDDLEWARE.test(made) || (made.includes(".") && SETUP_MEMBER.test(made.split(".").pop()))) return false;
      return authName(name) || authCallee(calleeText(d.init));
    };
    if (def === "function") return authName(name) && !ERROR_PARAM.test(firstParamOf(byRel.get(rel).text, name) || "");
    // `const x = require(...)` is an import, followed below like one.
    if (def && !/^(?:await\s+)?(?:require|import)\s*\(/.test(def.init)) return fromValue(def);
    const imp = infoOf(rel).imports.get(name);
    const target = imp && resolve(rel, imp.spec);
    if (target && imp.imported !== "*" && depth < 2) {
      const ex = infoOf(target);
      if (ex.functions.has(imp.imported)) return authName(name) && !ERROR_PARAM.test(ex.functions.get(imp.imported) || "");
      const obj = ex.objects.get(imp.imported);
      if (obj) return isAuthMiddleware(target, obj, depth + 1);
    }
    return unresolvedMiddleware(name);
  };

  // The first argument of `.use(...)`/`.route(...)` as the path it mounts under: the prefixes, or
  // null when it is not a path (it is the middleware itself). Only a call of two or more arguments has
  // one. Strings and arrays of strings are read; a regex, a computed string, or a variable named
  // like a path (`API_PREFIX`, `config.basePath`) is a path this cannot read.
  const FUNCTION_LITERAL = new RegExp(`^(?:async\\s+)?(?:function\\b|\\([^)]{0,200}\\)\\s*(?::[^=;{]{0,100})?=>|${IDENT}\\s*=>)`);
  const COMMON_MIDDLEWARE =
    /^(?:express\.(?:json|urlencoded|static|raw|text)|bodyParser(?:\.\w+)?|cors|helmet|morgan|cookieParser|compression|session|expressSession|cookieSession|csurf|csrf|rateLimit|slowDown|serveStatic|serveFavicon|favicon|methodOverride|responseTime|multer|fileUpload|hpp|xss|mongoSanitize|requestIp|nocache|express\.Router)$/;
  const PATHY = (name) => /^[A-Z][A-Z0-9_]*$/.test(name) || /(?:path|prefix|base|url|root|route|mount)$/i.test(name);
  // Middleware everyone uses is middleware by its name, or by the name its call or member starts with
  // (`cors`, `cors()`, `bodyParser.json()`), only when that name is imported or required from a
  // package that exports it. From any other package, the project, or a path alias it is read like any
  // other name.
  const COMMON_PACKAGES = new Map(
    Object.entries({
      express: ["express"],
      bodyParser: ["body-parser", "koa-bodyparser", "@koa/bodyparser"],
      cors: ["cors", "@koa/cors", "kcors", "hono/cors"],
      helmet: ["helmet", "koa-helmet"],
      morgan: ["morgan", "koa-morgan"],
      cookieParser: ["cookie-parser"],
      compression: ["compression"],
      session: ["express-session", "koa-session", "cookie-session"],
      expressSession: ["express-session"],
      cookieSession: ["cookie-session"],
      csurf: ["csurf"],
      csrf: ["csurf", "koa-csrf"],
      rateLimit: ["express-rate-limit", "koa-ratelimit"],
      slowDown: ["express-slow-down"],
      serveStatic: ["serve-static", "koa-static"],
      serveFavicon: ["serve-favicon"],
      favicon: ["serve-favicon", "koa-favicon"],
      methodOverride: ["method-override"],
      responseTime: ["response-time", "koa-response-time"],
      multer: ["multer", "@koa/multer"],
      fileUpload: ["express-fileupload"],
      hpp: ["hpp"],
      xss: ["xss-clean"],
      mongoSanitize: ["express-mongo-sanitize"],
      requestIp: ["request-ip"],
      nocache: ["nocache"],
    })
  );
  const packageImportsOf = new Map();
  const commonFromPackage = (rel, callee) => {
    if (!COMMON_MIDDLEWARE.test(callee)) return false;
    if (!packageImportsOf.has(rel)) packageImportsOf.set(rel, importsOf(byRel.get(rel).text, true));
    const root = callee.split(".")[0];
    const imp = packageImportsOf.get(rel).get(root);
    return Boolean(imp) && (COMMON_PACKAGES.get(root) || []).includes(imp.spec);
  };
  // A name imported from a file this reads, which exports a function under it.
  const importedFunction = (rel, name) => {
    const imp = infoOf(rel).imports.get(name);
    const target = imp && imp.imported !== "*" && resolve(rel, imp.spec);
    return Boolean(target) && infoOf(target).functions.has(imp.imported);
  };
  const pathArg = (rel, arg, nargs, depth = 0) => {
    if (nargs < 2 || !arg) return null;
    let m;
    if ((m = /^(['"])([^'"]*)\1$/.exec(arg)) || (m = /^(`)([^`$]*)`$/.exec(arg))) return [m[2] === "*" || m[2].startsWith("/") ? m[2] : UNREAD];
    if (arg.startsWith("`")) return [UNREAD];
    if (arg.startsWith("[")) {
      const items = splitArgs(arg.slice(1, -1));
      return items.length ? items.flatMap((x) => pathArg(rel, x, 2, depth + 1) || [UNREAD]) : [UNREAD];
    }
    if (/^\/(?![/*])[\s\S]*\/[a-z]*$/.test(arg)) return [UNREAD];
    if ((m = new RegExp(`^(${IDENT})$`).exec(arg))) {
      const def = definitionOf(byRel.get(rel).text, m[1]);
      if (def && def !== "function" && depth < 2 && /^['"`[]/.test(def.init)) return pathArg(rel, def.init.replace(/[\s;]+$/, ""), 2, depth + 1);
      if (def === "function") return null;
      if (commonFromPackage(rel, m[1])) return null;
      // A name like a path's (`API_PREFIX`, `adminPath`) is a path this cannot read, unless it is a
      // router, a function another file exports, or authentication middleware named in more than one
      // word: a constant in capitals is as often middleware (`JWT_AUTH`, `AUTH_GUARD`). A path constant
      // names no check (`AUTH_PATH`), and one word in capitals (`AUTH`, `JWT`) may be either, so it is
      // read as a path.
      if (PATHY(m[1])) {
        if (routerArg(rel, m[1]) || importedFunction(rel, m[1]) || (m[1].includes("_") && isAuthMiddleware(rel, m[1]))) return null;
        return [UNREAD];
      }
      // A value made here by something that is not middleware: `const p = path.join('/', 'admin')`.
      if (def && depth < 2 && !isAuthMiddleware(rel, m[1]) && !routerArg(rel, m[1])) return pathArg(rel, def.init.replace(/[\s;]+$/, ""), 2, depth + 1);
      // A name made elsewhere (imported, destructured, a parameter) is middleware when it is
      // authentication middleware, a router, or a function another file exports. Otherwise it may be a path (`import { admin } from './config'`), and what follows it
      // covers only that path.
      if (isAuthMiddleware(rel, m[1]) || routerArg(rel, m[1]) || importedFunction(rel, m[1])) return null;
      return [UNREAD];
    }
    // Anything else first in a call of two or more arguments is middleware only when it is
    // authentication middleware, a router, a function, or a call of middleware everyone uses. Otherwise
    // it may be a path built at run time (`path.join('/', 'admin')`, `getPrefix()`,
    // `config.get('prefix')`, `settings.adminPath`), and the middleware after it covers what that path
    // covers, which this cannot read.
    if (isAuthMiddleware(rel, arg) || routerArg(rel, arg) || FUNCTION_LITERAL.test(arg) || commonFromPackage(rel, calleeText(arg).replace(/\s+/g, ""))) return null;
    return [UNREAD];
  };

  // A `.use`/`.route` argument as a router: `R`, `R.routes()`, `R.middleware()`, `R.router`,
  // `require("./r")`, `mount(path, R)`.
  const routerArg = (rel, arg, offset) => {
    let m;
    if ((m = new RegExp(`^mount\\s*\\(\\s*(['"\`])(\\/[^'"\`]*)\\1\\s*,\\s*([\\s\\S]+)\\)$`).exec(arg))) {
      const inner = routerArg(rel, m[3].trim(), offset);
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
      if (key && (routeObjects.has(key) || registered.has(key))) return { key: offset === undefined || member ? key : scope(rel, name, key, offset) };
      return null;
    }
    return null;
  };

  // A `.use` or a Hono `.route` on `object`, its `(` at `open`, the call at `offset`.
  const register = (f, object, method, open, offset) => {
    const body = callArgs(f.text, open);
    if (body === null) return;
    const args = splitArgs(body);
    const parent = scopedKeyOf(f.rel, object, offset);
    const at = `${f.rel}:${lineAt(f.text, offset)}`;
    const paths = pathArg(f.rel, args[0], args.length);
    const prefixes = paths || [""];
    const handlers = paths ? args.slice(1) : args;
    if (method === "route") {
      // Hono: `app.route(path, sub)`. Express's `.route(path)` takes no second argument.
      const target = paths && handlers[0] && routerArg(f.rel, handlers[0], offset);
      if (target) for (const prefix of prefixes) push(mounts, target.key, { parent, rel: f.rel, offset, prefix: joinPath(prefix, target.prefix || ""), inlineAuth: null, at });
      return;
    }
    let authSoFar = null;
    for (const h of handlers) {
      const target = routerArg(f.rel, h, offset);
      if (target) {
        for (const prefix of prefixes) push(mounts, target.key, { parent, rel: f.rel, offset, prefix: joinPath(prefix, target.prefix || ""), inlineAuth: authSoFar, at });
      } else if (isAuthMiddleware(f.rel, h)) {
        authSoFar = authSoFar || at;
        for (const prefix of prefixes) if (prefix !== UNREAD) push(uses, parent, { rel: f.rel, offset, prefix, at });
      }
    }
  };
  for (const f of files) {
    USE_RE.lastIndex = 0;
    let m;
    while ((m = USE_RE.exec(f.text))) if (!quoted(f, m.index)) register(f, m[1], m[2], m.index + m[0].length - 1, m.index);
    // A `.use` or `.route` chained after a route, another `.use` or a router being made.
    for (const l of chainsOf.get(f.rel)) if (l.method === "use" || l.method === "route") register(f, l.object, l.method, l.open, l.at);
  }

  // A function another file exports and this one calls with its app: what it registers on its
  // parameter happens at the call. `require("./routes")(app)`, `routes(app)`, `setup.auth(app)`.
  const CALL_RE = new RegExp(`(?:\\brequire\\s*\\(\\s*(['"])([^'"]+)\\1\\s*\\)(?:\\.default)?|\\b(${IDENT})(?:\\.(${IDENT}))?)\\s*\\(\\s*(${IDENT})\\s*[,)]`, "g");
  const calls = [];
  for (const f of files) {
    CALL_RE.lastIndex = 0;
    let m;
    while ((m = CALL_RE.exec(f.text))) {
      if (quoted(f, m.index)) continue;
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
      const inner = scope(target, param, `${target}\0${param}`, infoOf(target).paramAt.get(fn));
      const parent = scopedKeyOf(f.rel, m[5], m.index);
      // A function that calls itself with its own parameter registers nothing new by it.
      if (parent === inner) continue;
      const at = `${f.rel}:${lineAt(f.text, m.index)}`;
      push(mounts, inner, { parent, rel: f.rel, offset: m.index, prefix: "", inlineAuth: null, at });
      calls.push({ inner, parent, rel: f.rel, offset: m.index, copied: new Set() });
    }
  }
  // Authentication a function registers is, for what comes after the call, registered at the call.
  // Repeated until nothing is added: the function may itself get its authentication from a call to
  // another function, in a file read after this one. A call takes each path once: copies on one path
  // are all at the call, so the first credits whatever another would. A cycle of calls ends.
  for (let added = true; added; ) {
    added = false;
    for (const c of calls) {
      for (const u of [...(uses.get(c.inner) || [])]) {
        if (c.copied.has(u.prefix)) continue;
        c.copied.add(u.prefix);
        added = true;
        push(uses, c.parent, { rel: c.rel, offset: c.offset, prefix: u.prefix, at: u.at });
      }
    }
  }
  for (const list of uses.values()) list.sort((a, b) => a.offset - b.offset);

  // The project files a file loads, each at the offset where it is loaded: a `require` of a literal
  // path where it is called, and a static `import` or `export ... from`, which runs before any of the
  // file's own code, at 0. A dynamic `import()` runs later, and is not one.
  const REQUIRE_RE = /\brequire\s*\(\s*(['"])(\.[^'"\n]*)\1\s*\)/g;
  const STATIC_RE = /\b(?:import|export)\b[^;'"`]{0,300}?\bfrom\s*(['"])(\.[^'"\n]*)\1|\bimport\s*(['"])(\.[^'"\n]*)\3/g;
  const loaded = new Map();
  const loadsOf = (rel) => {
    if (!loaded.has(rel)) {
      const text = byRel.get(rel).text;
      const out = [];
      let m;
      REQUIRE_RE.lastIndex = 0;
      while ((m = REQUIRE_RE.exec(text))) {
        const target = resolve(rel, m[2]);
        if (target) out.push({ offset: m.index, target });
      }
      STATIC_RE.lastIndex = 0;
      while ((m = STATIC_RE.exec(text))) {
        const target = resolve(rel, m[2] || m[4]);
        if (target) out.push({ offset: 0, target });
      }
      loaded.set(rel, out);
    }
    return loaded.get(rel);
  };
  // Every project file that loading `rel` runs, `rel` included.
  const reach = new Map();
  const reachableFrom = (rel) => {
    if (!reach.has(rel)) {
      const seen = new Set([rel]);
      const todo = [rel];
      while (todo.length) for (const l of loadsOf(todo.pop())) if (!seen.has(l.target)) seen.add(l.target), todo.push(l.target);
      reach.set(rel, seen);
    }
    return reach.get(rel);
  };

  // Whether a `.use` in file u.rel runs before a registration at `offset` in `rel`, both on `key`. In
  // one file, by position. Across files, by require order: the file that creates the object runs
  // when it is first required, before anything a file importing it does with it. Between two files
  // that both import it, the order is not read, and the `.use` is not taken to come first.
  // Unless the creating file loads the importing one before its `.use`: `module.exports = app;
  // require('./routes'); app.use(requireAuth)` runs routes.js, and registers its routes, first. So does
  // a file it loads that loads that file in turn.
  const home = (key) => key.slice(0, key.indexOf("\0"));
  const runsBefore = (u, key, rel, offset) => {
    if (u.rel === rel) return u.offset < offset;
    if (u.rel !== home(key)) return false;
    return !loadsOf(u.rel).some((l) => l.offset < u.offset && reachableFrom(l.target).has(rel));
  };
  const authBefore = (key, rel, offset, route) =>
    (uses.get(key) || []).find((u) => runsBefore(u, key, rel, offset) && prefixCovers(u.prefix, route)) || null;

  // Where authentication registered before `offset` on `key` reaches `route`, or null. Through every
  // mount of key: covered only if each one is. A mount that leads back to a key already being judged,
  // in a cycle of setup calls (a.js calls b's function with its app, and b.js calls a's), is no new way
  // in: it is passed over, and a key reached only that way is too.
  const CYCLE = Symbol("cycle");
  const creditAt = (key, rel, offset, route, seen = new Set()) => {
    const own = authBefore(key, rel, offset, route);
    if (own) return own.at;
    if (seen.has(key)) return CYCLE;
    const ms = mounts.get(key) || [];
    if (!ms.length) return null;
    const next = new Set(seen).add(key);
    let first = null;
    for (const mt of ms) {
      const where = mt.inlineAuth || creditAt(mt.parent, mt.rel, mt.offset, joinPath(mt.prefix, route), next);
      if (where === CYCLE) continue;
      if (!where) return null;
      first = first || where;
    }
    return first || CYCLE;
  };

  // The apps `NestFactory.create(...)` makes: each key, and where in its file the app starts serving,
  // at its first `.listen(` or `.init(` after it is made. Nest maps the controllers' routes then, so a
  // `.use` after that runs after every route it maps, and protects none. A `.use` in a file that imports
  // the app runs after the file that makes it, so after it starts serving, if it does.
  const NEST_APP_RE = new RegExp(`(?:^|[^\\w$.])(?:const|let|var)\\s+(${IDENT})\\s*(?::[^=;]{0,100})?=\\s*(?:await\\s+)?NestFactory\\s*\\.\\s*create\\b`, "g");
  // An app a test makes, in a file named for one (`test/app.e2e-spec.ts`, Nest's own scaffold, or
  // `users.spec.ts`), serves nobody, and is not counted. By the file's name only: a `test/` directory
  // sometimes holds the application's own code.
  const TEST_APP_FILE = /[.-](?:spec|test)\.[mc]?[jt]sx?$/i;
  const nestApps = [];
  for (const f of files) {
    if (TEST_APP_FILE.test(f.rel)) continue;
    NEST_APP_RE.lastIndex = 0;
    let m;
    while ((m = NEST_APP_RE.exec(f.text))) {
      if (quoted(f, nameAt(m))) continue;
      const serve = new RegExp(`(?:^|[^\\w$.])${m[1].replace(/\$/g, "\\$")}\\s*\\.\\s*(?:listen|init)\\s*\\(`, "g");
      serve.lastIndex = m.index + m[0].length;
      let at;
      while ((at = serve.exec(f.text)) && quoted(f, nameAt(at)));
      nestApps.push({ key: scope(f.rel, m[1], `${f.rel}\0${m[1]}`, m.index), rel: f.rel, serving: at ? at.index : Infinity });
    }
  }
  const everywhere = (u) => normalPrefix(u.prefix) === "";

  return {
    /** For a route on `object` in `rel` at `offset`, where the authentication reaching it was registered. */
    creditFor(rel, object, offset, route) {
      const where = creditAt(scopedKeyOf(rel, object, offset), rel, offset, route);
      return where === CYCLE ? null : where;
    },
    /**
     * Where authentication with no path is registered on the apps NestFactory.create makes, or null.
     * Which app serves a controller is not read, so with more than one app each must have it.
     */
    nestWide() {
      let first = null;
      for (const app of nestApps) {
        const u = (uses.get(app.key) || []).find((x) => everywhere(x) && (x.rel === app.rel ? x.offset < app.serving : app.serving === Infinity));
        if (!u) return null;
        first = first || u.at;
      }
      return first;
    },
    /** Where authentication with no path is registered on `object` before `offset` in `rel`, or null. */
    sameInstance(rel, object, offset) {
      const key = scopedKeyOf(rel, object, offset);
      const u = (uses.get(key) || []).find((x) => runsBefore(x, key, rel, offset) && everywhere(x));
      return u ? u.at : null;
    },
    uses,
    mounts,
  };
}
