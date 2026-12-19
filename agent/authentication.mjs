// Blocking check for the second requirement advice never fixed.
//
// Across the five preserved reviews, "no endpoint authenticates" appears in 5 of 5, and six runs
// later an audit log still accepted writes from anyone who could reach it. It is the same shape
// immutability had before that became a gate: stated every time, agreed with, not done.
//
// It is worth blocking for a reason particular to this task. An immutable store filled by
// anonymous writers is a tamper-proof record of unattributable claims -- the storage guarantees
// get stronger while the evidentiary value stays zero. Tampering and Spoofing have to be closed
// together or neither is worth much.
//
// Three rules shape everything here. The first two are carried over from the immutability check:
//   1. An undetermined answer is an advisory, never a pass.
//   2. It judges per route, not per project. A real run authenticated POST and left GET open, and
//      a project-level "is there any auth" test would have called that done.
//   3. **A false positive is worse than a miss.** A gate that blocks correct code gets switched
//      off, and then it protects nothing at all. Every pattern below is therefore narrow, and the
//      places where breadth was tempting are marked with the specific thing that would break.
//
// LANGUAGE COVERAGE. This was Python-only, which made it inert on the project type this repo
// benchmarks most: run against the Node/Express reference project -- no authentication anywhere --
// it reported "not checked, no Python source files found" and could not block. A gate that reads
// one language while the work happens in another is an advisory with extra steps.
//
// Recognised now: Python (FastAPI, Flask), JavaScript/TypeScript (Express, Fastify, NestJS), Go
// (net/http, chi, gin, echo, gorilla), Java (Spring), Ruby (Sinatra, and Rails in
// authentication-rails.mjs), C# (ASP.NET Core
// controllers and minimal APIs, in authentication-csharp.mjs), PHP (Laravel, Symfony, in
// authentication-php.mjs), Kotlin (Spring, Ktor, in authentication-kotlin.mjs). Each is an entry in
// ADAPTERS: it claims file extensions, finds routes, and answers whether a route is protected. The
// judgment above that -- conventional exemptions, per-route verdicts, how an undetermined answer is
// reported -- is shared, so a new language is an adapter and not a second policy.
//
// NOT recognised, deliberately: Rust, plain PHP pages served without a router, and every framework whose routing is data rather
// than code (an OpenAPI document, an API-gateway config). Those are not misses to fix casually --
// routing declared as data needs the handler resolved before "is this route authenticated" is even
// answerable, and guessing there produces exactly the false positives rule 3 exists to prevent.
// They fall through to the undetermined path, which reports rather than passes. Rails is the one
// exception: authentication-rails.mjs resolves each route to its controller action, and names as
// not checked what it cannot resolve.

import { readdirSync } from "fs";
import path from "path";
import { callArgs, inSpans, jsChainLinks, jsCodeOnly, jsStringSpans, middlewareIndex } from "./js-middleware-order.mjs";

import { SKIP_DIRS } from "./skip-dirs.mjs";
import { isDeclaredFixture } from "./fixture-markers.mjs";
import { readSource } from "./source-files.mjs";
import { handlerGuard, maskStrings, methodBlock } from "./auth-handler.mjs";
import { argsAt, flaskRouteAuth, viewDecorators } from "./authentication-flask.mjs";
import { goResolve, jsResolve } from "./handler-names.mjs";
import { ginMiddlewareIndex } from "./gin-middleware-order.mjs";
import { AUTOHOOKS_FILE, autohookCredit } from "./authentication-fastify.mjs";
import { csharpAdapter } from "./authentication-csharp.mjs";
import { phpAdapter } from "./authentication-php.mjs";
import { kotlinAdapter } from "./authentication-kotlin.mjs";
import { railsRoutes } from "./authentication-rails.mjs";
import { javaMappings, chainRuleFor } from "./auth-spring.mjs";
import { withIds, applyReviews, lineFingerprint } from "../lib/reviewed.mjs";
import { locate, splitAt } from "../lib/known.mjs";

// Endpoints that are conventionally open, and should be: a liveness probe that requires a
// credential is a liveness probe that fails.
//
// Terminal names only, like CREDENTIAL_ISSUING below. The first version ended in \b with no anchor,
// so anything under a probe path was exempt: /health/purge-all, /metrics/export-users and
// /ping/admin/reset were never checked, and renaming an unauthenticated admin route into one of
// those took its finding away. Decided deliberately:
//   - a trailing slash is allowed: /health/ is the same endpoint as /health in Express and Flask;
//   - one more segment is allowed when it is itself a probe name -- /health/live, /health/ready,
//     the Kubernetes-style split, exempt before and still exempt -- and nothing else under a probe;
//   - no mount prefix. Routes are read as written, not resolved through their mounts, so a router
//     mounted with app.use("/api", r) declares plain /health and is exempt. A path written out in
//     full as /api/health was checked before this change and still is: allowing the prefix would
//     exempt routes that were checked, which loosens the gate rather than fixing it.
const PROBE_NAME = "health|healthz|readyz?|livez?|ping|metrics|favicon\\.ico";
const PROBE_PART = "live|ready|liveness|readiness|startup";
const OPEN_BY_CONVENTION = new RegExp(`^/(?:${PROBE_NAME})(?:/(?:${PROBE_PART}))?/?$`, "i");

/** Whether a route's path is a conventionally open probe's. See probeExempt for the method. */
export function isProbeRoute(route) {
  return OPEN_BY_CONVENTION.test(route);
}

// A probe reads. The exemption covered a probe path whatever the method, so POST /health running
// DELETE FROM users passed the authentication check, in both modes -- found evaluating wolfproof for
// an unattended pipeline. Exempt now: GET and HEAD, and a registration that names no method (Go's
// HandleFunc, Express's app.all, a bare Flask @app.route, Spring's @RequestMapping), because from
// the source alone nothing says such a handler writes, and those were exempt before. Checked: a
// named write method, and a method-agnostic registration whose arguments name one --
// methods=["POST"], RequestMethod.DELETE.
const READ_METHODS = new Set(["GET", "HEAD"]);
const ANY_METHOD = new Set(["ANY", "ROUTE", "ALL"]);
const DECLARED_WRITE = /\bmethods\s*=\s*[[(][^\])]*\b(?:POST|PUT|PATCH|DELETE)\b|RequestMethod\.(?:POST|PUT|PATCH|DELETE)\b/i;

/** Whether a route is exempt as a probe: a probe path, read by a read method. */
export function probeExempt(r) {
  if (!OPEN_BY_CONVENTION.test(r.route)) return false;
  if (READ_METHODS.has(r.method)) return true;
  return ANY_METHOD.has(r.method) && !DECLARED_WRITE.test(r.methodSpec || r.declaration || "");
}

// Endpoints whose job is to issue a credential cannot require one first. Terminal names only:
// exempting the whole `/auth/**` prefix would hide `/auth/admin/users`, which is a real route with
// a real risk.
const CREDENTIAL_ISSUING = /^\/(?:api\/)?(?:v\d+\/)?(?:auth\/)?(login|signin|sign-in|logout|signout|sign-out|register|signup|sign-up|token|oauth|oauth2|callback)\/?$/i;

// Identifiers that indicate authentication rather than any other middleware. Deliberately excludes
// `login` and `session`: a handler named `loginHandler` is the thing that issues the credential,
// not a thing that checks one, and `session` alone is just as often a database session -- the same
// confusion that made `Depends(get_db)` look like auth in the original Python check.
const AUTH_WORD =
  /(authenticat|authoriz|\bauth\b|auth[A-Z_]|[a-z_]auth|verifyToken|verifyJwt|requireUser|requireAuth|ensureAuth|ensureLogged|isAuthenticated|checkAuth|currentUser|current_user|principal|identity|jwt|bearer|passport|api_?key|apiKey|access_?token|guard|protect)/i;


// Test files declare routes that are not the service's attack surface, and they quote route calls
// as fixture text. Found by running this check over this very repo: 15 phantom routes came from
// `authentication.test.mjs`, whose fixtures quote route calls as ordinary strings.
// A phantom route has no middleware, so it is reported unprotected, so it would block a correct
// project -- rule 3's exact failure mode. Matched on the filename rather than the directory,
// because `test/` and `tests/` sometimes hold real application code, while these suffixes do not.
export const TEST_FILE =
  /(\.(test|spec)\.[mc]?[jt]sx?|_test\.go|_test\.py|_spec\.rb|_test\.rb|Test\.java|Tests\.java|Tests?\.cs|Tests?\.php|Tests?\.kt|Spec\.kt)$|^test_[^/]*\.py$|^conftest\.py$/i;
export const TEST_DIRS = new Set(["__tests__", "__mocks__", "fixtures", "testdata"]);
// .NET puts tests in their own project, named for what it tests: Jellyfin.Server.Integration.Tests.
// Found running the C# reader on Jellyfin, whose integration tests declare a stub controller.
const TEST_PROJECT_DIR = /\.\w*Tests?$/;
// Maven and Gradle keep tests in their own source set, src/test (and src/integrationTest and the
// like). Test helpers there declare routes -- a stub controller, a Ktor test module -- without
// being named *Test.kt.
const TEST_SOURCE_SET = /^(?:test|\w+Test)$/;

/**
 * The directory in a relative path, as "a/b/", that makes this check skip everything under it, or
 * null. One definition, because factory mode refuses a move into exactly these places: when the two
 * lists differed, a route moved into src/test/ was skipped here and allowed there.
 */
export function skippedTestDir(rel) {
  const parts = rel.split(/[\\/]/);
  for (let i = 0; i < parts.length - 1; i++) {
    const d = parts[i];
    if (TEST_DIRS.has(d) || TEST_PROJECT_DIR.test(d) || (i > 0 && parts[i - 1] === "src" && TEST_SOURCE_SET.test(d))) {
      return parts.slice(0, i + 1).join("/") + "/";
    }
  }
  return null;
}

// Comments are not code, and this check used to read them as code in both directions. Running
// the gate over its own source blocked on two credential findings, both from comments here that
// quote the patterns this file was written against, and on a phantom `POST /webhook` from a comment
// quoting a route -- which is what let the credential findings be reported at all. The reverse was
// worse: a commented-out `app.use(requireAuth)` counted as protection, so a service with every route
// open passed. Same defect; the second direction is the one that ships a hole.
//
// Full-line comments only, blanked rather than removed so every line number still matches the file.
// A line with code and a trailing comment is kept whole: cutting at a mid-line `//` would also cut
// code that follows a URL in a string, and a false negative in a security check costs more than a
// trailing comment's noise. For the same reason a block comment is only recognised where it OPENS a
// line -- `/*` in the middle of a line is as likely to sit in a string ("src/**/*.js") as to start a
// comment.
//
// JavaScript and TypeScript are the exception: their comments are found by a lexer that knows where
// strings and regular expressions are (jsCodeOnly), so every comment is blanked, wherever on its line
// it starts, and a `//` in a string is left alone.
//
// Known limit: Python docstrings are strings, not comments, and are not blanked. A docstring quoting
// a vulnerable comparison will still be read as one.
const C_COMMENTS = { line: /^\s*\/\//, blockStart: /^\s*\/\*/, blockEnd: /\*\//, codeAfterEnd: true };
const HASH_COMMENTS = { line: /^\s*#/ };
const RUBY_COMMENTS = { line: /^\s*#/, blockStart: /^=begin\b/, blockEnd: /^=end\b/, codeAfterEnd: false };

export function codeOnly(text, style) {
  if (!style) return text;
  if (style.code) return style.code(text);
  const lines = text.split("\n");
  let inBlock = false;
  for (let i = 0; i < lines.length; i++) {
    const l = lines[i];
    if (inBlock) {
      const m = style.blockEnd.exec(l);
      if (!m) { lines[i] = ""; continue; }
      inBlock = false;
      lines[i] = style.codeAfterEnd ? l.slice(m.index + m[0].length) : "";
      continue;
    }
    if (style.line.test(l)) { lines[i] = ""; continue; }
    if (style.blockStart && style.blockStart.test(l)) {
      if (style.codeAfterEnd) {
        // C family: `/* note */ app.use(auth)` closes on the same line and keeps the code after it.
        const rest = l.slice(l.indexOf("/*") + 2);
        const m = style.blockEnd.exec(rest);
        lines[i] = m ? rest.slice(m.index + m[0].length) : "";
        inBlock = !m;
      } else {
        // Ruby: =begin and =end each own their whole line.
        lines[i] = "";
        inBlock = true;
      }
    }
  }
  return lines.join("\n");
}

// ---------------------------------------------------------------------------------------------
// Python -- FastAPI and Flask
// ---------------------------------------------------------------------------------------------

// The rule must be the whole first argument: `"/a" if ON else "/b"` and `"/x" + SUFFIX` were read as
// "/a" and "/x", so a hook letting "/b" or "/x/c" through credited a route Flask serves to anyone.
const PY_ROUTE_RE = /@(\w+)\.(get|post|put|patch|delete|route)\(\s*["']([^"']*)["'](\s*(?:,[^)]*)?)\)/g;
// A route whose rule is not a plain literal: `@routes.route(org_scoped_rule("/login"))`, as 19 of
// redash's are, or `r"/x"`. None was found as a route, so each was checked by nothing. It must start a
// line and begin with a name or a string prefix, so a decorator quoted mid-line in an error message
// (Flask's own `'@app.route(..., methods=["POST"])'`) is not one. Shown by the path written in it
// (`/login`), and its full paths are what the call can return (see authentication-flask.mjs).
const PY_ROUTE_EXPR_RE = /^[ \t]*@(\w+)\.(get|post|put|patch|delete|route)\(\s*(?=[A-Za-z_"'])/gm;
const PY_RULE_SHOWN = /^(?:[rRuU]?|[\w.]+\s*\(\s*(?:\w+\s*=\s*)?[rRuU]?)(['"])(\/[^'"\n]*)\1/;

// A dependency that authenticates, as opposed to one that supplies a database session. This
// distinction is the whole check: a real run had `Depends(get_db)` on every route and
// authenticated none of them, so anything matching on `Depends(` alone would pass it.
const PY_AUTH_DEPENDENCY =
  /\b(Security|Depends)\s*\(\s*(\w*(auth|verify|current_user|require|api_?key|token|principal|identity)\w*)/i;

// A credential-shaped header parameter. This was a fixed list of six names
// (x_api_key|api_key|authorization|x_auth_token|access_token|bearer), which reported a real
// support endpoint guarded by `x_internal_token: str = Header(None)` as open to anyone -- the same
// defect class as the JS inline-arrow false positive: a hardcoded list of spellings standing in
// for a test of shape. Matched on the credential-ish WORD a name contains instead, so
// x_internal_token, support_api_key and admin_secret all resolve without enumerating them.
//
// Signature headers are deliberately NOT credential words here. A machine sender proves identity
// by signing the payload, and that path demands corroboration that something actually verifies
// the signature; letting `x_provider_signature` match as a plain credential would hand a route
// protection merely for naming the header.
const PY_HEADER_PARAM = /\b(\w+)\s*:[^,)=]*=\s*Header\s*\(/gi;
const PY_CREDENTIAL_HEADER_WORDS = "api-?key|token|secret|credential|authorization";

// A header's or parameter's name, in its words: split at `-`, `_`, `.` and space, before a capital
// that follows a lower-case letter or a digit, and before the last capital of a run of capitals
// that a lower-case letter follows, then lower-cased. `X-API-Key`, `x_api_key` and `XApiKey` each
// read x, api, key, and `X-CSRFToken` reads x, csrf, token.
const nameWords = (name) =>
  name
    .split(/[-_.\s]+|(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])/)
    .filter(Boolean)
    .map((w) => w.toLowerCase());
// Run together in front of a credential word: `apikey`, `accesstoken`, `clientsecret`.
const CREDENTIAL_WORD_PREFIX =
  "(?:access|admin|api|app|auth|bearer|client|id|internal|jwt|master|oauth|private|refresh|secret|service|session|shared|signing|sso|user|webhook)?";

/**
 * Whether a header's name names a credential: one of its words is one of `words`, alone, plural,
 * numbered, or after one of the prefixes above. A word inside a longer one does not count:
 * `x-author`, `x-tokenizer`, `x-monkey` and `x-secretary` name no credential. Nor does a CSRF
 * token's name, in any spelling (`x-csrf-token`, `X-CSRFToken`, `x-xsrftoken`, `csrf_token`): it
 * proves the request came from the site's own page, not who sent it.
 */
export function namesACredential(name, words) {
  const parts = nameWords(name);
  // Run together (`x-csrftoken`), it is already one word that is not a credential word.
  if (parts.some((w) => w === "csrf" || w === "xsrf")) return false;
  return new RegExp(`(?:^|-)${CREDENTIAL_WORD_PREFIX}(?:${words})s?\\d*(?:-|$)`).test(parts.join("-"));
}

// Declaring the parameter is not checking it. Widening the names above without this would widen
// the surface for the worse error -- a gate that INVENTS protection is more dangerous than one
// that misses it -- so a credential header only counts when the handler both references the
// parameter and has a path that rejects the request. Mirrors the corroboration the signature
// branch already required via verifiesSignature().
const PY_AUTH_REJECTION = /\bstatus_code\s*=\s*(?:401|403)\b|\babort\s*\(\s*(?:401|403)\b|\bPermissionError\b|\bHTTPException\s*\(\s*(?:401|403)\b/;

// A request-signature header, which is how a webhook sender proves identity: there is no bearer
// token because the caller is a machine that signs each payload with a shared secret. This check
// reported such an endpoint as unauthenticated on a real webhook receiver -- a false positive, and
// one only a different task shape would have surfaced, since every earlier run used API keys.
const SIGNATURE_HEADER_PARAM =
  /\b(x[_-]?(hub[_-]?)?signature(_?256)?|signature|x[_-]?\w+[_-]signature|stripe[_-]signature)\b\s*[:=]/i;

// Evidence that the file actually verifies a signature, rather than merely accepting the header.
// The same discipline that keeps Depends(get_db) from counting as authentication: a parameter is
// not a control until something checks it.
const VERIFIES_SIGNATURE = [
  /\bhmac\.(new|compare_digest)\s*\(/,          // Python
  /\bcreateHmac\s*\(/,                           // Node
  /\btimingSafeEqual\s*\(/,                      // Node
  /\bOpenSSL::HMAC\b/,                            // Ruby
  /\bhmac\.New\s*\(|hmac\.Equal\s*\(/,        // Go
  /\bMac\.getInstance\s*\(/,                    // Java
  /\bnew\s+HMACSHA(?:1|256|384|512)\b|\bHMACSHA(?:1|256|384|512)\.HashData\s*\(/, // C#
  /\bhash_hmac\s*\(/,                           // PHP
];

function verifiesSignature(all) {
  return VERIFIES_SIGNATURE.some((re) => re.test(all));
}

// Constant-time comparison, which is the only safe way to check a signature.
const CONSTANT_TIME_COMPARE = /\b(compare_digest|timingSafeEqual|hmac\.Equal|MessageDigest\.isEqual|secure_compare|FixedTimeEquals|hash_equals)\s*\(/;

// An ordinary equality test against something signature-shaped. `==` returns on the first differing
// byte, so an attacker who can send repeated callbacks recovers the digest one byte at a time
// without ever learning the secret -- the canonical way webhook verification is broken. Recognising
// a signature as authentication without saying this would leave the gate certifying a control with
// an exploitable leak in it, which is worse than not recognising it at all.
const LEAKY_SIGNATURE_COMPARE =
  /\b\w*(signature|digest|hmac|hash)\w*\s*(===?|!==?)|(===?|!==?)\s*\w*(signature|digest|hmac)\w*\b/i;

// A credential read from the environment with a defaulting getter, so it can be undefined at
// runtime. Compared with == or != against what the caller sent, an unset value makes the check
// vacuous: in Python `None != None` is false, so a missing environment variable does not fail
// closed -- it opens the endpoint.
//
// Found by hand-testing a webhook receiver that authenticated both routes, passed this gate, and
// served every stored callback to an unauthenticated request because its Deployment never set
// SUPPORT_API_KEY. The same file validated three other environment variables at startup and not
// these two. A gate that confirms a check exists, without asking whether it can be satisfied by
// nothing, certifies exactly this.
// process.env.X is undefined when unset, and `undefined !== undefined` is false -- the same
// vacuous comparison as Python's os.getenv, in the language the second webhook receiver used.
// Any local, not only one whose name looks like a credential. The name test here used to require
// Key/Secret/Token/Password/Credential in the LOCAL, on top of the same test applied to the env name
// below -- so `const expected = process.env.SUPPORT_TEAM_KEY` was never examined, and a vacuous
// comparison against `expected` passed. The env name says what the value is; the local is whatever
// someone called it.
const JS_ENV_CREDENTIAL = /\b(?:const|let|var)\s+(\w+)\s*=\s*process\.env\.(\w+)/g;
const CREDENTIAL_NAME = /key|secret|token|password|credential/i;
// Or read inline at the comparison site: `req.headers['x'] !== process.env.SUPPORT_TEAM_KEY`.
const JS_INLINE_ENV_COMPARE = /[!=]==?\s*process\.env\.([A-Z_][A-Z0-9_]*)|process\.env\.([A-Z_][A-Z0-9_]*)\s*[!=]==?/g;

function jsValidatedAtStartup(all, name) {
  return [
    new RegExp(`if\\s*\\(\\s*!\\s*${name}\\b`),
    new RegExp(`if\\s*\\([^)]*${name}\\s*===?\\s*undefined`),
    new RegExp(`${name}\\s*\\?\\?`),                       // ?? fallback
    new RegExp(`process\\.env\\.${name}\\s*\\|\\|`),   // || default
    new RegExp(`throw[^\\n]*${name}`),
    new RegExp(`assert[^\\n]*${name}`),
  ].some((re) => re.test(all));
}

// Leading space on the name's own line only: a `^\s*` crossed blank lines from every line start, so a
// run of them was read once per line. The name reaches the end of its run of capitals, and the
// lookahead finds the word in it once rather than at every split of the run.
export const PY_ENV_CREDENTIAL =
  /^[^\S\n]*([A-Z_](?=[A-Z0-9_]*?(?:KEY|SECRET|TOKEN|PASSWORD|CREDENTIAL))[A-Z0-9_]*)\s*=\s*os\.(?:getenv\s*\(|environ\.get\s*\()/gm;

function validatedAtStartup(all, name) {
  const patterns = [
    new RegExp(`if\\s+not\\s+${name}\\b`),
    new RegExp(`if\\s+${name}\\s+is\\s+None`),
    new RegExp(`if\\s*\\(?\\s*not\\s+${name}\\b`),
    new RegExp(`${name}\\s*=\\s*os\\.environ\\[`),            // raises KeyError when absent
    new RegExp(`assert\\s+${name}\\b`),
    // A default only rescues the check if it is a real value. `os.getenv("X", "")` was accepted
    // here, which exempted the exact defect this function exists to find: unset, the expected
    // credential becomes the empty string and the comparison is against `"Bearer "`. Requires at
    // least one character inside the quotes.
    new RegExp(`${name}\\s*=\\s*os\\.(getenv|environ\\.get)[^\\n]*,\\s*(?:'[^']|"[^"]|\`[^\`])`),
  ];
  return patterns.some((re) => re.test(all));
}

/** Credentials compared against an environment value that may be unset, making the check vacuous. */
// Names only, for callers that want a verdict. vacuousCredentialDetails keeps which identifiers the
// comparison is actually written against: usually the local the env value was assigned to, not the
// env name, so locating the finding by the env name alone found nothing.
export function vacuousCredentialChecks(all) {
  return [...new Set(vacuousCredentialDetails(all).map((d) => d.name))];
}

export function vacuousCredentialDetails(all) {
  const out = [];
  for (const re of [JS_ENV_CREDENTIAL, JS_INLINE_ENV_COMPARE]) {
    re.lastIndex = 0;
    let j;
    while ((j = re.exec(all))) {
      const local = j[2] ? j[1] : null;                 // `const local = process.env.ENV`
      const envName = j[2] || j[1] || j[3];
      if (!envName || !/key|secret|token|password|credential/i.test(envName)) continue;
      // Validation, like the comparison, is usually written against the local alias rather than
      // the env expression -- `const expectedKey = process.env.X; if (!expectedKey) ...`.
      if ([envName, local].filter(Boolean).some((n) => jsValidatedAtStartup(all, n))) continue;
      // The comparison is usually against the local alias, not the env expression. Missing that
      // is why this check saw nothing in a deliverable that had the defect.
      const names = [envName, local].filter(Boolean);
      // "Same line as an equality operator" is specific enough for a name like SUPPORT_TEAM_KEY or
      // expectedKey. It is not for a name like `k` or `value`, which sits on unrelated comparison
      // lines all over a codebase. So a local whose name says nothing about credentials must be an
      // operand of the comparison itself, not merely share a line with one.
      const compared = names.some((n) =>
        n === envName || CREDENTIAL_NAME.test(n)
          ? new RegExp(`[!=]==?[^\\n]*\\b${n}\\b|\\b${n}\\b[^\\n]*[!=]==?`).test(all)
          : new RegExp(`[!=]==?\\s*\\b${n}\\b|\\b${n}\\b\\s*[!=]==?`).test(all)
      );
      if (compared) out.push({ name: envName, comparedAs: names });
    }
  }
  PY_ENV_CREDENTIAL.lastIndex = 0;
  let m;
  while ((m = PY_ENV_CREDENTIAL.exec(all))) {
    const name = m[1];
    if (validatedAtStartup(all, name)) continue;
    // Adjacency to the operator is too strict: `authorization != f"Bearer {SUPPORT_TEAM_TOKEN}"`
    // hides the name inside an f-string, and the original pattern saw no comparison at all. Same
    // line as a comparison is the test, which also covers template literals in JS.
    const compared = new RegExp(`[!=]==?[^\\n]*\\b${name}\\b|\\b${name}\\b[^\\n]*[!=]==?`).test(all);
    if (compared) out.push({ name, comparedAs: [name] });
  }
  return out;
}

/** A signature is verified somewhere, but not in constant time. */
// The same timing leak on a credential that is not a signature. Kept separate from the signature
// check on purpose, for the reason recorded on CONSTANT_TIME_COMPARE: timingSafeEqual is how ANY
// secret should be compared, so folding the two together would report a bearer-token check as
// signature verification. Same verdict, wrong reason given to the reader.
//
// Observed in webhook-5, comparing a support token with `x_internal_token != internal_token`. A
// support token is a better target than a signature, not a worse one: the caller may retry freely,
// and unlike a per-payload digest the value is stable across every attempt, so a timing oracle
// recovers one secret that then works forever.
// The word list is shared with PY_CREDENTIAL_HEADER_WORDS on purpose. They drifted once: that one
// learned `authorization` and this one did not, so a route recognised as protected BY an
// authorization header was never checked for how it compares one. `authorization != f"Bearer ..."`
// went unreported in a graded deliverable for exactly that reason -- two lists in one file,
// disagreeing about what a credential is called.
const CREDENTIAL_WORD = "api_?key|token|secret|credential|password|authorization|bearer";
// Both operands are captured, because the credential word next to an equality operator is not on
// its own evidence of anything. `typeof apiKey !== "string"` is a type guard, and reporting it as a
// timing leak blocked a deliverable whose credential comparison used crypto.timingSafeEqual two
// files away. Four of that run's ten validation rounds went into a finding that was never real.
// What matters is what the credential is being compared TO: another value leaks it a byte at a
// time, whereas null, a type name or a number tells an attacker only whether the header was sent.
// Neither operand may take in another comparison. Minified code has no spaces, and the operand on
// the right ran to the next one: in CTFd's bundles, `credentials==="include"` and the
// `i.credentials==="omit"` behind it were one match, and the second was never examined. That
// operand is read without being consumed, so the scan resumes after the operator. The one on the left stops at an `=`, or in
// `a.token==b&&c==secret` it would take in `a.token==b&&c` and the token comparison with it.
//
// The comparison, as one pattern with two alternatives:
//   (typeof\s+)?\b(\w*(?:WORD)\w*)\s*(?:===?|!==?)\s*(?=([^\s;,)]+))
//   | ([^\s;,(=]+)\s*(?:===?|!==?)\s*(typeof\s+)?\b(\w*(?:WORD)\w*)\b
// Run as a regular expression it took time in the square of a run with no space: the left operand
// was read to the run's end from every character of it, as was a long name at each split of it.
// credentialComparisonMatches gives the same matches in one pass. Each alternative is tried at each
// position, the first before the second, and a match is resumed after, as the pattern was.
const CREDENTIAL_ON_THE_LEFT = new RegExp(
  `(typeof\\s+)?\\b(?=\\w*?(?:${CREDENTIAL_WORD}))(\\w+)\\s*(?:===?|!==?)\\s*(?=([^\\s;,)]+))`,
  "iy"
);
// The second alternative from the end of its left operand on.
const CREDENTIAL_ON_THE_RIGHT = new RegExp(
  `\\s*(?:===?|!==?)\\s*(typeof\\s+)?\\b(\\w*(?:${CREDENTIAL_WORD})\\w*)\\b`,
  "iy"
);
const ENDS_AN_OPERAND = /[\s;,(=]/;

/** The matches of the pattern above, in order, as arrays with `index`. */
export function* credentialComparisonMatches(all) {
  // The left operand is greedy, and holds no `=`: from p it ends at the end of p's run, or, read
  // back from there, before a `!=` inside it. Which of those ends is followed by the rest does not
  // depend on p, so it is found once a run: the last such end, used by every p before it.
  let runEnd = -1;
  let operandEnd = -1;
  let rest = null;
  for (let p = 0; p < all.length; ) {
    CREDENTIAL_ON_THE_LEFT.lastIndex = p;
    const left = CREDENTIAL_ON_THE_LEFT.exec(all);
    if (left) {
      const m = [left[0], left[1], left[2], left[3], undefined, undefined, undefined];
      m.index = p;
      yield m;
      p += left[0].length;
      continue;
    }
    if (!ENDS_AN_OPERAND.test(all[p])) {
      if (p >= runEnd) {
        let e = p;
        while (e < all.length && !ENDS_AN_OPERAND.test(all[e])) e++;
        runEnd = e;
        operandEnd = -1;
        rest = null;
        for (let q = e; q > p; q--) {
          if (q < e && !(all[q] === "!" && all[q + 1] === "=")) continue;
          CREDENTIAL_ON_THE_RIGHT.lastIndex = q;
          const r = CREDENTIAL_ON_THE_RIGHT.exec(all);
          if (r) {
            operandEnd = q;
            rest = r;
            break;
          }
        }
      }
      if (operandEnd > p) {
        const m = [all.slice(p, operandEnd) + rest[0], undefined, undefined, undefined, all.slice(p, operandEnd), rest[1], rest[2]];
        m.index = p;
        yield m;
        p = operandEnd + rest[0].length;
        continue;
      }
    }
    p++;
  }
}

// Operands that carry no secret. Comparing against any of these is a presence or type check: it
// reveals whether a header arrived, not what it contained. A trailing `:` is Python's, ending the
// condition: `if webhook.secret != '':` asks whether a secret is set (netbox), and without it the
// operand read as `'':`, which is not the empty string.
const NON_SECRET_OPERAND =
  /^(?:null|undefined|true|false|none|nil|-?\d+(?:\.\d+)?|["'`](?:|string|object|number|boolean|undefined|function|symbol|bigint)["'`])[;,:)\]}]*$/i;

const FETCH_CREDENTIALS_MODE = /^["'`](?:omit|same-origin|include)["'`][;,:)\]}]*$/;

// One character, quoted: Jellyfin's header parser walks the header a character at a time, and
// `token == '"'`, `token == ','` and `token == '='` were read as a token compared unsafely. In C#,
// Java, C, Go and Rust a `'x'` is a character, so the name holds one; and in any language a timing
// leak of one character tells an attacker nothing a guess would not. Read from the source, not the
// captured operand, which stops at a comma: `','` was captured as `'`. A literal with more after it
// (`'a' + rest`, `'a'.repeat(n)`, `p + 'a'`) is not one character, and is still read.
const ONE_CHARACTER = String.raw`(["'\x60])(?:\\(?:u[0-9a-fA-F]{4}|x[0-9a-fA-F]{1,4}|.)|[^\\\n])\1`;
function comparedWithOneCharacter(all, m) {
  if (m[3] !== undefined) {
    const after = all.slice(m.index + m[0].length);
    const lit = new RegExp(`^${ONE_CHARACTER}`).exec(after);
    return Boolean(lit) && !/^\s*[+.[(]/.test(after.slice(lit[0].length));
  }
  const before = all.slice(0, m.index + m[4].length);
  const lit = new RegExp(`${ONE_CHARACTER}$`).exec(before);
  return Boolean(lit) && !/[+.]\s*$/.test(before.slice(0, lit.index));
}

// The operand alone, without the code that follows it. The capture runs to the next space, and
// minified code has none: CTFd's `mail_password==""&&delete e.mail_password` read the operand as
// `""&&delete`, which is not the empty string, and reported a presence test as a password compared
// unsafely. The operand ends at `&&`, `||` or a `?` that is not `?.`; on the left of the operator,
// at the last of them. A cut inside a quoted password (juice-shop's has a `?`) leaves an unclosed
// quote, which is never an operand skipped below, so the password is still reported.
function ownOperand(raw, onTheRight) {
  const parts = raw.split(/&&|\|\||\?\??(?!\.)/);
  return onTheRight ? parts[0] : parts[parts.length - 1];
}

const NAMES_ABOUT_A_CREDENTIAL =
  /(?:Ids?|IDs?|_ids?|Identifier|Type|_type|Kind|Method|_method|Mode|_mode|Count|_count|Quantity|Length|_length|Result|_result|Status|_status|Sub|_sub|Subject|_subject|Issuer|_issuer|Audience|_audience|Expiry|_expiry|User|_user|Owner|_owner)$|^(?:[uU]se|[hH]as|[iI]s|[cC]an|[sS]hould|[eE]nable|[aA]llow|[rR]equire)(?=[A-Z_])|^(?:USE|HAS|IS|CAN|SHOULD|ENABLE|ALLOW|REQUIRE)_/;

// A plural names several credentials, or a setting about them, never the one value a caller
// presents: terraform-guard's `httpTokens !== "optional"` reads the EC2 metadata option
// `http_tokens`, and Gitea's `CallSecrets == jobparser.SecretsInherit` is a workflow setting. Not
// `credentials`, which is as often one `user:password` string as several.
const PLURAL_CREDENTIAL = /(?:tokens|secrets|keys|passwords)$/i;

// The word inside a longer word is not the credential: CodeMirror's `c.tokenize != fe`, minified
// into CTFd's bundles, compares tokenizer states, and was reported as a token compared unsafely.
// The word counts where its part of the name ends: at the end, or before `_`, a digit or a capital
// (`tokenValue`, `token_hash`, `AccessTokenScope`). A plural `s` is still the word, and
// PLURAL_CREDENTIAL judges it; a lowercase `s` only, since in `AccessTokenScopeAll` the capital
// starts the next word. A name in capitals is read lowercased by the same rule, so `TOKEN_VALUE` is
// a token and `TOKENIZER` is not. The cost is a name run together in lower case: `tokenvalue` is no
// longer read as a credential.
function namesTheWord(name) {
  const n = /[a-z]/.test(name) ? name : name.toLowerCase();
  for (const m of n.matchAll(new RegExp(CREDENTIAL_WORD, "gi"))) {
    let end = m.index + m[0].length;
    if (n[end] === "s") end++;
    if (!/[a-z]/.test(n.charAt(end))) return true;
  }
  return false;
}

// A constant -- an UPPER_CASE name -- assigned a quoted string at the start of a line. Constants
// only: a lowercase `password = "..."` in a seed file once silenced railsgoat's real
// `user.password == Digest::MD5.hexdigest(password)`, because a local of the same name is not the
// same value.
function literalConstant(all, name) {
  const bare = name.replace(/[;,:)\]}]+$/, "");
  if (!/^[A-Z][A-Z0-9_]*$/.test(bare)) return false;
  return new RegExp(
    `^[ \\t]*(?:(?:export|public|private|protected|static|final|readonly|const|let|var|val)\\s+)*` +
      `(?:\\w+\\s+)?${bare}\\s*(?::\\s*\\w+\\s*)?=\\s*["'][^"'\\n]*["']\\s*;?\\s*$`,
    "m"
  ).test(all);
}

/** The name of the first comparison the credential rule accepts in `all`, or false. */
export function leakyCredentialCheck(all) {
  for (const c of acceptedCredentialComparisons(all)) return c.name;
  return false;
}

// Every comparison the rule accepts in `all`, in order, as { name, index }. The finding names only
// the first (leakyCredentialCheck); credentialComparisons() lists them all, for measuring a change
// to what the rule skips -- a skipped match no finding printed is otherwise invisible.
function* acceptedCredentialComparisons(all) {
  // Deliberately NOT gated on the file containing a constant-time comparison somewhere. That
  // file-wide bail-out is what made this check miss the case it was written for: webhook-5 used
  // hmac.compare_digest for the signature and a bare `!=` for the support token, so one correct
  // comparison suppressed the report of an incorrect one. A constant-time call uses no equality
  // operator, so a match here is evidence on its own.
  //
  // Every match is examined rather than only the first. A single benign comparison appearing
  // earlier in the file must not stand in for the rest -- that is the same short-circuit as the
  // file-wide bail-out, one scope down.
  for (const m of credentialComparisonMatches(all)) {
    const typeofPrefix = m[1] || m[5];
    const name = m[2] || m[6] || "";
    const other = ownOperand((m[3] || m[4] || "").trim(), Boolean(m[3]));
    // `typeof cred === ...` asks what kind of thing arrived, never what it is.
    if (typeofPrefix) continue;
    if (NON_SECRET_OPERAND.test(other)) continue;
    if (comparedWithOneCharacter(all, m)) continue;
    // Either side a name the source assigns a string literal: netbox's `token ==
    // CONSTRAINT_TOKEN_USER`, where the constant is '$user'. Fixed in the source, like the class
    // constant below, so not a secret the caller guesses at; one written there is the secret scan's.
    if ([other, name].some((n) => literalConstant(all, n))) continue;
    // The word can name the object rather than the value: `b.email == passwordResetRequest.email`
    // compares e-mail addresses, and was reported as a password compared unsafely -- found running
    // the C# reader over dvcsharp-api. A property access is judged by the property it ends in. A
    // method call is not: `token.Trim()` is still the token.
    let compared = name;
    if (m[6]) {
      // A class constant -- `Password::PASSWORD_RESET`, Laravel's status for a completed reset --
      // is fixed in the source, not a secret the caller is guessing at. A secret written into a
      // constant is the secret scan's finding, not this one's.
      if (/^\s*::/.test(all.slice(m.index + m[0].length, m.index + m[0].length + 4))) continue;
      // `.` and `?.` in most languages, PHP's `->` and `::` -- `Password::RESET_LINK_SENT` is
      // Laravel's constant, not a password (found on BookStack).
      const chain = /^(?:\s*(?:\??\.|\??->|::)\s*\w+)+(?!\s*\(|\w)/.exec(all.slice(m.index + m[0].length));
      if (chain) compared = chain[0].split(/\??\.|\??->|::/).pop().trim();
      if (!new RegExp(CREDENTIAL_WORD, "i").test(compared)) continue;
    }
    // A name about a credential rather than the credential: its id, its type, a count, the result of
    // checking it, a flag, one of its claims (BookStack's `$idTokenSub !== $sub` compares the OIDC
    // subject, a user id), how it is sent (the MCP SDK's `token_endpoint_auth_method === 'none'`).
    // Found on Bitwarden, where `secretId`, `apiKeyId`, `passwordResult ==
    // PasswordVerificationResult.Failed` and `useResetPassword` were each reported as a secret
    // compared unsafely. Matched on the identifier's own casing, so `apiKey` and `api_key` are still
    // credentials and `apiKeyId` and `api_key_id` are not. A plural is never the credential either.
    if (NAMES_ABOUT_A_CREDENTIAL.test(compared) || PLURAL_CREDENTIAL.test(compared)) continue;
    if (!namesTheWord(compared)) continue;
    // An action on a credential, named whole: flaskbb's `parsed_token.operation !=
    // TokenActions.RESET_PASSWORD` compares which operation a token was issued for. Whole names only,
    // so `reset_password_token` -- Devise's reset credential -- is still a credential.
    if (/^(?:reset|change|forgot|forgotten|update)_?password$/i.test(compared)) continue;
    // A confirmation field is the caller's own input typed twice. `password != passwordConfirmation`
    // is in every registration handler, and there is no secret on either side to leak.
    if (/confirm/i.test(compared) || /confirm/i.test(other)) continue;
    // Fetch's credentials mode: `request.credentials === "include"` asks whether cookies go with a
    // request, and was CTFd's finding, in its minified bundles. The Fetch standard allows three
    // values, so only those three count, and only for a name ending in `credentials`; a password
    // compared with any other value is still reported.
    if (/credentials$/i.test(compared) && FETCH_CREDENTIALS_MODE.test(other)) continue;
    // A signature compared loosely is the OTHER check's finding; reporting it here too would give
    // one defect two names.
    if (/signature|digest|hmac/i.test(name)) continue;
    yield { name, index: m.index };
  }
}

export function leakySignatureCheck(all) {
  if (!verifiesSignature(all)) return false;
  if (CONSTANT_TIME_COMPARE.test(all)) return false;
  return LEAKY_SIGNATURE_COMPARE.test(all);
}

// The handler's own body: everything from the `def` until the indentation returns to column 0,
// which for a module-level route function is the next decorator or top-level statement. Bounded by
// a dedent rather than a line count so it neither truncates a long handler nor runs into the next
// one -- reading past a handler into its neighbour is how an unauthenticated route once got
// credited with another route's verification.
//
// It starts at the `def`, past any further decorators -- a second decorator used to end the body at
// its own line -- and runs while lines are indented past the `def`, so a route defined inside a
// function or class is read too.
/** Is the route decorator at `startIdx` on a class rather than a function? */
function onClass(lines, startIdx) {
  for (let d = startIdx; d < lines.length && d < startIdx + 40; d++) {
    if (/^\s*(?:async\s+)?def\b/.test(lines[d])) return false;
    if (/^\s*class\b/.test(lines[d])) return true;
  }
  return false;
}

function pyRouteBody(lines, startIdx) {
  // A route on a class (flask-restx's `@ns.route` on a Resource) belongs to every method of it.
  // Reading on to the first `def` judged the whole class by that one method.
  if (onClass(lines, startIdx)) return "";
  let d = startIdx;
  while (d < lines.length && d < startIdx + 40 && !/^\s*(?:async\s+)?def\b/.test(lines[d])) d++;
  if (d >= lines.length || d >= startIdx + 40) d = startIdx;
  const indentOf = (l) => /^\s*/.exec(l)[0].length;
  const indent = indentOf(lines[d]);
  const out = [];
  // The signature first, however it wraps: it ends at the `:` that closes it.
  let depth = 0;
  let j = d;
  for (; j < lines.length; j++) {
    out.push(lines[j]);
    for (const ch of lines[j]) depth += "([{".includes(ch) ? 1 : ")]}".includes(ch) ? -1 : 0;
    if (depth <= 0 && /:\s*$/.test(lines[j])) break;
  }
  for (j++; j < lines.length && out.length < 300; j++) {
    if (lines[j].trim() && indentOf(lines[j]) <= indent) break;
    out.push(lines[j]);
  }
  return out.join("\n");
}

// How a file says which framework it is written in. A route file often imports only the app object
// (`from .app import app`), so when the file says nothing the project decides, if it names one.
const PY_FRAMEWORKS = [
  ["FastAPI", /^\s*(?:from\s+fastapi\b|import\s+fastapi\b)/m],
  ["Flask", /^\s*(?:from\s+flask\b|import\s+flask\b)/m],
];
const JS_FRAMEWORKS = [
  ["NestJS", /(?:from\s*|require\s*\(\s*)(['"`])@nestjs\//],
  ["Fastify", /(?:from\s*|require\s*\(\s*)(['"`])fastify\1/],
  ["Express", /(?:from\s*|require\s*\(\s*)(['"`])express\1/],
];
// Koa and Hono, whose middleware takes `(ctx, next)`: imported as `koa`, `@koa/router`, `koa-router`,
// `hono` or `hono/...`.
const JS_SECOND_PARAMETER_IS_NEXT =
  /(?:from\s*|require\s*\(\s*)(['"`])(?:koa|@koa\/[^'"`]+|koa-[\w-]+|hono(?:\/[^'"`]+)?)\1/;
const projectsWhereItIs = new WeakMap();
function secondParameterIsNextIn(texts) {
  if (!projectsWhereItIs.has(texts)) projectsWhereItIs.set(texts, texts.some((t) => JS_SECOND_PARAMETER_IS_NEXT.test(t)));
  return projectsWhereItIs.get(texts);
}
// Koa's router names DELETE `del` too (@koa/router, koa-router); elsewhere `.del(` is not a route. A
// file that imports Koa is "file"'s; one that imports no framework, in a project where a file imports
// Koa, is "project"'s: the route files a Koa project hands its router to, and its helpers too, so
// there a `del` is a route only with more to show for it (routes()).
const JS_KOA_IMPORT = /(?:from\s*|require\s*\(\s*)(['"`])(?:koa|@koa\/[^'"`]+|koa-[\w-]+)\1/;
const projectsWithKoa = new WeakMap();
function koaIn(text, texts) {
  if (JS_KOA_IMPORT.test(text)) return "file";
  if (JS_SECOND_PARAMETER_IS_NEXT.test(text) || JS_FRAMEWORKS.some(([, re]) => re.test(text))) return null;
  if (!projectsWithKoa.has(texts)) projectsWithKoa.set(texts, texts.some((t) => JS_KOA_IMPORT.test(t)));
  return projectsWithKoa.get(texts) ? "project" : null;
}
// A Koa handler written in place: a function whose first parameter is `ctx` or `context`.
const JS_KOA_HANDLER =
  /\bfunction\b[\s*\w$]*\(\s*(?:ctx|context)\b|\(\s*(?:ctx|context)\b[^()]*\)\s*(?::[^=()]+)?=>|(?:^|[^\w$.])(?:ctx|context)\s*=>/;
const JS_USE_CALL_RE = /\b([A-Za-z_$][\w$]*)\s*\.\s*use\s*\(/g;
const projectFrameworks = new WeakMap();
function frameworkIn(text, texts, known) {
  const named = (t) => known.filter(([, re]) => re.test(t)).map(([name]) => name);
  const own = named(text);
  if (own.length === 1) return own[0];
  if (own.length > 1) return null;
  if (!projectFrameworks.has(texts)) projectFrameworks.set(texts, [...new Set(texts.flatMap(named))]);
  const project = projectFrameworks.get(texts);
  return project.length === 1 ? project[0] : null;
}

const pythonAdapter = {
  name: "Python",
  extensions: [".py"],
  comments: HASH_COMMENTS,
  idiom: "a FastAPI dependency (Depends/Security) on the route or on the app, or a credential header the handler verifies",
  // The advice names the framework the route is written in. A Flask app was told to add a FastAPI
  // dependency. Each form named here is one this check credits, and a test holds it to that: advice
  // the gate does not accept sends the reader in a circle.
  idioms: {
    FastAPI:
      "a dependency that authenticates, on the route (`Depends(get_current_user)`) or on the app or router (`dependencies=[...]`), or a credential header the handler verifies",
    Flask:
      "`@login_required` (Flask-Login) under the route decorator, a `before_request` hook that refuses a caller who is not signed in, or a check at the top of the view that the caller is signed in or that their credential verifies, answering `abort(401)` otherwise",
  },
  // A route decorator on a class (flask-restx's `@ns.route` on a Resource; only Flask's extensions
  // put one there) is judged by none of the class's methods, so the function-view advice -- a
  // decorator, a check at the top of the view -- would not move it. A `before_request` hook, the
  // app's or the blueprint's, is what this check credits there.
  idiomFor(r) {
    if (r.onClass)
      return "for a route on a class (`@ns.route` on a flask-restx `Resource`), a `before_request` hook that refuses a caller who is not signed in, on the app or on the blueprint the route's `Api` is mounted on: a check in one of its methods, `@login_required` on one, and `method_decorators` are not read";
    return null;
  },
  frameworkOf: (text, texts) => frameworkIn(text, texts, PY_FRAMEWORKS),
  family: "python",
  handlerBodies(r) {
    return [r.body];
  },

  routes(text, texts = [text], ctx = {}) {
    const lines = text.split("\n");
    const out = [];
    const flask = frameworkIn(text, texts, PY_FRAMEWORKS) === "Flask";
    const found = [];
    PY_ROUTE_RE.lastIndex = 0;
    let m;
    while ((m = PY_ROUTE_RE.exec(text))) found.push({ at: m.index, receiver: m[1], verb: m[2], route: m[3], declaration: m[0] });
    PY_ROUTE_EXPR_RE.lastIndex = 0;
    while ((m = PY_ROUTE_EXPR_RE.exec(text))) {
      const open = m.index + m[0].indexOf("(");
      const args = argsAt(text, open);
      const rule = args && !args.spread ? args.positional[0] ?? args.keywords.rule ?? args.keywords.path : undefined;
      // A plain literal first is PY_ROUTE_RE's.
      if (rule === undefined || /^(['"])[^'"\n]*\1$/.test(args.positional[0] ?? "")) continue;
      const shown = PY_RULE_SHOWN.exec(rule);
      const at = m.index + m[0].indexOf("@");
      found.push({ at, receiver: m[1], verb: m[2], route: shown ? shown[2] : rule.replace(/\s+/g, " "), ruleExpr: rule, declaration: text.slice(at, args.end + 1) });
    }
    found.sort((a, b) => a.at - b.at);
    for (const f of found) {
      const line = text.slice(0, f.at).split("\n").length;
      // Signature can wrap across lines; take enough to cover it without running into the body.
      const signature = lines.slice(line, line + 8).join("\n").split(/:\s*(?:\n|$)/)[0];
      out.push({
        method: f.verb.toUpperCase(),
        route: f.route,
        ...(f.ruleExpr !== undefined ? { ruleExpr: f.ruleExpr } : {}),
        declaration: f.declaration,
        context: signature,
        body: pyRouteBody(lines, line),
        line,
        ...(onClass(lines, line) ? { onClass: true } : {}),
        // What a Flask decorator or hook needs to know whether it runs for this route.
        ...(flask
          ? {
              receiver: f.receiver,
              view: (/^\s*(?:async\s+)?def\s+(\w+)/m.exec(lines.slice(line, line + 20).join("\n")) || [])[1],
              decorators: viewDecorators(lines, line),
              text,
              rel: ctx.rel || "",
            }
          : {}),
      });
    }
    return out;
  },

  globalAuth(all) {
    if (/FastAPI\s*\([^)]*dependencies\s*=/.test(all)) return "an application-wide dependency";
    if (/APIRouter\s*\([^)]*dependencies\s*=/.test(all)) return "a router-wide dependency";
    if (/add_middleware\s*\(\s*\w*(Auth|Authentication|Security)\w*/i.test(all)) return "authentication middleware";
    return null;
  },

  routeAuth(r, all, texts = [all], ctx = {}) {
    if (r.receiver) {
      const flask = flaskRouteAuth(r, texts, ctx.rels || texts.map(() => ""));
      if (flask) return flask;
    }
    if (/dependencies\s*=/.test(r.declaration)) return "a route dependency";
    if (PY_AUTH_DEPENDENCY.test(r.context)) return "an auth dependency";
    const credential = [...r.context.matchAll(PY_HEADER_PARAM)].find((m) => namesACredential(m[1], PY_CREDENTIAL_HEADER_WORDS));
    if (credential) {
      const name = credential[1];
      const body = r.body || "";
      const referenced = new RegExp(`\\b${name}\\b`).test(body);
      if (referenced && PY_AUTH_REJECTION.test(body)) return "a credential header";
    }
    if (SIGNATURE_HEADER_PARAM.test(r.context) && verifiesSignature(all)) return "a verified request signature";
    return null;
  },
};

// ---------------------------------------------------------------------------------------------
// JavaScript / TypeScript -- Express, Fastify, NestJS
// ---------------------------------------------------------------------------------------------

// Two conditions keep this off things that are not routes. The path must start with `/`, and a
// comma must follow it -- meaning at least one more argument. Without the comma this matches
// `app.get("port")`, which is Express's *settings getter* and appears in almost every Express app;
// without the leading slash it matches `map.delete("key")` and `cache.get("user:1")`.
const JS_ROUTE_RE =
  /\b(\w+)\s*\.\s*(get|post|put|patch|delete|del|all|head|options)\s*\(\s*(['"`])(\/[^'"`\n]*)\3\s*,/g;
// A link of a chain (jsChainLinks) that is a route: a method and a path, then another argument.
const JS_LINK_ROUTE_RE = /\s*\.\s*(get|post|put|patch|delete|del|all|head|options)\s*\(\s*(['"`])(\/[^'"`\n]*)\2\s*,/y;

// Fastify's object form: `.route({ method: METHOD, url: PATH, preHandler: auth })`. Written with
// identifiers rather than literals for the reason given on the jsAdapter idiom below.
const JS_FASTIFY_ROUTE_RE = /\.\s*route\s*\(\s*\{([\s\S]{0,600}?)\}\s*\)/g;

// Express's chained form: `.route(PATH).get(handler).post(requireAuth, handler)`. Distinct
// from Fastify's `.route(` by taking a string rather than an object, and easy to miss entirely --
// the chained verbs carry no path of their own, so JS_ROUTE_RE never sees them.
const JS_CHAIN_ROUTE_RE = /\.\s*route\s*\(\s*(['"`])(\/[^'"`]*)\1\s*\)/g;
// One link of the chain, read from where the last one closed (comments are blanked by then). Each
// call is then read to its own closing parenthesis (callArgs), so a handler's body -- its `;`, its
// `)` -- is inside the call it belongs to and does not end the chain.
const JS_CHAIN_VERB_HEAD = /\s*\.\s*(get|post|put|patch|delete|all|head|options)\s*\(/y;

// NestJS controller methods. The path is optional -- a bare Post decorator with no argument means
// the controller's own base path --
// and auth is a decorator either on the method or on the class.
const JS_NEST_ROUTE_RE = /@(Get|Post|Put|Patch|Delete|All)\s*\(\s*(?:(['"`])([^'"`]*)\2)?\s*\)/g;

// Where the route call's own argument list ends: the `)` that closes it, counted from just after
// the path. It used to be the first `);`, which Go never writes -- so a Go route read the next two
// lines as well, and was credited with the handlers of the routes declared below it.
function callEnd(context) {
  let depth = 0;
  for (let k = 0; k < context.length; k++) {
    const ch = context[k];
    if (ch === "(" || ch === "[" || ch === "{") depth++;
    else if (ch === ")" || ch === "]" || ch === "}") {
      if (depth === 0) return k + 1;
      depth--;
    }
  }
  const semi = context.indexOf(");");
  return semi < 0 ? context.length : semi + 1;
}

// The identifiers a route hands its request to, e.g.
// `app.post('/webhook', express.raw({...}), handleWebhook)`. JS_ROUTE_RE stops at the comma after
// the path, so the handlers are in the route's trailing context, not in its declaration -- reading
// the declaration finds nothing at all, which is why an earlier attempt at this resolved no handler
// and reported a verified endpoint as open.
//
// Every bare identifier up to the closing paren is a candidate: Express takes a chain of
// middleware and the verifier may be any of them, not only the last.
function routeHandlerNames(context) {
  const call = context.slice(0, callEnd(context));
  // The optional receiver is what Go needs: `mux.HandleFunc("/lookup", s.handleLookup)` names its
  // handler as a method VALUE, and a pattern anchored on `[,\s(]` never sees past the dot. Both
  // routes of the first Go deliverable read as unauthenticated because of it -- including one that
  // reads Authorization and returns 401 -- so a supported language had been blind to the standard
  // net/http idiom the whole time.
  return [...call.matchAll(/(^|[,\s(])(?:([A-Za-z_$][\w$]*)\s*\.\s*)?([A-Za-z_$][\w$]*)\s*(?=[,)])/g)].map((m) => ({
    receiver: m[2] || null,
    name: m[3],
  }));
}

// The handler's own body, bounded by its braces. A fixed-size window instead of this read past the
// end of one handler into the next file -- the adapter searches a concatenation of every file in
// the language, so 2500 characters from an unauthenticated handler reached signature code that
// belonged to a different route, and reported the unauthenticated one as verified.
function functionBodyAt(text, start) {
  const open = text.indexOf("{", start);
  if (open === -1) return text.slice(start, start + 400);
  let depth = 0;
  for (let i = open; i < text.length && i < open + 20000; i++) {
    if (text[i] === "{") depth++;
    else if (text[i] === "}") {
      depth--;
      if (depth === 0) return text.slice(start, i + 1);
    }
  }
  return text.slice(start, open + 2500);
}

// An inline handler -- `app.post(PATH, (req, res) => { ... })` -- gives routeHandlerNames no
// identifier to resolve, so a route whose verification lives in an arrow body read as unverified.
// Confirmed by holding the logic constant and varying only the handler shape: named-and-guarded
// passed, named-with-the-guard-removed flagged (so the check is live in that shape), and
// inline-and-guarded flagged with the identical guard. Inline arrows are ordinary Express, and of
// the two directions this one is the false positive -- the direction that gets a gate switched off.
//
// The body is brace-matched from the arrow's own position rather than read out of `route.context`:
// that window is capped at 300 characters and 4 lines on purpose, so a long handler cannot drag an
// unrelated `auth` mention into the decision, and widening it would trade this false positive for
// that false negative.
// A parameter name is read from the first letter of its run of name characters, and not from each
// character of it: that read a long name once per character. And `function`'s
// optional star and name each take the space after them, so no two runs of space are adjacent.
export const INLINE_HANDLER_HEAD =
  /(?:\([^()]{0,200}\)|[A-Za-z_$](?<=(?:^|[^\w$])\d*.)[\w$]*)\s*=>\s*\{|function\s*(?:\*\s*)?(?:[A-Za-z_$]+\s*)?\([^()]{0,200}\)\s*\{/g;

// The extent of the route call itself. The search for inline bodies is bounded by the call's own
// closing paren so it cannot run into the next route: an earlier fixed-size window did exactly
// that and credited one route with signature code belonging to another.
function callExtent(text, startOfCall) {
  const open = text.indexOf("(", startOfCall);
  if (open === -1) return null;
  let depth = 0;
  for (let i = open; i < text.length && i < open + 20000; i++) {
    const c = text[i];
    if (c === "(") depth++;
    else if (c === ")") {
      depth--;
      if (depth === 0) return [open, i];
    }
  }
  return [open, Math.min(text.length, open + 20000)];
}

/** Bodies of every inline function expression passed to this route call. */
function inlineHandlerBodies(text, startOfCall, express = true) {
  const extent = callExtent(text, startOfCall);
  if (!extent) return [];
  const [open, close] = extent;
  // Up to the function the request stops at: one written after it never runs, so a check in it
  // is not this route's.
  const last = inlineFunctionCuts(text.slice(open + 1, close), express).cuts.find((c) => c[2]);
  const until = last ? open + 1 + last[1] : close;
  const bodies = [];
  let i = open;
  for (let guard = 0; guard < 12 && i < until; guard++) {
    INLINE_HANDLER_HEAD.lastIndex = 0;
    const m = INLINE_HANDLER_HEAD.exec(text.slice(i, until));
    if (!m) break;
    const headAt = i + m.index;
    const body = functionBodyAt(text, headAt);
    bodies.push(body);
    i = headAt + Math.max(body.length, 1);
  }
  return bodies;
}

// A Fastify option whose value is the route's own hook: an inline function there is the check itself.
const FASTIFY_HOOK_KEY = /\b(?:preHandler|onRequest|preValidation)\s*:\s*(?:\[[^\]]{0,200})?$/;

/**
 * A route call's arguments with each inline function in them -- `(req, res) => {...}`,
 * `async function (req, res) {...}`, an arrow with an expression body, one passed through a wrapper
 * such as `asyncHandler(...)` -- replaced by `function(){}`. What is left is what the route names
 * before and around its handler, which is where route middleware is read. A handler's body is code
 * the route runs after it is reached, and is judged as a handler (agent/auth-handler.mjs): read as
 * middleware, a `const currentUser = "system";` or an error string saying 'unauthorized' in its
 * first lines read as authentication. The value of a Fastify hook key is kept.
 *
 * The arguments of a route call run in the order written, so the text ends at the first inline
 * function that cannot pass the request on (lastInChain): what is written after it never runs.
 * `inOrder: false` is for Fastify's options object, whose keys are in no order.
 *
 * What is in a string or a regular expression is blanked: a word there names nothing
 * (`cors({ origin: 'requireAuth' })`, `url: '/auth/reset'`, `matches(/^bearer /)`).
 */
function withoutInlineFunctions(s, { inOrder = true, express = true } = {}) {
  const { m, cuts } = inlineFunctionCuts(s, express);
  let out = "";
  let at = 0;
  for (const [a, b, last] of cuts) {
    out += m.slice(at, a) + "function(){}";
    at = b;
    if (last && inOrder) return out;
  }
  return out + m.slice(at);
}

// JavaScript with the text of its strings and regular expressions turned to spaces, every position
// kept. Read by the lexer that knows a regular expression from a division, so a quote in
// `matches(/^[a-z' -]+$/i)` opens no string.
function jsWithoutLiterals(s) {
  const regexes = [];
  const spans = [...jsStringSpans(s, null, regexes), ...regexes].sort((a, b) => a[0] - b[0]);
  let out = "";
  let at = 0;
  for (const [from, to] of spans) {
    out += s.slice(at, from) + s.slice(from, to).replace(/[^\n]/g, " ");
    at = to;
  }
  return out + s.slice(at);
}

// The parameters of a function, as written between its parentheses: the name of each, or null for
// one that is a pattern. A rest parameter stands for the third and every one after it, whichever
// place it is written in.
function parameterNames(list) {
  const names = [];
  let depth = 0;
  let from = 0;
  // In a parameter's type, `<` and `>` hold the type's arguments, so a comma between them does not
  // end the parameter: `req: Request<Params, Body>` is one. The `>` of a function type's `=>` closes
  // nothing. Outside a type they are not counted, since a comparison in a default value
  // (`next = a < b ? f : g`) would hide the parameters after it. The type starts at the parameter's
  // `:` and ends at its `=`, if it has a default.
  let angle = 0;
  let part = "name";
  for (let i = 0; i <= list.length; i++) {
    const c = list[i];
    if (c === "(" || c === "[" || c === "{") depth++;
    else if (c === ")" || c === "]" || c === "}") depth--;
    else if (depth === 0 && part === "name" && c === ":") part = "type";
    else if (depth === 0 && part === "name" && c === "=") part = "default";
    else if (depth === 0 && part === "type" && c === "=" && list[i + 1] === ">") i++;
    else if (depth === 0 && part === "type" && c === "=" && angle === 0) part = "default";
    else if (depth === 0 && part === "type" && c === "<") angle++;
    else if (depth === 0 && part === "type" && c === ">") angle = Math.max(0, angle - 1);
    else if ((c === "," && depth === 0 && angle === 0) || i === list.length) {
      const one = list.slice(from, i);
      const rest = /^\s*\.\.\./.test(one);
      while (rest && names.length < 2) names.push(null);
      if (one.trim()) names.push(/^\s*(?:\.\.\.\s*)?([A-Za-z_$][\w$]*)/.exec(one)?.[1] ?? null);
      from = i + 1;
      part = "name";
    }
  }
  return names;
}

const usesName = (body, name, how) =>
  name != null && new RegExp(how.replaceAll("NAME", name.replace(/\$/g, "\\$"))).test(body);
// Not a property of the same name (`res.next`); a spread (`...args`) is a use.
const NAME_USED = "(?:(?<![\\w$.])|(?<=\\.\\.\\.))NAME(?![\\w$])";
// Called: `next()`. Or handed to something that can call it: `.catch(next)`, `run(ctx, next)`.
const NAME_CALLED = "(?<![\\w$.])NAME\\s*\\(";
const NAME_PASSED = "[(,]\\s*NAME\\s*[,)]";
// What Express handlers call the response, where the name is all there is to go by.
const RESPONSE_NAME = /^(?:res|resp|response|reply)$/;
const ENDS_RESPONSE = "(?<![\\w$.])NAME\\s*\\.\\s*(?:send|json|jsonp|end|render|redirect|sendStatus|sendFile|download|status)\\s*\\(";

/**
 * Whether an inline function among a route call's arguments is where the request stops: it has no
 * way to pass it to the argument after it. `path` is the brackets open around it, from the call's
 * own arguments inward.
 *
 * Express hands the next step to the third parameter; Koa and Hono to the second. So a function
 * passes the request on when it uses a parameter from the third on, or calls its second, which a
 * response is never. Outside Express (`express` false), one of two parameters also passes it on by
 * handing the second to something, unless that parameter is named as a response is: in Express it
 * is the response, and `(req, res) => remove(req, res)` is a handler that ends the request
 * somewhere else. One with four parameters is an Express error
 * handler, which a request that has not failed skips.
 *
 * Read only for a function that is itself an argument, or an element of an array that is. One
 * handed to a wrapper (`asyncHandler(fn)`) also has to end the response through its second
 * parameter, or hand on a second parameter named as a response is, since a callback
 * handed to another middleware (a validator's, a key generator's) is not the route's handler. A
 * function inside an object literal is an option of whatever takes the object, and is never where
 * the request stops.
 */
function lastInChain(path, params, body, express) {
  // Parameters that could not be found say nothing, and the arguments after are still read.
  if (params === null || params.length >= 4 || path.includes("{")) return false;
  if (params.slice(2).some((p) => usesName(body, p, NAME_USED))) return false;
  if (usesName(body, params[1], NAME_CALLED)) return false;
  const response = RESPONSE_NAME.test(params[1] ?? "");
  if (params.length === 2 && !express && !response && usesName(body, params[1], NAME_PASSED)) return false;
  if (!path.includes("(")) return true;
  if (usesName(body, params[1], ENDS_RESPONSE)) return true;
  return response && usesName(body, params[1], NAME_PASSED);
}

// Each inline function in a route call's arguments: where it starts and ends, and whether the
// request stops at it.
function inlineFunctionCuts(s, express = true) {
  const m = jsWithoutLiterals(s);
  const cuts = [];
  // Which kinds of bracket are open at each index: read once, on the first function found, so a
  // long run of functions is not read from its start for each.
  let kinds = null;
  const pathTo = (index) => {
    if (!kinds) {
      kinds = new Uint8Array(m.length + 1);
      const open = [];
      const count = { "(": 0, "[": 0, "{": 0 };
      for (let i = 0; i < m.length; i++) {
        kinds[i] = (count["("] ? 1 : 0) | (count["{"] ? 2 : 0);
        const c = m[i];
        if (c === "(" || c === "[" || c === "{") count[open[open.length] = c]++;
        else if (c === ")" || c === "]" || c === "}") count[open.pop()]--;
      }
      kinds[m.length] = (count["("] ? 1 : 0) | (count["{"] ? 2 : 0);
    }
    return (kinds[index] & 1 ? "(" : "") + (kinds[index] & 2 ? "{" : "");
  };
  const closeFrom = (open) => {
    let depth = 0;
    for (let i = open; i < m.length; i++) {
      const c = m[i];
      if (c === "(" || c === "[" || c === "{") depth++;
      else if (c === ")" || c === "]" || c === "}") {
        depth--;
        if (depth === 0) return i + 1;
      }
    }
    return m.length;
  };
  // An expression body runs to the comma or bracket that ends the argument it is.
  const expressionEnd = (from) => {
    let depth = 0;
    for (let i = from; i < m.length; i++) {
      const c = m[i];
      if (c === "(" || c === "[" || c === "{") depth++;
      else if (c === ")" || c === "]" || c === "}") {
        if (depth === 0) return i;
        depth--;
      } else if (c === "," && depth === 0) return i;
    }
    return m.length;
  };
  const head = /=>|\bfunction\b/g;
  let h;
  while ((h = head.exec(m))) {
    let start;
    let end;
    let params;
    let body;
    if (h[0] === "=>") {
      let j = h.index - 1;
      while (j >= 0 && /\s/.test(m[j])) j--;
      // `(req: Request): Promise<void> =>`: the parameters are before the return type.
      const typed = /\)\s*:[^=;{}()]{1,200}$/.exec(m.slice(Math.max(0, h.index - 220), h.index));
      if (typed) j = h.index - typed[0].length;
      if (m[j] === ")") {
        // A parameter list is short. Unbounded, a long run of `)=>` walked back to the start from
        // every arrow in it; one with no `(` near enough is cut from the arrow.
        const close = j;
        let depth = 0;
        for (; j >= 0 && close - j < 1000; j--) {
          if (m[j] === ")") depth++;
          else if (m[j] === "(" && --depth === 0) break;
        }
        start = j >= 0 && m[j] === "(" && depth === 0 ? j : h.index;
        params = start < h.index ? parameterNames(m.slice(start + 1, close)) : null;
      } else {
        while (j >= 0 && /[\w$]/.test(m[j])) j--;
        start = j + 1;
        // One parameter, bare: nothing to pass the request on with.
        params = [];
      }
      let b = h.index + 2;
      while (b < m.length && /\s/.test(m[b])) b++;
      end = m[b] === "{" ? closeFrom(b) : expressionEnd(b);
      body = m.slice(b, end);
    } else {
      start = h.index;
      const open = m.indexOf("(", h.index);
      if (open < 0) break;
      const closed = closeFrom(open);
      const brace = m.indexOf("{", closed);
      end = brace < 0 ? m.length : closeFrom(brace);
      params = parameterNames(m.slice(open + 1, closed - 1));
      body = brace < 0 ? "" : m.slice(brace, end);
    }
    // `onRequest: async (req) => ...`: the key is read past the `async`.
    const async = /\basync\s+$/.exec(m.slice(Math.max(0, start - 12), start));
    if (async) start -= async[0].length;
    if (!FASTIFY_HOOK_KEY.test(m.slice(Math.max(0, start - 240), start))) {
      cuts.push([start, end, lastInChain(pathTo(start), params, body, express)]);
    }
    head.lastIndex = Math.max(end, h.index + h[0].length);
  }
  return { m, cuts };
}

// A request being made has the same shape as a route being declared: `api.post("/api/groups", {...})`
// is `app.post(PATH, handler)` to JS_ROUTE_RE. Redash's Playwright helpers made 37 such calls and
// every one was reported as an open route. Two things tell them apart without knowing the receiver:
//
//   - the call's value is waited for (`await`, `yield`, `.then(`). A declaration returns the app,
//     and nothing awaits it; a request returns the response, which is the reason for making it.
//   - nothing after the path can be a handler: every argument is a string, number or object or
//     array literal with no function in it. Express refuses such a route at startup ("argument
//     handler must be a function", 5.2.1), and Hono accepts it and answers every request with a 500
//     (4.12.33), so in neither does it serve anything. An object holding a function or a `handler`
//     key is Fastify's options form and is kept.
//
// Not caught: `api.post("/x", payload)` neither awaited nor chained -- `payload` could be a handler.

// The comma-separated parts of `s` from `from`, up to the bracket that closes the list (its index is
// `.end`, or -1 if none does). Quote-aware, so a comma or a paren inside a string splits nothing.
function topLevelParts(s, from = 0) {
  const parts = [];
  let depth = 0;
  let quote = null;
  let start = from;
  parts.end = -1;
  for (let i = from; i < s.length && i < from + 20000; i++) {
    const c = s[i];
    if (quote) {
      if (c === "\\") i++;
      else if (c === quote) quote = null;
    } else if (c === "'" || c === '"' || c === "`") quote = c;
    else if (c === "(" || c === "[" || c === "{") depth++;
    else if (c === ")" || c === "]" || c === "}") {
      if (depth === 0) {
        parts.end = i;
        break;
      }
      depth--;
    } else if (c === "," && depth === 0) {
      parts.push(s.slice(start, i).trim());
      start = i + 1;
    }
  }
  parts.push(s.slice(start, parts.end < 0 ? undefined : parts.end).trim());
  const out = parts.filter(Boolean);
  out.end = parts.end;
  return out;
}

function isDataLiteral(p) {
  if (/^(['"`])[\s\S]*\1$/.test(p) || /^-?\d[\d_.]*$/.test(p) || /^(?:true|false|null|undefined)$/.test(p)) return true;
  if (p.startsWith("{") && p.endsWith("}")) return !/=>|\bfunction\b|\bhandler\b/.test(p);
  if (p.startsWith("[") && p.endsWith("]")) return topLevelParts(p.slice(1, -1)).every(isDataLiteral);
  return false;
}

function isRequestNotRoute(text, m) {
  // The receiver may be reached through others: `await this.api.post(...)`, `await page.request.get(...)`.
  if (/\b(?:await|yield)\s+(?:[\w$]+\s*\??\.\s*)*$/.test(text.slice(Math.max(0, m.index - 80), m.index))) return true;
  const after = topLevelParts(text, m.index + m[0].length);
  if (after.end < 0) return false;
  if (/^\s*\.\s*(?:then|catch|finally)\s*\(/.test(text.slice(after.end + 1, after.end + 40))) return true;
  return after.every(isDataLiteral);
}

/**
 * Every handler body this route actually runs: the inline functions passed to the route call, plus
 * the body of each handler it names.
 *
 * Shared by the signature and credential checks on purpose. They were written separately, and the
 * credential one resolved handlers by identifier only -- so an inline arrow, which has no
 * identifier, was judged unauthenticated while the identical guard in a named middleware passed.
 * That is the same defect the signature check had fixed one commit earlier, one path over, and
 * keeping one resolver is what stops it being fixed twice and regressed once.
 */
function routeHandlerBodies(route, all) {
  // Read once per route: the declared checks and the in-handler reader both ask.
  if (route.bodiesRead) return route.bodiesRead;
  const bodies = [...(route.inlineBodies || [])];
  // The text of the file each body came from, index for index: a name in a body is resolved there,
  // not in the route's file, which may declare an unrelated one of the same name.
  const texts = bodies.map(() => route.home?.file?.text ?? null);
  // A framework route names its handler in the declaration; a hand-rolled dispatch branch just
  // calls it, and the guard may be another call or two down. Expanded against `all` rather than the
  // declaring file, because the chain crosses files as a matter of course.
  const home = route.home;
  if (route.followChain && home) {
    for (const seed of route.inlineBodies || []) bodies.push(...reachableBodies(seed, home, texts));
  }
  // Each named handler's own body, not the whole corpus: a project that verifies a signature
  // somewhere must not thereby mark every route protected. A first attempt did exactly that and
  // reported an unauthenticated support endpoint as safe, which is worse than missing one. The name
  // is resolved from the route's own file, as the language resolves it (handler-names.mjs).
  for (const { name, receiver } of home ? routeHandlerNames(route.context) : []) {
    // `func handleX(` and `func (s *Server) handleX(` alike. Without the receiver form the body of
    // every Go method handler went unread, so no credential check inside one could be seen.
    const found = home.go ? goResolve(name, receiver, home.file, home.project) : jsResolve(name, receiver, home.file, home.project);
    if (found) {
      bodies.push(functionBodyAt(found.file.text, found.at));
      texts.push(found.file.text);
    }
  }
  route.bodiesRead = bodies;
  route.bodyTexts = texts;
  return bodies;
}

// A credential arriving in a header, read from the request inside the handler.
const JS_CREDENTIAL_HEADER_PROPERTY = /req\.headers\.(?:authorization|apikey|api_?key)s?(?![\w$])/i;
const JS_HEADER_BY_LITERAL = /req\.headers\s*\[\s*['"`]([^'"`]*)['"`]\s*\]|req\.get\s*\(\s*['"`]([^'"`]*)['"`]\s*\)/gi;
const JS_CREDENTIAL_HEADER_WORDS = "key|token|secret|auth|authn|authz|authorization|authentication";
const readsCredentialHeader = (body) =>
  JS_CREDENTIAL_HEADER_PROPERTY.test(body) ||
  [...body.matchAll(JS_HEADER_BY_LITERAL)].some((m) => namesACredential(m[1] ?? m[2], JS_CREDENTIAL_HEADER_WORDS));

// The handler refusing the request. Without this a handler that merely reads the header would count,
// which is the `Depends(get_db)` mistake in another language: a value is not a control until
// something acts on it.
const JS_AUTH_REJECTION =
  /\.status\s*\(\s*(?:401|403)\b|\.sendStatus\s*\(\s*(?:401|403)\b|\bUnauthorized\b|\bForbidden\b|\bthrow\b/;

// The same reads with the header's name in a constant: `req.get(API_KEY_HEADER)`. The constant is
// resolved in the file the handler's body is in, declared there as a string, and its value has to name
// a credential as the literal form's does. One imported from elsewhere is not resolved.
const JS_HEADER_BY_NAME = /req\.headers\s*\[\s*([A-Za-z_$][\w$]*)\s*\]|req\.get\s*\(\s*([A-Za-z_$][\w$]*)\s*\)/g;

// A refusal that says what it refuses: a 401 or 403 given as the response's status, or an error named
// for one (`UnauthorizedError`, `ForbiddenException`, `Unauthorized()`). Read in code with its strings
// blanked: `log.warn('forbidden')` or `metrics.inc('401')` in the branch is not a refusal.
const JS_AUTH_STATUS =
  /\.\s*(?:status|sendStatus|writeHead|code)\s*\(\s*(?:401|403)\b|\bstatus(?:Code)?\s*[:=]\s*(?:401|403)\b|\bnew\s+[A-Za-z_$][\w$]*\s*\(\s*(?:401|403)\b|\b(?:createError|httpErrors?|abort)\s*\(\s*(?:401|403)\b|\bUnauthori[sz]ed\w*|\bForbidden\w*|\b(?:UNAUTHORIZED|FORBIDDEN)\b/;

/** The index after the bracket that closes the one at `open`, in masked text. */
function closingAfter(masked, open) {
  let depth = 0;
  for (let i = open; i < masked.length; i++) {
    const c = masked[i];
    if (c === "(" || c === "[" || c === "{") depth++;
    else if ((c === ")" || c === "]" || c === "}") && --depth === 0) return i + 1;
  }
  return masked.length;
}

/**
 * Does the handler refuse, with a 401 or 403, in a branch whose condition reads the header a constant
 * names? A read of the header and a refusal somewhere in the body are not tied together: the value may
 * be a cache key, and the `throw` may be for a bad query parameter. So the refusal has to be in an
 * `if` whose condition uses the value -- the read itself, or the variable it was assigned to -- and
 * has to say it is one.
 */
function guardedByConstantHeader(body, fileText) {
  if (!fileText) return false;
  const masked = maskStrings(body, "brace");
  for (const m of masked.matchAll(JS_HEADER_BY_NAME)) {
    const constant = m[1] || m[2];
    const declared = new RegExp(`\\b(?:const|let|var)\\s+${constant.replace(/\$/g, "\\$")}\\s*=\\s*(['"\`])([^'"\`\\n]{0,200})\\1`).exec(fileText);
    if (!declared || !namesACredential(declared[2], JS_CREDENTIAL_HEADER_WORDS)) continue;
    const holder = /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:await\s+)?$/.exec(masked.slice(Math.max(0, m.index - 120), m.index))?.[1];
    // The value carries into what is computed from it: `const ok = verify(expected, key)` holds it
    // too, so `if (!ok) throw new UnauthorizedError()` refuses on it. Followed a few assignments deep.
    const holders = new Set(holder === undefined ? [] : [holder]);
    const mentions = (text) => [...holders].some((h) => new RegExp(`(?<![\\w$.])${h.replace(/\$/g, "\\$")}(?![\\w$])`).test(text));
    const after = masked.slice(m.index);
    for (let round = 0; round < 3 && holders.size; round++) {
      const before = holders.size;
      for (const a of after.matchAll(/(?<![\w$.])([A-Za-z_$][\w$]*)\s*=(?![=>])([^;\n]*)/g)) {
        if (!holders.has(a[1]) && mentions(a[2])) holders.add(a[1]);
      }
      if (holders.size === before) break;
    }
    const uses = (cond) =>
      [...cond.matchAll(JS_HEADER_BY_NAME)].some((r) => (r[1] || r[2]) === constant) || mentions(cond);
    for (const f of masked.matchAll(/\bif\s*\(/g)) {
      const open = f.index + f[0].length - 1;
      const close = closingAfter(masked, open);
      if (holder !== undefined && f.index < m.index) continue;
      if (!uses(masked.slice(open + 1, close - 1))) continue;
      let b = close;
      while (b < masked.length && /\s/.test(masked[b])) b++;
      let end;
      if (masked[b] === "{") end = closingAfter(masked, b);
      else {
        const stop = /[;\n]/.exec(masked.slice(b));
        end = stop ? b + stop.index : masked.length;
      }
      if (JS_AUTH_STATUS.test(masked.slice(b, end))) return true;
    }
  }
  return false;
}

/** Does the handler this route runs read a credential from the request and refuse without it? */
function handlerChecksCredential(route, all) {
  for (const [i, body] of routeHandlerBodies(route, all).entries()) {
    if (readsCredentialHeader(body) && JS_AUTH_REJECTION.test(body)) return true;
    if (guardedByConstantHeader(body, route.bodyTexts?.[i])) return true;
  }
  return false;
}

/** Does the handler this route names actually verify a signature? */
function handlerVerifiesSignature(route, all) {
  if (!verifiesSignature(all)) return false;              // nothing in the project verifies anything
  const bodies = routeHandlerBodies(route, all);
  if (bodies.length === 0) return false;
  for (const body of bodies) {
    // Constructing an HMAC, not merely comparing in constant time. timingSafeEqual on its own is
    // how any secret should be compared -- a support API key included -- so accepting it as
    // evidence of a *signature* labels a key check as signature verification. The verdict is the
    // same either way; the reason given to the reader is not.
    if (/verif\w*signature|checkSignature|validateSignature/i.test(body)) return true;
    if (/\bcreateHmac\s*\(|\bhmac\.new\s*\(|OpenSSL::HMAC|hmac\.New\s*\(/.test(body)) return true;
  }
  return false;
}


// --- routing without a framework -------------------------------------------
// A deliverable served a webhook endpoint, a health endpoint and a support lookup from a single
// node:http handler -- `req.method === "POST" && url.pathname === "/webhooks/payment-provider"` --
// and this check, which knows Express, Fastify, Nest and the Python decorators, found no routes at
// all. It said so honestly and blocked nothing, which is the correct behaviour for an unreadable
// project and still meant a blocking security check contributed nothing to that run. Zero
// dependencies is a defensible choice and must not buy exemption from the auth gate.
const NODE_HTTP_DISPATCH =
  /\b(?:req|request)\.method\s*===?\s*["'`](GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)["'`]([\s\S]{0,300}?)\)\s*\{/gi;
const PATHNAME_LITERAL = /\b(?:pathname|path|url)\s*===?\s*["'`](\/[^"'`]*)["'`]/gi;
// `const m = ROUTE_RE.exec(url.pathname)` followed by `if (req.method === "GET" && m)`.
const REGEX_MATCH_BINDING = /(?:const|let|var)\s+(\w+)\s*=\s*(\w+)\s*\.\s*(?:exec|match)\s*\(/g;

// The literal prefix of a path regex, with each capture group named as a parameter:
// /^\/callbacks\/([^/]+)$/ -> /callbacks/:param. Enough to judge whether the route is open by
// convention and to name it in a finding; it is not a router.
function pathFromRegexSource(src) {
  const body = src.replace(/^\//, "").replace(/\/[gimsuy]*$/, "").replace(/^\^/, "").replace(/\$$/, "");
  const out = body.replace(/\(\?:[^)]*\)|\([^)]*\)/g, ":param").replace(/\\\//g, "/");
  return /^\//.test(out) ? out : `/${out}`;
}


const MAX_CALL_DEPTH = 3;
const MAX_BODIES = 40;

/** The starting body plus every body reachable from it by name, to a bounded depth, each call
 * resolved from the file the calling body is in, as the route's own handler is. */
function reachableBodies(startBody, home, texts = []) {
  const bodies = [startBody];
  texts.push(home.file.text);
  const seen = new Set();
  let frontier = [{ body: startBody, file: home.file }];
  for (let depth = 0; depth < MAX_CALL_DEPTH && bodies.length < MAX_BODIES; depth++) {
    const next = [];
    for (const { body: b, file } of frontier) {
      // Bare calls and method calls alike: the guard may sit behind `service.receive(...)`.
      for (const m of b.matchAll(/(?:([A-Za-z_$][\w$]*)\s*\.\s*)?\b([A-Za-z_$][\w$]*)\s*\(/g)) {
        const [, receiver, name] = m;
        if (RESERVED_CALL.test(name)) continue;
        const found = jsResolve(name, receiver || null, file, home.project);
        if (!found) continue;
        const key = `${found.file.rel}\0${found.at}`;
        if (seen.has(key)) continue;
        seen.add(key);
        const body = functionBodyAt(found.file.text, found.at);
        bodies.push(body);
        texts.push(found.file.text);
        next.push({ body, file: found.file });
        if (bodies.length >= MAX_BODIES) return bodies;
      }
    }
    frontier = next;
  }
  return bodies;
}

// Language and library names that are never a handler, kept out so the walk spends its budget on
// the project's own code.
const RESERVED_CALL =
  /^(if|for|while|switch|catch|return|typeof|await|new|function|require|import|Promise|Object|Array|String|Number|Boolean|JSON|Math|Date|Error|Buffer|Map|Set|console|process|parseInt|parseFloat|test|expect|describe|it)$/;

function nodeHttpRoutes(text, lineAt, quoted = () => false) {
  const out = [];
  NODE_HTTP_DISPATCH.lastIndex = 0;
  let m;
  while ((m = NODE_HTTP_DISPATCH.exec(text))) {
    if (quoted(m.index)) continue;
    const method = m[1].toUpperCase();
    const condition = m[2];
    const blockStart = m.index + m[0].length - 1;
    const body = functionBodyAt(text, blockStart);

    const paths = [...condition.matchAll(PATHNAME_LITERAL)].map((p) => p[1]);

    // A path held in a regex constant, reached through a match binding named in the condition.
    if (paths.length === 0) {
      const before = text.slice(Math.max(0, m.index - 400), m.index);
      REGEX_MATCH_BINDING.lastIndex = 0;
      let b;
      while ((b = REGEX_MATCH_BINDING.exec(before))) {
        if (!new RegExp(`\\b${b[1]}\\b`).test(condition)) continue;
        // Greedy to the LAST slash on the line: a path regex almost always contains a character
        // class like [^/], and a scanner that stops at the first unescaped slash truncated
        // /^\/callbacks\/([^/]+)$/ into "/callbacks/([^".
        const decl = new RegExp(`(?:const|let|var)\\s+${b[2]}\\s*=\\s*(/.*/[gimsuy]*)\\s*;?[ \\t]*$`, "m").exec(text);
        if (decl) paths.push(pathFromRegexSource(decl[1]));
      }
    }
    if (paths.length === 0) continue;

    // Every function this branch reaches, not only the one it calls directly. Without following the
    // chain, a correct deliverable read as unprotected: the branch calls handleWebhook, which calls
    // webhookService.receive, which is where verifySignature lives. Reporting that route as having
    // no signature check would be a false positive in a blocking gate, which destroys work rather
    // than merely missing something. Bounded in depth and count so this stays a lookup, not an
    // interpreter.
    // Only the branch body here. The chain is followed later, against the whole-language corpus:
    // this function sees one file, and the handler it calls routinely lives in another --
    // handleWebhook is in app.js, the receive() that verifies the signature is in webhookService.js.
    const bodies = [body];

    for (const route of paths) {
      out.push({
        method,
        route,
        declaration: m[0],
        context: condition,
        inlineBodies: bodies,
        followChain: true,
        line: lineAt(m.index),
      });
    }
  }
  return out;
}

// `.use(...)` authentication middleware, for one route. A route placed on an object (`app.get`,
// `router.post`) is reached only by middleware registered before it, on its object or on every mount
// of its router. A NestJS route by the `.use` of the app NestFactory.create makes, which Nest runs
// before every route it maps; any other route not placed (Fastify's, or one in a file that imports
// Fastify or NestJS) by the `.use` of its own instance before it (agent/js-middleware-order.mjs).
const useIndexes = new WeakMap();
function useCredit(r, all, texts, ctx) {
  if (!r.object && !r.unplaced) return null;
  if (!useIndexes.has(texts)) {
    useIndexes.set(texts, middlewareIndex(texts.map((text, i) => ({ rel: ctx.rels?.[i] ?? String(i), text }))));
  }
  const index = useIndexes.get(texts);
  if (r.unplaced) {
    const { nest, object, offset, rel } = r.unplaced;
    if (nest) return index.nestWide() ? "app-wide authentication middleware" : null;
    const at = object ? index.sameInstance(rel, object, offset) : null;
    return at ? `authentication middleware registered before it (${at})` : null;
  }
  const at = index.creditFor(r.rel, r.object, r.offset, r.route);
  return at ? `authentication middleware registered before it (${at})` : null;
}

const jsAdapter = {
  name: "JavaScript/TypeScript",
  extensions: [".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"],
  // Every comment, wherever it starts on its line, read by the same lexer that finds strings.
  comments: { code: jsCodeOnly },
  // The example deliberately writes the path as an identifier rather than a quoted literal: this
  // string is source text in a file this same check may walk, and a quoted path followed by a
  // comma is exactly what JS_ROUTE_RE matches. Documenting a route shape must not declare one.
  idiom:
    "middleware on the route (`app.post(path, requireAuth, handler)`), an app-wide `app.use(requireAuth)` registered before the routes and routers it covers, a Fastify `preHandler`/`onRequest` hook, or a NestJS `@UseGuards(...)`",
  idioms: {
    // Express runs middleware in the order it is registered: an `app.use(requireAuth)` after
    // `app.use(prefix, router)` never runs for that router's routes.
    Express:
      "middleware on the route (`app.post(path, requireAuth, handler)`), or an app-wide `app.use(requireAuth)` registered before the routes and routers it covers (`app.use(requireAuth)`, then `app.use(prefix, router)`)",
    Fastify:
      "a `preHandler` or `onRequest` hook on the route, or an app-wide `onRequest` hook given a named authentication function",
    NestJS: "`@UseGuards(...)` on the controller class or on the route's method",
  },
  frameworkOf: (text, texts) => frameworkIn(text, texts, JS_FRAMEWORKS),

  routes(text, texts = [text], ctx = {}) {
    // NestJS and Fastify routes are not placed, nor those of a file that imports either alongside
    // express: see useCredit.
    const own = JS_FRAMEWORKS.filter(([, re]) => re.test(text)).map(([name]) => name);
    const fw = own.length ? null : frameworkIn(text, texts, JS_FRAMEWORKS);
    const unplaced = own.some((n) => n !== "Express") || fw === "NestJS" || fw === "Fastify";
    // Whether a handler's second parameter is Express's response, and not the next step as it is in
    // Koa and Hono: the file names Express and neither of those, or names no framework in a project
    // whose one framework is Express and where no file names either.
    const express = own.length
      ? own.includes("Express") && !JS_SECOND_PARAMETER_IS_NEXT.test(text)
      : fw === "Express" && !secondParameterIsNextIn(texts);
    const placed = (object, offset) => (object && ctx.rel && !unplaced ? { object, offset, rel: ctx.rel } : {});
    // Not placed: a NestJS route by Nest's own `.use`, any other by its instance's (useCredit).
    const notPlaced = (object, offset, nest = false) => (ctx.rel ? { unplaced: { nest, object, offset, rel: ctx.rel } } : {});
    const lines = text.split("\n");
    const lineAt = (index) => text.slice(0, index).split("\n").length;
    const out = [];
    const spans = jsStringSpans(text);
    const quoted = (index) => inSpans(spans, index);

    const koa = koaIn(text, texts);
    // A `del` in a file Koa is the project's and not the file's: kept once all is read (below).
    const held = [];
    const vouched = new Set();
    // One route call: `m` matched from the call's name (or its link's `.`) to the comma after the path.
    const route = (m, object, verb, path) => {
      // Everything from the path to the end of the call is where route middleware lives. Bounded
      // so a long handler body cannot drag an unrelated `auth` mention into the decision.
      // And bounded by the call's closing parenthesis: the line after the route is not its middleware,
      // and an `app.use(requireAuth)` there is registered after the route and never runs for it.
      const open = m.index + m[0].indexOf("(");
      const args = callArgs(text, open);
      const start = m.index + m[0].length;
      // An inline handler's body is not middleware: it is taken out before the window is cut.
      const tail = withoutInlineFunctions(text.slice(start, args === null ? start + 300 : open + 2 + args.length), { express })
        .slice(0, 300)
        .split("\n")
        .slice(0, 4)
        .join("\n");
      if (verb === "del" && koa === "project") held.push({ at: out.length, object, args: args ?? text.slice(open + 1, open + 301) });
      else if (object) vouched.add(object);
      out.push({
        method: verb === "del" ? "DELETE" : verb.toUpperCase(),
        route: path,
        declaration: m[0].trim(),
        context: tail,
        inlineBodies: inlineHandlerBodies(text, m.index, express),
        line: lineAt(m.index),
        // Where it is registered, for the middleware registered before it (js-middleware-order.mjs).
        ...placed(object, m.index),
        ...(unplaced ? notPlaced(object, m.index) : {}),
      });
    };

    // A call that is not a route, and so begins no chain of routes: a request (`api.get('/x', {...})`).
    const notRoutes = new Set();
    JS_ROUTE_RE.lastIndex = 0;
    let m;
    while ((m = JS_ROUTE_RE.exec(text))) {
      if (quoted(m.index) || (m[2] === "del" && !koa) || isRequestNotRoute(text, m)) {
        notRoutes.add(m.index);
        continue;
      }
      route(m, m[1], m[2], m[4]);
    }

    // The routes chained after a route, a `.use` or a router being made, each with its own path:
    // `app.get('/a', h).delete('/u/:id', h2)`, Hono's `new Hono().get('/a', h).delete(...)`.
    for (const link of jsChainLinks(text)) {
      // A chain written in a string has no closed call (bracketCloses), and so no links.
      if (notRoutes.has(link.head)) continue;
      JS_LINK_ROUTE_RE.lastIndex = link.at;
      const l = JS_LINK_ROUTE_RE.exec(text);
      if (!l || (l[1] === "del" && !koa)) continue;
      const lm = Object.assign([text.slice(link.at, l.index + l[0].length)], { index: link.at });
      if (isRequestNotRoute(text, lm)) continue;
      route(lm, link.object, l[1], l[3]);
    }

    // A `del` that only the project makes Koa's is a route when it hands a Koa handler written in
    // place, or when its object makes another route or a `.use` in the file: a helper's
    // `store.del('/sessions/x', cb)` does neither.
    if (held.length) {
      JS_USE_CALL_RE.lastIndex = 0;
      while ((m = JS_USE_CALL_RE.exec(text))) if (!quoted(m.index)) vouched.add(m[1]);
      const drop = new Set(held.filter((h) => !JS_KOA_HANDLER.test(h.args) && !vouched.has(h.object)).map((h) => h.at));
      if (drop.size) {
        const kept = out.filter((_, i) => !drop.has(i));
        out.length = 0;
        out.push(...kept);
      }
    }

    out.push(...nodeHttpRoutes(text, lineAt, quoted));

    JS_FASTIFY_ROUTE_RE.lastIndex = 0;
    while ((m = JS_FASTIFY_ROUTE_RE.exec(text))) {
      if (quoted(m.index)) continue;
      const body = m[1];
      const url = body.match(/\burl\s*:\s*(['"`])(\/[^'"`]*)\1/);
      const method = body.match(/\bmethod\s*:\s*(['"`])(\w+)\1/);
      if (!url) continue;
      const options = withoutInlineFunctions(body, { inOrder: false });
      out.push({
        method: method ? method[2].toUpperCase() : "ANY",
        route: url[2],
        // The `handler`'s body is not one of its hooks, and is not read as one.
        declaration: options,
        context: options,
        line: lineAt(m.index),
        framework: "Fastify",
        ...notPlaced(/([A-Za-z_$][\w$]*)\s*\.\s*$/.exec(text.slice(Math.max(0, m.index - 80), m.index + 1))?.[1], m.index),
      });
    }

    JS_CHAIN_ROUTE_RE.lastIndex = 0;
    while ((m = JS_CHAIN_ROUTE_RE.exec(text))) {
      if (quoted(m.index)) continue;
      const route = m[2];
      const line = lineAt(m.index);
      const object = /([A-Za-z_$][\w$]*)\s*$/.exec(text.slice(Math.max(0, m.index - 80), m.index))?.[1];
      let at = m.index + m[0].length;
      let v;
      for (JS_CHAIN_VERB_HEAD.lastIndex = at; (v = JS_CHAIN_VERB_HEAD.exec(text)); JS_CHAIN_VERB_HEAD.lastIndex = at) {
        const open = v.index + v[0].length - 1;
        const args = callArgs(text, open);
        // A call that never closes is still a route: it is judged from its first lines, as an
        // unclosed `app.get(` is, rather than dropped, and the chain ends with it.
        const inner = args === null ? text.slice(open + 1, open + 301) : args;
        // Less its inline functions: what the call names before and around its handler.
        const context = withoutInlineFunctions(inner, { express }).slice(0, 300).split("\n").slice(0, 4).join("\n");
        // Each verb carries its own middleware list, so they are judged separately -- the whole
        // point of this check is that `.get(handler).post(requireAuth, handler)` is a gap.
        out.push({
          method: v[1].toUpperCase(),
          route,
          declaration: text.slice(v.index, open + 1).trim(),
          context,
          inlineBodies: inlineHandlerBodies(text, v.index, express),
          line,
          ...placed(object, m.index),
          ...(unplaced ? notPlaced(object, m.index) : {}),
        });
        if (args === null) break;
        at = open + args.length + 2;
      }
    }

    JS_NEST_ROUTE_RE.lastIndex = 0;
    while ((m = JS_NEST_ROUTE_RE.exec(text))) {
      if (quoted(m.index)) continue;
      const line = lineAt(m.index);
      // Guards sit above the route decorator, below it, or above the class. TypeScript applies a
      // method's decorators in any order, and `@Get()` then `@UseGuards(...)` read as open when only
      // the lines above were read. Below means the decorators down to the method itself.
      const before = lines.slice(Math.max(0, line - 4), line);
      const after = [];
      for (let j = line; j < lines.length && after.length < 6 && /^\s*@/.test(lines[j]); j++) after.push(lines[j]);
      out.push({
        method: m[1].toUpperCase(),
        route: m[3] ? (m[3].startsWith("/") ? m[3] : `/${m[3]}`) : "/",
        declaration: m[0],
        context: [...before, ...after].join("\n"),
        line,
        framework: "NestJS",
        ...notPlaced(null, m.index, true),
      });
    }

    return out;
  },

  globalAuth(all, texts = [all], ctx = {}) {
    // `.use(...)` middleware is judged route by route, by where it is registered (routeAuth below).
    // Not in an autoload `autohooks` file, whose hooks reach only its own directory: they are judged
    // route by route (authentication-fastify.mjs), and read here they credited every route in the project.
    const appWide = texts.filter((_, i) => !AUTOHOOKS_FILE.test(path.posix.basename(ctx.rels?.[i] || ""))).join("\n");
    if (/addHook\s*\(\s*(['"`])(onRequest|preHandler|preValidation)\1\s*,[^)]{0,120}?(auth|jwt|verify|token)/i.test(appWide)) {
      return "a Fastify authentication hook";
    }
    // The whitespace after a decorator's name belongs to its argument list only when there is one.
    // Written `@\w+\s*(?:\(...\))?\s*`, the two \s* could split each run of spaces between them,
    // and a dozen decorators with no class after them held the gate for hours (found by CodeQL's
    // js/redos, run against this repository).
    if (/@UseGuards\s*\([^)]*\)\s*(?:@\w+(?:\s*\([^)]*\))?\s*)*export\s+class/.test(all)) {
      return "a controller-wide guard";
    }
    return null;
  },

  family: "brace",
  handlerBodies(r, all) {
    return routeHandlerBodies(r, all);
  },

  routeAuth(r, all, texts = [all], ctx = {}) {
    const used = useCredit(r, all, texts, ctx);
    if (used) return used;
    if (/@UseGuards\s*\(/.test(r.context)) return "a route guard";
    // A machine sender proves identity by signing the payload, not with a bearer token. Taught to
    // the Python adapter after a webhook receiver was wrongly reported open, and not to this one,
    // so the next receiver -- TypeScript -- was wrongly reported open too.
    //
    // Resolved per route rather than file-wide. A first attempt accepted any route in a project
    // that verified a signature anywhere, which marked an unauthenticated support endpoint as
    // protected: worse than the false positive it replaced, because a gate that invents protection
    // is more dangerous than one that misses it. Express handlers are named imports, so the route
    // names its handler and the handler's body is what has to do the verifying.
    if (handlerVerifiesSignature(r, all)) return "a verified request signature";
    // Resolved through the same bodies as the signature check. Without this an inline arrow that
    // reads a credential header and refuses without it was reported open, while the identical guard
    // moved into a named middleware passed -- a false positive decided by handler shape alone.
    if (handlerChecksCredential(r, all)) return "a credential checked in the handler";
    if (/\b(preHandler|onRequest|preValidation)\s*:/.test(r.declaration) && AUTH_WORD.test(r.declaration)) {
      return "a Fastify hook";
    }
    // A hook in the route's directory's `autohooks` file, or a parent's, as @fastify/autoload applies it.
    if (r.home) {
      const hooked = autohookCredit(r, r.home.file, r.home.project, AUTH_WORD);
      if (hooked) return hooked;
    }
    // Route middleware: an identifier between the path and the handler that names authentication.
    if (AUTH_WORD.test(r.context)) return "route middleware";
    return null;
  },
};

// ---------------------------------------------------------------------------------------------
// Go -- net/http, chi, gin, echo, gorilla/mux
// ---------------------------------------------------------------------------------------------

// `HandleFunc`/`Handle` carry no method, so those are reported as ANY rather than guessed at.
const GO_ROUTE_RE =
  /\b(\w+)\s*\.\s*(Get|Post|Put|Patch|Delete|GET|POST|PUT|PATCH|DELETE|HandleFunc|Handle)\s*\(\s*"(\/[^"]*)"\s*,/g;

// By the import path. net/http is not one of these: a Gin or chi file imports it as well.
const GO_FRAMEWORKS = [
  ["Gin", /"github\.com\/gin-gonic\/gin"/],
  ["Echo", /"github\.com\/labstack\/echo(?:\/v\d+)?"/],
  ["chi", /"github\.com\/go-chi\/chi(?:\/v\d+)?"/],
  ["gorilla/mux", /"github\.com\/gorilla\/mux"/],
];

// Verifying the credential, not finding the header: a handler that only checks the header is there,
// or compares a shared token with `!=`, is not what this advice should lead to.
const GO_HANDLER_CHECK =
  "a check at the top of the handler that verifies the `Authorization` credential (a signature or session lookup, or `subtle.ConstantTimeCompare` for a shared token) and answers `http.StatusUnauthorized` otherwise";

const goAdapter = {
  name: "Go",
  extensions: [".go"],
  comments: C_COMMENTS,
  idiom:
    `the handler wrapped in authentication middleware (\`http.Handle(path, requireAuth(handler))\`), a router-wide \`Use(...)\` that verifies the caller, or ${GO_HANDLER_CHECK}`,
  // Each form named here is one this check credits; agent/authentication.test.mjs follows each and
  // checks the route then passes. Plain net/http is the default above: every framework's files
  // import it too, so it does not name a framework.
  idioms: {
    Gin: "middleware in the route's chain (`r.GET(path, AuthRequired(), handler)`), or a router-wide `r.Use(AuthRequired())` registered before the routes",
    Echo: "middleware in the route's chain (`e.GET(path, handler, requireAuth)`), or a router-wide `e.Use(requireAuth)`",
    chi: `a router-wide \`r.Use(RequireAuth)\` before the routes, or ${GO_HANDLER_CHECK}`,
    "gorilla/mux":
      `a router-wide \`r.Use(AuthMiddleware)\`, or ${GO_HANDLER_CHECK}`,
  },
  frameworkOf: (text, texts) => frameworkIn(text, texts, GO_FRAMEWORKS),
  family: "brace",
  handlerBodies(r, all) {
    return routeHandlerBodies(r, all);
  },

  // A route's context is its registration call's own arguments after the path: the handler and the
  // middleware wrapped around it or chained before it, as far as the call's closing parenthesis.
  // Comments and the contents of strings and runes are left out, and so is the body of a `func`
  // literal handler, which is read as a handler body instead. Nothing after the call is the
  // route's: not the handler declared below `main`, not the next route's middleware.
  routes(text, texts = [text], ctx = {}) {
    const out = [];
    let code = null;
    let framework;
    // Each route's line, counted on from the last route's: they are found in order.
    let counted = 0;
    let lines = 1;
    const lineAt = (at) => {
      for (; counted < at; counted++) if (text[counted] === "\n") lines++;
      return lines;
    };
    const found = [...text.matchAll(GO_ROUTE_RE)];
    for (const [k, m] of found.entries()) {
      code ??= goCode(text);
      const verb = m[2];
      const method = /^(HandleFunc|Handle)$/.test(verb) ? "ANY" : verb.toUpperCase();
      const from = m.index + m[0].length;
      const open = m.index + m[0].indexOf("(");
      const close = code.closeAt.get(open);
      const lineEnd = text.indexOf("\n", from);
      // The closing parenthesis is kept: the handler names are read up to it (routeHandlerNames). A
      // call that is not closed is read to its line's end, or to the next route's call on the line,
      // so calls nested one in another are not each read to the end of all of them.
      const next = found[k + 1]?.index ?? text.length;
      const to = close === undefined ? Math.min(lineEnd === -1 ? text.length : lineEnd, next) : close + 1;
      const { context, inlineBodies } = goCallContext(text, code, from, to);
      const firstLine = text.slice(from, Math.min(lineEnd === -1 ? text.length : lineEnd, from + 240));
      // Once a file: null, no framework or more than one, is an answer too.
      if (framework === undefined) framework = frameworkIn(text, texts, GO_FRAMEWORKS);
      // `Handle` and `HandleFunc` with a path first are net/http's (or chi's or gorilla/mux's, which
      // follow it), in a Gin or Echo file too: Gin's `Handle` takes the method first.
      const own = /^Handle/.test(verb) ? null : framework;
      const receiverEnd = m.index + m[1].length;
      out.push({
        method,
        route: m[3],
        declaration: m[0] + firstLine,
        context,
        ...goMiddleware(context, own),
        inlineBodies,
        // Where the call is, for a function declared in the block it is in (goWrapsHandler).
        calledAt: m.index,
        line: lineAt(m.index),
        // Where it is registered, for Gin's middleware registered before it (gin-middleware-order.mjs).
        ...(own === "Gin" && ctx.rel !== undefined ? { gin: { rel: ctx.rel, receiverEnd, at: m.index } } : {}),
      });
    }
    return out;
  },

  // A router-wide `Use` is judged route by route (routeAuth below): Gin's reaches only what is
  // registered after it.
  globalAuth() {
    return null;
  },

  routeAuth(r, all, texts = [all], ctx = {}) {
    // Read the handler, not only the route line. Go's standard library has no middleware chain, so
    // the guard lives INSIDE the handler -- and this adapter used to look only for an auth-ish word
    // beside the route. Both endpoints of the first Go deliverable were reported as accepting
    // requests from anyone, including one that reads Authorization and returns 401 on its seventh
    // line. The same false positive as the inline-arrow case in JavaScript, in another language:
    // protection judged by handler shape rather than by what the handler does.
    // Signature first: it is the more specific finding, and an X-Signature header satisfies the
    // credential pattern too. Reporting the webhook route as protected by "a credential" when it is
    // protected by a verified HMAC is the same defect as a near-miss suggestion naming the wrong
    // policy -- right verdict, wrong reason, and a reader who notices that learns to skim verdicts.
    for (const body of routeHandlerBodies(r, all)) {
      // The refusal is code, so it is read with comments and string contents blanked: a status
      // named in a log message or a comment refuses nothing. The header's name is a string, so the
      // read, and a signature verified, are judged with only the comments blanked.
      const { masked, uncommented } = goCode(body);
      const refuses = GO_AUTH_REJECTION.test(masked);
      if (GO_SIGNATURE_VERIFY.test(uncommented) && refuses) {
        return "a verified request signature";
      }
      if (goReadsCredentialHeader(uncommented) && refuses) {
        return "a credential checked in the handler";
      }
    }
    // A Gin route whose last argument follows a name: that argument wraps the handler only where it
    // is handed a gin handler, and runs after the handler otherwise.
    const afterHandler = r.ginAfterName && !r.ginAfterName.handed.some((v) => goGinHandler(v, r.home, r.calledAt));
    const wrapping = afterHandler ? [] : [
      ...(r.calledWith ?? []).filter((chain) => goWrapsHandler(chain, r.home, r.calledAt)),
      ...(r.madeWith ?? []).filter((chain) => goWrapsHandler(chain, r.home, r.calledAt, false)),
    ];
    const middleware = afterHandler ? r.ginAfterName.before : r.middleware ?? r.context;
    if (goNamesAuth([middleware, ...wrapping].join(","))) return "middleware in the route's chain";
    return goUseCredit(r, texts, ctx);
  },
};

// The middleware a Go route's registration call names: its arguments after the path, without the
// handler. Gin's handler is the last argument and runs after everything before it, so what follows
// the handler in the chain is never middleware that runs before it; Echo's is the first after the
// path, and the middleware after it wraps it. net/http, chi and gorilla/mux take one handler, which
// may be wrapped (`requireAuth(h)`), so of the last argument only the wrappers count: the names in it
// that are called. A name that is not called is the handler or a value handed to a wrapper
// (`logging(authCallback, opts)`). A call that is not called again makes the handler when it has no
// arguments (`newAuthHandler()`, `withLog(newAuthCallback())`), and a call whose result is selected
// from is the receiver of a method (`authAPI(db).Delete`). Any other call with arguments is a wrapper
// where it is declared in the project with a handler parameter, and makes the handler where it is
// declared without one (goWrapsHandler). One not found in the project is a wrapper only where its own
// name, and not its package's, says it checks, authenticates or wraps (`auth.Required(h)`,
// `authmw.RequireAuth(h)`, `auth.Middleware(h)`), and never where it begins `new` or `make`
// (`newAuthHandler(db)`, `handlers.NewAuthHandler(db)`): `auth.CallbackHandler(cfg)`,
// `oauth.Handler(cfg)` and `api.AuthHandler(db)` make the handler. A `ServeHTTP` taken from a call's result is the handler the
// call returns. A handler named `deleteAuthTokens` or `authCallback` is not authentication.
const GO_CALLED = /\s*\(/y;
const GO_SERVE_HTTP = /^\s*ServeHTTP\b/;
function goMiddleware(context, framework) {
  const args = [];
  let depth = 0;
  let start = 0;
  let k = 0;
  for (; k < context.length; k++) {
    const c = context[k];
    if (c === "(" || c === "[" || c === "{") depth++;
    else if (c === ")" || c === "]" || c === "}") {
      if (depth === 0) break;
      depth--;
    } else if (c === "," && depth === 0) {
      args.push(context.slice(start, k));
      start = k + 1;
    }
  }
  args.push(context.slice(start, k));
  const given = args.filter((a) => a.trim());
  if (!given.length) return { middleware: "" };
  // Gin's handler is the last argument and Echo's the first; a wrapper around it is read as in
  // net/http (`r.GET("/x", requireAuth(handler))`, `e.DELETE("/x", authWrap(h))`). In Gin, a name
  // before the last argument may be the handler (`r.DELETE("/x", remove, AuthRequired(cfg))`), and
  // what follows it then runs after it; or middleware (`r.GET("/x", logger, requireAuth(handler))`).
  // The values the last argument is handed are kept, and routeAuth reads its wrappers only where one
  // of them is declared as a gin handler (goGinHandler).
  const handler = framework === "Echo" ? given[0] : given.at(-1);
  const before = framework === "Echo" ? given.slice(1) : given.slice(0, -1);
  const afterName = framework === "Gin" && before.some((a) => !/\)\s*$/.test(a));
  const handed = [];
  const closes = new Map();
  const open = [];
  for (let i = 0; i < handler.length; i++) {
    const c = handler[i];
    if (c === "(" || c === "[" || c === "{") open.push(i);
    else if ((c === ")" || c === "]" || c === "}") && open.length) closes.set(open.pop(), i);
  }
  const calledWith = [];
  const madeWith = [];
  const wrappers = [...handler.matchAll(/[A-Za-z_]\w*(?:\s*\.\s*[A-Za-z_]\w*)*/g)].filter((v) => {
    GO_CALLED.lastIndex = v.index + v[0].length;
    if (!GO_CALLED.test(handler)) {
      handed.push(v[0]);
      return false;
    }
    const close = closes.get(GO_CALLED.lastIndex - 1);
    if (close === undefined) return true;
    GO_AFTER_CALL.lastIndex = close + 1;
    const after = GO_AFTER_CALL.exec(handler)?.[1];
    if (after === "(") return true;
    // `auth.Middleware(h).ServeHTTP` is the handler the call returns, read as the call is.
    if (after === "." && !GO_SERVE_HTTP.test(handler.slice(GO_AFTER_CALL.lastIndex))) return false;
    if (!handler.slice(GO_CALLED.lastIndex, close).trim()) return false;
    (GO_CONSTRUCTOR.test(v[0].replace(/^.*\./s, "")) ? madeWith : calledWith).push(v[0]);
    return false;
  });
  const middleware = [...before, ...wrappers.map((v) => v[0])].join(",");
  return { middleware, calledWith, madeWith, ...(afterName ? { ginAfterName: { before: before.join(","), handed } } : {}) };
}

// A call with arguments that is not called again (`requireAuth(h)`, `authCallback(cfg)`) wraps the
// handler when it is handed one. Where the function is declared in the project, with `func`, as a
// variable given a `func` literal or declared with a `func` type, or as a parameter or a named result, its parameters
// say so: it is a wrapper when one of them is an `http.Handler`, an `http.HandlerFunc` or a `func(http.ResponseWriter, *http.Request)`, and
// otherwise it makes the handler from what it is given. Comments are not read, in the parameters or
// as a declaration, and a variable, parameter or named result of a function's body, or of a `case` clause, is its
// declaration only for a call in that block. A function imported from outside the project, or not
// found, is `unfound` where its own name says it checks, authenticates or wraps (goNamesWrapper), and
// makes the handler otherwise: the package's name is not read, so `auth.CallbackHandler(cfg)` does not
// wrap.
const GO_HANDLER_PARAM =
  /\b(?:http\s*\.\s*Handler|(?:gin|echo)\s*\.\s*HandlerFunc)(?:Func)?\b|\bfunc\s*\(\s*(?:\w+\s+)?http\s*\.\s*ResponseWriter\s*,\s*(?:\w+\s+)?\*\s*http\s*\.\s*Request\s*\)/;
const goCodes = new WeakMap();
const goCodeOf = (f) => {
  if (!goCodes.has(f)) goCodes.set(f, goCode(f.text));
  return goCodes.get(f);
};
const goMaskedView = (f) => goCodeOf(f).masked;
// An authentication word counts as the name's last (`BasicAuth`, `RequireAuth`, `Authenticator`), not
// before another (`AuthHandler`, `OAuthCallback`); a check, `middleware` or `wrap` anywhere.
const goNamesWrapper = (name) => {
  const words = goWords(name);
  return GO_AUTH_PART.test(words.at(-1) ?? "") || words.some((w) => GO_CHECK_PART.test(w) || /^(?:middleware|wrap)$/i.test(w));
};
function goWrapsHandler(chain, home, at, unfound = true) {
  const parts = chain.split(".").map((p) => p.trim());
  const name = parts.at(-1);
  if (!home?.go) return unfound && goNamesWrapper(name);
  const receiver = parts.length > 1 ? parts.at(-2) : null;
  // A name with a receiver is found wherever it is called from, so its answer is kept for the file:
  // routes nested in one another each hand on every call inside them.
  let kept;
  if (receiver) {
    if (!goWrapsKept.has(home.file)) goWrapsKept.set(home.file, new Map());
    kept = goWrapsKept.get(home.file);
    const known = kept.get(`${unfound}\0${chain}`);
    if (known !== undefined) return known;
  }
  const found = goResolve(name, receiver, home.file, home.project, { view: goMaskedView, literals: true, at });
  const wraps = found ? (() => {
    const params = goParamsAt(goCodeOf(found.file), found.end - 1);
    return params === null || GO_HANDLER_PARAM.test(params);
  })() : unfound && goNamesWrapper(name);
  kept?.set(`${unfound}\0${chain}`, wraps);
  return wraps;
}
const goWrapsKept = new WeakMap();
// A value declared in the project as a gin handler: a function, or a variable given a `func`
// literal, whose parameters take a `*gin.Context`.
function goGinHandler(chain, home, at) {
  if (!home?.go) return false;
  const parts = chain.split(".").map((p) => p.trim());
  const found = goResolve(parts.at(-1), parts.length > 1 ? parts.at(-2) : null, home.file, home.project, { view: goMaskedView, literals: true, at });
  if (!found) return false;
  const params = goParamsAt(goCodeOf(found.file), found.end - 1);
  return params !== null && /\*\s*gin\s*\.\s*Context\b/.test(params);
}
// The parameter list whose `(`, or type parameters' `[`, is at `at`, comments blanked; or null when
// it is not closed.
function goParamsAt({ masked, closeAt }, at) {
  if (masked[at] === "[") {
    const close = closeAt.get(at);
    if (close === undefined) return null;
    at = close + 1;
    while (at < masked.length && /\s/.test(masked[at])) at++;
  }
  const close = masked[at] === "(" ? closeAt.get(at) : undefined;
  return close === undefined ? null : masked.slice(at + 1, close);
}
const GO_AFTER_CALL = /\s*(\S)/y;
const GO_CONSTRUCTOR = /^(?:new|New|make|Make)(?![a-z])/;

// An argument of `Use` or `Group` that names authentication, read a word of a name at a time, so that
// `AuthRequired`, `jwtauth.Verifier`, `oauth.Middleware` and `jwtMiddleware.MiddlewareFunc` do and
// `AuthorHeaders`, `ListAuthors` and `limiter.TokenBucket` do not. A word names it when it is `auth`,
// `authn`, `authz` or `authed`, begins `authenticat` or `authoriz`, ends in `auth` (`BasicAuth`,
// `keyauth`). A token or an identity names it only when the name also checks it (`VerifyToken`,
// `TokenRequired`), and not as a part of something else (`TokenBucket`), nor when the token is a CSRF
// or rate-limit one (`ValidateCSRFToken`, `csrf.RequireToken`, `CheckRateLimitToken`). A JWT names
// it when the name also checks it or is middleware (`VerifyJWT`, `jwtMiddleware`), or is `JWT` or
// Echo's `JWTWithConfig` (`middleware.JWT`); a package named for one, beginning or ending `jwt`, only
// where the chain's last name checks, is middleware or is `WithConfig` (`echojwt.WithConfig`,
// `appjwt.Verify`), and not otherwise (`jwtLogger`, `RedactJWT`, `jwtutil.LogClaims`,
// `jwtutil.Verifier(key).Logger()`). Only the middleware's own name is read: what is in its brackets is its
// configuration, so `Logger(authLogger)` does not name authentication and `gin.BasicAuth(accounts)`
// does.
const GO_AUTH_PART = /^(?:auth(?:n|z|ed)?|authenticat\w*|authoriz\w*|\w*auth)$/i;
const GO_CHECKED_PART = /^(?:token|identity)$/i;
const GO_CHECK_PART = /^(?:verify|verifier|validate|validator|check|checker|require|required|ensure|bearer)$/i;
// A name that requires a signed-in user ends in the verb and who is required, or in who and
// `Required`, an `In` aside: `requireUser`, `ensureLoggedIn`, `LoginRequired`, `SignedInRequired`,
// `requireBearer`, `requireSignIn`; not `RequiredUser` or `loadRequiredUser`, where `Required`
// describes who, not `RequireUserAgent`, and not `MustLoadUser`, Go's `Must` being a panic, not a
// check. A word that turns it off anywhere in the name, `NoLoginRequired`, `SkipAPIKeyCheck`, drops
// this and the API key's credit.
const GO_REQUIRE_VERB = /^(?:require|ensure)$/i;
const GO_SIGNED_IN_PART = /^(?:user|login|logged|signed|signin|principal|bearer)$/i;
const GO_NEGATION_PART = /^(?:no|not|skip|allow|optional|without|bypass|disable|except)$/i;
// A name's words with `Sign` and the `In` after it read as one, `signin`, and any other `In` left out.
const goSignInWords = (parts) => {
  const words = [];
  for (let i = 0; i < parts.length; i++) {
    if (/^sign$/i.test(parts[i]) && /^in$/i.test(parts[i + 1] ?? "")) {
      words.push("signin");
      i++;
    } else if (!/^in$/i.test(parts[i])) words.push(parts[i]);
  }
  return words;
};
const goRequiresSignIn = (parts) => {
  const words = goSignInWords(parts);
  const [a, b] = words.slice(-2);
  return words.length >= 2 && ((GO_REQUIRE_VERB.test(a) && GO_SIGNED_IN_PART.test(b)) || (GO_SIGNED_IN_PART.test(a) && /^required$/i.test(b)));
};
// `req` for require, as gitea writes its own: only a name of two words, `req` and a token or a
// sign-in, `reqToken`, `reqSignIn`, `reqLogin`. `req` is as often the request, so `reqUser` (the
// request's user), `reqTokenLogger` and `reqExploreSignIn` do not count.
const GO_REQ_TARGET = /^(?:token|signin|signed|login|logged)$/i;
const goReqShorthand = (parts) => {
  const words = goSignInWords(parts);
  return words.length === 2 && /^req$/i.test(words[0]) && GO_REQ_TARGET.test(words[1]);
};
// An API key is read as a token is: `requireAPIKey`, `ValidateAPIKey`.
const goApiKey = (parts) => parts.some((w, i) => /^api$/i.test(w) && /^keys?$/i.test(parts[i + 1] ?? ""));
const GO_OTHER_TOKEN = /^(?:csrf|xsrf|bucket\w*|rate(?:limit\w*)?|limit\w*)$/i;
const GO_JWT_PART = /jwt/i;
const GO_JWT_NAME = /^JWT(?:WithConfig)?$/;
const GO_JWT_PACKAGE = /^(?:jwt[a-z\d]*|[a-z\d]*jwt)$/;
const goJwtMember = (name) => name === "WithConfig" || goWords(name).some((w) => GO_CHECK_PART.test(w) || /^middleware$/i.test(w));
const GO_GENERIC_PART = /^(?:new|handler|handle|func|wrap)$/i;
const goWords = (name) => name.match(/[A-Z]+(?![a-z])|[A-Z]?[a-z]+/g) ?? [];
function goNamesAuth(text) {
  let outer = "";
  let depth = 0;
  let from = 0;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (c === "(" || c === "[" || c === "{") {
      if (!depth) outer += text.slice(from, i);
      depth++;
    } else if (c === ")" || c === "]" || c === "}") {
      // A bracket that closes nothing ends the arguments: a `(` closed by another kind is unclosed.
      if (!depth) {
        outer += text.slice(from, i);
        from = text.length;
        break;
      }
      if (!--depth) from = i + 1;
    }
  }
  if (!depth) outer += text.slice(from);
  for (const [chain] of outer.matchAll(/[A-Za-z_]\w*(?:\s*\.\s*[A-Za-z_]\w*)*/g)) {
    const words = goWords(chain);
    const names = [...chain.matchAll(/[A-Za-z_]\w*/g)].map((m) => m[0]);
    // The last name is what runs. A package or field before it counts only where that name checks,
    // is middleware, or says nothing else (`auth.Required()`, `oauth.Middleware()`, `auth.New(cfg)`,
    // `s.Auth.Handler`), not where it says what it does (`auth.RequestLogger()`, `authz.Audit()`).
    const last = goWords(names.at(-1) ?? "");
    const lastGeneric = last.length > 0 && last.every((w) => GO_GENERIC_PART.test(w));
    if (last.some((w) => GO_AUTH_PART.test(w))) return true;
    if ((lastGeneric || goJwtMember(names.at(-1) ?? "")) && words.some((w) => GO_AUTH_PART.test(w))) return true;
    if (words.some((w) => GO_OTHER_TOKEN.test(w))) continue;
    // A package named for a JWT counts by the chain's last name: what the chain ends in is what runs.
    const endsChecked = goJwtMember(names.at(-1) ?? "");
    for (const name of names) {
      const parts = goWords(name);
      if (parts.some((w) => GO_CHECKED_PART.test(w)) && parts.some((w) => GO_CHECK_PART.test(w))) return true;
      if (!parts.some((w) => GO_NEGATION_PART.test(w)) && ((goApiKey(parts) && parts.some((w) => GO_CHECK_PART.test(w))) || goRequiresSignIn(parts) || goReqShorthand(parts))) return true;
      if (GO_JWT_NAME.test(name)) return true;
      if (GO_JWT_PACKAGE.test(name) && endsChecked) return true;
      if (parts.some((w) => GO_JWT_PART.test(w)) && parts.some((w) => GO_CHECK_PART.test(w) || /^middleware$/i.test(w))) return true;
    }
  }
  return false;
}

// `Use` with authentication. Echo, chi and gorilla/mux run a router's `Use` for every route on it,
// whenever it was called, so one anywhere outside a Gin file credits their routes. Gin copies a
// router's middleware into a route when the route is registered, so only a `Use` before it on its
// own router, or on the group it was made from, reaches it (agent/gin-middleware-order.mjs).
const goUseIndexes = new WeakMap();
function goUseCredit(r, texts, ctx) {
  if (!goUseIndexes.has(texts)) goUseIndexes.set(texts, {});
  const cached = goUseIndexes.get(texts);
  if (r.gin) {
    cached.gin ??= ginMiddlewareIndex(
      texts.map((text, i) => ({ rel: ctx.rels?.[i] ?? String(i), text })),
      {
        code: goCode,
        middlewareText: (text, code, from, to) => goCallContext(text, code, from, to).context,
        namesAuth: goNamesAuth,
      }
    );
    const { rel, receiverEnd, at } = r.gin;
    const p = cached.gin;
    const where = p.creditFor(rel, receiverEnd, at);
    return where ? `authentication middleware registered before it (${where})` : null;
  }
  cached.other ??= texts.some(
    (t) =>
      !GIN_IMPORT.test(t) &&
      GO_USE_CALL.test(t) &&
      goUseArgs(goCode(t)).some(goNamesAuth)
  );
  return cached.other ? "router-wide middleware" : null;
}
const GIN_IMPORT = GO_FRAMEWORKS[0][1];
const GO_USE_CALL = /\.\s*Use\s*\(/;
// The arguments of each `Use` call outside another one's, to its closing bracket or the line's end.
function goUseArgs({ masked, closeAt }) {
  const args = [];
  let past = 0;
  for (const m of masked.matchAll(/\.\s*Use\s*\(/g)) {
    const open = m.index + m[0].length - 1;
    if (open < past) continue;
    let close = closeAt.get(open);
    if (close === undefined) close = masked.indexOf("\n", open) === -1 ? masked.length : masked.indexOf("\n", open);
    args.push(masked.slice(open + 1, close));
    past = close;
  }
  return args;
}

// `r.Header.Get("Authorization")`, or Gin's `c.GetHeader("Authorization")`, and the ways a Go
// handler refuses: the http.Status* constants, `WriteHeader(401)`, Gin's `c.AbortWithStatus(401)`
// and its JSON and error forms, `http.Error(w, msg, 401)` with the status written as a number, or a
// 401 or 403 written with `c.JSON`, `c.String` or `c.Status` and `c.Abort()` in the same block,
// before or after it. Between them may stand closed pairs of braces, nested up to three deep, a
// value such as `gin.H{"error": gin.H{"code": 1}}`, but no lone brace that ends one block or opens
// another, so a status in one branch and an abort in another do not pair. It is matched on the
// masked body, where a brace in a string is blank. A value read is not a control until something
// acts on it, so both halves are required -- the same rule the Python and JavaScript adapters
// already apply.
const GO_HEADER_GET = /\b(?:Header\s*\.\s*Get|GetHeader)\s*\(\s*"([^"]*)"\s*\)/gi;
const goReadsCredentialHeader = (body) =>
  [...body.matchAll(GO_HEADER_GET)].some((m) => namesACredential(m[1], `${JS_CREDENTIAL_HEADER_WORDS}|signature`));
// Text with no lone brace: anything but a brace, or a closed pair nested up to three deep.
const GO_CLOSED_BRACES = (() => {
  let pair = String.raw`\{[^{}]*\}`;
  for (let depth = 1; depth < 3; depth++) pair = String.raw`\{(?:[^{}]|${pair})*\}`;
  return String.raw`(?:[^{}]|${pair})*?`;
})();
// A call's arguments up to its last: no parenthesis but in a closed pair, nested up to two deep, so
// `http.Error(w, fmt.Sprintf("no %s", id), 401)` reads its last argument, the status.
const GO_ARGUMENTS = String.raw`(?:[^()]|\((?:[^()]|\([^()]*\))*\))*`;
const GO_AUTH_REJECTION = new RegExp(
  [
    String.raw`\bhttp\.Status(?:Unauthorized|Forbidden)\b`,
    String.raw`\bWriteHeader\s*\(\s*(?:401|403)\s*\)`,
    String.raw`\bAbortWith(?:Status|StatusJSON|Error)\s*\(\s*(?:401|403)\b`,
    String.raw`\bhttp\s*\.\s*Error\s*\(${GO_ARGUMENTS},\s*(?:401|403)\s*,?\s*\)`,
    String.raw`\.\s*(?:JSON|String|Status)\s*\(\s*(?:401|403)\b${GO_CLOSED_BRACES}\.\s*Abort\s*\(\s*\)`,
    String.raw`\.\s*Abort\s*\(\s*\)${GO_CLOSED_BRACES}\.\s*(?:JSON|String|Status)\s*\(\s*(?:401|403)\b`,
  ].join("|")
);

// `.Verify(` included because the HMAC itself is usually a call or two deeper -- the deliverable
// that exposed this wrote `s.signer.Verify(body, signature, signingTime, s.sharedKey)` in the
// handler and did the hmac work in another file. In Go a `.Verify(` call is signature or
// certificate verification nearly without exception.
const GO_SIGNATURE_VERIFY =
  /\bhmac\.(?:New|Equal)\s*\(|\bsubtle\.ConstantTimeCompare\s*\(|\b[Vv]erify(?:Signature)?\s*\(|\.\s*[Vv]erify\w*\s*\(/;

/**
 * A Go file read once for structure: `masked` has comments and string, raw string and rune contents
 * blanked, positions and newlines kept; `uncommented` has only the comments blanked, for reading a
 * `func` literal's body, where a string such as "Authorization" matters; `closeAt` maps
 * each bracket that opens to the one that closes it. One pass, so a file with many routes, or an
 * unclosed call, is read in linear time.
 */
const GO_PAIRS = { "(": ")", "[": "]", "{": "}" };

function goCode(text) {
  const masked = text.split("");
  const uncommented = text.split("");
  const blank = (a, b, comment = false) => {
    for (let k = a; k < b; k++) {
      if (masked[k] === "\n") continue;
      masked[k] = " ";
      if (comment) uncommented[k] = " ";
    }
  };
  const closeAt = new Map();
  const stack = [];
  let i = 0;
  while (i < text.length) {
    const c = text[i];
    if (c === "/" && text[i + 1] === "/") {
      const end = text.indexOf("\n", i);
      const stop = end === -1 ? text.length : end;
      blank(i, stop, true);
      i = stop;
    } else if (c === "/" && text[i + 1] === "*") {
      const end = text.indexOf("*/", i + 2);
      const stop = end === -1 ? text.length : end + 2;
      blank(i, stop, true);
      i = stop;
    } else if (c === "`") {
      const end = text.indexOf("`", i + 1);
      const stop = end === -1 ? text.length : end;
      blank(i + 1, stop);
      i = stop + 1;
    } else if (c === '"' || c === "'") {
      let k = i + 1;
      while (k < text.length && text[k] !== c && text[k] !== "\n") k += text[k] === "\\" ? 2 : 1;
      blank(i + 1, Math.min(k, text.length));
      i = k + 1;
    } else {
      if (c === "(" || c === "[" || c === "{") stack.push(i);
      else if (c === ")" || c === "]" || c === "}") {
        // A bracket closed by one of another kind is left unclosed, so a call missing its `)` does
        // not run on to the `}` of the function it is in.
        const at = stack.pop();
        if (at !== undefined && GO_PAIRS[text[at]] === c) closeAt.set(at, i);
      }
      i++;
    }
  }
  return { masked: masked.join(""), uncommented: uncommented.join(""), closeAt };
}

// `func(w http.ResponseWriter, r *http.Request) {`, with an optional result: `error`, `(int, error)`.
const GO_FUNC_LITERAL = /\bfunc\s*\(/g;
const GO_RESULT = /^\s*(?:\([^(){}]{0,200}\)|[\w.*\[\] ]{0,200})\s*$/;

/**
 * The arguments between `from` and `to`, with comments, string, raw string and rune contents blanked
 * and `func` literal bodies left out; the bodies apart. A string argument is data, so an auth word in
 * one (`withLog("requireAuth", h)`) names no middleware.
 */
function goCallContext(text, code, from, to) {
  const inlineBodies = [];
  const keep = [];
  const region = code.masked.slice(from, to);
  let at = from;
  GO_FUNC_LITERAL.lastIndex = 0;
  let f;
  while ((f = GO_FUNC_LITERAL.exec(region))) {
    const paramsClose = code.closeAt.get(from + f.index + f[0].length - 1);
    // Unclosed parameters are malformed, not the end of the call: a later literal is still one.
    if (paramsClose === undefined || paramsClose >= to) continue;
    const brace = region.indexOf("{", paramsClose + 1 - from);
    const bodyClose = brace === -1 ? undefined : code.closeAt.get(from + brace);
    if (bodyClose === undefined || bodyClose >= to || !GO_RESULT.test(region.slice(paramsClose + 1 - from, brace))) {
      GO_FUNC_LITERAL.lastIndex = paramsClose + 1 - from;
      continue;
    }
    keep.push(code.masked.slice(at, from + brace + 1), "}");
    inlineBodies.push(code.uncommented.slice(from + brace, bodyClose + 1));
    at = bodyClose + 1;
    GO_FUNC_LITERAL.lastIndex = at - from;
  }
  keep.push(code.masked.slice(at, to));
  return { context: keep.join(""), inlineBodies };
}

// ---------------------------------------------------------------------------------------------
// Java -- Spring MVC / Spring Security
// ---------------------------------------------------------------------------------------------

const javaAdapter = {
  name: "Java",
  extensions: [".java"],
  comments: C_COMMENTS,
  idiom:
    "`@PreAuthorize`/`@Secured` on the handler or its class, or a `SecurityFilterChain` whose `authorizeHttpRequests` covers the route's path with `.authenticated()` (`.anyRequest().authenticated()` covers every path)",

  routes(text, texts = [text]) {
    const lines = text.split("\n");
    return javaMappings(text, texts).map((m) => {
      // Spring's authorization annotations sit next to the mapping, either side of it.
      const around = lines.slice(Math.max(0, m.line - 4), m.line + 3).join("\n");
      const { method } = m;
      // The annotation's own arguments, where @RequestMapping names its methods -- `around` takes in
      // neighbouring annotations, which would not be this route's.
      const methodSpec = m.methodSpec || text.slice(m.start, m.end);
      return {
        method,
        route: m.route,
        declaration: text.slice(m.start, m.end),
        context: around,
        line: m.line,
        methodSpec,
        body: methodBlock(text, m.start),
        auth: chainRuleFor(texts, method, m.route, m.pathUnread),
      };
    });
  },

  globalAuth() {
    // The filter chains are judged per route, in auth-spring.mjs.
    return null;
  },

  family: "brace",
  handlerBodies(r) {
    return [r.body];
  },

  routeAuth(r) {
    return /@(PreAuthorize|PostAuthorize|Secured|RolesAllowed)\b/.test(r.context) ? "an authorization annotation" : r.auth || null;
  },
};

// ---------------------------------------------------------------------------------------------
// Ruby -- Sinatra, and Rails (routes resolved to controllers in authentication-rails.mjs)
// ---------------------------------------------------------------------------------------------

// Sinatra's `get "/logs" do`. Anchored to the start of a line so `response.get "/x"` inside a
// method body is not read as a route declaration.
const RUBY_ROUTE_RE = /^[ \t]*(get|post|put|patch|delete)\s+['"](\/[^'"]*)['"]\s*(?:,[^\n]*)?\s*(?:do\b|\{)/gim;

// A Sinatra route's block: its line through the `end` at the route's own indentation.
function sinatraBody(lines, at) {
  const indent = /^\s*/.exec(lines[at])[0].length;
  const out = [lines[at]];
  if (/\{\s*$/.test(lines[at])) return out.join("\n");
  for (let j = at + 1; j < lines.length && out.length < 300; j++) {
    out.push(lines[j]);
    if (/^\s*end\b/.test(lines[j]) && /^\s*/.exec(lines[j])[0].length === indent) break;
  }
  return out.join("\n");
}

// Rails routing is data: `config/routes.rb` maps paths to controllers, and whether a route is
// protected is decided there (`before_action`, `skip_before_action`, `only:`/`except:`, the class
// chain). Its lines with a block matched the Sinatra form, and a `before_action
// :authenticate_user!` in any controller then marked all of them protected: Mastodon's public
// profile page among them. So a routes file is never read as Sinatra; authentication-rails.mjs
// follows each of its routes to the action it reaches.
const isRailsRouting = (text, rel = "") =>
  /\.routes\.(?:draw|append|prepend)\b/.test(text) || /(?:^|\/)config\/routes(?:\/[^/]+)*\.rb$|(?:^|\/)config\/routes\.rb$/.test(rel);

// What protects a Sinatra route from outside it: `before` filters. A filter with a path runs only
// for requests that match it, so `before '/admin/*'` protects the admin routes and nothing else; it
// was credited to every route in the project. Its evidence is read from its own block, not from the
// next 200 characters, which reached into the route below it.
const SINATRA_FILTER_EVIDENCE = /authenticate|authoriz|api_key|token|halt\s+40[13]\b/i;
let sinatraFiltersMemo = { all: null, filters: [] };
function sinatraFilters(all) {
  if (sinatraFiltersMemo.all === all) return sinatraFiltersMemo.filters;
  const lines = all.split("\n");
  const filters = [];
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (!/^[ \t]*before\b(?![_?!])/.test(line) || !/(?:\bdo\b(?:\s*\|[^|]*\|)?|\{)\s*$/.test(line)) continue;
    const quoted = /^[ \t]*before\s*\(?\s*(['"])([^'"]*)\1\s*\)?\s*(?:do\b|\{)/.exec(line);
    const bare = /^[ \t]*before\s*(?:do\b|\{)/.test(line);
    // A regular expression or a condition (`before agent: /x/`) runs for requests this does not
    // work out, so it protects nothing here.
    if (!quoted && !bare) continue;
    if (!SINATRA_FILTER_EVIDENCE.test(sinatraBody(lines, i))) continue;
    filters.push({ pattern: quoted ? quoted[2] : null });
  }
  sinatraFiltersMemo = { all, filters };
  return filters;
}

// Sinatra's pattern against a route's own pattern: `*` is anything, `:name` one segment. A route
// segment written `:id` is matched as text, which `*` and `:name` both accept.
function sinatraPatternMatches(pattern, route) {
  const re = pattern
    .split(/(\*|:\w+)/)
    .map((part) => (part === "*" ? ".*" : /^:\w+$/.test(part) ? "[^/]+" : part.replace(/[.+?^${}()|[\]\\]/g, "\\$&")))
    .join("");
  return new RegExp(`^${re}$`).test(route);
}

const rubyAdapter = {
  name: "Ruby",
  extensions: [".rb"],
  comments: RUBY_COMMENTS,
  idiom: "a `before` filter that refuses a caller who is not authenticated (`halt 401`)",
  idioms: {
    Rails:
      "a `before_action` that refuses a caller who is not signed in (Devise's `before_action :authenticate_user!`, " +
      "or one that redirects to the sign-in page or renders 401 unless the caller is signed in), with no " +
      "`skip_before_action` taking it away for the route's action",
  },

  routes(text, texts, ctx = {}) {
    const out = [];
    // Each route a routes file declares, judged against the controller it reaches. A file under
    // config/routes/ is read where routes.rb draws it, and returns its own routes here.
    if (isRailsRouting(text, ctx.rel)) return ctx.rels ? railsRoutes(texts, ctx.rels, ctx.root).filter((r) => r.rel === ctx.rel) : out;
    RUBY_ROUTE_RE.lastIndex = 0;
    let m;
    while ((m = RUBY_ROUTE_RE.exec(text))) {
      const line = text.slice(0, m.index).split("\n").length;
      out.push({
        method: m[1].toUpperCase(),
        route: m[2],
        declaration: m[0],
        context: m[0],
        line,
        body: sinatraBody(text.split("\n"), line - 1),
        framework: "Sinatra",
      });
    }
    return out;
  },

  globalAuth(all) {
    return sinatraFilters(all).some((f) => f.pattern === null) ? "a Sinatra before filter" : null;
  },

  family: "ruby",
  handlerBodies(r) {
    return [r.body];
  },

  routeAuth(r, all) {
    const filter = sinatraFilters(all).find((f) => f.pattern !== null && sinatraPatternMatches(f.pattern, r.route));
    return filter ? `a Sinatra before filter on ${filter.pattern}` : null;
  },
};

const ADAPTERS = [pythonAdapter, jsAdapter, goAdapter, javaAdapter, rubyAdapter, csharpAdapter, phpAdapter, kotlinAdapter];

const ADAPTER_BY_EXT = new Map();
for (const a of ADAPTERS) for (const ext of a.extensions) ADAPTER_BY_EXT.set(ext, a);

const RECOGNISED = [...new Set(ADAPTERS.map((a) => a.name))].join(", ");

function walk(dir, acc = [], root = dir) {
  let entries;
  try {
    entries = readdirSync(dir, { withFileTypes: true });
  } catch {
    return acc;
  }
  for (const e of entries) {
    const full = path.join(dir, e.name);
    if (e.isDirectory()) {
      // A declared fixture is deliberately unrepresentative; see fixture-markers.mjs.
      if (!SKIP_DIRS.has(e.name) && !skippedTestDir(path.relative(root, full) + "/x") && !isDeclaredFixture(full)) walk(full, acc, root);
      continue;
    }
    const rel = path.relative(root, full);
    // Configuration an adapter reads alongside the code, such as Symfony's security.yaml. Kept
    // apart from the code: it declares no routes and is not read for credential comparisons.
    const configOf = ADAPTERS.find((a) => a.configFiles && a.configFiles.test(rel.split(path.sep).join("/")));
    if (configOf) {
      try {
        const r = readSource(full);
        if (r) acc.push({ rel, text: r.text, adapter: configOf, config: true });
      } catch {
        /* unreadable is not this check's problem */
      }
      continue;
    }
    if (TEST_FILE.test(e.name)) continue;
    const adapter = ADAPTER_BY_EXT.get(path.extname(e.name));
    if (!adapter || (adapter.skip && adapter.skip.test(e.name))) continue;
    try {
      const r = readSource(full);
      if (r) acc.push({ rel: path.relative(root, full), text: codeOnly(r.text, adapter.comments), adapter });
    } catch {
      /* unreadable is not this check's problem */
    }
  }
  return acc;
}

// Which lines compare one of `names`, by the same test the credential checks use to decide that a
// comparison exists. Those checks run over every file of a language joined into one string, which
// is right for detection -- the env read and the comparison are often in different files -- and
// loses where the finding is. A blocking finding that does not say where is one a reader has to
// guess at; an agent handed one on a repository it did not write guessed "sample code".
function locateComparisons(files, names) {
  const at = [];
  for (const name of names) {
    const n = name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const re = new RegExp(`[!=]==?[^\\n]*\\b${n}\\b|\\b${n}\\b[^\\n]*[!=]==?`);
    for (const f of files) {
      // The cheap test first: on a minified bundle the pattern backtracks across lines of a hundred
      // thousand characters, and BookStack's took nine seconds to search.
      f.text.split("\n").forEach((line, i) => {
        if (line.includes(name) && re.test(line)) at.push(`${f.rel}:${i + 1}`);
      });
    }
  }
  return [...new Set(at)];
}

// The project's files, and its source files grouped by the adapter that reads them, in walk order.
// Every comparison the credential rule accepts in one language's files, with where it is: the file,
// the line, the column, the line's text (cut short on a minified line) and the whole line, which the
// finding's ID hashes. The check and credentialComparisons() both read them here.
function* comparisonsIn(adapterFiles, language) {
  const all = adapterFiles.map((f) => f.text).join("\n");
  const at = locator(adapterFiles);
  for (const { name, index } of acceptedCredentialComparisons(all)) yield { name, language, ...at(index) };
}

// Every signature compared loosely in one language's files, one per line, with where it is. The
// check decides whether there is a finding for the language at all (leakySignatureCheck over the
// joined text, unchanged); this lists each place the same pattern matches that same text, so each
// comparison gets its own ID. The ID was the language's alone, so a snapshot or a review that took in
// one comparison took in every comparison a later change added in that language.
function* leakySignaturesIn(adapterFiles, language) {
  const all = adapterFiles.map((f) => f.text).join("\n");
  const at = locator(adapterFiles);
  const re = new RegExp(LEAKY_SIGNATURE_COMPARE.source, LEAKY_SIGNATURE_COMPARE.flags.replace("g", "") + "g");
  const seen = new Set();
  for (let m; (m = re.exec(all)); ) {
    const found = at(m.index);
    const key = `${found.file}:${found.line}`;
    if (seen.has(key)) continue;
    seen.add(key);
    yield { language, ...found };
  }
}

// Where an offset into one language's joined text falls: the file, the line, the column, the line's
// text (cut short on a minified line) and the whole line, which an ID hashes.
function locator(adapterFiles) {
  const starts = [];
  let offset = 0;
  for (const f of adapterFiles) {
    starts.push(offset);
    offset += f.text.length + 1; // the "\n" each language's files are joined with
  }
  // Each file's line starts, found once and searched, rather than counted from the top for every
  // comparison: a minified bundle can hold hundreds of them.
  const lineStarts = new Map();
  const lineAt = (fi, offset) => {
    if (!lineStarts.has(fi)) {
      const t = adapterFiles[fi].text;
      const at = [0];
      for (let k = t.indexOf("\n"); k !== -1; k = t.indexOf("\n", k + 1)) at.push(k + 1);
      lineStarts.set(fi, at);
    }
    const at = lineStarts.get(fi);
    let lo = 0;
    let hi = at.length - 1;
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1;
      if (at[mid] <= offset) lo = mid;
      else hi = mid - 1;
    }
    return lo + 1;
  };
  return (index) => {
    let i = starts.length - 1;
    while (starts[i] > index) i--;
    const f = adapterFiles[i];
    const local = index - starts[i];
    const lineStart = f.text.lastIndexOf("\n", local - 1) + 1;
    const lineEnd = f.text.indexOf("\n", local) === -1 ? f.text.length : f.text.indexOf("\n", local);
    const line = lineAt(i, lineStart);
    const column = local - lineStart + 1;
    const whole = f.text.slice(lineStart, lineEnd);
    const text = whole.length <= 200 ? whole.trim() : `…${whole.slice(Math.max(0, column - 81), column + 119).trim()}…`;
    return { file: f.rel.split(path.sep).join("/"), line, column, text, whole };
  };
}

// One function for the check and for credentialComparisons(), so the two cannot see different files.
function sourcesByAdapter(projectDir) {
  const walked = walk(projectDir);
  const files = walked.filter((f) => !f.config);
  // Global auth is judged per language against that language's own files. A Python app-wide
  // dependency says nothing about an Express server sitting next to it in the same repo.
  const byAdapter = new Map();
  for (const f of files) {
    if (!byAdapter.has(f.adapter)) byAdapter.set(f.adapter, []);
    byAdapter.get(f.adapter).push(f);
  }
  return { walked, files, byAdapter };
}

/**
 * Every comparison the credential rule accepts in the project, as { name, language, file, line,
 * column, text }. Files are walked, grouped and joined as checkAuthentication does, so this sees what
 * the finding sees; the finding names only the first. `text` is the line, or about 200 characters of
 * it around the comparison when the line is longer -- a minified bundle's line is a whole file.
 */
export function credentialComparisons(projectDir) {
  const out = [];
  for (const [adapter, adapterFiles] of sourcesByAdapter(projectDir).byAdapter) {
    for (const { whole, ...c } of comparisonsIn(adapterFiles, adapter.name)) out.push(c);
  }
  return out;
}

/** Per-route authentication state. Returns { ran, routes, languages, unknown }. */
export function checkAuthentication(projectDir) {
  const { walked, files, byAdapter } = sourcesByAdapter(projectDir);
  if (files.length === 0) {
    return {
      ran: false,
      routes: [],
      languages: [],
      unknown: `no source files in a language this check recognises (${RECOGNISED})`,
    };
  }

  const routes = [];
  const exempt = [];
  const languages = [];
  // Routes declared in a form no adapter could resolve (a Rails route whose controller is not in the
  // project, or whose guard runs under a condition), named so the report says what went unchecked
  // rather than leaving it out.
  const unread = [];
  let leakySignature = false;
  const leakySignatureLanguages = [];
  const signatures = [];
  let leakyCredential = false;   // { name, language, at } once found
  // Every comparison the credential rule accepts, not only the first: the finding names the first,
  // and a snapshot (lib/known.mjs) that covers it must not hide the next one.
  const credentials = [];
  const vacuous = new Map();     // env name -> { language, at }
  for (const [adapter, adapterFiles] of byAdapter) {
    // `texts` is the same source file by file, for an adapter that has to index the project before it
    // can judge one file -- C# controllers inherit their prefix and [Authorize] from a base class.
    const texts = adapterFiles.map((f) => f.text);
    const all = texts.join("\n");
    // Paths, for an adapter that follows one file into another (a Laravel group that requires
    // routes/api.php), and the configuration files it asked for.
    const ctx = {
      rels: adapterFiles.map((f) => f.rel.split(path.sep).join("/")),
      configs: walked.filter((f) => f.config && f.adapter === adapter),
      // For an adapter that looks for files it does not read as source: Rails' view templates.
      root: projectDir,
    };
    const global = adapter.globalAuth(all, texts, ctx);
    if (leakySignatureCheck(all)) {
      leakySignature = true;
      leakySignatureLanguages.push(adapter.name);
      signatures.push(...leakySignaturesIn(adapterFiles, adapter.name));
    }
    // Every accepted comparison, read once; the first is the one leakyCredentialCheck would name.
    const compared = [...comparisonsIn(adapterFiles, adapter.name)];
    credentials.push(...compared);
    const leakyCred = compared.length ? compared[0].name : false;
    if (leakyCred && !leakyCredential) {
      leakyCredential = { name: leakyCred, language: adapter.name, at: locateComparisons(adapterFiles, [leakyCred]) };
    }
    for (const d of vacuousCredentialDetails(all)) {
      if (vacuous.has(d.name)) continue;
      vacuous.set(d.name, { language: adapter.name, at: locateComparisons(adapterFiles, d.comparedAs) });
    }
    let found = 0;
    // The project's files of this language, for resolving a handler name from the file a route is in.
    const project = adapterFiles.map((f) => ({ rel: f.rel.split(path.sep).join("/"), text: f.text }));
    for (const [fileIndex, file] of adapterFiles.entries()) {
      let fileFramework;
      for (const r of adapter.routes(file.text, texts, { ...ctx, rel: file.rel.split(path.sep).join("/") })) {
        r.home = { file: project[fileIndex], project, go: adapter === goAdapter };
        // Exempt by path, and recorded rather than dropped. These were skipped silently, so a
        // `/ping` that took a request parameter and passed it to a shell went unmentioned, and the
        // finding counted "1 of 1 endpoint(s)" in a file declaring two. The path is chosen by
        // whoever writes the code; the reader is owed the list of what was not looked at.
        const probe = r.route != null && probeExempt(r);
        if (probe || (r.route != null && CREDENTIAL_ISSUING.test(r.route))) {
          exempt.push({
            file: file.rel,
            method: r.method,
            route: r.route,
            line: r.line,
            why: probe ? "probe" : "issues a credential",
          });
          continue;
        }
        // A route the adapter followed and could not judge: named, never credited, never counted.
        if (r.unresolved) {
          unread.push(r.unresolved);
          continue;
        }
        found++;
        // A route that declares itself anonymous is open whatever else protects its neighbours:
        // ASP.NET's [AllowAnonymous] overrides a global policy and an [Authorize] on its class.
        // A route the adapter judged itself (Rails, against its controller) carries its own answer: a
        // Sinatra filter in the same project protects nothing Rails serves.
        const declared = r.anonymous ? null : r.judged ? r.auth || null : global || adapter.routeAuth(r, all, texts, ctx);
        // Then the handler's own code (agent/auth-handler.mjs), where nothing outside it protects the
        // route. A route declared anonymous is read too: "anonymous" says the framework requires no
        // sign-in, and a webhook in an app whose policy requires one declares exactly that because it
        // checks its own key.
        const inHandler = declared || !adapter.handlerBodies ? null : handlerGuard(adapter.handlerBodies(r, all, texts, ctx), adapter.family);
        if (fileFramework === undefined) fileFramework = adapter.frameworkOf?.(file.text, texts) || null;
        const framework = r.framework || fileFramework;
        routes.push({
          file: file.rel,
          language: adapter.name,
          ...(framework ? { framework } : {}),
          method: r.method,
          route: r.route,
          line: r.line,
          protectedBy: declared || inHandler,
          ...(inHandler || r.inHandler ? { inHandler: true } : {}),
          ...(r.anonymous ? { anonymous: true } : {}),
          ...(r.onClass ? { onClass: true } : {}),
          ...(r.to ? { to: r.to } : {}),
        });
      }
    }
    if (found > 0) languages.push(adapter.name);
  }

  // What the comparisons found is reported whether or not any route was read. These were left out
  // of the no-route report, so when Rails routing was not read a Ruby app with no other routes
  // lost a credential compared with `==`: the finding was computed above and then dropped.
  const comparisons = {
    leakySignature,
    leakySignatureLanguages,
    signatures: withIds(signatures, (c) => `authentication:signature:${c.file}:${lineFingerprint(c.whole)}`).map(({ whole, ...c }) => c),
    leakyCredential,
    credentials: withIds(credentials, (c) => `authentication:timing:${c.file}:${lineFingerprint(c.whole)}`).map(({ whole, ...c }) => c),
    vacuousCredentials: [...vacuous.keys()],
    vacuousAt: Object.fromEntries(vacuous),
  };
  if (routes.length === 0) {
    return {
      ran: true,
      routes: [],
      exempt,
      languages: [],
      unread,
      ...comparisons,
      unknown: exempt.length
        ? `the only routes identified are exempt by name, so nothing was checked — ${exemptList(exempt)}. ` +
          `If any of them does more than report status or issue a credential, it needs authentication like any other`
        : "no HTTP routes were identified, so nothing was checked. If this service exposes endpoints, " +
          "they are declared in a form this check does not recognise",
    };
  }
  return { ran: true, routes, exempt, languages, unread, ...comparisons, unknown: null };
}

// The advice has to be in the language that matched. The first version of these messages said
// "returns None" and "hmac.compare_digest" whatever matched, so a TypeScript finding told its reader
// to use a Python function on a value that is `undefined`.
const CONSTANT_TIME = {
  Python: "hmac.compare_digest",
  "JavaScript/TypeScript": "crypto.timingSafeEqual",
  Go: "subtle.ConstantTimeCompare from crypto/subtle",
  Java: "MessageDigest.isEqual",
  Ruby: "ActiveSupport::SecurityUtils.secure_compare",
  "C#": "CryptographicOperations.FixedTimeEquals",
  PHP: "hash_equals",
  Kotlin: "MessageDigest.isEqual",
};
const UNSET = {
  Python: { getter: "os.getenv or os.environ.get, which return None when it is unset", pair: "between two Nones" },
  "JavaScript/TypeScript": { getter: "process.env, which is undefined when it is unset", pair: "undefined against undefined" },
};
const where = (at) =>
  at && at.length ? ` (${at.slice(0, 3).join(", ")}${at.length > 3 ? `, +${at.length - 3} more` : ""})` : "";

const exemptList = (exempt) =>
  exempt.map((r) => `${r.method} ${r.route} (${r.file}:${r.line}, ${r.why})`).join(", ");

/**
 * The comparison findings: blocking whether or not any route was read or is open. Each has an ID, so
 * a review or the snapshot can name it: a signature compared loosely, and a credential, by the line
 * it is compared on; an unset variable by its name. Returns { failures, reviewed, located }.
 */
function comparisonFindings(report, reviews = []) {
  const items = [
    ...(report.signatures || []).map((c) => ({ kind: "signature", ...c, where: `${c.file}:${c.line} (${c.language})` })),
    ...(report.credentials || []).map((c) => ({ kind: "credential", ...c, where: `${c.file}:${c.line} (${c.name})` })),
    ...(report.vacuousCredentials || []).map((name) => {
      const { language, at } = report.vacuousAt[name];
      return { kind: "unset", id: `authentication:unset:${name}`, name, language, at, where: `${name}${at.length ? ` (${at[0]})` : ""}`, ...(at.length ? splitAt(at[0]) : {}) };
    }),
  ];
  const { kept, reviewed } = applyReviews(items, reviews);
  const located = locate("authentication", items);

  // Reported whether or not any route is open, and separately from the open-route finding: a
  // service can authenticate every endpoint and still have a leaky comparison in the one control
  // that matters. Conflating the two would let a fix for one hide the other.
  const signatures = kept.filter((i) => i.kind === "signature");
  const timing = signatures.length
    ? [
        `authentication: a request signature is verified with an ordinary equality comparison ` +
          `rather than a constant-time one${where(signatures.map((i) => `${i.file}:${i.line}`))}. \`==\` returns as soon as it finds a differing byte, so ` +
          `an attacker who can send repeated callbacks measures response times and recovers the ` +
          `correct digest one byte at a time, without ever learning the secret. This is the ` +
          `canonical way signature verification is broken. Use hmac.compare_digest (Python), ` +
          `crypto.timingSafeEqual (Node), hmac.Equal (Go) or the equivalent, and compare the raw ` +
          `digests rather than their hex strings where the language offers it.`,
      ]
    : [];

  // The first credential still counted, named once with where it is compared. When nothing was set
  // aside that is the first the rule accepts, with every line that compares it.
  const credential = kept.find((i) => i.kind === "credential");
  if (credential) {
    const { name, language } = credential;
    const untouched = !reviewed.some((r) => r.kind === "credential") && report.leakyCredential?.name === name;
    const at = untouched
      ? report.leakyCredential.at
      : [...new Set(kept.filter((i) => i.kind === "credential" && i.name === name).map((i) => `${i.file}:${i.line}`))];
    timing.push(
      `authentication: the credential \`${name}\` is compared with an ordinary equality operator ` +
        `rather than a constant-time one${where(at)}. The leak is the same as for a signature, and ` +
        `the payoff is larger: a bearer credential is stable across attempts, so timing that recovers ` +
        `it once yields a value that keeps working, where a per-payload digest does not. The caller ` +
        `can also retry as often as it likes. Use ${CONSTANT_TIME[language] || "the language's constant-time comparison"}.`
    );
  }

  // One finding per language rather than per name: two unset credentials in one service are one
  // mistake made twice, and the words for it differ by language, not by variable.
  const byLanguage = new Map();
  for (const { name, language, at } of kept.filter((i) => i.kind === "unset")) {
    if (!byLanguage.has(language)) byLanguage.set(language, { names: [], at: [] });
    byLanguage.get(language).names.push(name);
    byLanguage.get(language).at.push(...at);
  }
  for (const [language, { names, at }] of byLanguage) {
    const unset = UNSET[language] || { getter: "a getter that returns nothing", pair: "nothing against nothing" };
    timing.push(
      `authentication: ${names.join(", ")} ${names.length === 1 ? "is" : "are"} read from the ` +
        `environment with ${unset.getter}, and compared for equality against what the caller ` +
        `sent${where(at)}. When the variable is missing the comparison is ${unset.pair}, which ` +
        `succeeds — so a deployment that forgets it does not fail closed, it serves the endpoint to ` +
        `anyone. Validate at startup and refuse to start without it, and compare with ` +
        `${CONSTANT_TIME[language] || "a constant-time comparison"} so the check is constant-time ` +
        `as well as non-vacuous.`
    );
  }
  return { failures: timing, reviewed, located, blockingIds: kept.map((i) => i.id) };
}

/**
 * The fix this check would name, per language it reads in the project and per framework each
 * language's files are written in: what `wolfproof init` writes into AGENTS.md, so the rule is met
 * before the code is written. A framework is the one a route was read under, or one a file names;
 * a language with neither gets its general fix.
 */
export function authenticationAdvice(projectDir) {
  const { byAdapter } = sourcesByAdapter(projectDir);
  const report = checkAuthentication(projectDir);
  const out = [];
  for (const adapter of ADAPTERS) {
    const files = byAdapter.get(adapter);
    if (!files?.length) continue;
    const texts = files.map((f) => f.text);
    const frameworks = new Set(report.routes.filter((r) => r.language === adapter.name && r.framework).map((r) => r.framework));
    for (const f of files) {
      const fw = adapter.frameworkOf?.(f.text, texts);
      if (fw) frameworks.add(fw);
    }
    if (!frameworks.size) out.push({ language: adapter.name, framework: null, idiom: adapter.idiom });
    for (const fw of frameworks) out.push({ language: adapter.name, framework: fw, idiom: adapter.idioms?.[fw] || adapter.idiom });
  }
  return out;
}

/** Blocking failures for the gate. */
export function authenticationFailures(projectDir, { reviews = [] } = {}) {
  const report = checkAuthentication(projectDir);
  if (!report.ran) return { failures: [], advisories: [`authentication: not checked — ${report.unknown}`] };
  const unreadAdvisories = report.unread?.length
    ? [
        `authentication: Rails routing is not read for ${report.unread.length} route(s) or route declaration(s), so they were not checked — ` +
          `${report.unread.slice(0, 10).join("; ")}${report.unread.length > 10 ? `; +${report.unread.length - 10} more` : ""}. ` +
          `Each was followed as far as this check can: whether a Rails route requires sign-in is decided by the ` +
          `\`before_action\` callbacks of the controller it reaches, and what is named here could not be decided ` +
          `from this project's code, so a person has to judge them.`,
      ]
    : [];
  // A Rails app with no other routes: the sentence above is the specific form of "no routes were
  // identified", so it replaces it rather than repeating it.
  if (report.unknown) {
    const general = unreadAdvisories.length && !report.exempt?.length ? [] : [`authentication: ${report.unknown}`];
    const cmp = comparisonFindings(report, reviews);
    return {
      failures: cmp.failures,
      advisories: [...unreadAdvisories, ...general],
      reviewed: cmp.reviewed,
      ids: cmp.located.map((r) => r.id),
      blockingIds: cmp.blockingIds,
      located: cmp.located,
    };
  }

  const exempt = report.exempt || [];
  const exemptAdvisories = exempt.length
    ? [
        `authentication: ${exempt.length} route(s) exempt by name, not checked — ${exemptList(exempt)}. ` +
          `Probe paths (/health, /ping, /metrics and the like) are expected to be open, and an endpoint ` +
          `that issues a credential cannot require it first. The exemption is by path alone: a route with ` +
          `one of these names that reads request input or changes state needs authentication like any other.`,
      ]
    : [];
  exemptAdvisories.unshift(...unreadAdvisories);

  // Protection read from inside a handler is listed, as an exemption is: it is the reader's judgement
  // of code, not something the code declares, and crediting a check that is not one is the way this
  // check can be wrong in the dangerous direction.
  const credited = report.routes.filter((r) => r.inHandler);
  if (credited.length) {
    const shown = credited.slice(0, 10).map((r) => `${r.method} ${r.route} (${r.file}:${r.line}, ${r.protectedBy})`).join(", ");
    exemptAdvisories.push(
      `authentication: ${credited.length} route(s) count as protected by a check inside the handler — ${shown}` +
        `${credited.length > 10 ? `, +${credited.length - 10} more` : ""}. Each has a check at the top of its handler ` +
        `that refuses the request and ends it when a secret, a credential or the caller's identity does not ` +
        `match. Confirm each one checks what it appears to.`
    );
  }

  const cmp = comparisonFindings(report, reviews);
  const timing = cmp.failures;

  // An open route a review covers -- a webhook that checks its own signature, a public page -- is set
  // aside and listed, not counted. The ID names the route, not a line: the review holds until the
  // route's method, path or file changes (lib/reviewed.mjs).
  const allOpen = withIds(report.routes.filter((r) => !r.protectedBy), (r) => `authentication:${r.method} ${r.route}:${r.file}`).map(
    (r) => ({ ...r, where: `${r.method} ${r.route} (${r.file}:${r.line})` })
  );
  const { kept: open, reviewed: routesAside } = applyReviews(allOpen, reviews);
  const reviewed = [...cmp.reviewed, ...routesAside];
  const located = [...locate("authentication", allOpen), ...cmp.located];
  const ids = located.map((r) => r.id);
  if (open.length === 0) return { failures: timing, advisories: exemptAdvisories, reviewed, ids, blockingIds: cmp.blockingIds, located };
  const byReview = routesAside.filter((r) => r.review.kind !== "known").length;
  const byKnown = routesAside.length - byReview;

  // A route declared anonymous was opened on purpose, and says so: the reader's question there is
  // whether it should be, not where the [Authorize] went.
  const list = open.map((r) => `${r.method} ${r.route} (${r.file}:${r.line}${r.to ? `, ${r.to}` : ""}${r.anonymous ? ", declared anonymous" : ""})`).join(", ");
  const someProtected = report.routes.some((r) => r.protectedBy);
  // The fix for the routes that are open, in the framework each is written in: a Flask route told to
  // add a FastAPI dependency, or a Laravel one told about `#[IsGranted]`, is sent somewhere else.
  const idiomOf = (r) => {
    const adapter = ADAPTERS.find((a) => a.name === r.language);
    return adapter.idiomFor?.(r) || (r.framework && adapter.idioms?.[r.framework]) || adapter.idiom;
  };
  const idioms = [...new Set(open.map(idiomOf))];

  return {
    failures: [
      ...timing,
      `authentication: ${open.length} of ${report.routes.length} endpoint(s) accept requests from ` +
        `anyone who can reach the service — ${list}.` +
        (exempt.length ? ` ${exempt.length} more ${exempt.length === 1 ? "is" : "are"} exempt by name and listed separately.` : "") +
        (byReview ? ` ${byReview} more ${byReview === 1 ? "is" : "are"} open and reviewed, listed separately.` : "") +
        (byKnown ? ` ${byKnown} more ${byKnown === 1 ? "is" : "are"} open and known from the snapshot.` : "") +
        `\n` +
        (someProtected
          ? `Other routes here are authenticated, so this is a gap rather than an omission: an ` +
            `attacker uses the unprotected one. `
          : "") +
        `Unauthenticated writes damage a system of record more than unauthenticated reads: a store anyone ` +
        `can append to proves nothing about the records already in it, and an immutable store ` +
        `filled by anonymous writers is a tamper-proof record of unattributable claims. Require a ` +
        `caller identity on every route — ${idioms.join("; or ")}. Health and readiness probes are ` +
        `exempt and need no change, as are endpoints whose job is to issue a credential.`,
    ],
    advisories: exemptAdvisories,
    reviewed,
    ids,
    blockingIds: [...open.map((r) => r.id), ...cmp.blockingIds],
    located,
  };
}
