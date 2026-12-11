// Spring MVC routes and Spring Security filter chains, as Java writes them. Kotlin's Spring reading
// is in authentication-kotlin.mjs, whose rule reader this shares.
//
// Routes: a class-level @RequestMapping is the prefix of the routes declared in that class, and is
// not a route itself. A mapping with no path (`@GetMapping`) is the class's own path. A path, the
// class's or the method's, written as anything but string literals (`@RequestMapping(BASE_PATH)`,
// `@GetMapping(API + "/users")`) or with a property placeholder (`"${api.prefix}/users"`) is not read:
// the route is reported with the expression in its place (`/<BASE_PATH>/{id}`), and a filter chain
// credits it only where it would require authentication for every path.
//
// Filter chains: each method that returns a SecurityFilterChain (or SecurityWebFilterChain), and each
// `configure(HttpSecurity)`, is one chain, with its authorization rules in the order written. Rules
// outside any such method make one chain more. A route is protected when every chain that can apply
// to it requires authentication for it. A chain that names the requests it handles
// (`securityMatcher("/api/**")`) applies to the routes its literal patterns match, and to every route
// when they cannot be read. Which chain Spring picks first is not read, which is why all of them have
// to agree.

import { lineAt, matchClose, splitTopLevel, literalsIn, maskJava, blank } from "./auth-parse.mjs";
import { securityRules, securityRuleFor, antToRegex } from "./authentication-kotlin.mjs";

const MAPPING = /@(?:[\w.]*\.)?(Get|Post|Put|Patch|Delete|Request)Mapping\b/g;
const MODIFIER = /^(?:public|private|protected|static|final|abstract|sealed|non-sealed|strictfp|synchronized|default|native)$/;
const TYPE = /^(?:class|interface|record|enum)$/;

let memo = { texts: null, index: null };

function index(texts) {
  if (memo.texts === texts) return memo.index;
  const files = texts.map((text) => ({ text, masked: maskJava(text) }));
  const value = { files, byText: new Map(files.map((f) => [f.text, f])), chains: springChains(files) };
  memo = { texts, index: value };
  return value;
}

// The annotation at `at`: where it ends, and its arguments as { name, literals, raw }.
function annotationAt(text, masked, at, nameEnd) {
  let k = nameEnd;
  while (k < masked.length && /[ \t]/.test(masked[k])) k++;
  const args = [];
  if (masked[k] !== "(") return { end: nameEnd, args };
  const close = matchClose(masked, k, "(", ")");
  if (close < 0) return { end: nameEnd, args };
  for (const [a, b] of splitTopLevel(masked, k + 1, close)) {
    const raw = masked.slice(a, b);
    const named = /^\s*(\w+)\s*=(?!=)\s*/.exec(raw);
    const from = a + (named ? named[0].length : raw.length - raw.trimStart().length);
    if (!raw.trim()) continue;
    args.push({
      name: named ? named[1] : null,
      literals: literalsIn(text, masked, from, b),
      raw: text.slice(from, b).trim(),
      // Nothing but string literals, alone or in an array: `"/a"`, `{"/a", "/b"}`.
      onlyLiterals: !masked.slice(from, b).replace(/"[^"]*"|'[^']*'/g, "").replace(/[\s{},]/g, ""),
    });
  }
  return { end: close + 1, args };
}

// What the annotation ending at `k` is on: "type" for a class, interface or record, with the extent
// of its body, else "member".
function annotated(masked, k) {
  const word = /[A-Za-z_$][\w$-]*/y;
  for (;;) {
    while (k < masked.length && /\s/.test(masked[k])) k++;
    if (masked[k] === "@") {
      const name = /@[\w.]+/y;
      name.lastIndex = k;
      const m = name.exec(masked);
      if (!m) return { kind: "member" };
      k = m.index + m[0].length;
      let j = k;
      while (j < masked.length && /\s/.test(masked[j])) j++;
      if (masked[j] === "(") k = matchClose(masked, j, "(", ")") + 1;
      if (k <= 0) return { kind: "member" };
      continue;
    }
    word.lastIndex = k;
    const m = word.exec(masked);
    if (!m) return { kind: "member" };
    if (MODIFIER.test(m[0])) {
      k = m.index + m[0].length;
      continue;
    }
    if (!TYPE.test(m[0])) return { kind: "member" };
    const open = masked.indexOf("{", k);
    const close = open < 0 ? -1 : matchClose(masked, open, "{", "}");
    return close < 0 ? { kind: "member" } : { kind: "type", from: open, to: close };
  }
}

// GET for @GetMapping; for @RequestMapping, the one method its `method =` names, else ANY with the
// methods it names, if any.
function verbOf(kind, args) {
  if (kind !== "Request") return { method: kind.toUpperCase() };
  const m = args.find((a) => a.name === "method");
  const verbs = m ? [...m.raw.matchAll(/\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|TRACE)\b/g)].map((v) => v[1]) : [];
  return verbs.length === 1 ? { method: verbs[0] } : { method: "ANY", methodSpec: verbs.length ? `methods=[${verbs.join(", ")}]` : undefined };
}

// A mapping's path written as anything but string literals (`BASE_PATH`, `API + "/users"`), or with a
// property placeholder Spring fills in at startup (`"${api.prefix}/users"`), as the expression in angle
// brackets; null when it is read.
function unreadPath(pathArgs) {
  const unread = pathArgs.filter((a) => !a.onlyLiterals || a.literals.some((l) => l.includes("${")));
  return unread.length ? `<${unread.map((a) => a.raw).join(", ")}>` : null;
}

function joinPath(prefix, path) {
  return "/" + [prefix, path].filter((p) => p != null).map((p) => p.replace(/^\/+|\/+$/g, "")).filter(Boolean).join("/");
}

// The routes a Java file declares, each { method, methodSpec, route, start, end, line }.
export function javaMappings(text, texts = [text]) {
  const file = index(texts).byText.get(text) || { text, masked: maskJava(text) };
  const { masked } = file;
  const types = [];
  const members = [];
  for (const m of masked.matchAll(MAPPING)) {
    const { end, args } = annotationAt(text, masked, m.index, m.index + m[0].length);
    const pathArgs = args.filter((a) => !a.name || a.name === "value" || a.name === "path");
    const paths = pathArgs.flatMap((a) => a.literals);
    const on = annotated(masked, end);
    const unread = unreadPath(pathArgs);
    if (on.kind === "type") {
      types.push({ from: on.from, to: on.to, prefixes: unread ? [unread] : paths.length ? paths : [null], unread: Boolean(unread) });
      continue;
    }
    members.push({ ...verbOf(m[1], args), paths: unread ? [unread] : paths.length ? paths : [null], unread: Boolean(unread), start: m.index, end });
  }
  // Every type in the file, mapped or not: a nested class is a controller of its own, and takes no
  // prefix from the class around it.
  for (const m of masked.matchAll(/\b(?:class|interface|record|enum)\s+[A-Za-z_$][\w$]*/g)) {
    const open = masked.indexOf("{", m.index);
    const close = open < 0 ? -1 : matchClose(masked, open, "{", "}");
    if (close > 0 && !types.some((t) => t.from === open)) types.push({ from: open, to: close, prefixes: [null] });
  }
  const out = [];
  for (const mm of members) {
    const owner = types.filter((t) => t.from < mm.start && mm.start < t.to).sort((a, b) => a.to - a.from - (b.to - b.from))[0];
    // One route for each path the mapping names, under each of its class's: a rule may open one of them.
    for (const prefix of owner ? owner.prefixes : [null]) {
      for (const p of mm.paths) {
        out.push({
          method: mm.method,
          methodSpec: mm.methodSpec,
          route: joinPath(prefix, p),
          ...((owner && owner.unread) || mm.unread ? { pathUnread: true } : {}),
          start: mm.start,
          end: mm.end,
          line: lineAt(text, mm.start),
        });
      }
    }
  }
  return out;
}

// ---------------------------------------------------------------------------------------------
// Filter chains
// ---------------------------------------------------------------------------------------------

const CHAIN_METHOD = /\b(?:SecurityFilterChain|SecurityWebFilterChain)\s+\w+\s*\(|\bvoid\s+configure\s*\(\s*(?:final\s+)?HttpSecurity\b/g;
// The calls that narrow a chain, on the HttpSecurity builder. A matcher's own static factory
// (`AntPathRequestMatcher.antMatcher("/h2-console/**")`, as written inside `requestMatchers(...)` or
// `ignoringRequestMatchers(...)`) names a path for a rule, not the chain's scope.
const NARROWED = /(?<!RequestMatcher\s*)\.\s*(securityMatcher|securityMatchers|requestMatcher|antMatcher|mvcMatcher|regexMatcher)\s*\(|\.\s*requestMatchers\s*\(\s*\)/g;

function chainScope(text, masked, from, to) {
  const calls = [...masked.slice(from, to).matchAll(NARROWED)];
  if (!calls.length) return { narrowed: false };
  if (calls.length > 1) return { narrowed: true, scope: null };
  const [c] = calls;
  if (!c[1] || !/^(securityMatcher|antMatcher)$/.test(c[1])) return { narrowed: true, scope: null };
  const open = from + c.index + c[0].length - 1;
  const close = matchClose(masked, open, "(", ")");
  const parts = close < 0 ? [] : splitTopLevel(masked, open + 1, close);
  const literals = parts.map(([a, b]) => literalsIn(text, masked, a, b));
  // Every argument a single literal, or the scope is not read.
  if (!parts.length || literals.some((l) => l.length !== 1) || parts.some(([a, b]) => masked.slice(a, b).trim().replace(/^"\s*"$/, "") !== "")) {
    return { narrowed: true, scope: null };
  }
  return { narrowed: true, scope: literals.flat() };
}

export function springChains(files) {
  const chains = [];
  const loose = [];
  for (const f of files) {
    const { text, masked } = f;
    const rest = masked.split("");
    for (const m of masked.matchAll(CHAIN_METHOD)) {
      const paren = masked.indexOf("(", m.index);
      const close = matchClose(masked, paren, "(", ")");
      if (close < 0) continue;
      const brace = masked.indexOf("{", close);
      const semi = masked.indexOf(";", close);
      if (brace < 0 || (semi >= 0 && semi < brace)) continue;
      const end = matchClose(masked, brace, "{", "}");
      if (end < 0) continue;
      const sub = { text: text.slice(brace, end + 1), masked: masked.slice(brace, end + 1) };
      chains.push({ rules: securityRules([sub]), ...chainScope(text, masked, brace, end + 1) });
      blank(rest, brace, end + 1);
    }
    loose.push({ text, masked: rest.join("") });
  }
  const outside = securityRules(loose);
  if (outside.length) chains.push({ rules: outside, narrowed: false, loose: true });
  return chains;
}

// What protects `method route` in the project's filter chains, or null. With `pathUnread`, the route's
// path is not known, so every chain may take it and every rule may match it.
export function chainRuleFor(texts, method, route, pathUnread = false) {
  const { chains } = index(texts);
  const probe = route.replace(/\{[^}]*\}/g, "x");
  const applies = chains.filter((c) => pathUnread || !c.narrowed || !c.scope || c.scope.some((p) => antToRegex(p).test(probe)));
  if (!applies.length) return null;
  let first = null;
  for (const c of applies) {
    const rule = securityRuleFor(c, method, pathUnread ? null : route);
    if (!rule) return null;
    first = first || rule;
  }
  return applies.length > 1 ? `${first}, in each of the ${applies.length} security filter chains` : first;
}
