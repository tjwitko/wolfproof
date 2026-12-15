// Which Gin routes an authentication middleware reaches, by where it is registered. Gin copies a
// router's middleware into a route when the route is registered, and into a group when the group is
// made: `r.Use(auth)` reaches the routes registered on r after it, and the groups made from r after
// it, and nothing registered before. Echo, chi and gorilla/mux apply a router's `Use` to every route
// whatever the order, so this is Gin's alone.
//
// What is read, per function:
// - `X.Use(mw...)` and `X := Y.Group(path, mw...)`, where X and Y are a name or a field (`api`,
//   `s.router`). An argument counts when it names authentication; a `func` literal's body is not read.
// - A route on X is reached by an authentication `Use` on X after X was last assigned in the same
//   function and before the route, or by what X was made from: the group it was made from, as that
//   group was when X was made, and the group's own arguments; or the router a function returned
//   (`r := setupRouter()`), as it was at each of that function's returns.
// - A route on a parameter (`func Register(r *gin.RouterGroup)`) or on its receiver's field
//   (`func (s *Server) routes()` with `s.router`) is reached by what the function's callers pass, as
//   it is at the call: `Register(v1)`, `articles.Register(v1.Group("/articles"))`, `s.routes()`. A
//   call is the function's when it is unqualified in the function's own package, qualified by that
//   package's name, or, for a method, qualified by a value rather than a package the caller imports.
// Every return, and every call found, must be covered; with none found the route is not. A name
// assigned anywhere else (a package variable, a struct literal's field) has only the `Use` calls in
// the route's own function, before the route.

// A Go identifier, or a field reached through one or more dots: `api`, `s.router`.
const CHAIN = /^[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*$/;
const FUNC_DECL = /^func\s*(?:\(\s*([A-Za-z_]\w*)?[^()]*\)\s*)?([A-Za-z_]\w*)\s*(?:\[[^\]]*\]\s*)?\(/gm;
const MORE = /\s*\.\s*\w+/y;
const RETURN = /\breturn\s+([A-Za-z_]\w*(?:\s*\.\s*[A-Za-z_]\w*)*)\s*(?=[\n;}])/g;
const MAX_DEPTH = 24;

const strip = (s) => s.replace(/\s+/g, "");
const isSpace = (c) => c === " " || c === "\t" || c === "\n" || c === "\r";
const isWord = (c) => c !== undefined && /\w/.test(c);

// The arguments between two offsets, split at top-level commas, as [start, end] ranges.
function argRanges(masked, from, to) {
  const out = [];
  let depth = 0;
  let start = from;
  for (let i = from; i < to; i++) {
    const c = masked[i];
    if (c === "(" || c === "[" || c === "{") depth++;
    else if (c === ")" || c === "]" || c === "}") depth--;
    else if (c === "," && depth === 0) {
      out.push([start, i]);
      start = i + 1;
    }
  }
  out.push([start, to]);
  return out.filter(([a, b]) => masked.slice(a, b).trim());
}

// The expression that ends at `end` (just before a `.` or an `=`): a chain of names and fields, and
// calls within it such as `v1.Group("/x")`. [start, end], or null.
function expressionBefore(masked, end, openAt) {
  let i = end;
  while (i > 0 && isSpace(masked[i - 1])) i--;
  const stop = i;
  for (;;) {
    while (masked[i - 1] === ")") {
      const open = openAt.get(i - 1);
      if (open === undefined) return null;
      i = open;
    }
    let k = i;
    while (k > 0 && isWord(masked[k - 1])) k--;
    if (k === i) return null;
    i = k;
    let j = i;
    while (j > 0 && isSpace(masked[j - 1])) j--;
    if (masked[j - 1] !== ".") break;
    j--;
    while (j > 0 && isSpace(masked[j - 1])) j--;
    if (!isWord(masked[j - 1]) && masked[j - 1] !== ")") break;
    i = j;
  }
  return stop > i ? [i, stop] : null;
}

// A function's parameter names, in order: `a, b *gin.RouterGroup` names two.
function params(list) {
  return list.split(",").map((p) => /^\s*([A-Za-z_]\w*)/.exec(p)?.[1] ?? null);
}

// The last entry of a sorted array of positions before `at`, by binary search; -1 when none.
function lastBefore(list, at) {
  let lo = 0;
  let hi = list.length;
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    if (list[mid].at < at) lo = mid + 1;
    else hi = mid;
  }
  return lo - 1;
}

const push = (map, key, value) => {
  const list = map.get(key);
  if (list) list.push(value);
  else map.set(key, [value]);
};

/**
 * @param files [{rel, text}] the project's Go files
 * @param code (text) => {masked, closeAt}: comments, strings and runes blanked; bracket pairs
 * @param middlewareText (text, code, from, to) => the call's arguments with `func` literal bodies left out
 * @param namesAuth (argText) => whether an argument names authentication
 */
export function ginMiddlewareIndex(files, { code, middlewareText, namesAuth }) {
  const parsed = files.map((f) => {
    const c = code(f.text);
    const openAt = new Map();
    for (const [open, close] of c.closeAt) openAt.set(close, open);
    const pkg = /^\s*package\s+(\w+)/m.exec(c.masked)?.[1] ?? null;
    const dir = f.rel.includes("/") ? f.rel.slice(0, f.rel.lastIndexOf("/")) : "";
    // The names its imports are known by: `gin` for "github.com/gin-gonic/gin", or the alias.
    const imports = new Set();
    for (const block of f.text.matchAll(/^import\s*(?:\(([^)]*)\)|([^\n]*))/gm)) {
      for (const m of (block[1] ?? block[2]).matchAll(/(?:^|\n)\s*(\w+\s+)?"([^"]+)"/g)) {
        imports.add(m[1] ? m[1].trim() : m[2].split("/").filter((x) => !/^v\d+$/.test(x)).pop());
      }
    }
    return {
      rel: f.rel, text: f.text, code: c, masked: c.masked, closeAt: c.closeAt, openAt, pkg, dir, imports,
      fns: [], assigns: new Map(), uses: new Map(), callAt: new Map(),
    };
  });
  // `file:line`, from the file's line starts, found once.
  const where = (p, at) => {
    p.lineStarts ??= [...p.text.matchAll(/\n/g)].map((m) => ({ at: m.index }));
    return `${p.rel}:${lastBefore(p.lineStarts, at) + 2}`;
  };
  const authIn = (p, open, close, skip) =>
    argRanges(p.masked, open + 1, close)
      .slice(skip)
      .some(([a, b]) => namesAuth(middlewareText(p.text, p.code, a, b)));
  const callsByName = new Map();
  const fnsByName = new Map();

  for (const p of parsed) {
    const { masked, closeAt, openAt } = p;
    FUNC_DECL.lastIndex = 0;
    let m;
    while ((m = FUNC_DECL.exec(masked))) {
      const paren = m.index + m[0].length - 1;
      const close = closeAt.get(paren);
      if (close === undefined) continue;
      // The body's brace, past the results: an `interface{}` or `struct{...}` result is skipped.
      let open;
      for (let i = close + 1; i < masked.length && masked[i] !== "\n"; i++) {
        if (masked[i] === "(") i = closeAt.get(i) ?? i;
        else if (masked[i] === "{") {
          if (/\b(?:interface|struct)\s*$/.test(masked.slice(close + 1, i))) i = closeAt.get(i) ?? i;
          else {
            open = i;
            break;
          }
        }
      }
      const end = open === undefined ? undefined : closeAt.get(open);
      if (end === undefined) continue;
      const method = masked[m.index + 4] === "(" || /^func\s+\(/.test(m[0]);
      const recv = method ? m[1] ?? null : null;
      const f = { p, name: m[2], method, recv, params: params(masked.slice(paren + 1, close)), paren, open, end };
      p.fns.push(f);
      push(fnsByName, f.name, f);
      FUNC_DECL.lastIndex = end;
    }
    const declared = new Set(p.fns.map((f) => f.paren));
    for (let i = 0; i < masked.length; i++) {
      const c = masked[i];
      // `X := ...` or `X = ...`, not `==`, `!=`, `<=`, `>=` or `+=`.
      const op = masked[i - 1] === ":" ? masked[i - 2] : masked[i - 1];
      if (c === "=" && masked[i + 1] !== "=" && !/[=!<>+\-*/%&|^]/.test(op || "")) {
        const lhs = expressionBefore(masked, masked[i - 1] === ":" ? i - 1 : i, openAt);
        if (!lhs) continue;
        const chain = strip(masked.slice(lhs[0], lhs[1]));
        if (!CHAIN.test(chain)) continue;
        let rhs = i + 1;
        while (rhs < masked.length && isSpace(masked[rhs]) && masked[rhs] !== "\n") rhs++;
        // The right-hand side as far as the statement goes: a chain, and calls on it.
        let k = rhs;
        while (k < masked.length && (isWord(masked[k]) || masked[k] === "." || masked[k] === " " || masked[k] === "\t")) k++;
        while (masked[k] === "(" && closeAt.has(k)) {
          k = closeAt.get(k) + 1;
          MORE.lastIndex = k;
          const more = MORE.exec(masked);
          if (!more) break;
          k += more[0].length;
        }
        while (k > rhs && isSpace(masked[k - 1])) k--;
        if (k > rhs) push(p.assigns, chain, { at: lhs[0], from: rhs, to: k });
      } else if (c === "(" && isWord(masked[i - 1])) {
        // A call: `F(...)`, `q.F(...)`, or `X.Use(...)`.
        const close = closeAt.get(i);
        if (close === undefined || declared.has(i)) continue;
        let k = i;
        while (k > 0 && isWord(masked[k - 1])) k--;
        const name = masked.slice(k, i);
        let j = k;
        while (j > 0 && isSpace(masked[j - 1])) j--;
        const recv = masked[j - 1] === "." ? expressionBefore(masked, j - 1, openAt) : null;
        if (masked[j - 1] === "." && !recv) continue;
        if (name === "Use" && recv) {
          const chain = strip(masked.slice(recv[0], recv[1]));
          if (CHAIN.test(chain) && authIn(p, i, close, 0)) push(p.uses, chain, { at: k });
        }
        const call = { p, name, at: k, open: i, close, q: recv ? strip(masked.slice(recv[0], recv[1])) : null };
        p.callAt.set(i, call);
        push(callsByName, name, call);
      }
    }
  }

  // The function whose body holds `at`, by binary search over the file's functions.
  const fnAt = (p, at) => {
    let lo = 0;
    let hi = p.fns.length - 1;
    while (lo <= hi) {
      const mid = (lo + hi) >> 1;
      const f = p.fns[mid];
      if (at <= f.open) hi = mid - 1;
      else if (at >= f.end) lo = mid + 1;
      else return f;
    }
    return null;
  };

  const reaches = (f, call) => {
    if (f.method) return call.q !== null && !call.p.imports.has(call.q);
    if (call.q === null) return call.p.dir === f.p.dir && call.p.pkg === f.p.pkg;
    return call.q === f.p.pkg;
  };

  // Each result is kept: a function called from many places that are themselves called from many
  // places is worked out once per call, not once per path to it. A call that leads back to itself
  // ends at MAX_DEPTH, uncovered.
  const memo = new Map();
  const remembered = (key, work) => {
    if (!memo.has(key)) memo.set(key, work());
    return memo.get(key);
  };

  // Every one of `items` covered, by `each`: where the first is, or null.
  const all = (items, each) => {
    let first = null;
    for (const item of items) {
      const got = each(item);
      if (!got) return null;
      first ??= got;
    }
    return first;
  };

  // A router a function returns: every `return X` in the one function the call can reach must be
  // covered, as X is at that return.
  function creditReturned(call, depth) {
    const found = (fnsByName.get(call.name) || []).filter((f) => reaches(f, call));
    if (found.length !== 1) return null;
    const [f] = found;
    const body = f.p.masked.slice(f.open, f.end);
    const returns = [...body.matchAll(RETURN)];
    if (!returns.length) return null;
    return all(returns, (m) => creditChain(f.p, strip(m[1]), f.open + m.index, depth + 1));
  }

  // Where authentication reaches the router `chain` in file p at offset `at`, or null.
  function creditChain(p, chain, at, depth) {
    if (depth > MAX_DEPTH) return null;
    return remembered(`c\0${p.rel}\0${chain}\0${at}`, () => {
      const f = fnAt(p, at);
      if (!f) return null;
      const assigns = p.assigns.get(chain) || [];
      const a = lastBefore(assigns, at);
      const assigned = a >= 0 && assigns[a].at > f.open ? assigns[a] : null;
      const since = assigned ? assigned.at : f.open;
      const uses = p.uses.get(chain) || [];
      const u = lastBefore(uses, at);
      if (u >= 0 && uses[u].at > since) return where(p, uses[u].at);
      // What it was made from: `gin.New()` is a call into no project function, so it covers nothing.
      if (assigned) return creditExpr(p, assigned.from, assigned.to, assigned.at, depth + 1);
      // Not assigned in this function: one of its parameters, or a field of its receiver, as its
      // callers pass it.
      const [head, ...rest] = chain.split(".");
      const suffix = rest.length ? `.${rest.join(".")}` : "";
      const index = f.method && head === f.recv ? "recv" : f.params.indexOf(head);
      if (index === -1) return null;
      const callers = (callsByName.get(f.name) || []).filter((call) => reaches(f, call));
      if (!callers.length) return null;
      return all(callers, (call) => {
        if (index === "recv") return CHAIN.test(call.q) ? creditChain(call.p, `${call.q}${suffix}`, call.at, depth + 1) : null;
        const arg = argRanges(call.p.masked, call.open + 1, call.close)[index];
        if (!arg) return null;
        if (!suffix) return creditExpr(call.p, arg[0], arg[1], call.at, depth + 1);
        const text = strip(call.p.masked.slice(arg[0], arg[1]));
        return CHAIN.test(text) ? creditChain(call.p, `${text}${suffix}`, call.at, depth + 1) : null;
      });
    });
  }

  // An expression: a chain, `Y.Group(path, mw...)` on one, or a call that returns a router.
  function creditExpr(p, from, to, at, depth) {
    if (depth > MAX_DEPTH) return null;
    return remembered(`e\0${p.rel}\0${from}\0${to}\0${at}`, () => {
      const text = strip(p.masked.slice(from, to));
      if (CHAIN.test(text)) return creditChain(p, text, at, depth + 1);
      let end = to;
      while (end > from && isSpace(p.masked[end - 1])) end--;
      const open = p.masked[end - 1] === ")" ? p.openAt.get(end - 1) : undefined;
      const call = open === undefined ? undefined : p.callAt.get(open);
      if (!call) return null;
      if (call.name !== "Group" || call.q === null) return creditReturned(call, depth + 1);
      if (authIn(p, open, end - 1, 1)) return where(p, call.at);
      let k = call.at;
      while (k > 0 && isSpace(p.masked[k - 1])) k--;
      const recv = expressionBefore(p.masked, k - 1, p.openAt);
      return recv ? creditExpr(p, recv[0], recv[1], at, depth + 1) : null;
    });
  }

  const byRel = new Map(parsed.map((p) => [p.rel, p]));
  return {
    // Where authentication registered before it reaches a route registered at offset `at` in file
    // rel, on the router that ends at `receiverEnd` (`api` in `api.GET(...)`); or null.
    creditFor(rel, receiverEnd, at) {
      const p = byRel.get(rel);
      const recv = p ? expressionBefore(p.masked, receiverEnd, p.openAt) : null;
      return recv ? creditExpr(p, recv[0], recv[1], at, 0) : null;
    },
  };
}
