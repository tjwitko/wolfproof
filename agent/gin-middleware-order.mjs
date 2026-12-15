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
// - A function the router is handed to before the route (`addAuth(r)`) covers it when it applies an
//   authentication `Use` to that parameter, itself or through a function it hands the router on to.
// - A `func` literal given a name (`setup := func(e *gin.Engine) {...}`) is a function that the calls
//   after it in the same function reach, and it sees the names around it as they are at each call.
// - A deferred call runs when its function returns, after its routes: a `defer r.Use(...)` and a
//   deferred `addAuth(r)` cover nothing.
// - A `Use`, a call handing the router on, or an assignment, counts only in a block that holds the
//   route too: not in an `if`, a loop, a `switch` case or a `func` literal the route is outside. An
//   `=` in such a block may have run, so only what follows it covers the route; a `:=` in one
//   declares another variable and is passed over. In a function the router is handed to, only a
//   `Use` in the function's own body, with no `return` before it, counts.
// Every return, and every call found, must be covered; with none found the route is not. A name
// assigned anywhere else (a package variable, a struct literal's field) has only the `Use` calls in
// the route's own function, before the route: a package router whose `Use` is in `init()` is not
// covered.

// A Go identifier, or a field reached through one or more dots: `api`, `s.router`.
const CHAIN = /^[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*$/;
// The receiver is read whole and its name apart: two runs of spaces side by side in the pattern made
// a `func (` followed by a long run of spaces and no `)` take time quadratic in the run.
const FUNC_DECL = /^func\s*(?:\(([^()]*)\)\s*)?([A-Za-z_]\w*)\s*(?:\[[^\]]*\]\s*)?\(/gm;
const MORE = /\s*\.\s*\w+/y;
const RETURN = /\breturn\s+([A-Za-z_]\w*(?:\s*\.\s*[A-Za-z_]\w*)*)\s*(?=[\n;}])/g;
const LITERAL = /\b([A-Za-z_]\w*)\s*:?=\s*func\s*\(/g;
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

// The declared function whose body holds `at`, by binary search; or null.
function topAt(p, at) {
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
      fns: [], lits: [], litsByName: new Map(), assigns: new Map(), uses: new Map(), passes: new Map(), callAt: new Map(),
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

  // The body's brace after a parameter list closing at `close`, past the results (an `interface{}`
  // or `struct{...}` result is skipped), and the brace that ends it; or null.
  const bodyAfter = (masked, closeAt, close) => {
    for (let i = close + 1; i < masked.length && masked[i] !== "\n"; i++) {
      if (masked[i] === "(") i = closeAt.get(i) ?? i;
      else if (masked[i] === "{") {
        if (/\b(?:interface|struct)\s*$/.test(masked.slice(close + 1, i))) i = closeAt.get(i) ?? i;
        else return closeAt.has(i) ? [i, closeAt.get(i)] : null;
      }
    }
    return null;
  };

  for (const p of parsed) {
    const { masked, closeAt, openAt } = p;
    FUNC_DECL.lastIndex = 0;
    let m;
    while ((m = FUNC_DECL.exec(masked))) {
      const paren = m.index + m[0].length - 1;
      const close = closeAt.get(paren);
      if (close === undefined) continue;
      const body = bodyAfter(masked, closeAt, close);
      if (!body) continue;
      const [open, end] = body;
      const method = m[1] !== undefined;
      const recv = method ? /^\s*([A-Za-z_]\w*)/.exec(m[1])?.[1] ?? null : null;
      const f = { p, name: m[2], method, recv, params: params(masked.slice(paren + 1, close)), paren, open, end };
      p.fns.push(f);
      push(fnsByName, f.name, f);
      FUNC_DECL.lastIndex = end;
    }
    // A `func` literal given a name, `setup := func(e *gin.Engine) {...}`, is read as a function
    // that only the calls after it in the same function reach.
    LITERAL.lastIndex = 0;
    while ((m = LITERAL.exec(masked))) {
      const paren = m.index + m[0].length - 1;
      const close = closeAt.get(paren);
      const body = close === undefined ? null : bodyAfter(masked, closeAt, close);
      const scope = body ? topAt(p, m.index) : null;
      if (!scope) continue;
      p.lits.push({ p, name: m[1], literal: true, method: false, recv: null, params: params(masked.slice(paren + 1, close)), open: body[0], end: body[1], scope });
    }
    // Each literal's nearest literal around it, for finding the innermost one by position.
    const around = [];
    for (const lit of p.lits) {
      while (around.length && around.at(-1).end < lit.open) around.pop();
      lit.parent = around.at(-1) ?? null;
      around.push(lit);
      push(p.litsByName, lit.name, lit);
    }
    // What a `defer` puts off until its function returns: the rest of its line. A `Use` in a deferred
    // `func` literal is in a block the routes are outside, and is left out as any such one is.
    const deferred = new Int32Array(masked.length + 1);
    for (const d of masked.matchAll(/\bdefer\b/g)) {
      let to = masked.indexOf("\n", d.index);
      if (to === -1) to = masked.length;
      deferred[d.index]++;
      deferred[to + 1]--;
    }
    for (let i = 1; i < deferred.length; i++) deferred[i] += deferred[i - 1];
    const declared = new Set(p.fns.map((f) => f.paren));
    // The braces open at each point, so a `Use` is known by the block it runs in.
    const blocks = [];
    for (let i = 0; i < masked.length; i++) {
      const c = masked[i];
      if (c === "{") blocks.push(i);
      else if (c === "}") blocks.pop();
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
        if (k > rhs) push(p.assigns, chain, { at: lhs[0], from: rhs, to: k, block: blocks.at(-1) ?? -1, declares: masked[i - 1] === ":" });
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
        const call = { p, name, at: k, open: i, close, q: recv ? strip(masked.slice(recv[0], recv[1])) : null };
        p.callAt.set(i, call);
        push(callsByName, name, call);
        // A deferred call runs after every route its function registers.
        if (deferred[k] > 0) continue;
        if (name === "Use" && recv) {
          if (CHAIN.test(call.q) && authIn(p, i, close, 0)) push(p.uses, call.q, { at: k, block: blocks.at(-1) ?? -1 });
          continue;
        }
        // A router handed to a function: `addAuth(r)`.
        for (const [index, [a, b]] of argRanges(masked, i + 1, close).entries()) {
          const arg = strip(masked.slice(a, b));
          if (CHAIN.test(arg)) push(p.passes, arg, { at: k, call, index, block: blocks.at(-1) ?? -1 });
        }
      }
    }
  }

  // The innermost function whose body holds `at`: a named literal, or the declared function.
  const fnAt = (p, at) => {
    const top = topAt(p, at);
    if (!top) return null;
    let lo = 0;
    let hi = p.lits.length;
    while (lo < hi) {
      const mid = (lo + hi) >> 1;
      if (p.lits[mid].open < at) lo = mid + 1;
      else hi = mid;
    }
    let lit = p.lits[lo - 1];
    while (lit && !(at < lit.end)) lit = lit.parent;
    return lit ?? top;
  };

  // The functions a call reaches: the named literal before it in the same function, or else a
  // declared function, unqualified in its own package's directory, qualified by its package's name,
  // or, for a method, qualified by a value rather than a package the caller imports.
  const targets = (call) => {
    const scope = call.q === null ? topAt(call.p, call.at) : null;
    const lit = scope ? (call.p.litsByName.get(call.name) || []).filter((l) => l.end < call.at && l.scope === scope).pop() : null;
    if (lit) return [lit];
    return (fnsByName.get(call.name) || []).filter((f) => {
      if (f.method) return call.q !== null && !call.p.imports.has(call.q);
      if (call.q === null) return call.p.dir === f.p.dir && call.p.pkg === f.p.pkg;
      return call.q === f.p.pkg;
    });
  };
  const callersOf = (f) => (callsByName.get(f.name) || []).filter((call) => targets(call).includes(f));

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
    const found = targets(call);
    if (found.length !== 1) return null;
    const [f] = found;
    const body = f.p.masked.slice(f.open, f.end);
    const returns = [...body.matchAll(RETURN)];
    if (!returns.length) return null;
    return all(returns, (m) => creditChain(f.p, strip(m[1]), f.open + m.index, depth + 1));
  }

  // Where a function applies authentication to the router `chain` whenever it is called: a `Use` on
  // it, or a call handing it to a function that does, in the function's own body and not in a block
  // within it, with no `return` before. Or null.
  const always = (f, x) => x.block === f.open && !/\breturn\b/.test(f.p.masked.slice(f.open, x.at));
  function applies(f, chain, depth) {
    if (depth > MAX_DEPTH || !chain) return null;
    return remembered(`a\0${f.p.rel}\0${f.open}\0${chain}`, () => {
      const use = (f.p.uses.get(chain) || []).find((u) => always(f, u));
      if (use) return where(f.p, use.at);
      for (const pass of f.p.passes.get(chain) || []) {
        if (always(f, pass)) {
          const got = handedOn(pass, depth + 1);
          if (got) return got;
        }
      }
      return null;
    });
  }
  const handedOn = (pass, depth) => {
    const found = targets(pass.call);
    return found.length === 1 ? applies(found[0], found[0].params[pass.index], depth) : null;
  };
  // The calls in file p that hand the router `chain` to a function that applies authentication, in
  // order, worked out once.
  const coveringPasses = (p, chain, depth) =>
    remembered(`h\0${p.rel}\0${chain}`, () =>
      (p.passes.get(chain) || []).map((pass) => ({ at: pass.at, block: pass.block, where: handedOn(pass, depth + 1) })).filter((x) => x.where)
    );

  // Where authentication reaches the router `chain` in file p at offset `at`, or null.
  function creditChain(p, chain, at, depth) {
    if (depth > MAX_DEPTH) return null;
    return remembered(`c\0${p.rel}\0${chain}\0${at}`, () => {
      const f = fnAt(p, at);
      if (!f) return null;
      // A `Use`, a call handing the router to a function that applies one, or an assignment, runs
      // before the route when it is in a block that holds the route too: not one in an `if`, a loop or
      // a literal the route is outside.
      const holds = (x) => x.block === -1 || p.closeAt.get(x.block) > at;
      // The last assignment before the route, leaving out a `:=` in such a block, which declares
      // another variable. An `=` in one may not have run, so only what follows it can cover the route.
      const assigns = p.assigns.get(chain) || [];
      let a = lastBefore(assigns, at);
      while (a >= 0 && assigns[a].at > f.open && assigns[a].declares && !holds(assigns[a])) a--;
      const assigned = a >= 0 && assigns[a].at > f.open ? assigns[a] : null;
      const since = assigned ? assigned.at : f.open;
      const uses = p.uses.get(chain) || [];
      for (let u = lastBefore(uses, at); u >= 0 && uses[u].at > since; u--) if (holds(uses[u])) return where(p, uses[u].at);
      const passes = coveringPasses(p, chain, depth);
      for (let h = lastBefore(passes, at); h >= 0 && passes[h].at > since; h--) if (holds(passes[h])) return passes[h].where;
      // What it was made from: `gin.New()` is a call into no project function, so it covers nothing.
      if (assigned) return holds(assigned) ? creditExpr(p, assigned.from, assigned.to, assigned.at, depth + 1) : null;
      // Not assigned in this function: one of its parameters, or a field of its receiver, as its
      // callers pass it.
      const [head, ...rest] = chain.split(".");
      const suffix = rest.length ? `.${rest.join(".")}` : "";
      let index = f.method && head === f.recv ? "recv" : f.params.indexOf(head);
      // A named literal sees the names of the function around it, as they are where it is called.
      if (index === -1 && f.literal) index = "closure";
      if (index === -1) return null;
      const callers = callersOf(f);
      if (!callers.length) return null;
      return all(callers, (call) => {
        if (index === "closure") return creditChain(call.p, chain, call.at, depth + 1);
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
