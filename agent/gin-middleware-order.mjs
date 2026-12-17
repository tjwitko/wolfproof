// Which Gin routes an authentication middleware reaches, by where it is registered. Gin copies a
// router's middleware into a route when the route is registered, and into a group when the group is
// made: `r.Use(auth)` reaches the routes registered on r after it, and the groups made from r after
// it, and nothing registered before. Echo, chi and gorilla/mux apply a router's `Use` to every route
// whatever the order, so this is Gin's alone.
//
// What is read, per function:
// - `X.Use(mw...)` and `X := Y.Group(path, mw...)`, where X and Y are a name or a field (`api`,
//   `s.router`), and `X := Y.Group(path).Use(mw...)`, which is a group made with mw. An argument
//   counts when it names authentication; a `func` literal's body is not read.
// - A route on X is reached by an authentication `Use` on X after X was last assigned in the same
//   function and before the route, or by what X was made from: the group it was made from, as that
//   group was when X was made, and the group's own arguments; or the router a function returned
//   (`r := setupRouter()`), as it was at each of that function's returns, outside the `func` literals
//   in it. Several names assigned at once are each paired with the value at their place, or, from one
//   call, with the result at their place (`r, err := setupRouter()`); a name that cannot be paired
//   covers nothing.
// - A route on a parameter (`func Register(r *gin.RouterGroup)`) or on its receiver's field
//   (`func (s *Server) routes()` with `s.router`) is reached by what the function's callers pass, as
//   it is at the call: `Register(v1)`, `articles.Register(v1.Group("/articles"))`, `s.routes()`. A
//   call is the function's when it is unqualified in the function's own package, qualified by that
//   package's name, or, for a method, qualified by a value rather than a package the caller imports.
// - A function the router is handed to before the route (`addAuth(r)`) covers it when it applies an
//   authentication `Use` to that parameter, itself or through a function it hands the router on to.
// - A `func` literal given a name (`setup := func(e *gin.Engine) {...}`) is a function that the calls
//   after it in the same function reach, and it sees the names around it as they are at each call.
// - A deferred call runs when its function returns, after its routes, and a `go` statement apart
//   from them: a `defer r.Use(...)`, `go r.Use(...)` and a deferred `addAuth(r)` cover nothing.
// - A `Use`, a call handing the router on, or an assignment, counts only in a block that holds the
//   route too: not in an `if`, a loop, a `case` clause of a `switch` or `select`, or a `func` literal
//   the route is outside, whatever its header ends in (`for range []int{1} {`, `for i := 0; i < n; {`).
//   A bare `{ }` block, and a literal called where it is written with no `return` in it, run in line. A name declared in one (`r := gin.New()`, `var r ...`), or one of the
//   literal's parameters, is another variable from there to the block's end, so its `Use` covers no
//   route on the name outside; a parameter handed a name (`func(e *gin.Engine) {...}(r)`) is that
//   name. An `=` in such a block may have run, so only what follows it covers the route; a `:=` in
//   one, or in the header of an `if`, `for` or `switch`, declares another variable for that block and
//   is passed over. In a function the router is handed to, only a `Use`
//   in the function's own body, with no `return` before it, counts.
// Every return, and every call found, must be covered; with none found the route is not. A name
// assigned anywhere else (a package variable, a struct literal's field) has only the `Use` calls in
// the route's own function, before the route: a package router whose `Use` is in `init()` is not
// covered.

// A Go identifier, or a field reached through one or more dots: `api`, `s.router`.
const CHAIN = /^[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*$/;
// The receiver is read whole and its name apart: two runs of spaces side by side in the pattern made
// a `func (` followed by a long run of spaces and no `)` take time quadratic in the run. Type
// parameters, `[T any]`, are passed over with the brackets' pairs, not by the pattern.
const FUNC_DECL = /^func\s*(?:\(([^()]*)\)\s*)?([A-Za-z_]\w*)\s*([[(])/gm;
const LITERAL = /\b([A-Za-z_]\w*)\s*:?=\s*func\s*\(/g;
const FUNC_IN = /\bfunc\s*\(/g;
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

// A function's parameter names, in order, split at top-level commas: `a, b *gin.RouterGroup` names
// two, and `f func(a, b int), e *gin.Engine` names `f` and `e`.
function params(masked, from, to) {
  return argRanges(masked, from, to).map(([a, b]) => /^\s*([A-Za-z_]\w*)/.exec(masked.slice(a, b))?.[1] ?? null);
}

// `=` as an assignment at i: not `==`, `!=`, `<=`, `>=` or `+=`, and `:=` counts.
const assignsAt = (masked, i) => {
  if (masked[i] !== "=" || masked[i + 1] === "=") return false;
  const op = masked[i - 1] === ":" ? masked[i - 2] : masked[i - 1];
  return !/[=!<>+\-*/%&|^]/.test(op || "");
};

// Whether the braces opened at `i` are followed, on the same line, by more of an expression: an
// operator, a selector, an index, a call or another brace. In the header of an `if`, a `for` or a
// `switch`, those are a literal's (`range []int{1} {`), and the brace after them opens the body.
const CONTINUES = new Set("{[(.,)=!<>+-*/%&|^:");
function continuesAfter(masked, closeAt, i) {
  if (!closeAt.has(i)) return false;
  let k = closeAt.get(i) + 1;
  while (masked[k] === " " || masked[k] === "\t" || masked[k] === "\r") k++;
  return CONTINUES.has(masked[k]);
}

// Where a statement that goes on from `from` ends: at a newline that does not follow an operator or a
// comma, a `;` or `:`, another assignment, or a bracket it did not open. A `{` ends it too where
// `brace` is false, as in the header of an `if`, a `for` or a `switch`, unless the expression goes on
// after its `}`; otherwise a composite literal's braces are passed over.
function statementEnd(masked, closeAt, from, brace) {
  let last = "";
  for (let i = from; i < masked.length; i++) {
    const c = masked[i];
    if (c === "(" || c === "[" || (c === "{" && (brace || continuesAfter(masked, closeAt, i)))) {
      if (!closeAt.has(i)) return i;
      i = closeAt.get(i);
      last = ")";
    } else if (c === "\n") {
      if (!last || !/[.,+\-*/%&|^<>=!]/.test(last)) return i;
    } else if (";:{})]".includes(c) || assignsAt(masked, i)) return i;
    else if (!isSpace(c)) last = c;
  }
  return masked.length;
}

// Whether any of the sorted positions lies strictly between from and to.
function anyBetween(list, from, to) {
  let lo = 0;
  let hi = list.length;
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    if (list[mid] <= from) lo = mid + 1;
    else hi = mid;
  }
  return lo < list.length && list[lo] < to;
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

// The variable a chain names at `at`. A name declared in a bare block or a literal called in line,
// both of which run with the code around them, or one of that literal's parameters, is another
// variable than the one outside: it is keyed `name#block`, with the rest of the chain after it. A
// parameter handed a name (`func(e *gin.Engine) {...}(r)`) is that name, read where the literal
// opens: in none of the blocks within it, and before any name declared after it.
function resolveAt(p, chain, at) {
  if (chain.includes("#")) return chain;
  for (;;) {
    const dot = chain.indexOf(".");
    const head = dot === -1 ? chain : chain.slice(0, dot);
    const rest = dot === -1 ? "" : chain.slice(dot);
    const list = p.shadows.get(head);
    let s = null;
    if (list) {
      let lo = 0;
      let hi = list.length;
      while (lo < hi) {
        const mid = (lo + hi) >> 1;
        if (list[mid].block < at) lo = mid + 1;
        else hi = mid;
      }
      s = list[lo - 1];
      while (s && (s.close < at || s.from > at)) s = s.parent;
    }
    if (!s) return chain;
    if (s.sub === null) return `${head}#${s.block}${rest}`;
    chain = s.sub + rest;
    at = s.block;
  }
}

const push = (map, key, value) => {
  const list = map.get(key);
  if (list) list.push(value);
  else map.set(key, [value]);
};

/**
 * @param files [{rel, text}] the project's Go files
 * @param code (text) => {masked, closeAt}: comments, strings and runes blanked; bracket pairs
 * @param middlewareText (text, code, from, to) => one argument of a call, as namesAuth reads it
 * @param namesAuth (argument) => whether the argument is authentication: a name that says so, or a
 *   `func` literal whose body checks a credential and refuses without one
 */
// Whether the `{` at `i` opens an `interface{...}` or `struct{...}` type: the word before it, read back
// over the spaces between, not from wherever a scan began.
function typeBrace(masked, i) {
  let j = i;
  while (j > 0 && (masked[j - 1] === " " || masked[j - 1] === "\t")) j--;
  return /(?:^|\W)(?:interface|struct)$/.test(masked.slice(Math.max(0, j - 10), j));
}

export function ginMiddlewareIndex(files, { code, middlewareText, namesAuth }) {
  const parsed = files.map((f) => {
    const c = code(f.text);
    const openAt = new Map();
    for (const [open, close] of c.closeAt) openAt.set(close, open);
    const pkg = /^\s*package\s+(\w+)/m.exec(c.masked)?.[1] ?? null;
    const dir = f.rel.includes("/") ? f.rel.slice(0, f.rel.lastIndexOf("/")) : "";
    // The names its imports are known by: `gin` for "github.com/gin-gonic/gin", or the alias.
    const imports = new Set();
    // A block's `(` is paired with its `)` by the brackets' pairs, not by the pattern.
    for (const block of c.masked.matchAll(/^import\s*/gm)) {
      const at = block.index + block[0].length;
      const close = c.masked[at] === "(" ? c.closeAt.get(at) : undefined;
      if (c.masked[at] === "(" && close === undefined) continue;
      const lineEnd = f.text.indexOf("\n", at);
      const specs = close === undefined ? f.text.slice(at, lineEnd === -1 ? f.text.length : lineEnd) : f.text.slice(at + 1, close);
      // Within a line: a blank line is not read again from each newline before it.
      for (const m of specs.matchAll(/(?:^|\n)[ \t]*(\w+[ \t]+)?"([^"]+)"/g)) {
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
  // or `struct{...}` result is skipped), and the brace that ends it; or null. A scan that reaches a
  // later list's `(` goes on from its `)` as a scan from that `)` would, so each `)` it passes is
  // given the same answer, and a line of `func()` is read once, not once for each.
  const bodyMemo = new WeakMap();
  const bodyAfter = (masked, closeAt, close) => {
    let memo = bodyMemo.get(closeAt);
    if (!memo) bodyMemo.set(closeAt, (memo = new Map()));
    if (memo.has(close)) return memo.get(close);
    const passed = [close];
    let found = null;
    for (let i = close + 1; i < masked.length && masked[i] !== "\n"; i++) {
      if (masked[i] === "(") {
        const e = closeAt.get(i);
        if (e === undefined) continue;
        if (memo.has(e)) {
          found = memo.get(e);
          break;
        }
        passed.push(e);
        i = e;
      } else if (masked[i] === "{") {
        if (typeBrace(masked, i)) i = closeAt.get(i) ?? i;
        else {
          found = closeAt.has(i) ? [i, closeAt.get(i)] : null;
          break;
        }
      }
    }
    for (const c of passed) memo.set(c, found);
    return found;
  };

  for (const p of parsed) {
    const { masked, closeAt, openAt } = p;
    FUNC_DECL.lastIndex = 0;
    let m;
    while ((m = FUNC_DECL.exec(masked))) {
      let paren = m.index + m[0].length - 1;
      if (m[3] === "[") {
        const types = closeAt.get(paren);
        if (types === undefined) continue;
        paren = types + 1;
        while (/\s/.test(masked[paren] ?? "")) paren++;
        if (masked[paren] !== "(") continue;
      }
      const close = closeAt.get(paren);
      if (close === undefined) continue;
      const body = bodyAfter(masked, closeAt, close);
      if (!body) continue;
      const [open, end] = body;
      const method = m[1] !== undefined;
      const recv = method ? /^\s*([A-Za-z_]\w*)/.exec(m[1])?.[1] ?? null : null;
      const f = { p, name: m[2], method, recv, params: params(masked, paren + 1, close), paren, open, end };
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
      p.lits.push({ p, name: m[1], literal: true, method: false, recv: null, params: params(masked, paren + 1, close), open: body[0], end: body[1], scope });
    }
    // Each literal's nearest literal around it, for finding the innermost one by position.
    const around = [];
    for (const lit of p.lits) {
      while (around.length && around.at(-1).end < lit.open) around.pop();
      lit.parent = around.at(-1) ?? null;
      around.push(lit);
      push(p.litsByName, lit.name, lit);
    }
    // What a `defer` puts off until its function returns, or a `go` statement runs apart: the rest of
    // its line. A `Use` in such a `func` literal is in a block the routes are outside, and is left out
    // as any such one is.
    const deferred = new Int32Array(masked.length + 1);
    for (const d of masked.matchAll(/\b(?:defer|go)\b/g)) {
      let to = masked.indexOf("\n", d.index);
      if (to === -1) to = masked.length;
      deferred[d.index]++;
      deferred[to + 1]--;
    }
    for (let i = 1; i < deferred.length; i++) deferred[i] += deferred[i - 1];
    const declared = new Set(p.fns.map((f) => f.paren));
    // A `func` literal called where it is written, `func() {...}()`, not by `go` or `defer`, and with
    // no `return` in it, runs its body in line.
    const inLine = new Map();
    p.returns = [...masked.matchAll(/\breturn\b/g)].map((m) => m.index);
    for (const m of masked.matchAll(/\bfunc\s*\(/g)) {
      const close = closeAt.get(m.index + m[0].length - 1);
      const body = close === undefined ? null : bodyAfter(masked, closeAt, close);
      if (!body || !/^\s*\(/.test(masked.slice(body[1] + 1, body[1] + 40))) continue;
      if (/\b(?:go|defer)\s*$/.test(masked.slice(Math.max(0, m.index - 20), m.index))) continue;
      if (anyBetween(p.returns, body[0], body[1])) continue;
      // Its parameters, each with the argument handed to it.
      const call = masked.indexOf("(", body[1] + 1);
      const args = closeAt.has(call) ? argRanges(masked, call + 1, closeAt.get(call)) : [];
      inLine.set(body[0], params(masked, m.index + m[0].length, close).map((name, n) => [name, args[n] ? strip(masked.slice(...args[n])) : ""]));
    }
    // Names declared in a block that runs with the code around it, each from where it is declared:
    // {head, block, from, sub}, `sub` the name a literal's parameter is handed, or null. Keys are
    // given once every block's end is known.
    const shadows = [];
    const pending = [];
    const later = (map, key, entry, forced = null) => pending.push([map, key, entry, forced]);
    // The blocks open at each point: each brace, and each `case` or `default` clause of a `switch` or
    // `select`. `scope` is the innermost, where a `:=` declares its name; `run` the innermost that may
    // not run whenever the code around it does: a bare `{ }` block and a literal called in line are not.
    const blocks = [];
    const clauseEnd = new Map();
    p.clauseEnd = clauseEnd;
    const top = () => blocks.at(-1) ?? { id: -1, run: -1 };
    // The brace that opens the body of each `if`, `for`, `switch` or `select`, which is never a bare
    // block, whatever stands before it: `for range []int{1} {` ends in a literal's `}`.
    // A scan that reaches a point another has passed ends where that one did, so each point is passed once.
    const bodies = new Set();
    const stops = new Int32Array(masked.length + 1);
    for (const m of masked.matchAll(/\b(?:if|for|switch|select)\b/g)) {
      const passed = [];
      let b = m.index + m[0].length;
      for (; b < masked.length; b++) {
        if (stops[b]) {
          b = stops[b] - 1;
          break;
        }
        passed.push(b);
        const c = masked[b];
        if ((c === "(" || c === "[" || (c === "{" && continuesAfter(masked, closeAt, b))) && closeAt.has(b)) b = closeAt.get(b);
        else if (c === "{" || c === "}" || c === ")" || c === "]") break;
      }
      for (const q of passed) stops[q] = b + 1;
      if (masked[b] === "{") bodies.add(b);
    }
    for (let i = 0; i < masked.length; i++) {
      const c = masked[i];
      if (c === "{") {
        let j = i;
        while (j > 0 && isSpace(masked[j - 1])) j--;
        // A brace that starts its statement, at the start of a line or after another statement, opens
        // a bare block (or an element of a composite literal, which holds no statements).
        const bare = !bodies.has(i) && (j === 0 || "{};:,".includes(masked[j - 1]) || masked.slice(j, i).includes("\n"));
        blocks.push({ id: i, run: bare || inLine.has(i) ? top().run : i });
        for (const [name, arg] of inLine.get(i) || []) {
          if (name && name !== "_") shadows.push({ head: name, block: i, from: i, sub: CHAIN.test(arg) ? arg : null });
        }
      } else if (c === "}") {
        while (blocks.length && blocks.at(-1).clause) clauseEnd.set(blocks.pop().id, i);
        blocks.pop();
      } else if ((c === "c" || c === "d") && !isWord(masked[i - 1]) && /^(?:case|default)\b/.test(masked.slice(i, i + 8))) {
        if (blocks.length && blocks.at(-1).clause) clauseEnd.set(blocks.pop().id, i);
        blocks.push({ id: i, run: i, clause: true });
      } else if (c === "v" && !isWord(masked[i - 1]) && /^var\b/.test(masked.slice(i, i + 4)) && top().id !== top().run) {
        // `var r *gin.Engine`, or `var ( ... )`, in a block that runs with the code around it.
        const group = /^var\s*\(/.exec(masked.slice(i, i + 40));
        const lines = group ? masked.slice(i + group[0].length, closeAt.get(i + group[0].length - 1) ?? i).split(/[\n;]/) : [masked.slice(i + 3, statementEnd(masked, closeAt, i + 3, false))];
        for (const line of lines) {
          const list = /^\s*([A-Za-z_]\w*(?:\s*,\s*[A-Za-z_]\w*)*)/.exec(line);
          for (const name of list ? list[1].split(",").map((x) => x.trim()) : []) if (name !== "_") shadows.push({ head: name, block: top().id, from: i, sub: null });
        }
      }
      // `X := ...` or `X = ...`; or `a, b := x, y`, each name with the value at its place.
      if (assignsAt(masked, i)) {
        const declares = masked[i - 1] === ":";
        const opAt = declares ? i - 1 : i;
        // Back to where the statement starts.
        let start = opAt;
        for (;;) {
          const b = masked[start - 1];
          if (start === 0) break;
          if ((b === ")" || b === "]") && openAt.has(start - 1)) start = openAt.get(start - 1);
          else if (b === "\n") {
            let q = start - 1;
            while (q > 0 && isSpace(masked[q - 1])) q--;
            if (masked[q - 1] !== ",") break;
            start = q - 1;
          } else if (";{}(:=".includes(b)) break;
          else start--;
        }
        const head = /^\s*(if|for|switch|select|case|var|else\s+if)?\s*/.exec(masked.slice(start, opAt));
        const keyword = head[1] ?? "";
        const header = /^(?:if|for|switch|select|else\s+if)$/.test(keyword);
        const names = argRanges(masked, start + head[0].length, opAt).map(([a, b]) => {
          const name = strip(masked.slice(a, b));
          if (CHAIN.test(name)) return name;
          return keyword === "var" ? /^\s*([A-Za-z_]\w*)\s/.exec(masked.slice(a, b))?.[1] ?? null : null;
        });
        const end = statementEnd(masked, closeAt, i + 1, !header);
        const values = argRanges(masked, i + 1, end);
        // A header's `:=` declares its name for the block after it, and a `for` runs it each time round.
        let brace = end;
        while (header && masked[brace] === ";") brace = statementEnd(masked, closeAt, brace + 1, false);
        const after = header && masked[brace] === "{" ? brace : null;
        const scope = after ?? top().id;
        const run = after !== null && keyword === "for" ? after : top().run;
        const at = start + head[0].length;
        // A `:=` in a block that runs with the code around it declares another variable there; a `var`
        // is found where it starts, above.
        const local = declares && !header && top().id !== top().run;
        for (const [n, name] of names.entries()) {
          if (!name || name === "_") continue;
          const entry = { at, block: run, scope, declares };
          if (values.length === names.length) [entry.from, entry.to] = values[n];
          else if (values.length === 1 && names.length > 1 && masked.slice(values[0][0], values[0][1]).trim().endsWith(")")) {
            [entry.from, entry.to] = values[0];
            entry.index = n;
          } else entry.unknown = true;
          if (local && !name.includes(".")) {
            shadows.push({ head: name, block: top().id, from: end, sub: null });
            later(p.assigns, name, entry, `${name}#${top().id}`);
          } else later(p.assigns, name, entry);
        }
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
          if (CHAIN.test(call.q) && authIn(p, i, close, 0)) later(p.uses, call.q, { at: k, block: top().run });
          continue;
        }
        // A router handed to a function: `addAuth(r)`.
        for (const [index, [a, b]] of argRanges(masked, i + 1, close).entries()) {
          const arg = strip(masked.slice(a, b));
          if (CHAIN.test(arg)) later(p.passes, arg, { at: k, call, index, block: top().run });
        }
      }
    }
    // Each name's blocks, in order, each with the nearest of them around it; the first declaration
    // in a block counts.
    p.shadows = new Map();
    const seen = new Set();
    for (const s of shadows.sort((a, b) => a.block - b.block || a.from - b.from)) {
      if (seen.has(`${s.head}\0${s.block}`)) continue;
      seen.add(`${s.head}\0${s.block}`);
      s.close = closeAt.get(s.block) ?? masked.length;
      const list = p.shadows.get(s.head) ?? [];
      let parent = list.at(-1) ?? null;
      while (parent && parent.close < s.block) parent = parent.parent;
      s.parent = parent;
      list.push(s);
      p.shadows.set(s.head, list);
    }
    for (const [map, key, entry, forced] of pending) push(map, forced ?? resolveAt(p, key, entry.at), entry);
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

  // The `return`s in a function's body and not in a `func` literal within it, found once.
  function ownReturns(f) {
    const { masked, closeAt } = f.p;
    const outer = [];
    FUNC_IN.lastIndex = f.open + 1;
    let m;
    while ((m = FUNC_IN.exec(masked)) && m.index < f.end) {
      const close = closeAt.get(m.index + m[0].length - 1);
      const range = close === undefined ? null : bodyAfter(masked, closeAt, close);
      // A literal's own literals are within it: go on past its end.
      if (range && range[1] < f.end) {
        outer.push(range);
        FUNC_IN.lastIndex = range[1];
      }
    }
    let k = 0;
    return f.p.returns.filter((at) => {
      if (at <= f.open || at >= f.end) return false;
      while (k < outer.length && outer[k][1] < at) k++;
      return !(k < outer.length && outer[k][0] < at);
    });
  }

  // A router a function returns: every `return` in the one function the call can reach, and not in a
  // `func` literal within it, must be covered, as what it returns is there. `index` is the result's
  // place where the call's results are assigned to several names (`r, err := setupRouter()`).
  function creditReturned(call, depth, index) {
    const found = targets(call);
    if (found.length !== 1) return null;
    const [f] = found;
    const { masked, closeAt } = f.p;
    f.ownReturns ??= ownReturns(f);
    const returns = f.ownReturns;
    if (!returns.length) return null;
    return all(returns, (at) => {
      const values = argRanges(masked, at + 6, statementEnd(masked, closeAt, at + 6, true));
      // One value where there are several results is a call that returns them all: `return other()`.
      if (index !== undefined && values.length === 1) return creditExpr(f.p, values[0][0], values[0][1], at, depth + 1, index);
      const value = values[index ?? 0];
      return value ? creditExpr(f.p, value[0], value[1], at, depth + 1) : null;
    });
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
    chain = resolveAt(p, chain, at);
    return remembered(`c\0${p.rel}\0${chain}\0${at}`, () => {
      const f = fnAt(p, at);
      if (!f) return null;
      // A `Use`, a call handing the router to a function that applies one, or an assignment, runs
      // before the route when it is in a block that holds the route too: not one in an `if`, a loop or
      // a literal the route is outside.
      const holds = (x, id = x.block) => id === -1 || (p.closeAt.get(id) ?? p.clauseEnd.get(id)) > at;
      // The last assignment before the route, leaving out a `:=` in such a block, which declares
      // another variable. An `=` in one may not have run, so only what follows it can cover the route.
      const assigns = p.assigns.get(chain) || [];
      let a = lastBefore(assigns, at);
      while (a >= 0 && assigns[a].at > f.open && assigns[a].declares && !holds(assigns[a], assigns[a].scope)) a--;
      const assigned = a >= 0 && assigns[a].at > f.open ? assigns[a] : null;
      const since = assigned ? assigned.at : f.open;
      const uses = p.uses.get(chain) || [];
      for (let u = lastBefore(uses, at); u >= 0 && uses[u].at > since; u--) if (holds(uses[u])) return where(p, uses[u].at);
      const passes = coveringPasses(p, chain, depth);
      for (let h = lastBefore(passes, at); h >= 0 && passes[h].at > since; h--) if (holds(passes[h])) return passes[h].where;
      // What it was made from: `gin.New()` is a call into no project function, so it covers nothing.
      if (assigned) {
        if (assigned.unknown || !holds(assigned)) return null;
        return creditExpr(p, assigned.from, assigned.to, assigned.at, depth + 1, assigned.index);
      }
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

  // An expression: a chain, `Y.Group(path, mw...)` on one, or a call that returns a router. With
  // `index`, the result at that place of a call that returns several, which only a call can be.
  function creditExpr(p, from, to, at, depth, index) {
    if (depth > MAX_DEPTH) return null;
    return remembered(`e\0${p.rel}\0${from}\0${to}\0${at}\0${index}`, () => {
      const text = strip(p.masked.slice(from, to));
      if (CHAIN.test(text)) return creditChain(p, text, at, depth + 1);
      let end = to;
      while (end > from && isSpace(p.masked[end - 1])) end--;
      const open = p.masked[end - 1] === ")" ? p.openAt.get(end - 1) : undefined;
      const call = open === undefined ? undefined : p.callAt.get(open);
      if (!call) return null;
      // `Y.Use(mw...)` returns Y with mw added, as a group made with it: `r.Group("/api").Use(auth)`.
      const use = call.name === "Use";
      if ((call.name !== "Group" && !use) || call.q === null) return creditReturned(call, depth + 1, index);
      if (authIn(p, open, end - 1, use ? 0 : 1)) return where(p, call.at);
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
