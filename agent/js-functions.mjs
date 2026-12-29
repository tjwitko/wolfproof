// The functions a JavaScript or TypeScript file defines, and what a name means at a point in it.
//
// sast-hops.mjs follows request data into a project's own helpers, and has to say two things of a file:
// where the helper Semgrep summarised is defined, with its parameters in order, and whether a call
// `run(x)` or `this.run(x)` reaches that definition. A pattern over the text answered both for
// `function run(x) {` and for a method. In these languages a function is as often a value under a name
// (`const run = async (x) => ...`, `exports.run = function (x) {...}`, `{ run: (x) => ... }`), and a
// name is whatever the nearest scope says it is: a parameter, a second `const` in a block, an import.
//
// So the file is read once, over a copy with its strings, comments and regular expressions blanked
// (literals.mjs), into its functions and the bindings of every name with the stretch of text each is
// visible in. It is not a parser: it reads declarations, assignments, parameter lists and brackets, and
// a source literals.mjs cannot follow gives null, for the caller to read as it did before.

import { maskedJs } from "./literals.mjs";

const NAME = "[A-Za-z_$\\u0080-\\uffff][\\w$\\u0080-\\uffff]*";
const WORD = new RegExp(NAME, "y");
const IDENT = /[\w$\u0080-\uffff]/;

// The methods the language's own objects have: a method of another name is one the project or a package wrote.
const BUILT_IN = new Set(
  [String, Array, Number, Boolean, Object, RegExp, Date, Map, Set, WeakMap, WeakSet, Promise, Symbol, BigInt, ArrayBuffer, Object.getPrototypeOf(Uint8Array), Error]
    .map((c) => c.prototype)
    .concat(Object.getPrototypeOf(Object.getPrototypeOf([][Symbol.iterator]())), Object.getPrototypeOf(function* () {}).prototype)
    .flatMap(Object.getOwnPropertyNames)
);
// Of those, what gives a part of what it is called on, or gives it to a function.
const TAKES_OUT = new Set("pop shift splice at flat concat with get next values entries find findLast filter map flatMap forEach some every findIndex findLastIndex reduce reduceRight sort toSorted".split(" "));
// Those that read what they are given as text or a number: they do not call it, and do not give it back.
const READS_ONLY = new Set("slice substring substr charAt charCodeAt codePointAt padStart padEnd repeat startsWith endsWith includes indexOf lastIndexOf split join localeCompare normalize toFixed toPrecision".split(" "));
// The language's functions that do the same, and its objects all of whose functions do.
const READS_GLOBAL = new Set(
  ("String Number Boolean BigInt Date RegExp URL Error EvalError RangeError ReferenceError SyntaxError TypeError URIError parseInt parseFloat isNaN isFinite " +
    "encodeURI encodeURIComponent decodeURI decodeURIComponent escape unescape btoa atob Math console").split(" ")
);
// Methods that reach a function the project has put somewhere else.
const REACHES_ON = new Set("require emit dispatchEvent postMessage".split(" "));
// Words that are followed by a bracket and a block, or by a value, and never name a function.
const RESERVED = new Set(
  ("if for while switch catch with return typeof instanceof in of new delete void throw case do else yield await function class " +
    "super import export default const let var try finally async extends").split(" ")
);
// Those of them that can still name a function: `const of = (x) => ...`.
const CONTEXTUAL = new Set(["of", "async", "let", "yield", "await"]);
/** Whether `name` with nothing before it is never a function's name: `default (x) => ...`, `delete (a.b)`. */
export const isKeyword = (name) => RESERVED.has(name) && !CONTEXTUAL.has(name);
// A class field and the colon of its type, at the start of a line or of what is left of one.
const FIELD = new RegExp(`^[ \\t]*(?:(?:static|public|private|protected|readonly|override|declare|accessor)\\s+)*#?(${NAME})\\s*[?!]?\\s*:`, "gm");
// One with no type, on a line after a field that has one and no value: `b: string` and then `run = ...`.
const PLAIN_FIELD = new RegExp(`(?:[^\\s|&<>,:=.?(]|(?<!=)>)\\s*\\n\\s*(?:(?:static|public|private|protected|readonly|override|declare|accessor)\\s+)*#?${NAME}\\s*$`);
// Those written as `word (...) {` in a block. Any word can name a method, `delete(id) {...}` among them,
// and in a class these can too.
const STATEMENT = new Set(["if", "for", "while", "switch", "catch", "with", "function"]);
// What may stand before a method's name in a class or an object.
// Brackets nested deeper than any source that is read: past it the file is not followed.
const MAX_DEPTH = 1000;
// A blank stretch this long, as a comment leaves, is stepped over whole.
const GAP = 64;
const MODIFIER = /(?:^|[^\w$.])(?:async|static|get|set|public|private|protected|readonly|override|abstract|declare|accessor)\s*$/;

/**
 * Where a `<` in a parameter list opens type arguments (`new Map<K, V>()`); the others compare. It opens
 * them where its `>` follows: a `>` that is not the close of one comes after a comma only in another
 * parameter's default, so past an `=`. Where no value stands before the `<` it compares nothing, and type
 * parameters can have defaults: `<T = A>(x: T) => x`.
 */
function typeOpeners(text) {
  const found = new Set();
  const open = [];
  let depth = 0;
  let last = -1;
  let assigned = -1;
  for (let k = 0; k < text.length; k++) {
    const c = text[k];
    if (/\s/.test(c)) continue;
    if ("([{".includes(c)) depth++;
    else if (")]}".includes(c)) depth--;
    else if (depth) continue;
    else if (c === "=" && text[k + 1] === ">") k++;
    else if (c === "=") assigned = k;
    else if (c === "<") open.push({ at: k, sure: last < 0 || !/[\w$)\]}'"`/\u0080-\uffff]/.test(text[last]) || GENERIC.test(text.slice(Math.max(0, last - 200), last + 1)) });
    else if (c === ">") {
      while (open.length && !open.at(-1).sure && open.at(-1).at < assigned) open.pop();
      if (open.length) found.add(open.pop().at);
    }
    last = k;
  }
  return found;
}
const GENERIC = new RegExp(`(?<![\\w$.])(?:async|function(?:\\s*\\*)?|(?:function(?:\\s*\\*\\s*|\\s+)|class\\s+)${NAME})$`);

/**
 * The text split at the commas that separate parameters: not one in a bracket, or in `Map<K, V>`. In a
 * default value `<` and `>` can be a comparison or a shift instead of brackets.
 */
function splitTop(text) {
  const out = [];
  const types = text.includes("<") ? typeOpeners(text) : new Set();
  let depth = 0;
  let angle = 0;
  let start = 0;
  for (let k = 0; k < text.length; k++) {
    const c = text[k];
    if ("([{".includes(c)) depth++;
    else if (")]}".includes(c)) depth--;
    else if (depth) continue;
    else if (c === "=" && text[k + 1] === ">") k++;
    else if (c === "<" && types.has(k)) angle++;
    else if (c === ">" && angle) angle--;
    else if (c === "," && !angle) {
      out.push([start, k]);
      start = k + 1;
    }
  }
  if (text.slice(start).trim()) out.push([start, text.length]);
  return out;
}

/** The index of the first in the sorted `list` that passes, where all after it do; or its length. */
function firstAt(list, test) {
  let lo = 0;
  let hi = list.length;
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    if (test(list[mid])) hi = mid;
    else lo = mid + 1;
  }
  return lo;
}

/** Where `ch` first stands outside any bracket of `text`, or -1. */
function topIndex(text, test) {
  let depth = 0;
  for (let k = 0; k < text.length; k++) {
    const c = text[k];
    if (depth === 0 && test(c, k)) return k;
    if ("([{".includes(c)) depth++;
    else if (")]}".includes(c)) depth--;
  }
  return -1;
}
const isAssign = (t) => (c, k) => c === "=" && t[k + 1] !== "=" && t[k + 1] !== ">" && !"=!<>+-*/%&|^?".includes(t[k - 1] || " ");

/**
 * The names a parameter or a declaration's left side binds: `a`, `a = 1`, `a: string`, `...rest`,
 * `{ a, b: c, d = 1 }`, `[a, b]`. As [{ name, from }], where `from` is the property a destructured
 * name is taken from.
 */
export function boundNames(raw) {
  let t = raw.trim().replace(/^\.\.\.\s*/, "");
  const eq = topIndex(t, isAssign(t));
  if (eq >= 0) t = t.slice(0, eq).trim();
  if (t[0] === "{" || t[0] === "[") {
    // To the pattern's own close: a type can follow it, `{ a }: { a: string }`.
    const inner = t.slice(1, topIndex(t.slice(1), (c) => c === "}" || c === "]") + 1);
    const out = [];
    for (const [a, b] of splitTop(inner)) {
      const part = inner.slice(a, b).trim();
      // The first of the two: in `a = b ? c : d` the colon belongs to the default.
      const colon = t[0] === "{" ? topIndex(part, (c, k) => c === ":" || isAssign(part)(c, k)) : -1;
      if (part[colon] !== ":") out.push(...boundNames(part));
      else {
        const from = part.slice(0, colon).trim();
        for (const n of boundNames(part.slice(colon + 1))) out.push({ name: n.name, from });
      }
    }
    return out;
  }
  // Modifiers of a constructor's parameter, then the name, then its type.
  const m = new RegExp(`^(?:(?:public|private|protected|readonly|override)\\s+)*(${NAME})`).exec(t);
  return m ? [{ name: m[1], from: m[1] }] : [];
}

/**
 * Reads `text`, which can hold JSX elements when `jsx` says so (in a .ts file `<T>x` is a type): { functions, visible, members, calleeAt } or null when it cannot be followed.
 *
 * - functions: every function with a name, as { name, kind, offset, line, params, cls, from, to, top }.
 *   `kind` is "name" for one a bare call reaches (`function f`, `const f = ...`), "member" for one only
 *   an object holds (`this.f = ...`, `exports.f = ...`, `{ f: ... }`) and "method" for `f() {...}` in a
 *   class or an object, `ofClass` for one written in a class. `from`..`to` is its text, parameters to
 *   end of body.
 * - visible(name, at): the bindings `name` can mean at `at`, all of the nearest scope that has one.
 * - members(name): the functions held under a property of that name, `this.f = f` for a function `f`
 *   among them, `imports`, the bindings of the ones that are imported, and `other`, whether something
 *   that is read as neither is assigned to one.
 * - thisAt(at), classNamed(name): a class, or a function used as one, as { holder, name, parent }: the
 *   bracket it opens with, its name, and the class it extends, { object, member, at }.
 * - exportedAs(name), passedOn(): what another file gets under a name, and the modules passed on whole.
 * - onClass(name, class): the members of that name its objects and its prototype are given.
 * - exportsName(name): whether another file can import a function of the name.
 * - usedIn({ from, to }): what that stretch reads by a name it does not bind itself, as { name, held, spec }.
 * - callsGiven({ from, to }, index): whether that function can call something it is given. The data goes into
 *   the parameter at `index`. It is so for all that is not shown to be otherwise.
 * - calleeAt(name, at): how the call to `name` whose arguments hold `at` is written: "bare", "this" or
 *   "receiver", with the offset of the name.
 * - declares(at): whether the name at `at`, with a `(` after it, is a member's own declaration: a method of
 *   a class, or a signature in a type or an interface.
 */
export function readJs(text, options) {
  try {
    return readScript(text, options);
  } catch {
    return null; // a shape it was not written for: not followed, and said so where that matters
  }
}

function readScript(text, { jsx = false } = {}) {
  const src = maskedJs(text, { jsx });
  if (src == null) return null;
  const n = src.length;

  // Brackets: each opening one's close, and the one around it.
  const close = new Map();
  const openOf = new Map();
  const around = new Map();
  const opens = [];
  {
    const stack = [];
    for (let i = 0; i < n; i++) {
      const c = src[i];
      if (c === "(" || c === "[" || c === "{") {
        around.set(i, stack.length ? stack.at(-1) : -1);
        opens.push(i);
        if (stack.push(i) > MAX_DEPTH) return null;
      } else if (c === ")" || c === "]" || c === "}") {
        const o = stack.pop();
        if (o === undefined) return null;
        close.set(o, i);
        openOf.set(i, o);
      }
    }
    if (stack.length) return null;
  }
  /** The innermost bracket open at `at`, or -1. */
  const enclosing = (at) => {
    let lo = 0;
    let hi = opens.length - 1;
    let best = -1;
    while (lo <= hi) {
      const mid = (lo + hi) >> 1;
      if (opens[mid] < at) {
        best = mid;
        lo = mid + 1;
      } else hi = mid - 1;
    }
    let o = best < 0 ? -1 : opens[best];
    while (o >= 0 && close.get(o) < at) o = around.get(o);
    return o;
  };
  const gaps = [...src.matchAll(new RegExp(`\\s{${GAP},}`, "g"))].map((m) => [m.index, m.index + m[0].length]);
  const gapAt = (i) => gaps[firstAt(gaps, (g) => g[1] > i)];
  const skip = (i) => {
    for (const from = i; i < n && /\s/.test(src[i]); i++) if (i - from === GAP) return gapAt(i)[1];
    return i;
  };
  const back = (i) => {
    for (const from = i; i >= 0 && /\s/.test(src[i]); i--) if (from - i === GAP) return gapAt(i)[0] - 1;
    return i;
  };
  /** A function giving the first of `chars` at or after a place, or `n`. */
  const nextOf = (chars) => {
    const all = [...src.matchAll(chars)].map((m) => m.index);
    return (i) => all[firstAt(all, (a) => a >= i)] ?? n;
  };
  const wordAt = (i) => {
    WORD.lastIndex = i;
    return WORD.exec(src)?.[0] || "";
  };
  /** Where the word that ends at `i` starts. */
  const wordStart = (i) => {
    while (i >= 0 && IDENT.test(src[i])) i--;
    return i + 1;
  };

  /** After the type parameters that open at `i`, or `n`. */
  const afterGenerics = (i) => {
    let angle = 0;
    for (const stop = Math.min(n, i + 1000); i < stop; i++) {
      if (close.has(i)) i = close.get(i);
      else if (src[i] === "<") angle++;
      else if (src[i] === ">" && src[i - 1] !== "=" && --angle === 0) return skip(i + 1);
      else if (src[i] === ";") return n;
    }
    return n;
  };

  // `{` that opens a class, an interface or a type: found once, by its keyword.
  const classBodies = new Map();
  // The class each extends, by the same `{`: { object, member } for `Base` and `lib.Base`, read at `at`.
  const parents = new Map();
  // The bracket of a class by where its `class` stands.
  const classAt = new Map();
  const typeBodies = new Set();
  const afterHead = nextOf(/[{};=()]/g);
  // Past the type arguments at `i`, if any: `<Props, { open: boolean }>` and `<T extends X = {}>` have braces
  // and an `extends` that are not the class's.
  const pastTypes = (i) => {
    i = skip(i);
    const end = src[i] === "<" ? afterGenerics(i) : i;
    return end < n ? end : i;
  };
  for (const m of src.matchAll(new RegExp(`(?<![\\w$.])(class|interface)(?:\\s+(?!extends\\b|implements\\b)(${NAME}))?`, "g"))) {
    let i = pastTypes(m.index + m[0].length);
    let parent = null;
    if (wordAt(i) === "extends") {
      const start = (i = skip(i + 7));
      while (i < n && (IDENT.test(src[i]) || src[i] === ".")) i++;
      const [object, member = null, more] = src.slice(start, i).split(".");
      i = pastTypes(i);
      // One that is called, or read from something longer, is not known by a name.
      const named = object && !more && (src[i] === "{" || wordAt(i) === "implements");
      parent = named ? { object, member, at: m.index } : { object: null };
    }
    let at = afterHead(i);
    if (src[at] === "(") at = afterHead(close.get(at) + 1);
    if (src[at] !== "{") continue;
    if (m[1] === "class") {
      classBodies.set(at, m[2] || null);
      classAt.set(m.index, at);
      if (parent) parents.set(at, parent);
    } else typeBodies.add(at);
  }
  for (const m of src.matchAll(new RegExp(`(?<![\\w$.])type\\s+${NAME}`, "g"))) {
    const p = skip(m.index + m[0].length);
    const at = skip((src[p] === "<" ? afterGenerics(p) : p) + 1);
    if (src[at] === "{") typeBodies.add(at);
  }
  const inType = (at) => {
    for (let o = enclosing(at); o >= 0; o = around.get(o)) if (typeBodies.has(o)) return true;
    return false;
  };

  /** After a parameter list's close: where the body starts (`{`) or `=>` stands, past a return type. */
  const afterParams = (i, arrow) => {
    i = skip(i);
    if (src[i] === ":") {
      i++;
      let angle = 0;
      let seen = false;
      for (const stop = Math.min(n, i + 2000); i < stop; i++) {
        const c = src[i];
        if (/\s/.test(c)) continue;
        if (c === "=" && src[i + 1] === ">") {
          if (arrow) break;
          i++;
          seen = false;
          continue;
        }
        // A `{` where a type is due is an object type; after one, it is the body.
        if (c === "{" && seen && angle === 0 && !/[|&<,:]$/.test(src.slice(Math.max(0, i - 40), i).trimEnd())) break;
        if (c === "{" || c === "(" || c === "[") i = close.get(i);
        else if (c === "<") angle++;
        else if (c === ">") angle--;
        else if (c === ";" || c === ")" || c === "}" || c === "]" || (c === "," && angle <= 0)) return -1;
        seen = true;
      }
    }
    if (arrow) return src[i] === "=" && src[i + 1] === ">" ? i : -1;
    return src[i] === "{" ? i : -1;
  };

  // The end of an arrow's body that is an expression: where a bracket around it closes, a comma or a
  // semicolon, or a line whose next begins another statement.
  const spans = new Map();
  const expressionEnd = (i) => {
    // The end does not depend on where in the expression the reading starts.
    const around = enclosing(i);
    const read = spans.get(around);
    if (read && read[0] <= i && i < read[1]) return read[1];
    const end = endFrom(i);
    spans.set(around, [i, end]);
    return end;
  };
  const endFrom = (i) => {
    for (; i < n; i++) {
      const c = src[i];
      if (c === "(" || c === "[" || c === "{") i = close.get(i);
      else if (c === ")" || c === "]" || c === "}" || c === "," || c === ";") return i;
      else if (c === "\n") {
        const p = src[back(i)];
        const q = skip(i);
        if (p && (IDENT.test(p) || ")]}\"'`".includes(p)) && (q >= n || (IDENT.test(src[q]) && !/^(?:in|instanceof|as|satisfies)$/.test(wordAt(q))))) return i;
      }
    }
    return n;
  };

  /**
   * The function whose expression starts at `i` (`async`, `function`, `(`, `<T>(`, or `x =>`), as
   * { open, params, body, to }, `body` where that or its arrow starts, or null.
   */
  const functionAt = (i) => {
    i = skip(i);
    let w = wordAt(i);
    if (w === "async" && !/^\s*(?:=>|[,;)=])/.test(src.slice(i + 5, i + 40))) {
      i = skip(i + 5);
      w = wordAt(i);
    }
    if (w === "function") {
      i = skip(i + 8);
      if (src[i] === "*") i = skip(i + 1);
      const own = wordAt(i);
      i = skip(i + own.length);
      if (src[i] === "<") i = afterGenerics(i);
      if (src[i] !== "(") return null;
      const body = afterParams(close.get(i) + 1, false);
      return body < 0 ? null : { open: i, own, inner: [i + 1, close.get(i)], body, to: close.get(body) + 1 };
    }
    if (w) {
      const a = skip(i + w.length);
      if (src[a] !== "=" || src[a + 1] !== ">" || RESERVED.has(w)) return null;
      return { open: i, own: "", inner: [i, i + w.length], body: a, to: arrowEnd(a) };
    }
    if (src[i] === "<") i = afterGenerics(i);
    if (src[i] !== "(") return null;
    const a = afterParams(close.get(i) + 1, true);
    if (a < 0) {
      // `((x) => ...) as Handler`: the function in the brackets, unless they are called or read from.
      const inner = src[skip(i + 1)] === ")" ? null : functionAt(i + 1);
      const next = src[skip(close.get(i) + 1)];
      return inner && next !== "(" && next !== "." && /^\s*(?:(?:as|satisfies)\s[^()]*)?$/.test(src.slice(inner.to, close.get(i))) ? inner : null;
    }
    return a < 0 ? null : { open: i, own: "", inner: [i + 1, close.get(i)], body: a, to: arrowEnd(a) };
  };
  const arrowEnd = (a) => {
    const b = skip(a + 2);
    return src[b] === "{" ? close.get(b) + 1 : expressionEnd(b);
  };
  /** Before the type parameters that end at `p`, a `>`; or -1. */
  const beforeGenerics = (p) => {
    let angle = 0;
    for (const stop = Math.max(0, p - 1000); p > stop; p--) {
      if (openOf.has(p)) p = openOf.get(p);
      else if (src[p] === ">" && src[p - 1] !== "=") angle++;
      else if (src[p] === "<" && --angle === 0) return back(p - 1);
      else if (src[p] === ";") return -1;
    }
    return -1;
  };
  const paramsOf = ([a, b]) =>
    splitTop(src.slice(a, b))
      .map(([x, y]) => text.slice(a + x, a + y).trim())
      // TypeScript's `this` parameter is a type, not an argument.
      .filter((p) => !/^this\s*:/.test(p));

  // --- functions, and the bindings their parameters make --------------------------------------------
  // `exports.run = (x) => ...` after `const run =`: the value is the function, under both names.
  const chains = new Map();
  const pastChain = (i) => {
    const links = [];
    for (let m; !chains.has(i) && (m = /^\s*(?:module\s*\.\s*exports|exports|this)(?:\s*\.\s*[\w$]+)*\s*=(?![=>])/.exec(src.slice(i, i + 200))); ) {
      links.push(i);
      i += m[0].length;
    }
    const end = chains.get(i) ?? i;
    for (const l of links) chains.set(l, end);
    return end;
  };
  const functions = [];
  // By name, and in it by scope: { from, to, held }, the scope's bindings of that name.
  const bindings = new Map();
  const bind = (name, { from, to, ...b }) => {
    if (!bindings.has(name)) bindings.set(name, { scopes: new Map(), sorted: null });
    const of = bindings.get(name);
    const key = `${from}:${to}`;
    if (!of.scopes.has(key)) {
      of.scopes.set(key, { from, to, held: [], plain: new Set() });
      of.sorted = null;
    }
    const scope = of.scopes.get(key);
    // A value given twice says no more than one given once. One that can be a module's is kept.
    if (!b.of && !b.whole && b.type !== "function" && b.type !== "import") {
      if (scope.plain.has(b.type)) return;
      scope.plain.add(b.type);
    }
    scope.held.push({ from, to, ...b });
  };
  const lineStarts = [0];
  for (let i = src.indexOf("\n"); i >= 0; i = src.indexOf("\n", i + 1)) lineStarts.push(i + 1);
  const lineOf = (at) => {
    let lo = 0;
    let hi = lineStarts.length - 1;
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1;
      if (lineStarts[mid] <= at) lo = mid;
      else hi = mid - 1;
    }
    return lo + 1;
  };
  const classAround = (at) => {
    for (let o = enclosing(at); o >= 0; o = around.get(o)) if (classBodies.has(o)) return classBodies.get(o);
    return null;
  };
  /** The block a declaration at `at` is visible in: the nearest `{`, or the file. */
  const blockAround = (at) => {
    let o = enclosing(at);
    while (o >= 0 && src[o] !== "{") o = around.get(o);
    return o < 0 ? [0, n] : [o, close.get(o)];
  };

  // Every function's extent, by where its parameters open: named or not, its parameters bind names in it.
  const extents = new Map();
  const ends = new Set();
  // Parameters given a default, by its `=`.
  const defaults = [];
  const extent = (f) => {
    if (extents.has(f.open)) return;
    extents.set(f.open, f);
    ends.add(f.to);
    for (const [a, b] of splitTop(src.slice(...f.inner))) {
      const param = src.slice(f.inner[0] + a, f.inner[0] + b);
      const names = boundNames(param);
      for (const { name } of names) bind(name, { type: "param", from: f.open, to: f.to });
      const eq = topIndex(param, isAssign(param));
      if (eq >= 0 && names.length && !/^\s*[[{]/.test(param)) defaults.push({ name: names[0].name, eq: f.inner[0] + a + eq, from: f.open, to: f.to });
    }
  };
  const define = (name, kind, offset, f) => {
    extent(f);
    const fn = { name, kind, offset, line: lineOf(offset), params: paramsOf(f.inner), cls: classAround(offset), ofClass: classBodies.has(enclosing(offset)), from: f.open, to: f.to, top: enclosing(offset) < 0 };
    functions.push(fn);
    return fn;
  };

  // Functions that are not under a name: arrows, by their `=>`, and `function` expressions.
  const arrows = new Set();
  for (const o of opens) {
    if (src[o] !== "(" || inType(o)) continue;
    const a = afterParams(close.get(o) + 1, true);
    arrows.add(a);
    if (a >= 0) extent({ open: o, own: "", inner: [o + 1, close.get(o)], body: a, to: arrowEnd(a) });
  }
  for (const m of src.matchAll(new RegExp(`(?<![\\w$.\\u0080-\\uffff])(${NAME})\\s*=>`, "g"))) {
    const a = m.index + m[0].length - 2;
    // In `(x, n): typeof n => ...` the arrow is that of the brackets.
    if (!RESERVED.has(m[1]) && !arrows.has(a)) extent({ open: m.index, own: "", inner: [m.index, m.index + m[1].length], body: a, to: arrowEnd(a) });
  }

  // `function f(...) {...}`: a declaration where a statement begins, else an expression whose own name
  // is seen inside it only.
  for (const m of src.matchAll(/(?<![\w$.])function(?![\w$])/g)) {
    const f = functionAt(m.index);
    if (!f) continue;
    extent(f);
    if (!f.own) continue;
    let p = back(m.index - 1);
    if (src.slice(wordStart(p), p + 1) === "async") p = back(wordStart(p) - 1);
    const before = src.slice(wordStart(p), p + 1);
    const declared = p < 0 || src[p] === ";" || src[p] === "}" || src[p] === "{" || src[p] === ")" || /^(?:export|default|else|do)$/.test(before) || (/\n/.test(src.slice(p + 1, m.index)) && !"=(,[:?&|!+".includes(src[p]));
    const at = src.indexOf(f.own, m.index + 8);
    const fn = define(f.own, "name", at, f);
    const [from, to] = declared ? blockAround(m.index) : [f.open, f.to];
    fn.top &&= declared;
    fn.exported = declared;
    fn.declared = declared;
    bind(f.own, { type: "function", fn, from, to });
  }

  // `f(...) {...}` in a class or an object.
  for (const o of opens) {
    if (src[o] !== "(") continue;
    let p = back(o - 1);
    if (src[p] === ">") {
      p = beforeGenerics(p);
      if (p < 0) continue;
    }
    const s = wordStart(p);
    const name = src.slice(s, p + 1);
    if (!name || !/^[A-Za-z_$\u0080-\uffff]/.test(name)) continue;
    const holder = enclosing(s);
    if (STATEMENT.has(name) && !classBodies.has(holder)) continue;
    if (holder < 0 || src[holder] !== "{" || typeBodies.has(holder)) continue;
    let q = back(s - 1);
    if (src[q] === "#" || src[q] === "*") q = back(q - 1);
    const lead = src.slice(Math.max(0, q - 60), q + 1);
    if (!"{},;".includes(src[q]) && !MODIFIER.test(lead) && !(src[q] === ")" && classBodies.has(holder))) {
      // A class member needs no separator before it: a line of its own is enough.
      if (!classBodies.has(holder) || !/\n/.test(src.slice(q + 1, s))) continue;
    }
    const body = afterParams(close.get(o) + 1, false);
    if (body < 0) continue;
    define(name, "method", s, { open: o, own: "", inner: [o + 1, close.get(o)], body, to: close.get(body) + 1 });
  }

  // --- declarations and assignments -----------------------------------------------------------------
  // What is held under a property's name, each as { held, holder, always } or { held, on }, for what is set
  // on `this` at `on`, with `self` where it can stay what it was. What is set on `A.prototype` has `A` as its
  // `proto`, and what is put on the module's exports is `exported`.
  const properties = new Map();
  const property = (name, p) => {
    if (!properties.has(name)) properties.set(name, []);
    if (p.held.length) properties.get(name).push(p);
  };
  const EXPORTS = { holder: null, proto: "exports", exported: true };
  let written = null;
  let named = null;
  /**
   * The class, the object or else the function whose `this` has what is set on `this` at `at`, as { holder,
   * proto, always }: its bracket, its name where it is a function, or a class whose prototype has the
   * function around `at`, and whether that is always done: by a statement of the constructor's own, not in
   * an `if` or after a `return`.
   */
  const setAt = (at) => {
    written ||= new Map(functions.filter((f) => f.kind !== "name").map((f) => [f.to, f]));
    named ||= new Map(functions.filter((f) => f.kind === "name").map((f) => [f.to, f.name]));
    let f = null;
    for (let o = enclosing(at); o >= 0; o = around.get(o)) {
      if (classBodies.has(o)) return { holder: o, always: isAlways(at, o) };
      if (src[o] === "{" && ends.has(close.get(o) + 1) && src.slice(back(o - 1) - 1, back(o - 1) + 1) !== "=>") f ??= o;
    }
    if (f === null) return { holder: null, always: false };
    const to = close.get(f) + 1;
    const fn = written.get(to);
    if (fn?.where?.proto) return { holder: null, proto: fn.where.proto, always: false };
    return fn ? { holder: enclosing(fn.offset), proto: named.get(close.get(enclosing(fn.offset)) + 1), always: false } : { holder: f, proto: named.get(to), always: false };
  };
  const isAlways = (at, cls) => {
    const o = enclosing(at);
    const name = back((openOf.get(back(o - 1)) ?? 0) - 1);
    if (around.get(o) !== cls || src.slice(wordStart(name), name + 1) !== "constructor") return false;
    if (/(?<![\w$.])return(?![\w$])/.test(src.slice(o, at))) return false;
    const p = back(at - 1);
    if (";{}".includes(src[p])) return true;
    // A line that goes on, as after the `?` of `a ?`.
    if (!/[\w$)\]"'`\u0080-\uffff]/.test(src[p])) return false;
    const before = src[p] === ")" ? back(openOf.get(p) - 1) : p;
    return /\n/.test(src.slice(p, at)) && !/^(?:if|for|while|else|do)$/.test(src.slice(wordStart(before), before + 1));
  };
  // What a property of that name is given at `at`: `run`, or `run.bind(this)`, is what the name `run` is,
  // and `lib.run` what a name given it would be.
  const hold = (name, at, where) => {
    const own = new RegExp(`^\\s*this\\s*\\.\\s*#?${name.replace(/\$/g, "\\$")}\\s*(?:\\.\\s*bind\\s*\\(\\s*this\\s*\\)\\s*)?$`);
    const self = /[|?]=$/.test(src.slice(at - 2, at)) || sides(at, expressionEnd(skip(at))).some(([a, b]) => b - a < 200 && own.test(src.slice(a, b)));
    property(name, { ...where, self, held: holdings(name, at).filter((b) => b.type !== "empty") });
  };
  const isExported = (o) => /(?:^|[^\w$.])(?:(?:module\s*\.\s*)?exports\s*=|export\s+default)\s*$/.test(src.slice(Math.max(0, o - 60), o));
  const assigned = [];
  const declared = new Set();
  /** Whether the value read up to `i` is the whole of what is given there. */
  const endsAt = (i) => {
    const next = skip(i);
    return /[;,)}]/.test(src[next] || ";") || /^as(?![\w$])/.test(src.slice(next, next + 3)) || (/\n/.test(src.slice(i, next)) && /[\w$@#]/.test(src[next]));
  };
  /**
   * The value at `i` where it is a module or a name, or a member of one: `require("./lib")`, `lib`, `lib.run`,
   * `lib["run"]`, any of them bound to an object, in brackets of its own or with a TypeScript `!`. As
   * { spec } or { object, at }, with `member`, `bound` and where it ends, or null.
   */
  const read = (i) => {
    let v;
    if (src[i] === "(") {
      v = read(skip(i + 1));
      const next = v && skip(v.end);
      if (!v || (next !== close.get(i) && !/^as(?![\w$])/.test(src.slice(next, next + 3)))) return null;
      v.end = close.get(i) + 1;
    } else {
      const m = /^(?:await\s+)?(?:require|import)\s*\(\s*(["'`])/.exec(src.slice(i, i + 200));
      const at = i + (m?.[0].length || 0);
      const quote = m ? src.indexOf(m[1], at) : -1;
      const object = m ? "" : wordAt(i);
      if (m ? quote < 0 : !object) return null;
      v = m ? { spec: text.slice(at, quote), end: skip(quote + 1) + 1 } : { object, at: i, end: i + object.length };
    }
    for (;;) {
      const next = skip(v.end);
      const optional = src[next] === "?" && src[next + 1] === ".";
      const dot = src[next] === "." || optional;
      const o = optional ? skip(next + 2) : next;
      if (src[next] === "!") v.end = next + 1;
      else if (dot && /^\.\s*bind\s*\(/.test(src.slice(next, next + 80))) {
        // With a second argument the parameters are not the function's.
        const open = src.indexOf("(", next);
        if (topIndex(src.slice(open + 1, close.get(open)), (c) => c === ",") >= 0) return null;
        v.bound = true;
        v.end = close.get(open) + 1;
      } else if (v.member || v.bound) return dot || src[next] === "(" ? null : v;
      else if (src[o] === "[") {
        const m = /^\s*(["'`])([\w$]+)\1\s*$/.exec(text.slice(o + 1, close.get(o)));
        if (!m) return null;
        v.member = m[2];
        v.end = close.get(o) + 1;
      } else if (dot) {
        const word = skip(next + (optional ? 2 : 1));
        v.member = wordAt(word);
        if (!v.member) return null;
        v.end = word + v.member.length;
      } else return src[next] === "(" ? null : v;
    }
  };
  /** What a name holds that is given the value at `i`: `from` is the property a pattern takes of it. */
  const holding = (name, i, from = null, to = null) => {
    const ended = (at) => (to === null ? endsAt(at) : skip(at) >= to || /^as(?![\w$])/.test(src.slice(skip(at), skip(at) + 3)));
    // Nothing that can be called, as in `let run;`.
    const none = /^(?:null|undefined|void\s+0)(?![\w$])/.exec(src.slice(i, i + 40));
    if (none && !from && ended(i + none[0].length)) return { type: "empty" };
    const v = read(i);
    if (!v || (from && (v.member || v.bound)) || ((v.object || to !== null) && !ended(v.end))) return { type: "value" };
    const member = v.member || from;
    if (v.object) return { type: "value", of: { name, object: v.object, member, at: v.at } };
    return { type: "import", spec: v.spec, imported: member || name, whole: !member };
  };
  /**
   * The values the expression from `i` to `to` can give, each as [from, to]: both sides of `a || b` and
   * `a ?? b`, the last of `a && b`, and either of `x ? a : b`. Not what is in a function.
   */
  const sides = (i, to, depth = 0) => {
    i = skip(i);
    if (depth > 20 || functionAt(i)) return [[i, to]];
    // In brackets, and `(a || b).bind(this)`.
    if (src[i] === "(" && /^\s*(?:\.\s*bind\s*\([^(),]*\)\s*)?$/.test(src.slice(close.get(i) + 1, Math.min(to, close.get(i) + 200))) && (to <= close.get(i) + 200 || skip(close.get(i) + 1) >= to))
      return sides(i + 1, close.get(i), depth + 1);
    const parts = [];
    let from = i;
    let asked = -1;
    let open = 0;
    for (let k = i; k < to; k++) {
      const c = src[k];
      const next = src[k + 1];
      if (c === "(" || c === "[" || c === "{") k = close.get(k);
      // `a = b = c`, and `(a, b)`: not read.
      else if (c === "," || (c === "=" && next !== "=" && next !== ">" && !"=!<>".includes(src[k - 1]))) return [[i, to]];
      else if (c === next && "|?&".includes(c)) {
        if (asked < 0) {
          if (c !== "&") parts.push([from, k]);
          from = k + 2;
        }
        k++;
      } else if (c === "?" && (next !== "." || /\d/.test(src[k + 2]))) {
        if (asked < 0) asked = k;
        open++;
      } else if (c === ":" && open && --open === 0) return [...sides(asked + 1, k, depth + 1), ...sides(k + 1, to, depth + 1)];
    }
    if (!parts.length && from === i) return [[i, to]];
    return [...parts, [from, to]].flatMap(([a, b]) => sides(a, b, depth + 1));
  };
  /** What a name or a property holds that is given the value at `i`: one, or each it can be. */
  const holdings = (name, i) => {
    i = skip(i);
    const all = sides(i, expressionEnd(i));
    return all.length < 2 && all[0][0] === i ? [holding(name, i)] : all.map(([a, b]) => holding(name, a, null, b));
  };
  const value = (name, eq, scope) => {
    const f = functionAt(pastChain(eq + 1));
    if (f) {
      const at = scope.at;
      const fn = define(name, "name", at, f);
      fn.top = scope.top;
      fn.exported = true;
      return bind(name, { type: "function", fn, from: scope.from, to: scope.to });
    }
    for (const b of holdings(name, eq + 1)) bind(name, { ...b, from: scope.from, to: scope.to });
  };

  // `const a = ..., { b, c: d } = ...;`: each declarator, to the end of the statement.
  for (const m of src.matchAll(/(?<![\w$.])(const|let|var|using)(?=[\s{[])/g)) {
    let i = skip(m.index + m[1].length);
    if (!(src[i] === "{" || src[i] === "[" || IDENT.test(src[i] || ""))) continue;
    if (wordAt(i) === "enum") continue;
    let [from, to] = blockAround(m.index);
    if (m[1] === "var") {
      // `var` belongs to the function around it, not to the block.
      let o = enclosing(m.index);
      while (o >= 0 && !(src[o] === "{" && ends.has(close.get(o) + 1))) o = around.get(o);
      [from, to] = o < 0 ? [0, n] : [o, close.get(o)];
    }
    else if (src[enclosing(m.index)] === "(") {
      // `for (const f of fs) ...`: seen in the loop, and nowhere after it.
      from = enclosing(m.index);
      const body = skip(close.get(from) + 1);
      to = src[body] === "{" ? close.get(body) + 1 : expressionEnd(body);
    }
    const top = enclosing(m.index) < 0;
    for (let guard = 0; guard < 10000; guard++) {
      const at = i;
      let left;
      if (src[i] === "{" || src[i] === "[") {
        left = [i, close.get(i) + 1];
        i = left[1];
      } else {
        const w = wordAt(i);
        if (!w) break;
        left = [i, i + w.length];
        i = left[1];
      }
      // Past a type to the `=`, `,` or the end of the statement.
      i = skip(i);
      if (src[i] === "!") i = skip(i + 1);
      if (src[i] === ":") {
        let angle = 0;
        for (i++; i < n; i++) {
          const c = src[i];
          if (c === "(" || c === "[" || c === "{") i = close.get(i);
          else if (c === "<") angle++;
          else if (c === ">" && src[i - 1] !== "=") angle--;
          else if ((c === "=" && src[i + 1] !== ">") || c === ";" || c === ")" || c === "}" || (c === "," && angle <= 0)) break;
        }
      }
      const names = boundNames(src.slice(...left));
      const scope = { from, to, top, at };
      if (src[i] === "=") {
        declared.add(i);
        const destructured = src[left[0]] === "{" || src[left[0]] === "[";
        for (const b of names) {
          if (!destructured) value(b.name, i, scope);
          else bind(b.name, { ...(src[left[0]] === "{" ? holding(b.name, skip(i + 1), b.from) : { type: "value" }), from, to });
        }
        const f = functionAt(i + 1);
        i = f ? f.to : expressionEnd(i + 1);
      } else {
        // `let f;` holds nothing yet; `for (const f of fs)` holds a value.
        const of = /^(?:of|in)$/.test(wordAt(i));
        for (const b of names) bind(b.name, { type: of ? "value" : "empty", from, to });
        if (of) break;
      }
      i = skip(i);
      if (src[i] !== ",") break;
      i = skip(i + 1);
    }
  }

  // `import a, { b, c as d } from "x"`, `import * as e from "x"`.
  const afterImport = nextOf(/[;"'`()]/g);
  let past = 0;
  for (const m of src.matchAll(/(?<![\w$.])import\s+(?:type\s+)?/g)) {
    if (m.index < past) continue;
    const open = afterImport(m.index + m[0].length);
    const end = back(open - 1) + 1;
    if (!"\"'".includes(src[open] || " ") || src.slice(end - 4, end) !== "from") continue;
    past = open;
    const at = open + 1;
    const spec = text.slice(at, src.indexOf(src[open], at));
    const clause = src.slice(m.index + m[0].length, end - 4);
    const brace = clause.indexOf("{");
    const outside = brace < 0 ? clause : clause.slice(0, brace);
    const star = new RegExp(`\\*\\s*as\\s+(${NAME})`).exec(outside);
    if (star) bind(star[1], { type: "value", spec, whole: true, from: 0, to: n });
    const def = new RegExp(`^\\s*(${NAME})`).exec(outside);
    if (def) bind(def[1], { type: "import", spec, imported: def[1], whole: true, from: 0, to: n });
    if (brace >= 0) {
      for (const part of clause.slice(brace + 1, clause.lastIndexOf("}")).split(",")) {
        const p = new RegExp(`^\\s*(?:type\\s+)?(${NAME})(?:\\s+as\\s+(${NAME}))?\\s*$`).exec(part);
        if (p) bind(p[2] || p[1], { type: "import", spec, imported: p[1], from: 0, to: n });
      }
    }
  }
  for (const [at, name] of classBodies) {
    if (!name) continue;
    const [from, to] = blockAround(at);
    bind(name, { type: "value", from, to });
  }
  for (const m of src.matchAll(/(?<![\w$.])catch\s*\(/g)) {
    const o = m.index + m[0].length - 1;
    const b = skip(close.get(o) + 1);
    if (src[b] === "{") for (const { name } of boundNames(src.slice(o + 1, close.get(o)))) bind(name, { type: "param", from: o, to: close.get(b) + 1 });
  }

  // `f = ...`, `this.f = ...`, `exports.f = ...`, a class field, and `f: ...` in an object.
  const semicolons = [...src.matchAll(/;/g)].map((m) => m.index);
  const lastEq = new Map();
  for (let i = src.indexOf("="); i >= 0; i = src.indexOf("=", i + 1)) {
    if (src[i + 1] === "=" || src[i + 1] === ">") {
      while (src[i + 1] === "=") i++;
      continue;
    }
    if (declared.has(i)) continue;
    let p = i - 1;
    if ("<>!=+-*/%&|^?".includes(src[p] || " ")) {
      // `||=`, `??=` and `&&=` can change what a name holds; `+=` and a comparison are not a function.
      if (!/(?:\|\||&&|\?\?)$/.test(src.slice(Math.max(0, i - 2), i))) continue;
      p = i - 3;
    }
    p = back(p);
    if (src[p] === "}" || src[p] === "]") {
      // `({ run } = tools)`, `[run] = tools`: not `list[run] = 1`, which assigns to no name.
      const o = openOf.get(p);
      const d = back(o - 1);
      if (src[p] === "]" && (IDENT.test(src[d] || "") || ")]".includes(src[d] || " "))) continue;
      if (/^(?:const|let|var|using)$/.test(src.slice(wordStart(d), d + 1))) continue;
      for (const { name, from } of boundNames(src.slice(o, p + 1))) assigned.push({ name, at: o, eq: i, pattern: true, from: src[o] === "{" ? from : null });
      continue;
    }
    // A class field with its type: `run: (x: string) => Promise<void> = async (x) => ...`.
    const holder = enclosing(i);
    if (classBodies.has(holder)) {
      const from = Math.max(holder, semicolons[firstAt(semicolons, (x) => x > i) - 1] ?? -1, lastEq.get(holder) ?? -1) + 1;
      lastEq.set(holder, i);
      const field = PLAIN_FIELD.test(src.slice(from, i)) ? null : [...src.slice(from, i).matchAll(FIELD)].at(-1);
      if (field && enclosing(from + field.index + field[0].length - 1) === holder) {
        const f = functionAt(i + 1);
        if (f) define(field[1], "member", from + field.index + field[0].indexOf(field[1]), f);
        else hold(field[1], i + 1, { holder, always: true });
        continue;
      }
    }
    if (!IDENT.test(src[p] || "")) continue;
    const s = wordStart(p);
    const name = src.slice(s, p + 1);
    const d = back(s - 1);
    if (!name || (RESERVED.has(name) && src[d] !== "." && !classBodies.has(enclosing(s)))) continue;
    if (src[d] === "." || (src[d] === "#" && classBodies.has(enclosing(s)))) {
      const f = functionAt(pastChain(i + 1));
      const w = back((src[d] === "#" ? back(d - 1) : d) - 1);
      const to = src.slice(wordStart(w), w + 1);
      const x = to === "prototype" ? back(back(wordStart(w) - 1) - 1) : -1;
      const where = to === "this" ? { on: wordStart(w) } : to === "exports" ? EXPORTS : { holder: null, proto: x >= 0 ? src.slice(wordStart(x), x + 1) : undefined };
      if (f) define(name, "member", s, f).where = where;
      else {
        // `exports.run = run` holds what the name does; anything else is something that is not read.
        // `this.run = this.run.bind(this)` is the method it was, and `exports.run = exports.go = f` is read at `f`.
        const v = skip(i + 1);
        const bound = /^this\s*\.\s*([\w$]+)\s*\.\s*bind\s*\(\s*this\s*\)\s*(?:[;,}\n]|$)/.exec(src.slice(v, v + name.length + 80));
        if (bound?.[1] !== name) hold(name, i + 1, where);
      }
      continue;
    }
    if (classBodies.has(enclosing(s))) {
      const f = functionAt(i + 1);
      if (f) define(name, "member", s, f);
      else hold(name, i + 1, { holder: enclosing(s), always: true });
      continue;
    }
    // A declaration's own `=` was read above, and a parameter's default belongs to its parameter.
    if (/(?:^|[^\w$.])(?:const|let|var|using|type|enum)\s*$/.test(src.slice(Math.max(0, d - 10), s))) continue;
    if (enclosing(s) >= 0 && src[enclosing(s)] !== "{" && src[d] !== "(" && src[d] !== ",") continue;
    assigned.push({ name, at: s, eq: i });
  }
  for (const m of src.matchAll(new RegExp(`(?<![\\w$.\\u0080-\\uffff])(${NAME})\\s*:(?!:)`, "g"))) {
    const holder = enclosing(m.index);
    if (holder < 0 || src[holder] !== "{" || !"{,".includes(src[back(m.index - 1)]) || inType(m.index)) continue;
    const v = m.index + m[0].length;
    const f = functionAt(v);
    if (f) define(m[1], "member", m.index, f).where = { holder, always: true, exported: isExported(holder) };
    // `module.exports = { run: wrap(run) }` gives an importer something else under the name.
    else if (isExported(holder)) {
      const w = skip(v);
      if (wordAt(w) !== m[1] || !/[,}]/.test(src[skip(w + m[1].length)] || "")) property(m[1], { holder, exported: true, held: [{ type: "value" }] });
    }
  }

  // Scopes lie one in another or apart: the last to open before `at`, or the nearest around that one
  // that is still open there.
  const scopeOf = (name, at) => {
    const of = bindings.get(name);
    if (!of) return undefined;
    if (!of.sorted) {
      of.sorted = [...of.scopes.values()].sort((a, b) => a.from - b.from);
      const stack = [];
      for (const s of of.sorted) {
        while (stack.length && stack.at(-1).to <= s.from) stack.pop();
        s.outer = stack.at(-1);
        stack.push(s);
      }
    }
    let s = of.sorted[firstAt(of.sorted, (x) => x.from > at) - 1];
    while (s && s.to <= at) s = s.outer;
    return s;
  };
  const visible = (name, at) => scopeOf(name, at)?.held || [];
  // An assignment changes the binding in sight of it, wherever it stands.
  const known = new Set();
  for (const f of functions) known.add(f.offset);
  // `(run = lib.run) => ...`, and the same in a pattern.
  const byDefault = ({ name, eq, from, to }) => {
    if (!functionAt(eq + 1)) for (const b of holdings(name, eq + 1)) bind(name, { ...b, from, to });
  };
  defaults.forEach(byDefault);
  for (const a of assigned) {
    if (known.has(a.at)) continue;
    const at = visible(a.name, a.at)[0];
    // A parameter given a default, or a declarator already read.
    if (at?.type === "param" && extents.has(at.from) && a.at < extents.get(at.from).inner[1] && a.at >= at.from) {
      if (src[enclosing(a.at)] === "{" && !a.pattern) byDefault({ name: a.name, eq: a.eq, from: at.from, to: at.to });
      continue;
    }
    if (enclosing(a.at) >= 0 && src[enclosing(a.at)] === "(" && (!at || at.type === "param")) continue;
    const f = a.pattern ? null : functionAt(pastChain(a.eq + 1));
    const scope = at ? { from: at.from, to: at.to } : { from: 0, to: n };
    if (f) {
      const fn = define(a.name, "name", a.at, f);
      fn.exported = true;
      bind(a.name, { type: "function", fn, ...scope });
    } else {
      const held = !a.pattern ? holdings(a.name, a.eq + 1) : [a.from ? holding(a.name, skip(a.eq + 1), a.from) : { type: "value" }];
      for (const b of held) bind(a.name, { ...b, ...scope });
    }
  }
  // A name given `lib.run` is the import `run` of the module `lib` holds, where it holds nothing else, and
  // `lib` can be given the module by another name. A name can be given itself in a round, so few are followed.
  const settled = (b, names = 0) => {
    if (!b.of || names > 4) return b;
    let given, second;
    for (const x of visible(b.of.object, b.of.at)) {
      if (x.type === "empty") continue;
      if (given) {
        second = x;
        break;
      }
      given = x;
    }
    const m = given && !second && settled(given, names + 1);
    if (!m?.spec || (b.of.member && !m.whole)) return b;
    if (b.of.member) return { type: "import", spec: m.spec, imported: b.of.member, from: b.from, to: b.to };
    return { ...m, ...(m.whole && m.imported ? { imported: b.of.name } : {}), from: b.from, to: b.to };
  };

  functions.sort((a, b) => a.offset - b.offset);
  const starts = new Set(functions.map((f) => f.from));
  const held = new Map();
  const isKnown = (b) => b.type === "function" || b.type === "import";
  const placed = (where) => (where.on === undefined ? where : setAt(where.on));
  const identity = (b) => JSON.stringify([b.type, b.spec, b.imported, b.fn?.from]);
  // What a name is given in its scope, each once.
  const given = (name, at) => {
    const s = scopeOf(name, at);
    if (!s) return [];
    if (!s.given) {
      // `let f;` and then `f = (x) => ...`: the declaration itself holds nothing.
      const bs = s.held.filter((b) => b.type !== "empty").map((b) => settled(b));
      s.given = [...new Map(bs.map((b) => [identity(b), b])).values()];
    }
    return s.given;
  };
  let exported = null;
  let inOrder = null;
  // By name, the one class or function that has it, or null for two; and by a property's name, what `each`
  // of its members is held by: a bracket for an object, a name for a prototype.
  let classesBy = null;
  const byClass = new Map();
  let passes = null;
  const readPasses = () => {
    const names = new Map();
    const all = [];
    // Given two things, which one another file gets is not told. `exports.run = void 0` is no value.
    const put = (name, v) => v !== undefined && names.set(name, !names.has(name) || JSON.stringify(names.get(name)) === JSON.stringify(v) ? v : null);
    const moduleAt = (i) => (wordAt(i) === "from" && /["']/.test(src[skip(i + 4)] || "") ? text.slice(skip(i + 4) + 1, src.indexOf(src[skip(i + 4)], skip(i + 4) + 1)) : null);
    const what = (i) => {
      const at = i;
      // `export default @dec({}) abstract class {`
      while (src[i] === "@") {
        for (i++; i < n && (IDENT.test(src[i]) || src[i] === "."); ) i++;
        i = skip(src[skip(i)] === "(" ? close.get(skip(i)) + 1 : i);
      }
      if (wordAt(i) === "abstract") i = skip(i + 8);
      if (classAt.has(i)) return { cls: { holder: classAt.get(i), name: classBodies.get(classAt.get(i)), parent: parents.get(classAt.get(i)) } };
      const f = functionAt(i);
      if (f) return { ...(f.own ? { local: f.own, at } : { cls: { holder: openOf.get(f.to - 1) ?? null, name: null } }), fn: { from: f.open, to: f.to } };
      if (/^(?:null|undefined|void\s+0)(?![\w$])/.test(src.slice(i, i + 40))) return undefined;
      const v = read(i);
      if (!v || !endsAt(v.end)) return null;
      return v.spec ? { spec: v.spec, imported: v.member || "default", whole: !v.member } : { local: v.object, member: v.member, at };
    };
    for (const m of src.matchAll(/(?<![\w$.])export\s+(?:type\s+)?(?=[*{]|default(?![\w$]))/g)) {
      let i = m.index + m[0].length;
      if (src[i] === "*") {
        i = skip(i + 1);
        const as = wordAt(i) === "as" ? wordAt(skip(i + 2)) : "";
        const spec = moduleAt(as ? skip(skip(i + 2) + as.length) : i);
        if (spec && as) put(as, { spec, imported: "default", whole: true });
        else if (spec) all.push(spec);
      } else if (src[i] === "{") {
        const spec = moduleAt(skip(close.get(i) + 1));
        for (const part of src.slice(i + 1, close.get(i)).split(",")) {
          const p = new RegExp(`^\\s*(?:type\\s+)?(${NAME})(?:\\s+as\\s+(${NAME}))?\\s*$`).exec(part);
          if (p) put(p[2] || p[1], spec ? { spec, imported: p[1], whole: p[1] === "default" } : { local: p[1], at: i });
        }
      } else put("default", what(skip(i + 7)));
    }
    // `module.exports = Base`, `exports.Root = Base`, TypeScript's `export = Base`, and the names of an object.
    for (const m of src.matchAll(/(?<![\w$.])(?:(?:module\s*\.\s*)?exports\s*(?:\.\s*([\w$]+)\s*)?|export\s*)=(?![=>])\s*/g)) {
      const i = skip(pastChain(m.index + m[0].length));
      if (m[1] || src[i] !== "{") {
        const v = what(i);
        put(m[1] || "default", v);
        // `module.exports = require("./run")` is that module, with every name it has.
        if (!m[1] && v?.whole) all.push(v.spec);
        continue;
      }
      for (const [a, b] of splitTop(src.slice(i + 1, close.get(i)))) {
        const p = skip(i + 1 + a);
        const key = wordAt(p);
        const end = skip(p + key.length);
        const v = src.startsWith("...", p) ? read(skip(p + 3)) : null;
        if (v?.spec && !v.member) all.push(v.spec);
        else if (key && end >= i + 1 + b) put(key, { local: key, at: p });
        else if (key && src[end] === ":") put(key, what(skip(end + 1)));
      }
    }
    return { names, all };
  };
  const importable = new Map();
  /** What the script has from `a` to `b` without the functions that open there: their names stay. */
  const outsideFunctions = (a, b) => {
    let out = "";
    inOrder ||= [...extents.values()].sort((f, g) => f.open - g.open);
    for (let k = firstAt(inOrder, (f) => f.open >= a); k < inOrder.length && inOrder[k].open < b; k++) {
      const { open, to } = inOrder[k];
      if (open < a) continue;
      out += `${src.slice(a, open)} `;
      a = to;
    }
    return out + src.slice(a, Math.max(a, b));
  };
  let ofTypes = null;
  /** The names a script has for types, its own and those `import type` gives it, which nothing calls. */
  const typeNames = () => {
    if (!ofTypes) {
      ofTypes = new Set([...src.matchAll(new RegExp(`(?<![\\w$.])(?:interface|type)[ \\t]+(${NAME})`, "g"))].map((m) => m[1]));
      for (const m of src.matchAll(/(?<![\w$.])import\s+type\s*\{([^{}]*)\}/g)) for (const part of m[1].split(",")) ofTypes.add(part.trim().split(/\s+/).at(-1));
    }
    return ofTypes;
  };
  let nested = null;
  /** The innermost function around `at`, or undefined. */
  const functionAround = (at) => {
    if (!nested) {
      nested = [...extents.values()].sort((f, g) => f.open - g.open);
      const stack = [];
      for (const f of nested) {
        while (stack.length && stack.at(-1).to <= f.open) stack.pop();
        f.outer = stack.at(-1);
        stack.push(f);
      }
    }
    let f = nested[firstAt(nested, (g) => g.open > at) - 1];
    while (f && f.to <= at) f = f.outer;
    return f;
  };
  /** Whether `at` is in what a function is said to return, as `n is string`: a type, which does nothing. */
  const inReturnType = (at) => {
    for (let f = functionAround(at); f; f = f.outer) if (at >= f.inner[1] && at < f.body) return true;
    return false;
  };
  /** The names of values that `src` reads from `from` to `to`, as { name, at, p }, `p` being what stands before. */
  const namesIn = function* (from, to) {
    for (const m of src.slice(from, to).matchAll(new RegExp(`(?<![\\w$\\u0080-\\uffff])${NAME}`, "g"))) {
      const at = from + m.index;
      const name = m[0];
      const p = back(at - 1);
      if (isKeyword(name) && name !== "import" && name !== "super") continue;
      // A template's `${`, and a regular expression's flags.
      if ((name === "$" && src[at + 1] === "{") || (src[at - 1] === "/" && /^[dgimsuvy]+$/.test(name) && src[skip(at + name.length)] !== "(")) continue;
      if (src[p] === "#" || (src[p] === "." && src[p - 1] !== ".")) continue;
      // A key, or a label and what goes to it.
      if ("{,;}".includes(src[p] || " ") && src[enclosing(at)] === "{" && src[skip(at + name.length)] === ":") continue;
      if (/^(?:break|continue)$/.test(src.slice(wordStart(p), p + 1)) || inReturnType(at)) continue;
      yield { name, at, p };
    }
  };
  /** Whether what ends at `i` is a value, so that a bracket after it calls it or reads from it. */
  const isOperand = (i) => {
    if (!IDENT.test(src[i] || " ")) return ")]".includes(src[i]);
    const s = wordStart(i);
    return !RESERVED.has(src.slice(s, i + 1)) || src[back(s - 1)] === ".";
  };
  /**
   * What the bracket or the template at `o` is given to: null where that is no call, else { name, at } for a
   * bare name, { member, on } for a method, `on` where what it is called on ends, { fn } for a function written
   * there, or { end } for any other expression, which ends there.
   */
  const calledAt = (o) => {
    if (extents.has(o)) return null;
    let p = back(o - 1);
    if (src[p] === ">") {
      p = src[p - 1] === "=" ? -1 : beforeGenerics(p);
    }
    if (src[p] === "." && src[p - 1] === "?") p = back(p - 2);
    while (src[p] === "!" && isOperand(back(p - 1))) p = back(p - 1);
    if (ends.has(p + 1) && src[p] === "}") return { fn: true };
    if (src[p] === ")") {
      const before = back(openOf.get(p) - 1);
      const word = src.slice(wordStart(before), before + 1);
      if (STATEMENT.has(word) && src[back(wordStart(before) - 1)] !== ".") return null;
      const f = isOperand(before) ? null : functionAt(openOf.get(p) + 1);
      return f && skip(f.to) === p ? { fn: true } : { end: p };
    }
    if (src[p] === "]" || src[p] === "`") return { end: p };
    const s = wordStart(p);
    const name = src.slice(s, p + 1);
    if (!name || /^\d/.test(name)) return null;
    const q = back(s - 1);
    if (src[q] === "#") return { end: p };
    if (src[q] === "." && src[q - 1] !== ".") return { member: name, on: back(src[q - 1] === "?" ? q - 2 : q - 1) };
    if (RESERVED.has(name) && name !== "import" && name !== "super" && !readers.visible(name, s).length) return null;
    return { name, at: s };
  };
  const readers = {
    functions,
    visible: (name, at) => {
      const bs = given(name, at);
      return bs.length ? bs : visible(name, at);
    },
    /**
     * What is held under a property's name: its `functions` and `imports`, whether anything else is
     * (`other`), and all of it by where it is given, `each` as { holder, proto, exported, method, always,
     * held }: a method, or what is set on the holder, `always` where that replaces a method.
     */
    members: (name) => {
      if (held.has(name)) return held.get(name);
      let each = functions
        .filter((f) => f.name === name && f.kind !== "name")
        .map((f) => ({ ...placed(f.where || { holder: enclosing(f.offset), always: true, exported: isExported(enclosing(f.offset)) }), method: f.kind === "method", held: [{ type: "function", fn: f }] }));
      for (const p of properties.get(name) || []) {
        // `this.run = run` holds what the name does.
        const bs = p.held.flatMap((b) => {
          if (b.of?.object !== name || b.of.member) return [settled(b)];
          const seen = given(name, b.of.at);
          return seen.length ? seen : [{ type: "value" }];
        });
        const { holder, proto, exported, always } = placed(p);
        // `this.run = o.run || this.run`, and in a class that extends another `if (o.run) this.run = o.run`:
        // the method it has can still be the one called.
        const kept = p.self || (!always && parents.has(holder));
        if (!kept || bs.some(isKnown)) each.push({ holder, proto, exported, always: always && !p.self, method: false, held: bs });
      }
      each = [...new Map(each.map((p) => [JSON.stringify([p.holder, p.proto, p.exported, p.method, p.always, p.held.map(identity)]), p])).values()];
      const all = each.flatMap((p) => p.held);
      const known = (p) => p.held.some(isKnown);
      held.set(name, { functions: all.filter((b) => b.type === "function").map((b) => b.fn), imports: all.filter((b) => b.type === "import"), other: !each.every(known), each });
      return held.get(name);
    },
    /**
     * The class, or the function used as one, whose object is `this` at `at`, and the one a name is: { holder,
     * name, parent }, its bracket, its name, and what it extends, or null where that is not told.
     */
    thisAt: (at) => {
      const { holder, proto } = setAt(at);
      if (holder !== null && holder >= 0) return { holder, name: classBodies.get(holder) || proto, parent: parents.get(holder) };
      return readers.classNamed(proto) || { holder: null, name: proto };
    },
    classNamed: (name) => {
      if (!classesBy) {
        classesBy = new Map();
        const add = (own, holder) => classesBy.set(own, classesBy.has(own) ? null : { holder, name: own, parent: parents.get(holder) });
        for (const [holder, own] of classBodies) if (own) add(own, holder);
        for (const f of functions) if (f.kind === "name") add(f.name, openOf.get(f.to - 1));
      }
      return classesBy.get(name) || null;
    },
    /**
     * What another file gets under `name`, "default" for all a file exports: { local, member, at } for a name of
     * this one, { spec, imported, whole } for one passed on from a module, { cls } for a class with no name to
     * ask for, with `fn`, its `from` and `to`, where a function is written there; null where it is given something that is not read, undefined where nothing says.
     */
    exportedAs: (name) => {
      passes ||= readPasses();
      return passes.names.get(name);
    },
    /** The modules everything of which is passed on, as by `export * from "./run"`. */
    passedOn: () => (passes ||= readPasses()).all,
    /** What `each` of members(name) has on such a class: `set`, on its objects, and `proto`, on its prototype. */
    onClass: (name, { holder, name: own }) => {
      if (!byClass.has(name)) {
        const of = new Map();
        for (const p of readers.members(name).each) {
          const key = p.holder ?? p.proto;
          if (!of.has(key)) of.set(key, []);
          of.get(key).push(p);
        }
        byClass.set(name, of);
      }
      const of = byClass.get(name);
      return { set: (holder !== null && of.get(holder)) || [], proto: (own && of.get(own)) || [] };
    },
    /** Whether a function of the file under `name` can be what another file imports: not where one it exports only calls it. */
    exportsName: (name) => {
      if (importable.has(name)) return importable.get(name);
      if (!exported) {
        const parts = [];
        // What was read, by the function around it: `exports.a = exports.b = ... = f` is one stretch.
        const read = new Map();
        inOrder ||= [...extents.values()].sort((f, g) => f.open - g.open);
        const inside = [];
        let k = 0;
        for (const { index } of src.matchAll(/(?<![\w$])(?:exports|export)(?![\w$])/g)) {
          for (; k < inOrder.length && inOrder[k].open <= index; k++) inside.push(inOrder[k]);
          while (inside.length && inside.at(-1).to <= index) inside.pop();
          const fn = inside.at(-1);
          if (index < read.get(fn)) continue;
          const o = enclosing(index);
          let end = o >= 0 ? close.get(o) : expressionEnd(index);
          while (o < 0 && src[end] === ",") end = expressionEnd(end + 1);
          read.set(fn, end);
          parts.push(outsideFunctions(o >= 0 ? o : index, end + 1));
        }
        exported = parts.join("\n");
      }
      importable.set(name, new RegExp(`(?<![\\w$])${name.replace(/\$/g, "\\$")}(?![\\w$])`).test(exported));
      return importable.get(name);
    },
    /**
     * The names a function's text reads that are not its own, as { name, held, spec }: the bindings the file has
     * for one, none for a global, and for `require` and `import` the module, null where that is not told. Not a
     * property's name, after a `.` or before the `:` of an object.
     */
    usedIn: ({ from, to }) => {
      const used = [];
      for (const { name, at } of namesIn(from, to)) {
        const held = readers.visible(name, at);
        if (typeNames().has(name) && held.every((b) => b.type === "import")) continue;
        if (held.some((b) => b.from >= from && b.to <= to) || held.some((b) => b.fn?.from === from)) continue;
        if (name !== "require" && name !== "import") used.push({ name, held });
        else {
          const call = /^\w+\s*\(\s*(["'`])/.exec(src.slice(at, at + 200));
          const open = at + (call?.[0].length || 0);
          used.push({ name, held, spec: call ? text.slice(open, src.indexOf(call[1], open)) : null });
        }
      }
      // A component is a function too, and its tag is blank in `src`.
      if (jsx) for (const [, name] of text.slice(from, to).matchAll(/<([A-Z_$][\w$]*|[a-z][\w$]*(?=\.))/g)) used.push({ name, held: readers.visible(name, from) });
      return used;
    },
    /**
     * Whether a function can call something it is given. What it calls is read, and not how what it is given gets
     * there. It calls nothing of the kind where
     * - each call is of a function written in it, of the language or a package, or of a method the language has;
     * - a parameter other than the data is only read as a plain value or given back to the caller, or the data is;
     * - and no part of the data is given to anything but its own functions, once it takes the data apart.
     */
    callsGiven: ({ from, to }, index) => {
      const self = extents.get(from);
      const params = paramsOf(self.inner);
      const names = params.map((q) => boundNames(q).map((b) => b.name));
      // Of several names in a pattern, which has the data is not told.
      const data = names[index]?.length === 1 && !params[index].startsWith("...") ? names[index][0] : null;
      const inside = src.slice(from, to);
      if (/(?<![\w$.])(?:class|with)(?![\w$]|\s*:)/.test(inside)) return true;
      // `for (g of all)`, which gives a name from outside the loop another value.
      if (/(?<![\w$.])for\s*(?:await\s*)?\(\s*(?!(?:const|let|var)[\s[{])[^;()]*\sof\s/.test(inside)) return true;

      // Templates by the `{` of what is put in them: those given to a function.
      const tagged = new Set();
      const calls = new Map();
      const templates = [];
      for (const m of inside.matchAll(/[`{}]/g)) {
        const at = from + m.index;
        if (m[0] === "{") {
          if (src[at - 1] === "$" && calls.has(templates.at(-1))) tagged.add(at);
          templates.push(-1);
        } else if (m[0] === "}") templates.pop();
        else if (templates.length && templates.at(-1) >= 0) templates.pop();
        else {
          templates.push(at);
          const called = calledAt(at);
          if (called) calls.set(at, called);
        }
      }
      for (let k = firstAt(opens, (o) => o >= from); opens[k] < to; k++) {
        const called = src[opens[k]] === "(" && !inReturnType(opens[k]) ? calledAt(opens[k]) : null;
        if (called) calls.set(opens[k], called);
      }

      /** What the name at `at` is: "self" for a function written here, "outside" for a package's or the language's, "language", or "given". */
      const kindOf = (name, at) => {
        const held = readers.visible(name, at);
        if (held.some((b) => b.fn?.from === from)) return "self";
        if (!held.some((b) => b.from >= from)) return held.length ? "outside" : "language";
        if (held.every((b) => b.spec)) return "outside";
        return held.every((b) => b.type === "function") ? "self" : "given";
      };
      /** What a method is called on, by the name it begins with: { kind, name, direct }, `direct` where only members are read. */
      const roots = new Map();
      const rootAt = (i) => {
        let direct = true;
        for (;;) {
          while (src[i] === "!") i = back(i - 1);
          if (src[i] === ")" || src[i] === "]") {
            const o = openOf.get(i);
            if (roots.has(o)) return { ...roots.get(o), direct: direct && roots.get(o).module };
            const before = back(o - 1);
            if (src[i] === ")") return { kind: "given", group: true };
            if (!isOperand(before) && src[before] !== ".") return { kind: "given" };
            direct = false;
            i = src[before] === "." ? back(before - 2) : before;
            continue;
          }
          const s = wordStart(i);
          if (s > i) return { kind: "given" };
          const q = back(s - 1);
          if (src[q] === "." && src[q - 1] !== ".") i = back(src[q - 1] === "?" ? q - 2 : q - 1);
          else {
            const name = src.slice(s, i + 1);
            return { kind: kindOf(name, s), name, direct };
          }
        }
      };
      // Whether the data is taken apart, so that a part can be a function and another what it is given.
      let apart = /(?<![\w$.])(?:const|let|var)\s*[[{]|[}\]]\s*=(?![=>])/.test(src.slice(self.inner[1], to).replace(/\{[^{}]*\}\s*=\s*require\s*\(/g, " "));
      for (const [o, c] of calls) {
        const root = c.name ? { kind: kindOf(c.name, c.at), name: c.name } : c.member ? rootAt(c.on) : { kind: "given" };
        c.root = root;
        roots.set(o, { ...root, module: c.name === "require" });
        if (c.fn) continue;
        if (c.name) {
          if (root.kind === "given") return true;
        } else if (c.member) {
          if (REACHES_ON.has(c.member)) return true;
          if (!(root.direct && (root.kind === "outside" || root.kind === "language")) && !BUILT_IN.has(c.member)) return true;
          if (TAKES_OUT.has(c.member)) apart = true;
        } else if (!roots.get(openOf.get(c.end))?.module) return true;
      }

      /** Whether what is called at `o` only reads its arguments as text or numbers. */
      const readsOnly = (o) => {
        const { name, member, root } = calls.get(o);
        if (name) return root.kind === "language" && READS_GLOBAL.has(name);
        if (root.kind !== "language" || !root.direct) return READS_ONLY.has(member) && root.kind !== "outside";
        if (root.name === "JSON") return member === "stringify" && splitTop(src.slice(o + 1, close.get(o))).length === 1;
        return READS_GLOBAL.has(root.name) || (root.name === "Array" && member === "isArray");
      };
      /**
       * What stands before the value at `at` in its statement: "back" where a function or an arrow gives it back,
       * "open" where it is all in a bracket, else "kept", as for `g = f`. The last one read answers for the next.
       */
      const read = new Map();
      const leadOf = (at) => {
        const o = enclosing(at);
        const last = read.get(o);
        // An arrow's body ends at a comma: `past` is what stands before all of the list.
        let lead = null;
        let past = "open";
        let comma = false;
        for (let i = at - 1; i > o && i >= from && past === "open"; i--) {
          if (last?.at <= at && i < last.at) {
            if (!comma) lead ||= last.lead;
            past = last.past;
            break;
          }
          const c = src[i];
          if (openOf.has(i)) i = openOf.get(i);
          else if (c === ",") comma = true;
          else if (c === ";" || (c === "=" && !"=!<>".includes(src[i - 1]) && !"=>".includes(src[i + 1]))) past = "kept";
          else if (c === ">" && src[i - 1] === "=") {
            if (!comma) lead ||= "back";
          } else if (IDENT.test(c)) {
            const s = wordStart(i);
            const word = src[back(s - 1)] === "." ? "" : src.slice(s, i + 1);
            if (word === "return") past = "back";
            i = s;
          }
        }
        read.set(o, { at, lead: lead || past, past });
        return lead || past;
      };
      /** Past the members read of the value that ends at `end`, but for a last one that is called. */
      const pastMembers = (end) => {
        for (;;) {
          const i = skip(end);
          const dot = src[i] === "." ? i : src[i] === "?" && src[i + 1] === "." ? i + 1 : -1;
          const word = dot < 0 ? -1 : skip(dot + 1);
          if (src[i] === "!" && src[i + 1] !== "=") end = i + 1;
          else if (src[dot < 0 ? i : word] === "[") end = close.get(dot < 0 ? i : word) + 1;
          else if (word >= 0 && wordAt(word)) end = word + wordAt(word).length;
          else return word >= 0 ? word : i;
        }
      };
      // Whether a parameter that is not the data is given to a function of a package's or the language's.
      let goesOut = false;
      /** Whether the value from `start` to `end` is only read or given back, or `canGo` and is given to such a function. */
      const isRead = (start, end, canGo = false) => {
        // Each round takes what is around the last one. Past the function, or where none is, it is not told.
        for (let last = Infinity; start >= from && start < last; ) {
          last = start;
          const next = pastMembers(end);
          const p = back(start - 1);
          if (src[next] === "(" || src[next] === "`") return false;
          const word = src.slice(wordStart(p), p + 1);
          if (word === "await") {
            [start, end] = [wordStart(p), next];
            continue;
          }
          if (/^(?:typeof|void|delete|case|in|instanceof)$/.test(word) || /^(?:in|instanceof)$/.test(wordAt(next))) return true;
          const [b, a] = [src[p - 1], src[p]];
          const [c, d] = [src[next], src[next + 1]];
          // `<T>f` is `f`, and `a > f` is not.
          if (a === ">" && b !== "=") {
            const g = beforeGenerics(p);
            if (g < 0 || isOperand(g)) return true;
            [start, end] = [src.indexOf("<", g + 1), next];
            continue;
          }
          if ("+-*/%^~<!".includes(a) || (a === "=" && "=!<>+-*/%".includes(b)) || ("&|".includes(a) && a !== b)) return true;
          if (a === "{" && b === "$") return !tagged.has(p);
          if ("+-*/%^<>!=".includes(c) || ("&|".includes(c) && c !== d) || (c === "?" && d !== "?")) return true;
          const lead = leadOf(start);
          if (lead === "back") return functionAround(start) === self;
          const o = enclosing(start);
          if (lead === "kept") return false;
          if (calls.has(o)) {
            if (readsOnly(o)) return true;
            const { root } = calls.get(o);
            if (!canGo || root.direct === false || root.kind === "given" || root.kind === "self") return false;
            return (goesOut = true);
          }
          const q = back(o - 1);
          const before = src.slice(wordStart(q), q + 1);
          if (src[o] === "(" && STATEMENT.has(before)) return /^(?:if|while|switch)$/.test(before);
          if (src[o] === "[" && (isOperand(q) || src[q] === ".")) return true;
          // A block, and not an object.
          if (src[o] === "{" && !"(,[:?&|".includes(src[q]) && before !== "return") return false;
          [start, end] = [o, close.get(o) + 1];
        }
        return false;
      };

      const parts = [];
      for (const { name, at, p } of namesIn(from, to)) {
        if (kindOf(name, at) !== "given") continue;
        const isParam = readers.visible(name, at).some((b) => b.type === "param" && b.from === from);
        const end = at + name.length;
        // Where a parameter is named, or is another's default.
        if (isParam && at < self.inner[1]) {
          let o = enclosing(at);
          while (o > from && src[o] !== "(") o = around.get(o);
          if (o <= from) continue;
        }
        if (isParam && name !== data) {
          if (!isRead(at, end, true)) return true;
          continue;
        }
        const i = skip(end);
        const dot = src[i] === "." ? i : src[i] === "?" && src[i + 1] === "." ? i + 1 : -1;
        const member = dot < 0 ? "" : wordAt(skip(dot + 1));
        if (member === "length") continue;
        parts.push([at, end]);
        const called = dot >= 0 && src[skip(skip(dot + 1) + member.length)] === "(";
        // `o.find(o)`, a method of the data, or of what a function made of it, that is given the data. It can have another name there.
        if (dot < 0 && src[p] === "=" && !"=!<>".includes(src[p - 1])) apart = true;
        for (let o = apart ? -1 : enclosing(at); o > from && !apart; o = around.get(o)) {
          const by = calls.get(o);
          apart = Boolean(by?.member) && (by.root.kind === "given" ? by.root.group || by.root.name === name : by.root.direct === false);
        }
        if (src[i] === "[" || (dot >= 0 && !(called && BUILT_IN.has(member))) || src[p] === "." || src.slice(wordStart(p), p + 1) === "of") apart = true;
      }
      // Another function can have been given what is called with the data, so that is only read as well.
      if (goesOut && (data === null || parts.some(([at, end]) => !isRead(at, end)))) return true;
      if (!apart) return false;
      /**
       * Whether something that can call it, or can be a part of the data, is given what stands in the bracket at `o`,
       * in the same function. As `text` it is no function, and is still the data.
       */
      const handed = [new Map(), new Map()];
      const isHanded = (o, f, text = false) => {
        if (functionAround(o) !== f) return false;
        const of = handed[+text];
        if (!of.has(o)) {
          const c = calls.get(o);
          const isOwn = !c || c.fn || (c.name && c.root.kind === "self");
          const isOutside = !isOwn && c.root.direct !== false && c.root.kind !== "given";
          of.set(o, tagged.has(o) || (!isOwn && !(isOutside && (text || readsOnly(o)))) || isHanded(around.get(o), f, text || (isOutside && readsOnly(o))));
        }
        return of.get(o);
      };
      return parts.some(([at]) => isHanded(enclosing(at), functionAround(at)));
    },
    /** Whether a function's parameters open at `at`. */
    opensParams: (at) => starts.has(at),
    calleeAt: (name, at) => {
      for (let o = enclosing(at); o >= 0; o = around.get(o)) {
        if (src[o] !== "(") continue;
        let p = back(o - 1);
        // `run<string>(x)` and `run?.(x)`.
        if (src[p] === ">" && src[p - 1] !== "=") {
          p = beforeGenerics(p);
          if (p < 0) continue;
        }
        if (src[p] === "." && src[p - 1] === "?") p = back(p - 2);
        const s = wordStart(p);
        if (src.slice(s, p + 1) !== name) continue;
        p = back(s - 1);
        if (src[p] === "#") p = back(p - 1);
        if (src[p] === "?" || src[p] === ".") {
          const q = back(src[p - 1] === "?" ? p - 2 : p - 1);
          const r = wordStart(q);
          return { form: src.slice(r, q + 1) === "this" && src[back(r - 1)] !== "." ? "this" : "receiver", at: s };
        }
        return { form: "bare", at: s };
      }
      return null;
    },
    declares: (at) => inType(at) || (classBodies.has(enclosing(at)) && !/[=(,?:&|]/.test(src[back(at - 1)])),
  };
  return readers;
}

/**
 * Where JavaScript or TypeScript text, followed or not, could call `name`, outside a comment: [{ index,
 * open }], the place of the name and of the bracket its arguments open. `run(x)`, `run?.(x)` and
 * `run<Map<K, V>>(x)`.
 */
export function callsOf(text, name) {
  const calls = [];
  const commented = comments(text);
  let types = null;
  for (const m of text.matchAll(new RegExp(`(?<![\\w$])(?<!function\\s*\\*?\\s*)${name.replace(/\$/g, "\\$")}\\s*(?:\\?\\.\\s*)?([(<])`, "g"))) {
    if (commented(m.index)) continue;
    const at = m.index + m[0].length - 1;
    const open = m[1] === "(" ? at : (types ||= typeCalls(text))(at);
    if (open >= 0) calls.push({ index: m.index, open });
  }
  return calls;
}

/**
 * Whether a place in `text`, asked for from left to right, is surely in a comment. In text that is not
 * followed a `//` or a `/*` can stand in a string, a template or JSX, and a comment can close before the
 * place, so it is one only where nothing before it on the line can end it or can hold it: a comment taken
 * for a call is named as not checked, and a call taken for a comment would be missed.
 */
function comments(text) {
  let line = 0;
  let read = 0;
  // Whether the line starts in a comment whose own lines each start with `*`.
  let doc = false;
  let inside, starred, slash, unsure, braces;
  let end;
  const begin = () => {
    [inside, starred, slash, unsure, braces] = [false, false, false, false, 0];
    end = text.indexOf("\n", line);
  };
  begin();
  return (at) => {
    while (end >= 0 && end < at) {
      const whole = text.slice(line, end);
      const open = doc ? /^\s*\*/.test(whole) : /^\s*\/\*/.test(whole);
      doc = open && !/\*\//.test(whole) && whole.split("`").length % 2 === 1;
      line = read = end + 1;
      begin();
    }
    let part = text.slice(read, at);
    if (doc && /^\s*\*/.test(part)) inside = starred = true;
    // An apostrophe is only text in a line of such a comment. A lone carriage return ends a line too.
    unsure ||= (starred ? /`|<\/|\/>|\*\// : /['"`\r\u2028\u2029]|<\/|\/>|\*\//).test(part);
    if (!inside) {
      const first = slash ? -1 : part.indexOf("/");
      slash ||= first >= 0;
      inside = first >= 0 && /^\/[/*]/.test(part.slice(first, first + 2));
      part = part.slice(first + 2);
    }
    if (inside) for (const c of part) braces += c === "{" ? 1 : c === "}" ? -1 : 0;
    read = at;
    return inside && !unsure && braces <= 0;
  };
}

/**
 * For a `<` in `text`, asked for from left to right, the `(` after the `>` that closes it, or -1. In text
 * whose strings are not known a bracket in one can hide that `>`, and then it is the last `>(` before a
 * `;` or a brace. The text is read once, however many are asked for.
 */
function typeCalls(text) {
  const after = new Map([...text.matchAll(/(?<!=)>\s*(?:\?\.\s*)?\(/g)].map((m) => [m.index, m.index + m[0].length - 1]));
  const closed = new Map();
  const ends = [];
  const stack = [];
  for (let k = 0; k < text.length; k++) {
    const c = text[k];
    if (";{}".includes(c)) ends.push(k);
    if ("([{<".includes(c)) stack.push(k);
    else if (c === ">" && text[k - 1] !== "=" && text[stack.at(-1)] === "<") closed.set(stack.pop(), k);
    else if (";)]}".includes(c)) {
      while (stack.length && text[stack.at(-1)] === "<") stack.pop();
      if (c !== ";") stack.pop();
    }
  }
  const closers = [...after.keys()];
  let e = 0;
  let c = 0;
  return (at) => {
    if (after.has(closed.get(at))) return after.get(closed.get(at));
    while (e < ends.length && ends[e] < at) e++;
    while (c < closers.length && closers[c] < (ends[e] ?? text.length)) c++;
    return closers[c - 1] > at ? after.get(closers[c - 1]) : -1;
  };
}
