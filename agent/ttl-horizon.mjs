// How long a DynamoDB TTL keeps an item: read from where the application writes the TTL attribute.
//
// Terraform names the attribute (`ttl { attribute_name = "expires_at" }`) and nothing else. The
// expiry is a number of epoch seconds the application writes into each item, so the horizon is in
// the code that writes it: `int(time.time()) + 90 * 86400` in Python, or
// `DateTimeOffset.UtcNow.AddDays(90).ToUnixTimeSeconds()` in C#. The retention check used to stop at
// the Terraform and block every enabled TTL on a record table as one that "destroys records before"
// the period, which it did not know, and the only way past was to remove the TTL: records the task
// said were deleted after a period were then kept forever.
//
// What is read, in the application source (not its tests, which may well write a short expiry on
// purpose): every place the attribute's name is written as a key, and the expression after it, or
// the expression assigned to the variable it names. The whole expression is parsed against a short
// grammar of accepted forms, and only a whole, readable one gives a horizon:
//
//   the current time    time.time(), datetime.now(...) (Python); Date.now(), new Date() (JS);
//                       DateTimeOffset.UtcNow, DateTime.UtcNow (C#); time.Now() (Go);
//                       Instant.now(), ZonedDateTime.now() and the like (Java)
//   an offset           a number of seconds (of milliseconds beside Date.now()), timedelta(days=N),
//                       TimeSpan.FromDays(N), Duration.ofDays(N), N * time.Hour; .AddDays(N),
//                       .Add(d), .AddDate(y, m, d), .plus(N, ChronoUnit.DAYS), .plusDays(N), and
//                       the same subtracted: .Subtract(d), .minus(N, ChronoUnit.DAYS), .minusDays(N)
//   arithmetic          + - * / and unary minus, on numbers, constants and durations
//   wrappers            int(…), str(…), Math.floor(…), String(…), .ToString(), .timestamp(),
//                       .ToUnixTimeSeconds(), .Unix(), .getEpochSecond(), new AttributeValue { N = … },
//                       AttributeValue.fromN(…), { N: … } and others listed below
//
// Anything else in the expression (a conditional, a call it does not know, a name it cannot
// resolve, `min(…)`, `- grace`) leaves it not established. Numbers are arithmetic on constants:
// names every statement-level assignment of which gives the same number in the same file. A shift
// of months is the fewest days it can be (30 each where the task states its period in months), and a
// year is 365. Every write must give a horizon, and
// the shortest counts: one write this cannot read, or no write at all, and the horizon is not
// established. docs/checks.md says which writes are read.
import { readFileSync, statSync, openSync, readSync, closeSync } from "fs";
import path from "path";

import { ignoredByGit } from "./coverage.mjs";
import { walk, isTestFile } from "./source-files.mjs";

// The languages whose expressions the grammar holds. In the rest, a mention of the attribute's name may
// be a write, so it leaves the horizon not established. Not shell, where a table's TTL is configured by
// the same name, and not a browser's components, which do not write to a table.
const PARSED = new Set([".py", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx", ".java", ".cs", ".go"]);
const NOT_PARSED = new Set([
  ".rb", ".php", ".kt", ".kts", ".rs", ".scala", ".sc", ".groovy", ".clj", ".cljs", ".cljc", ".ex", ".exs", ".erl", ".dart", ".swift",
  ".lua", ".pl", ".pm", ".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".m", ".mm", ".fs", ".fsx", ".vb", ".r", ".jl", ".hs", ".ml", ".coffee",
]);
const SOURCE_EXT = new Set([...PARSED, ...NOT_PARSED]);

// With no prototype: the names looked up in these tables come from the source read, and `constructor`
// is a property of every other object.
const table = (o) => Object.assign(Object.create(null), o);
const UNIT_SECONDS = table({ milliseconds: 0.001, millisecond: 0.001, seconds: 1, second: 1, minutes: 60, minute: 60, hours: 3600, hour: 3600, days: 86400, day: 86400, weeks: 604800, week: 604800, months: 30 * 86400, month: 30 * 86400, years: 365 * 86400, year: 365 * 86400 });
/**
 * The days a shift of `n` months is sure to be: a month is 28 to 31 days, so the fewest of any start, and
 * the most when they are taken away. Null for part of a month. With `asWritten`, 30 days each, as a
 * task that states its period in months is read.
 */
const monthSpans = new Map();
function monthDays(n, asWritten) {
  if (!Number.isInteger(n) || Math.abs(n) > 12_000) return null;
  if (asWritten) return n * 30;
  if (!monthSpans.has(n)) {
    let least = Infinity;
    for (let start = Date.UTC(2021, 0, 1); start < Date.UTC(2025, 0, 1); start += 86_400_000) {
      const d = new Date(start);
      const first = new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth() + n, 1));
      const last = new Date(Date.UTC(first.getUTCFullYear(), first.getUTCMonth() + 1, 0)).getUTCDate();
      const to = Date.UTC(first.getUTCFullYear(), first.getUTCMonth(), Math.min(d.getUTCDate(), last));
      least = Math.min(least, Math.round((to - start) / 86_400_000));
    }
    monthSpans.set(n, least);
  }
  return monthSpans.get(n);
}
let monthsAsWritten = false;

// Go's units, which are durations wherever they appear.
const GO_UNITS = table({ "time.Hour": 3600, "time.Minute": 60, "time.Second": 1, "time.Millisecond": 0.001 });
const NAMED_CHRONO = table({ SECONDS: "seconds", MINUTES: "minutes", HOURS: "hours", DAYS: "days", WEEKS: "weeks", MONTHS: "months", YEARS: "years" });

// ---------------------------------------------------------------------------------------------
// The grammar: tokens, then an expression tree. null where the text is not one whole expression.

/** Tokens of an expression, or null when a character is not one the grammar has. */
function tokenize(src) {
  const out = [];
  let i = 0;
  while (i < src.length) {
    const c = src[i];
    if (/\s/.test(c)) {
      i++;
      continue;
    }
    const num = /^(?:0x[0-9a-fA-F]+|\d[\d_]*(?:\.\d+)?(?:[eE][+-]?\d+)?)/.exec(src.slice(i));
    if (num) {
      i += num[0].length;
      // A suffix (`90L`, `1_000m`) is part of the number.
      const suffix = /^[lLfFdDmMuU]/.exec(src.slice(i));
      if (suffix) i++;
      out.push({ t: "num", v: num[0].startsWith("0x") ? parseInt(num[0], 16) : Number(num[0].replace(/_/g, "")) });
      continue;
    }
    const id = /^[A-Za-z_]\w*/.exec(src.slice(i));
    if (id) {
      out.push({ t: "id", v: id[0] });
      i += id[0].length;
      continue;
    }
    if (c === '"' || c === "'" || c === "`") {
      let j = i + 1;
      while (j < src.length && src[j] !== c) j += src[j] === "\\" ? 2 : 1;
      if (j >= src.length) return null;
      out.push({ t: "str", v: src.slice(i + 1, j) });
      i = j + 1;
      continue;
    }
    if (src.startsWith("=>", i) || src.startsWith("->", i) || src.startsWith("::", i) || src.startsWith("//", i)) {
      out.push({ t: "op", v: src.slice(i, i + 2) });
      i += 2;
      continue;
    }
    if ("()[]{},.+-*/:=&?|!<>@%".includes(c)) {
      out.push({ t: "op", v: c });
      i++;
      continue;
    }
    return null;
  }
  return out;
}

class ParseError extends Error {}

/** Parse tokens to a tree, or throw: only + - * / % , calls, members, subscripts, object literals. */
function parseTokens(toks) {
  let p = 0;
  const peek = () => toks[p];
  const next = () => toks[p++];
  const isOp = (v) => peek()?.t === "op" && peek().v === v;
  const expect = (v) => {
    if (!isOp(v)) throw new ParseError(`expected ${v}`);
    return next();
  };
  const args = () => {
    const list = [];
    if (isOp(")")) return list;
    for (;;) {
      // A keyword argument: `days=90` (Python), `days: 90` (Swift and friends, JS object-like calls).
      if (peek()?.t === "id" && (toks[p + 1]?.t === "op" && toks[p + 1].v === "=" || (toks[p + 1]?.t === "op" && toks[p + 1].v === ":" && toks[p + 2]?.t !== "op"))) {
        const name = next().v;
        next();
        list.push({ name, node: sum() });
      } else list.push({ name: null, node: sum() });
      if (isOp(",")) {
        next();
        if (isOp(")")) break;
        continue;
      }
      break;
    }
    return list;
  };
  const objectEntries = () => {
    // `{ N = expr }`, `{ N: expr }`, `{ Value: expr, }` as [{ key, node }].
    const list = [];
    expect("{");
    while (!isOp("}")) {
      const k = next();
      if (!k || (k.t !== "id" && k.t !== "str")) throw new ParseError("object key");
      if (isOp(":") || isOp("=")) next();
      else throw new ParseError("object separator");
      list.push({ key: k.v, node: sum() });
      if (isOp(",")) next();
      else break;
    }
    expect("}");
    return list;
  };
  const primary = () => {
    const t = peek();
    if (!t) throw new ParseError("end of expression");
    if (t.t === "num") {
      next();
      return { k: "num", v: t.v };
    }
    if (t.t === "str") {
      next();
      return { k: "str", v: t.v };
    }
    if (isOp("&")) {
      // Go's `&types.AttributeValueMemberN{Value: …}`.
      next();
      return primary();
    }
    if (isOp("-")) {
      next();
      return { k: "neg", e: unary() };
    }
    if (isOp("(")) {
      next();
      // A C# or Java cast: `(long)x`.
      if (peek()?.t === "id" && /^(?:long|int|double|float|decimal|Int64|Int32)$/.test(peek().v) && toks[p + 1]?.t === "op" && toks[p + 1].v === ")") {
        next();
        next();
        return unary();
      }
      const e = sum();
      expect(")");
      return postfix(e);
    }
    if (isOp("{")) return { k: "object", entries: objectEntries() };
    if (t.t === "id") {
      next();
      if (t.v === "new") {
        // `new Date(…)`, `new AttributeValue { N = … }`, `new Foo<...>`.
        const name = dotted(next());
        if (isOp("{")) return { k: "object", entries: objectEntries(), type: name };
        if (isOp("(")) {
          next();
          const a = args();
          expect(")");
          if (isOp("{")) return { k: "object", entries: objectEntries(), type: name };
          return postfix({ k: "new", name, args: a });
        }
        throw new ParseError("new");
      }
      return postfix(identifier(t));
    }
    throw new ParseError(`unexpected ${t.v}`);
  };
  const dotted = (t) => {
    if (!t || t.t !== "id") throw new ParseError("name");
    let name = t.v;
    while (isOp(".") && toks[p + 1]?.t === "id") {
      next();
      name += `.${next().v}`;
    }
    return name;
  };
  const identifier = (t) => ({ k: "ident", name: t.v });
  const postfix = (e) => {
    for (;;) {
      if (isOp(".")) {
        next();
        const m = next();
        if (!m || m.t !== "id") throw new ParseError("member");
        e = { k: "member", obj: e, name: m.v };
      } else if (isOp("(")) {
        next();
        const a = args();
        expect(")");
        e = { k: "call", fn: e, args: a };
      } else if (isOp("{") && e.k === "member") {
        // A typed object literal after a qualified name: `types.AttributeValueMemberN{Value: …}`.
        e = { k: "object", entries: objectEntries() };
      } else return e;
    }
  };
  const unary = () => (isOp("-") ? (next(), { k: "neg", e: unary() }) : isOp("+") ? (next(), unary()) : primary());
  const product = () => {
    let e = unary();
    while (isOp("*") || isOp("/") || isOp("%") || isOp("//")) e = { k: "bin", op: next().v === "%" ? "%" : toks[p - 1].v, l: e, r: unary() };
    return e;
  };
  function sum() {
    let e = product();
    while (isOp("+") || isOp("-")) {
      const op = next().v;
      e = { k: "bin", op, l: e, r: product() };
    }
    return e;
  }
  const tree = sum();
  if (p !== toks.length) throw new ParseError("leftover");
  return tree;
}

/** The tree of one whole expression, or null. */
function parse(expr) {
  const toks = tokenize(expr);
  if (!toks || !toks.length) return null;
  try {
    return parseTokens(toks);
  } catch {
    return null;
  }
}

/** The dotted name of a member chain of identifiers (`Math.floor`), or null. */
function nameOf(node) {
  if (node.k === "ident") return node.name;
  if (node.k === "member") {
    const o = nameOf(node.obj);
    return o === null ? null : `${o}.${node.name}`;
  }
  return null;
}

// ---------------------------------------------------------------------------------------------
// Evaluation. A value is a number, a duration (seconds), or an instant: an offset in seconds from the
// current time, with the unit it is written in ("s" seconds, "ms" milliseconds, "obj" a time object).
// Anything else is null, which makes the whole expression unreadable.

// A number that is not finite (`1e999`) is none: compared with the period it passed as long enough.
const num = (v) => (Number.isFinite(v) ? { k: "n", v } : null);
const dur = (s) => (Number.isFinite(s) ? { k: "d", s } : null);
const inst = (s, unit) => (Number.isFinite(s) ? { k: "i", s, unit } : null);
const isNum = (x) => x?.k === "n";
const isDur = (x) => x?.k === "d";
const isInst = (x) => x?.k === "i";

const NOW_CALLS = new Set(["time.time", "datetime.now", "datetime.utcnow", "datetime.datetime.now", "datetime.datetime.utcnow", "Date.now", "Instant.now", "ZonedDateTime.now", "OffsetDateTime.now", "LocalDateTime.now", "time.Now"]);
const NOW_PROPERTIES = new Set(["DateTimeOffset.UtcNow", "DateTimeOffset.Now", "DateTime.UtcNow", "DateTime.Now"]);
// What a call on an instant gives as a number of seconds, or of milliseconds.
const TERMINAL_SECONDS = new Set(["timestamp", "ToUnixTimeSeconds", "Unix", "getEpochSecond", "toEpochSecond"]);
const TERMINAL_MILLIS = new Set(["ToUnixTimeMilliseconds", "UnixMilli", "toEpochMilli", "getTime", "valueOf"]);
const PASS_THROUGH_METHODS = new Set(["ToString", "toString", "toISOString"]);
// Wrappers of one value that keep it: int(x), str(x), Math.floor(x), AttributeValue.fromN(x).
const WRAPPERS = new Set(["int", "float", "str", "round", "abs", "String", "Number", "Decimal", "String.valueOf", "Long.valueOf", "Integer.valueOf", "Long.parseLong", "Integer.parseInt", "Convert.ToInt64", "Convert.ToInt32", "Math.floor", "Math.round", "Math.trunc", "Math.ceil", "Math.Floor", "Math.Round", "Math.Truncate", "math.floor", "math.trunc", "strconv.FormatInt", "strconv.Itoa", "AttributeValue.fromN", "AttributeValue.fromS", "fmt.Sprint", "int64", "int32", "uint64", "Long", "Int64", "Int32", "BigInt"]);
// The key of the one entry that holds a number in an attribute value's object literal.
const VALUE_KEYS = new Set(["N", "n", "Value", "value", "S", "s"]);

/** The value of an expression tree given the constants in scope, or null. */
function evaluate(node, consts) {
  switch (node.k) {
    case "num":
      return num(node.v);
    case "str":
      return null;
    case "neg": {
      const v = evaluate(node.e, consts);
      return isNum(v) ? num(-v.v) : isDur(v) ? dur(-v.s) : null;
    }
    case "ident":
      return consts.has(node.name) ? num(consts.get(node.name)) : null;
    case "member": {
      const name = nameOf(node);
      if (name && GO_UNITS[name] !== undefined) return dur(GO_UNITS[name]);
      if (name && NOW_PROPERTIES.has(name)) return inst(0, "obj");
      return null;
    }
    case "object": {
      const entries = node.entries;
      const value = entries.filter((e) => VALUE_KEYS.has(e.key));
      return value.length === 1 ? evaluate(value[0].node, consts) : null;
    }
    case "new": {
      if (node.name === "Date") {
        if (!node.args.length) return inst(0, "obj");
        if (node.args.length === 1) {
          const v = evaluate(node.args[0].node, consts);
          return isInst(v) ? inst(v.s, "obj") : null;
        }
      }
      return null;
    }
    case "call":
      return call(node, consts);
    case "bin":
      return binary(node, consts);
    default:
      return null;
  }
}

function binary(node, consts) {
  const l = evaluate(node.l, consts);
  const r = evaluate(node.r, consts);
  if (!l || !r) return null;
  if (node.op === "+") {
    if (isNum(l) && isNum(r)) return num(l.v + r.v);
    if (isDur(l) && isDur(r)) return dur(l.s + r.s);
    if (isInst(l) && isDur(r)) return inst(l.s + r.s, l.unit);
    if (isDur(l) && isInst(r)) return inst(l.s + r.s, r.unit);
    // An epoch number in seconds or milliseconds plus a number of the same: the offset, in that unit.
    if (isInst(l) && l.unit !== "obj" && isNum(r)) return inst(l.s + r.v / (l.unit === "ms" ? 1000 : 1), l.unit);
    if (isNum(l) && isInst(r) && r.unit !== "obj") return inst(r.s + l.v / (r.unit === "ms" ? 1000 : 1), r.unit);
    return null;
  }
  if (node.op === "-") {
    if (isNum(l) && isNum(r)) return num(l.v - r.v);
    if (isDur(l) && isDur(r)) return dur(l.s - r.s);
    if (isInst(l) && isDur(r)) return inst(l.s - r.s, l.unit);
    if (isInst(l) && l.unit !== "obj" && isNum(r)) return inst(l.s - r.v / (l.unit === "ms" ? 1000 : 1), l.unit);
    return null;
  }
  if (node.op === "*") {
    if (isNum(l) && isNum(r)) return num(l.v * r.v);
    if (isNum(l) && isDur(r)) return dur(l.v * r.s);
    if (isDur(l) && isNum(r)) return dur(l.s * r.v);
    if (isInst(l) && l.unit === "s" && isNum(r) && r.v === 1000) return inst(l.s, "ms");
    return null;
  }
  if (node.op === "/" || node.op === "//") {
    if (isNum(l) && isNum(r) && r.v !== 0) return num(node.op === "//" ? Math.floor(l.v / r.v) : l.v / r.v);
    if (isDur(l) && isNum(r) && r.v !== 0) return dur(l.s / r.v);
    // Milliseconds since the epoch to seconds: Date.now() / 1000.
    if (isInst(l) && l.unit === "ms" && isNum(r) && r.v === 1000) return inst(l.s, "s");
    return null;
  }
  return null;
}

const seconds = (name) => UNIT_SECONDS[name.toLowerCase()];

/** The duration of `timedelta(days=…)`, `Duration.ofDays(…)`, `TimeSpan.FromDays(…)` and the like. */
function durationCall(name, args, consts) {
  const n = (a) => evaluate(a.node, consts);
  if (/(?:^|\.)timedelta$/.test(name)) {
    let total = 0;
    for (let i = 0; i < args.length; i++) {
      const v = n(args[i]);
      const unit = args[i].name ? seconds(args[i].name) : i === 0 ? UNIT_SECONDS.days : i === 1 ? UNIT_SECONDS.seconds : undefined;
      if (!isNum(v) || !unit) return null;
      total += v.v * unit;
    }
    return args.length ? dur(total) : null;
  }
  const m = /^(?:TimeSpan\.From|Duration\.of)(Days|Hours|Minutes|Seconds|Millis|Milliseconds)$/.exec(name);
  if (m && args.length === 1) {
    const v = n(args[0]);
    return isNum(v) ? dur(v.v * (/^Milli/.test(m[1]) ? 0.001 : seconds(m[1]))) : null;
  }
  if (name === "time.Duration" && args.length === 1) return n(args[0]);
  return null;
}

// A shift of an instant by method: the method, and what it takes.
const SHIFTS = table({
  AddSeconds: ["seconds", 1], AddMinutes: ["minutes", 1], AddHours: ["hours", 1], AddDays: ["days", 1], AddMonths: ["months", 1], AddYears: ["years", 1],
  plusSeconds: ["seconds", 1], plusMinutes: ["minutes", 1], plusHours: ["hours", 1], plusDays: ["days", 1], plusWeeks: ["weeks", 1], plusMonths: ["months", 1], plusYears: ["years", 1],
  minusSeconds: ["seconds", -1], minusMinutes: ["minutes", -1], minusHours: ["hours", -1], minusDays: ["days", -1], minusWeeks: ["weeks", -1], minusMonths: ["months", -1], minusYears: ["years", -1],
});

/** An instant shifted by `n` of `unit`. */
function shifted(obj, n, unit) {
  if (unit !== "months") return inst(obj.s + n * seconds(unit), obj.unit);
  const days = monthDays(n, monthsAsWritten);
  return days === null ? null : inst(obj.s + days * 86400, obj.unit);
}

function call(node, consts) {
  const fnName = nameOf(node.fn);
  const argv = node.args;
  // A function or constructor by name.
  if (fnName !== null) {
    if (NOW_CALLS.has(fnName)) return inst(0, fnName === "Date.now" ? "ms" : fnName === "time.time" ? "s" : "obj");
    const d = durationCall(fnName, argv, consts);
    if (d) return d;
    if (WRAPPERS.has(fnName) && argv.length >= 1) {
      const v = evaluate(argv[0].node, consts);
      return isInst(v) ? v : isNum(v) && argv.length === 1 && ["int", "float", "round", "Number", "Math.floor", "Math.round", "Math.trunc"].includes(fnName) ? v : null;
    }
  }
  // A method of something that evaluates: `<instant>.AddDays(90)`, `<instant>.plus(90, ChronoUnit.DAYS)`,
  // `<builder>.n(x)`, `.build()`.
  if (node.fn.k === "member") {
    const method = node.fn.name;
    if (method === "n" || method === "s" || method === "N") {
      // `AttributeValue.builder().n(x).build()`: a builder method that takes the number.
      if (isBuilder(node.fn.obj) && argv.length === 1) return evaluate(argv[0].node, consts);
    }
    const obj = evaluate(node.fn.obj, consts);
    if (method === "build" && argv.length === 0 && isInst(obj)) return obj;
    if (!isInst(obj)) return null;
    if (PASS_THROUGH_METHODS.has(method)) return obj;
    if (TERMINAL_SECONDS.has(method) && !argv.length) return inst(obj.s, "s");
    if (TERMINAL_MILLIS.has(method) && !argv.length) return inst(obj.s, "ms");
    if (method === "Add" || method === "add") {
      const v = argv.length === 1 ? evaluate(argv[0].node, consts) : null;
      return isDur(v) ? inst(obj.s + v.s, obj.unit) : null;
    }
    if (method === "Subtract" || method === "Sub") {
      const v = argv.length === 1 ? evaluate(argv[0].node, consts) : null;
      return isDur(v) ? inst(obj.s - v.s, obj.unit) : null;
    }
    if (method === "AddDate" && argv.length === 3) {
      const [y, mo, d] = argv.map((a) => evaluate(a.node, consts));
      if (!isNum(y) || !isNum(mo) || !isNum(d)) return null;
      const months = monthDays(mo.v, monthsAsWritten);
      return months === null ? null : inst(obj.s + y.v * UNIT_SECONDS.years + months * 86400 + d.v * UNIT_SECONDS.days, obj.unit);
    }
    if (method === "plus" || method === "minus") {
      const sign = method === "plus" ? 1 : -1;
      if (argv.length === 1) {
        const v = evaluate(argv[0].node, consts);
        return isDur(v) ? inst(obj.s + sign * v.s, obj.unit) : null;
      }
      if (argv.length === 2 && argv[1].node.k === "member" && nameOf(argv[1].node)?.startsWith("ChronoUnit.")) {
        const v = evaluate(argv[0].node, consts);
        const unit = NAMED_CHRONO[argv[1].node.name];
        return isNum(v) && unit ? shifted(obj, sign * v.v, unit) : null;
      }
      return null;
    }
    if (SHIFTS[method] && argv.length === 1) {
      const v = evaluate(argv[0].node, consts);
      const [unit, sign] = SHIFTS[method];
      return isNum(v) ? shifted(obj, sign * v.v, unit) : null;
    }
    return null;
  }
  return null;
}

/** Whether `node` is a builder, `AttributeValue.builder()` or `AttributeValue.builder()...`. */
function isBuilder(node) {
  if (node.k === "call") return /(?:^|\.)builder$/.test(nameOf(node.fn) ?? "") || (node.fn.k === "member" && isBuilder(node.fn.obj));
  return false;
}

/** The offset from the current time that an expression gives, in seconds, or null. */
export function offsetSeconds(expr, consts = new Map()) {
  const tree = parse(expr);
  if (!tree) return null;
  const v = evaluate(tree, consts);
  // A string or object wrapping the number (`.ToString()`, `{ N: … }`) evaluates to the instant.
  return isInst(v) ? v.s : null;
}

// ---------------------------------------------------------------------------------------------
// Constants, comments, variables, and where the attribute is written.

/**
 * Constants of `text`: a name every statement-level assignment of which gives the same number, or
 * arithmetic on such names. A name assigned twice with different values, or once with something that
 * is not a number here, is not a constant: which one the expiry reads is not known. Keyword arguments
 * (`timedelta(days=90)`) are not assignments.
 */
export function fileConstants(text, ext = "") {
  const consts = new Map();
  const assignments = [...text.matchAll(/^[ \t]*(?:(?:export|const|let|var|final|static|private|public|protected|internal|readonly|val)\s+)*(?:[\w.<>?\[\]]+\s+)?([A-Za-z_]\w*)\s*(?::\s*[\w.<>?\[\]]+\s*)?:?=(?!=)\s*([^;\n]+)/gmd)];
  const byName = new Map();
  const statements = new Set();
  for (const m of assignments) {
    const name = m[1];
    // To the end of the expression, which may be on the next line (`90` then `- 89`).
    const rhs = expressionAt(text, m.indices[2][0], ext);
    statements.add(m.indices[1][0]);
    if (!byName.has(name)) byName.set(name, []);
    byName.get(name).push(rhs.trim().replace(/[,]+\s*$/, ""));
  }
  for (let pass = 0; pass < 3; pass++) {
    for (const [name, rhss] of byName) {
      if (consts.has(name)) continue;
      const vals = rhss.map((rhs) => {
        const tree = parse(rhs);
        const v = tree ? evaluate(tree, consts) : null;
        return isNum(v) ? v.v : null;
      });
      if (vals.every((v) => v !== null) && vals.every((v) => v === vals[0])) consts.set(name, vals[0]);
    }
  }
  // Whether a name is given a value anywhere but at those statements: in place (`days -= 89`, `days++`),
  // in the middle of a line (`if (x) days = 1`), or as an object's (`this.days = 1`). A Python keyword
  // argument is not an assignment.
  const changed = (name) =>
    assignmentsIn(text, name, true).some((a) => {
      if (!/^:?=$/.test(a.op) || a.property) return true;
      if (statements.has(a.start)) return false;
      return !(a.op === "=" && ext === ".py" && bracketed(text)[a.start] === 1 && /[(,]\s{0,200}$/.test(text.slice(Math.max(0, a.start - 200), a.start)));
    });
  // Which of them an expression can use: not one whose name, or a name it is built from, is bound
  // some other way in the file as well (a parameter of that name). Asked name by name, as needed.
  const bound = new Map();
  const usable = (name, seen = new Set()) => {
    if (seen.has(name)) return true;
    seen.add(name);
    if (!bound.has(name)) bound.set(name, boundOtherwise(text, name) || changed(name));
    if (bound.get(name)) return false;
    return byName.get(name).every((rhs) => (rhs.match(/[A-Za-z_]\w*/g) || []).every((n) => !consts.has(n) || usable(n, seen)));
  };
  return { has: (n) => consts.has(n), get: (n) => consts.get(n), forExpression: (expr) => new Map((expr.match(/[A-Za-z_]\w*/g) || []).filter((n) => consts.has(n) && usable(n)).map((n) => [n, consts.get(n)])) };
}

// `#` starts a comment in these; in the rest `//` and `/* */` do. Python's `//` is division.
const HASH_COMMENTS = new Set([".py", ".rb"]);
const TRIPLE_QUOTE = /^(?:"""|''')/;

/**
 * `text` with its comments blanked, lines kept, so line numbers stay the file's. A line starting with
 * `*` is a comment only inside a block comment that was opened: an expression can be broken before
 * its operator.
 */
function withoutComments(text, ext) {
  return lex(text, ext).text;
}

// Languages with a `"""` string, besides Python; and those where `/…/` may be a regular expression.
const TEXT_BLOCKS = new Set([".py", ".java", ".cs", ".kt", ".kts", ".scala", ".groovy", ".swift"]);
const JAVASCRIPT = new Set([".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx"]);

/** `text` without its comments, and where its strings are: { text, strings: [[from, to, quote]] }, each inside its quotes. */
function lex(text, ext) {
  const hash = HASH_COMMENTS.has(ext);
  let out = "";
  const strings = [];
  let quote = null;
  let from = 0;
  // Whether a `/` here opens a regular expression: nothing it could divide is before it.
  const opensRegex = (i) => /(?:^|[(,=:[!&|?{};+\-*%<>~^\n]|\b(?:return|typeof|case|in|of|do|else|void|delete|await|yield))\s*$/.test(text.slice(Math.max(0, i - 40), i).replace(/\/\*(?:(?!\*\/)[\s\S])*\*\/\s*$/, ""));
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (quote) {
      if (c === "\\" && !(quote === "`" && ext === ".go")) {
        out += c + (text[i + 1] ?? "");
        i++;
      } else if (text.startsWith(quote, i)) {
        strings.push([from, out.length, quote]);
        out += quote;
        i += quote.length - 1;
        quote = null;
      } else {
        // An unclosed one-line string ends at its line.
        if (c === "\n" && quote.length === 1 && quote !== "`") quote = null;
        out += c;
      }
      continue;
    }
    const triple = TEXT_BLOCKS.has(ext) ? TRIPLE_QUOTE.exec(text.slice(i, i + 3))?.[0] : null;
    if (triple || c === '"' || c === "'" || c === "`") {
      quote = triple ?? c;
      out += quote;
      from = out.length;
      i += quote.length - 1;
    } else if (hash ? c === "#" : text.startsWith("//", i)) {
      while (i < text.length && text[i] !== "\n") i++;
      if (i < text.length) out += "\n";
    } else if (!hash && text.startsWith("/*", i)) {
      const end = text.indexOf("*/", i + 2);
      const stop = end < 0 ? text.length : end + 2;
      out += text.slice(i, stop).replace(/[^\n]/g, " ");
      i = stop - 1;
    } else if (c === "/" && JAVASCRIPT.has(ext) && opensRegex(i)) {
      // To its closing slash, on this line; with none it was a division.
      const m = /^\/(?:[^/\\[\n]|\\.|\[(?:[^\]\\\n]|\\.)*\])+\//.exec(text.slice(i, i + 500));
      out += m ? m[0] : c;
      if (m) {
        strings.push([out.length - m[0].length + 1, out.length - 1, "/"]);
        i += m[0].length - 1;
      }
    } else out += c;
  }
  return { text: out, strings };
}

/**
 * A file's text without its comments, its code (the same with what its strings hold blanked, the
 * attribute's own name alone in one excepted, so each place is at the same index), and its strings,
 * [{ from, value, quote }]. A string that is never closed is left as it is.
 */
function codeAndStrings(source, ext, attr) {
  const { text, strings } = lex(source, ext);
  let code = "";
  let at = 0;
  const held = [];
  for (const [from, to, quote] of strings) {
    const value = text.slice(from, to);
    code += text.slice(at, from) + (value === attr ? value : value.replace(/[^\n]/g, " "));
    at = to;
    if (value.includes(attr)) held.push({ from, value, quote });
  }
  return { text, code: code + text.slice(at), strings: held };
}

// What is worked out once for a file, for its last reader: each write asks, and a file may hold many.
const once = (make) => {
  let of = null;
  let value = null;
  return (text) => {
    if (of !== text) [of, value] = [text, make(text)];
    return value;
  };
};

/** For each index of Python `text`, whether it is inside an open bracket, where a newline does not end an expression. */
const bracketed = once((text) => {
  const inside = new Uint8Array(text.length + 1);
  let depth = 0;
  let quote = null;
  for (let i = 0; i < text.length; i++) {
    inside[i] = depth > 0 ? 1 : 0;
    const c = text[i];
    if (quote) {
      if (c === "\\") {
        i++;
        inside[i] = depth > 0 ? 1 : 0;
      } else if (text.startsWith(quote, i)) {
        for (let k = 1; k < quote.length; k++) inside[i + k] = depth > 0 ? 1 : 0;
        i += quote.length - 1;
        quote = null;
      } else if (c === "\n" && quote.length === 1) quote = null;
      continue;
    }
    if (c === '"' || c === "'") {
      quote = text.startsWith(c.repeat(3), i) ? c.repeat(3) : c;
      for (let k = 1; k < quote.length; k++) inside[i + k] = depth > 0 ? 1 : 0;
      i += quote.length - 1;
    } else if ("([{".includes(c)) depth++;
    else if (")]}".includes(c)) depth = Math.max(0, depth - 1);
  }
  inside[text.length] = depth > 0 ? 1 : 0;
  return inside;
});

const newlines = once((text) => {
  const at = [];
  for (let i = text.indexOf("\n"); i >= 0; i = text.indexOf("\n", i + 1)) at.push(i);
  return at;
});

/** The line of `text` the index `at` is on, from 1. */
function lineAt(text, at) {
  const nl = newlines(text);
  let lo = 0;
  let hi = nl.length;
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    if (nl[mid] < at) lo = mid + 1;
    else hi = mid;
  }
  return lo + 1;
}

const escape = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

const MAX_EXPRESSION = 4000;

/**
 * The expression that starts at `at`: up to the end of the statement or its closing bracket. A newline
 * ends it only where it ends the statement: in Python (`ext`) outside every bracket; elsewhere unless
 * the next line starts with an operator or a `.`, or this one ends with an operator.
 */
function expressionAt(text, at, ext = "") {
  const python = ext === ".py";
  const enclosed = python && bracketed(text)[at] === 1;
  let depth = 0;
  let quote = null;
  // An expression longer than this, or with as much space in it, is not one this reads: the character
  // that ends it is none the grammar has.
  const stop = Math.min(text.length, at + MAX_EXPRESSION);
  for (let i = at; i < stop; i++) {
    const c = text[i];
    if (quote) {
      if (c === quote && text[i - 1] !== "\\") quote = null;
      continue;
    }
    if (c === '"' || c === "'" || c === "`") quote = c;
    else if ("([{".includes(c)) depth++;
    else if (")]}".includes(c)) {
      if (depth === 0) return text.slice(at, i);
      depth--;
    } else if ((c === "," || c === ";") && depth === 0) return text.slice(at, i);
    else if (c === "\n" && depth === 0) {
      if (enclosed) continue;
      const before = text.slice(at, i).trimEnd();
      let next = i + 1;
      while (next < text.length && /\s/.test(text[next])) if (++next - i > MAX_EXPRESSION) return `${text.slice(at, i)}\u0000`;
      const after = text.slice(next, next + 2);
      if (python ? before.endsWith("\\") : /^[-+*/%.?:|&]/.test(after) || "-+*/%=?:|&".includes(before.at(-1) ?? "\n")) continue;
      return text.slice(at, i);
    }
  }
  return stop < text.length ? `${text.slice(at, stop)}\u0000` : text.slice(at);
}

const ASSIGN = "(?:\\*\\*|\\/\\/|<<|>>>?|\\?\\?|\\|\\||&&|[-+*/%&|^@])?=(?![=>])|:=|\\+\\+|--";

/**
 * Each place `text` gives `name` a value, by an operator after it or a `++` or `--` before it:
 * [{ op, start, at, property }], op "=" or ":=" for a plain assignment, `at` the value. With
 * `properties`, also where it is an object's (`this.name = …`).
 */
function assignmentsIn(text, name, properties = false) {
  const n = escape(name);
  const out = [];
  for (const m of text.matchAll(new RegExp(`(?<!\\w)(\\.\\s*)?(${n})(?!\\w)\\s*(?::\\s*[\\w.<>?\\[\\]]+\\s*)?(${ASSIGN})`, "g"))) {
    const start = m.index + (m[1]?.length ?? 0);
    const property = m[1] !== undefined || /\.\s*$/.test(text.slice(Math.max(0, start - 5), start));
    if (property && !properties) continue;
    out.push({ op: m[3], start, at: m.index + m[0].length, property });
  }
  for (const m of text.matchAll(new RegExp(`(?:\\+\\+|--)\\s*(?:(?:this|self)\\.)?(${n})(?!\\w)`, "g"))) out.push({ op: m[0].slice(0, 2), start: m.index, at: m.index + m[0].length, property: false });
  return out;
}

/**
 * Whether `name` takes a value somewhere that is not an assignment of one expression: a parameter, a
 * loop, an `as`, or one of several names on the left of one `=`. Each mention is read in a window of
 * its line and each parameter list on its own, so the time is the length of the file and not its
 * square: the source is the project's. A mention more than 1000 characters
 * into its line, or a longer parameter list, is taken as binding the name.
 */
function boundOtherwise(text, name) {
  const n = escape(name);
  const LIST = "[\\w\\s,.*()\\[\\]{}]*";
  const after = new RegExp(`^\\s*,${LIST}(?::=|=(?![=>]))|^\\s*=>`);
  const before = new RegExp(`\\bas\\s+$|\\b(?:for|foreach)\\b[^\\n{]*$`);
  const tuple = new RegExp(`(?:^|[;({\\n])\\s*(?:(?:const|let|var)\\s+)?[\\[({]?[\\w.*()\\[\\] \\t]+,[\\w.*()\\[\\] \\t,]*$`);
  for (const m of text.matchAll(new RegExp(`(?<![\\w.])${n}(?!\\w)`, "g"))) {
    const end = m.index + m[0].length;
    const tail = text.slice(end, end + 1000);
    const head = text.slice(Math.max(0, m.index - 1000), m.index);
    if (head.length === 1000 && !head.includes("\n")) return true;
    const line = head.slice(head.lastIndexOf("\n") + 1);
    if (after.test(tail)) return true;
    if (/\bas\s+$/.test(line)) return true;
    // Imported, or another kind of thing: `from limits import days`, `def days():`.
    if (/^\s*(?:from\s+\S+\s+import|import)\b/.test(line) || /\b(?:def|class|function|func|fun|interface|enum|struct|import)\s+$/.test(line)) return true;
    // Handed over to be written: `Foo(out days)`, `ref days`, `parse(&days)`.
    if (/(?:\b(?:out|ref)\s+|(?:^|[(,])\s*&\s*)$/.test(line)) return true;
    // `for exp in`, `for (const exp of`, `for a, exp := range`: a loop names it before in, of, : or range.
    if (before.test(line) && /^[\w\s,)\]]*(?:\b(?:in|of|range)\b|:)/.test(tail) && !/\b(?:in|of|range)\b/.test(line.slice(line.search(/\b(?:for|foreach)\b/)))) return true;
    if (/^\s*[)\]}]?\s*(?::=|=(?![=>]))/.test(tail) && tuple.test(line)) return true;
    if (/^\s*[)\]}]\s*(?::=|=(?![=>]))/.test(tail) && /(?:^|[;({])\s*(?:(?:const|let|var)\s+)?[\[({][\w\s,.*:]*$/.test(line)) return true;
  }
  for (const m of text.matchAll(/\bimport\s*(?:\(([^)]*)\)|\{([^}]*)\})/g)) if (new RegExp(`(?<![\\w.])${n}(?!\\w)`).test(m[1] ?? m[2])) return true;
  const item = new RegExp(`^(?:(?:final|val|var|ref|out|in|this)\\s+|@\\w+\\s+)*(?:[\\w<>\\[\\]?.]+\\s+)?\\*{0,2}${n}\\s*(?:[:?].*|\\s[\\w.*\\[\\]]+|=.*)?$`, "s");
  for (const m of text.matchAll(/\(([^()]*)\)(?=\s{0,20}(?::|\{|=>|->|throws\b|[*\w<>[\]?.]{1,80}\s{0,20}\{))/g)) {
    if (!m[1].includes(name)) continue;
    if (m[1].length > 4000) return true;
    if (/(?:^|\W)(?:if|elif|while|switch|return|catch|print)\s{0,20}$/.test(text.slice(Math.max(0, m.index - 30), m.index))) continue;
    if (m[1].split(",").some((x) => item.test(x.trim()))) return true;
  }
  return false;
}

/**
 * The expression a bare variable holds: its one plain assignment in the file, or the several where
 * each is the same text. Null when there is no such one. The whole file, and not the function the write
 * is in: a block, a callback and a nested function each see an assignment above them, and text alone
 * does not say which of those a line begins. Two functions that give one name two values are not read.
 */
function variableExpression(code, name, ext, text = code, taken = false) {
  const all = assignmentsIn(code, name);
  if (taken && !all.length && !boundOtherwise(code, name)) return READ;
  if (!all.length || all.some((a) => !/^(?:=|:=)$/.test(a.op)) || boundOtherwise(code, name)) return null;
  let value = null;
  for (const a of all) {
    const one = (expressionAt(text, a.at, ext) ?? "").replace(/\s+/g, " ").trim();
    if (value !== null && one !== value) return null;
    value = one;
  }
  return value;
}

// What a variable holds that is only ever taken from an object, as that object's attribute.
const READ = Symbol("read of the attribute");

/**
 * The same, or READ, for a variable that may be taken from an object as its attribute (`const { id,
 * expires_at } = row`, `({ expires_at: e }) =>`): a read of it, as `row.expires_at` is, and whatever
 * else it is given is what it holds. Not with a default, nor from a module, nor taken apart further.
 */
function takenExpression(code, name, attr, ext, text) {
  if (!JAVASCRIPT.has(ext)) return variableExpression(code, name, ext, text);
  let masked = "";
  let from = 0;
  let looked = 0;
  for (const m of code.matchAll(new RegExp(`(?<![\\w.$"'\`])${escape(name)}(?![\\w$])`, "g"))) {
    if (++looked > MAX_WRITES) return null;
    const around = enclosing(code, m.index);
    if (around === null) continue;
    const kind = around.c === "(" ? null : patternKind(code, around, ext);
    const before = code.slice(Math.max(0, m.index - 200), m.index);
    const after = code.slice(m.index + name.length, m.index + name.length + 200);
    const key = new RegExp(`[{,]\\s*(?:["']?${escape(attr)}["']?\\s*:\\s*)${name === attr ? "?" : ""}$`);
    if (kind === "object" && around.c === "{" && key.test(before) && /^\s*(?:=\s*(?:null|undefined)\s*)?[,}]/.test(after)) {
      masked += code.slice(from, m.index) + "_".repeat(name.length);
      from = m.index + name.length;
    } else if (around.c === "(" ? ofParameters(code, around, ext) : kind !== null && !/^\s*:(?!:)/.test(after)) return null;
  }
  return variableExpression(masked + code.slice(from), name, ext, text, from > 0);
}

// A type where a value would be: the attribute declared, not written.
const DECLARATION = /^(?:int|float|str|bytes|bool|number|Number|string|bigint|Decimal|long|Long|Integer|int64|uint64|int32|datetime|(?:Optional|Union|Mapped|Annotated|ClassVar)\[[^=()]*\]|(?:[\w.[\]<>]+\s*\|\s*)+(?:None|null|undefined)|(?:None|null|undefined)(?:\s*\|\s*[\w.[\]<>]+)+)$/;
// No expiry: an item written so is not deleted.
const NO_EXPIRY = /^(?:None|null|undefined|nil)$/;
// A column, field or attribute of a model, declared by a call.
const FIELD_CALL = /^(?:\w+\.)*(?:Column|mapped_column|field|\w*(?:Field|Attribute))\(/;

/**
 * Whether `expr` is a model's field declared by a call that gives it no value: no argument that names
 * a default or sets one on a write, and no positional one but a type, a name or `...`.
 */
function declaresField(expr) {
  const open = FIELD_CALL.exec(expr);
  if (!open) return false;
  const args = [];
  let depth = 0;
  let at = open[0].length;
  let i = at;
  for (; i < expr.length; i++) {
    const c = expr[i];
    if (c === '"' || c === "'") {
      const close = expr.indexOf(c, i + 1);
      if (close < 0) return false;
      i = close;
    } else if ("([{".includes(c)) depth++;
    else if (c === "," && depth === 0) {
      args.push(expr.slice(at, i).trim());
      at = i + 1;
    } else if (")]}".includes(c) && depth-- === 0) break;
  }
  if (expr.slice(i + 1).trim()) return false;
  args.push(expr.slice(at, i).trim());
  return args.filter(Boolean).every((a) => {
    const kw = /^([A-Za-z_]\w*)\s*=(?!=)/.exec(a);
    if (kw) return !/default|factory|auto|now|update|insert|server|init|save|value/i.test(kw[1]);
    return a === "..." || a === "None" || /^["'][^"'\\]*["']$/.test(a) || (/^(?:\w+\.)*[A-Z]\w*(?:\(\d*\))?$/.test(a) && !/Default|Fetched|Computed|Identity|Sequence/.test(a));
  });
}

// Names so common that another file's is another variable: `name = "expires_at"` in a schema module.
const COMMON = new Set(["name", "names", "key", "keys", "field", "fields", "column", "col", "attr", "attribute", "prop", "property", "id", "type", "value", "val", "label", "title", "path", "text", "item", "data", "sort", "order", "k", "v", "n", "s", "x", "f", "c", "p", "a", "e", "t", "it"]);

/**
 * Whether the `name = "expires_at"` at `at` is an argument in a call, or a parameter's default: a name of
 * that function's, and of no other file. Not where it is a property as well: a C# record's, a TypeScript
 * constructor's `readonly`, or one that `self.name = name` gives it to.
 */
function isArgument(code, at, name, ext, walrus) {
  let around = enclosing(code, at);
  if (JAVASCRIPT.has(ext)) {
    for (let i = 0; i < 5 && around?.c === "{" && patternKind(code, around, ext) === "object"; i++) around = enclosing(code, around.from);
  }
  if (around?.c !== "(" || walrus || CONTROL.test(around.name ?? "")) return false;
  const before = code.slice(Math.max(0, around.from - 200), around.from);
  if (/\brecord\s+(?:struct\s+|class\s+)?\w+\s*(?:<[^<>()]*>)?\s*$/.test(before)) return false;
  if (!ofParameters(code, around, ext)) return ext === ".py" || (!JAVASCRIPT.has(ext) && around.name !== null);
  if (JAVASCRIPT.has(ext) && /\b(?:public|private|protected|readonly)\s+$/.test(code.slice(Math.max(0, at - 40), at))) return false;
  return !new RegExp(`\\b(?:self|this)\\.\\w+\\s*(?::[^=\\n]{0,80})?=\\s*${escape(name)}(?![\\w(.])`).test(code);
}

/** What another file names the module of `rel` by: its file's name, or its directory's. */
function moduleName(rel) {
  const stem = path.basename(rel).replace(/\.\w+$/, "");
  return stem === "index" || stem === "__init__" ? path.basename(path.dirname(rel)) : stem;
}

/**
 * Identifiers that hold the attribute's name: assigned it as a string literal (`TTL_ATTR =
 * "expires_at"`, `self.ttl_attr = "expires_at"`; `const Keys = { … }` is not one), or imported or taken
 * from a module under another name (`import { TTL_KEY as k }`, `const { TTL_KEY: k } = require("./k")`). A
 * write keyed by one, or by a qualified name ending in one (`keys.TTL_ATTR`), is a write of the attribute.
 * `files` is [{ rel, code, text }]. Returns { held, names, in(file), namesIn(file) }: every one of them,
 * those that count qualified in any file, and those that count in a file, unqualified and qualified. All
 * count everywhere, but for a name as common as `name`, which counts in its own file, its Go package, and
 * where it is imported; an alias, in its own and where it, or the file it is in, is imported; and an
 * argument's or a parameter's, in its own.
 */
function keyConstants(files, attr) {
  const held = [];
  const add = (v) => held.some((h) => h.name === v.name && h.rel === v.rel && h.local === v.local) || held.push(v);
  const re = new RegExp(`(?:^|[\\s;({])(?:(?:export|const|let|var|final|static|private|public|protected|internal|readonly|val)\\s+)*(?:[\\w.<>?]+\\s+)?(?:[A-Za-z_]\\w*\\.)*([A-Za-z_]\\w*)\\s*(?::\\s*[\\w.<>?\\[\\]]+\\s*)?(:?=)\\s*["'\`]${escape(attr)}["'\`]`, "gmd");
  for (const f of files) {
    if (!f.code.includes(attr)) continue;
    for (const m of f.code.matchAll(re)) add({ name: m[1], rel: f.rel, ...(isArgument(f.code, m.indices[1][0], m[1], path.extname(f.rel), m[2] === ":=") ? { local: true } : {}) });
  }
  const dirOf = (rel) => path.dirname(rel);
  const counts = (v, f) => {
    if (v.rel === f.rel) return true;
    if (v.local) return false;
    if (!v.alias && !COMMON.has(v.name)) return true;
    if (f.rel.endsWith(".go") && v.rel.endsWith(".go") && dirOf(v.rel) === dirOf(f.rel)) return true;
    const n = escape(v.name);
    return new RegExp(`\\bimport\\b(?:[^\\n;]{0,400}|\\s*[({][^)}]{0,2000})(?<![\\w.])${n}(?!\\w)|\\{[^}\\n]{0,400}(?<![\\w.])${n}(?!\\w)[^}\\n]{0,400}\\}\\s*=\\s*(?:await\\s+)?(?:require|import)\\b|\\bfrom\\s+[\\w.]*${escape(moduleName(v.rel))}\\s+import\\s+\\*`).test(f.code);
  };
  for (let pass = 0; pass < 3; pass++) {
    const before = held.length;
    for (const f of files) {
      const known = [...new Set(held.filter((v) => !v.local && f.code.includes(v.name) && (!v.alias || counts(v, f))).map((v) => v.name))];
      if (!known.length) continue;
      const ext = path.extname(f.rel);
      const of = `(?<![\\w$])(?:${known.map(escape).join("|")})`;
      for (const m of f.code.matchAll(new RegExp(`${of}\\s+as\\s+([A-Za-z_$][\\w$]*)`, "g"))) add({ name: m[1], rel: f.rel, alias: true });
      if (!JAVASCRIPT.has(ext)) continue;
      for (const m of f.code.matchAll(new RegExp(`(?<![.])${of}\\s*:\\s*([A-Za-z_$][\\w$]*)\\s*(?=[,}=])`, "g"))) {
        const around = enclosing(f.code, m.index);
        if (around?.c === "{" && patternKind(f.code, around, ext) !== null) add({ name: m[1], rel: f.rel, alias: true });
      }
    }
    if (held.length === before) break;
  }
  const names = new Set(held.filter((v) => !v.alias && !v.local).map((v) => v.name));
  const importsModule = (v, f) => new RegExp(`\\b(?:import|from|require)\\b[^\\n;]{0,400}(?<!\\w)${escape(moduleName(v.rel))}(?!\\w)`).test(f.text);
  return {
    held,
    names,
    in: (f) => new Set(held.filter((v) => counts(v, f)).map((v) => v.name)),
    namesIn: (f) => new Set([...names, ...held.filter((v) => v.alias && v.rel !== f.rel && f.code.includes(v.name) && importsModule(v, f)).map((v) => v.name)]),
  };
}

/** The text after the bracket that closes the one at `from`. */
const afterBracket = (code, from) => {
  const end = matching(code, from);
  return code.slice(end, end + 40);
};
const CONTROL = /^(?:if|while|for|foreach|switch|catch|return|with)$/;

/** Whether the "(" `around` opens a list of parameters: of a `def` or `function`, an arrow, or a method. */
function ofParameters(code, around, ext) {
  if (around?.c !== "(") return false;
  if (/\b(?:def|function|func)\s*\*?\s*(?:\([^()]*\)\s*)?[\w$]*\s*(?:<[^<>()]*>)?\s*$/.test(code.slice(Math.max(0, around.from - 200), around.from))) return true;
  if (ext === ".py" || CONTROL.test(around.name ?? "")) return false;
  const after = afterBracket(code, around.from);
  if (/^[ \t]*(?:=>|\{)/.test(after)) return true;
  // A method's or an arrow's return type, and not the other branch of a conditional.
  return /^[ \t]*:[ \t]*\w[\w.<>[\]| ,]*(?:=>|\{)/.test(after) && !/\?[^?.\n]*$/.test(code.slice(Math.max(0, around.from - 200), around.from).split("\n").at(-1));
}

/**
 * What a bare `name:` or `name =` is where it is: "write"; "parameter", whose default is a write when it
 * is a time; or null for the middle of a conditional (`a ? expires_at : b`).
 */
function bareWrite(code, at, ext) {
  if (ext !== ".py" && /\?\s*$/.test(code.slice(Math.max(0, at - 40), at))) return null;
  const around = enclosing(code, at);
  if (JAVASCRIPT.has(ext) && around?.c === "{" && ofPattern(code, around, ext)) return null;
  return ofParameters(code, around, ext) ? "parameter" : "write";
}

/**
 * Whether the "{" or "[" `around` opens a pattern, which takes names apart: null when it does not, "module"
 * for an import, an export or a require, and "object" for the rest (`const { expires_at } = row`, a parameter).
 */
function patternKind(code, around, ext) {
  let at = around;
  // Itself, or inside another pattern.
  for (let i = 0; i < 5 && at && (at.c === "{" || at.c === "["); i++) {
    const before = code.slice(Math.max(0, at.from - 200), at.from);
    if (i === 0 && /\b(?:import|export)\s*$|\bimport\s+[\w$]+\s*,\s*$/.test(before)) return "module";
    const after = afterBracket(code, at.from);
    if (/^\s*from\b/.test(after) && i === 0) return "module";
    if (/^\s*=\s*(?:await\s+)?(?:require|import)\s*\(/.test(after)) return "module";
    if (/^\s*(?:=(?![=>])|of\b)/.test(after)) return "object";
    // With its type: `const { expires_at }: Row = row`.
    if (/\b(?:const|let|var)\s*$/.test(before) && /^\s*:/.test(after)) return "object";
    // What something is given, a default in a pattern or a list of parameters: `(o = { expires_at: 1 }) =>`.
    if (/(?:^|[^=!<>])=\s*$/.test(before)) return null;
    at = enclosing(code, at.from);
  }
  return at?.c === "(" && ofParameters(code, at, ext) ? "object" : null;
}

const ofPattern = (code, around, ext) => patternKind(code, around, ext) !== null;

/**
 * Whether the name at `at` is a shorthand property of an object (`{ id, expires_at }`), a write of the
 * variable of that name. A pattern (`const { expires_at } = row`, a parameter, an import), an enum and a
 * component's `{expires_at}` have the same text.
 */
function shorthand(code, at, length, ext) {
  if (!JAVASCRIPT.has(ext) || !/[{,]\s*$/.test(code.slice(Math.max(0, at - 200), at)) || !/^\s*[,}]/.test(code.slice(at + length, at + length + 200))) return false;
  const around = enclosing(code, at);
  if (around?.c !== "{") return false;
  const before = code.slice(Math.max(0, around.from - 200), around.from);
  if (/\b(?:const|let|var|enum\s+\w+|type\s+\w+\s*=|interface\s+\w+)\s*$/.test(before) || /(?:[^=]>|[\w"'])$|\w=$/.test(before)) return false;
  return !ofPattern(code, around, ext);
}

// What converts a value and keeps it.
const CONVERTS = /\b(?:int|float|str|Number|parseInt|String|Decimal|BigInt|await)\b|[()\s]/g;

/** Whether `expr` only reads the attribute: `int(row["expires_at"])`, `item.get("expires_at", 0)`, `r["Item"]["expires_at"]["N"]`, `item?.expires_at ?? 0`. */
function readsAttribute(expr, attr) {
  const a = escape(attr);
  const step = `(?:\\??\\.[A-Za-z_$][\\w$]*|(?:\\?\\.)?\\[(?:["'][^"'\\]]*["']|\\d+)\\]|\\.get["'][^"']*["'](?:,\\{\\})?)`;
  const last = `(?:(?:\\?\\.)?\\[["'\`]${a}["'\`]\\]|\\.get\\w*["'\`]${a}["'\`](?:,(?:None|null|undefined|0|""|''))?|\\??\\.${a})`;
  return new RegExp(`^[A-Za-z_$][\\w$]*${step}*?${last}(?:\\??\\.[nNsS]|\\[["'][NS]["']\\])?(?:(?:\\?\\?|\\|\\||or)(?:0|None|null|undefined|""|''))?$`).test(expr.replace(CONVERTS, ""));
}

// More writes than this in one file are not read: writesIn gives null.
const MAX_WRITES = 2000;

// Where the attribute's name is written as a key: `"expires_at": `, `['expires_at'] = `,
// `.put("expires_at", `, `expires_at: ` and `expires_at=` (a keyword argument or an assignment); and
// a constant holding the name in each place a key can be, qualified or not.
function writesIn(code, attr, keys = { in: new Set(), names: new Set() }, ext = "", text = code) {
  const a = escape(attr);
  const out = [];
  const seen = new Set();
  const Q = "(?:[A-Za-z_]\\w*\\.)";
  const keyForms = [...new Set([...keys.in, ...keys.names])].flatMap((k) => {
    // Qualified, a name counts anywhere; unqualified, where it is in scope.
    const n = `${Q}${keys.in.has(k) ? "*" : "+"}${escape(k)}`;
    const key = new RegExp(`(?<![\\w."'])${n}\\s*:(?!:)\\s*`, "g");
    // A constant's, or a key of a Python or Go dict or map: elsewhere it is a type's, an argument's or
    // an object's own.
    key.accept = (at) => {
      const around = enclosing(code, at);
      if (JAVASCRIPT.has(ext) && around?.c === "{" && ofPattern(code, around, ext)) return false;
      return /^_?[A-Z]/.test(k) || ((ext === ".py" || ext === ".go") && around?.c === "{");
    };
    return [
      key,
      // `item[KEY] = `, and an object's computed key; `if row[KEY]:` is neither.
      new RegExp(`\\[\\s*${n}\\s*\\]\\s*=(?!=)\\s*`, "g"),
      new RegExp(`(?<=[{,]\\s{0,200})\\[\\s*${n}\\s*\\]\\s*:\\s*`, "g"),
      new RegExp(`\\.(?:put|Add|set|with|withNumber|item)\\(\\s*${n}\\s*,\\s*`, "g"),
    ];
  });
  const forms = [
    ...keyForms,
    // `{"expires_at": `, `item["expires_at"] = `, and a computed key; `if row["expires_at"]:` is neither.
    new RegExp(`["'\`]${a}["'\`]\\s*(?:\\]\\s*(?:=(?!=)|=>)|:|=(?!=)|=>)\\s*`, "g"),
    new RegExp(`(?<=[{,]\\s{0,200}\\[\\s{0,200})["'\`]${a}["'\`]\\s*\\]\\s*:\\s*`, "g"),
    new RegExp(`\\.(?:put|Add|set|with|withNumber|item)\\(\\s*["']${a}["']\\s*,\\s*`, "g"),
  ];
  const bare = [
    new RegExp(`(?<![\\w."'])${a}\\s*(?::(?!:)|=(?!=))\\s*`, "g"),
    // A property: `order.expires_at = …`, `self.expires_at: int = …`.
    new RegExp(`\\.${a}\\s*(?::\\s*[\\w.\\[\\]| ]+)?=(?![=>])\\s*`, "g"),
  ];
  // Changed in place (`item["expires_at"] -= …`, `order.expires_at -= …`): a write whose value is not
  // the expression after it, so none this reads.
  const names = [`["'\`]${a}["'\`]\\s*\\]`, `(?<![\\w"'])${a}`, ...[...new Set([...keys.in, ...keys.names])].map((k) => `\\[\\s*${Q}${keys.in.has(k) ? "*" : "+"}${escape(k)}\\s*\\]`)];
  for (const n of names) {
    for (const m of code.matchAll(new RegExp(`${n}\\s*(?:(?:[-+*/%|&^]|\\*\\*|//|<<|>>)=|\\+\\+|--)`, "g"))) {
      seen.add(m.index + m[0].length);
      if (seen.size > MAX_WRITES) return null;
      out.push({ at: m.index + m[0].length, start: m.index, line: lineAt(code, m.index), expr: m[0].trim(), inPlace: true });
    }
  }
  let looked = 0;
  for (const re of [...forms, ...bare]) {
    for (const m of code.matchAll(re)) {
      const at = m.index + m[0].length;
      if (seen.has(at) || (re.accept && !re.accept(m.index))) continue;
      if (++looked > 4 * MAX_WRITES) return null;
      const kind = re === bare[0] ? bareWrite(code, m.index, ext) : "write";
      if (kind === null) continue;
      seen.add(at);
      if (seen.size > MAX_WRITES) return null;
      out.push({ at, start: m.index, line: lineAt(code, m.index), expr: expressionAt(text, at, ext).trim(), bare: bare.includes(re), parameter: kind === "parameter" });
    }
  }
  // A shorthand property: the variable of that name.
  if (JAVASCRIPT.has(ext)) {
    for (const m of code.matchAll(new RegExp(`(?<![\\w."'\`$])${a}(?![\\w$])`, "g"))) {
      if (++looked > MAX_WRITES) return null;
      if (!shorthand(code, m.index, m[0].length, ext)) continue;
      const at = m.index + m[0].length;
      if (seen.has(at)) continue;
      seen.add(at);
      if (seen.size > MAX_WRITES) return null;
      out.push({ at, start: m.index, line: lineAt(code, m.index), expr: attr, bare: true });
    }
  }
  return out;
}

// What is read on each side of a key's use, to say what kind of use it is.
const WINDOW = 500;

// Uses of a key constant that do not write the attribute: its own assignment, an import, a read.
const NOT_A_WRITE = /^\s*(?:import|from|using|require|export\s+\{)|\b(?:import|from)\b|["'`]\s*$/;

/**
 * Uses of the key constants in `text` that are neither a write this reads nor a known read: passing
 * one to a function (`update(item, TTL_ATTR, v)`), say. The write they may make is not read.
 */
function unreadKeyUses(code, keys, writes, ext) {
  const spans = writes.map((w) => [w.start, w.at]).sort((x, y) => x[0] - y[0]);
  const inWrite = (at) => {
    let lo = 0;
    let hi = spans.length;
    while (lo < hi) {
      const mid = (lo + hi) >> 1;
      if (spans[mid][0] <= at) lo = mid + 1;
      else hi = mid;
    }
    return spans.slice(Math.max(0, lo - 4), lo).some(([from, to]) => at >= from && at < to);
  };
  for (const k of new Set([...keys.in, ...[...keys.names].filter((n) => !COMMON.has(n))])) {
    const constant = /^_?[A-Z]/.test(k);
    const re = new RegExp(`(?<![\\w."'])(?:[A-Za-z_]\\w*\\.)*${escape(k)}\\b`, "g");
    for (const m of code.matchAll(re)) {
      const start = m.index;
      const end = start + m[0].length;
      const before = code.slice(Math.max(0, start - WINDOW), start);
      const after = code.slice(end, end + WINDOW);
      const head = before.slice(before.lastIndexOf("\n") + 1);
      const line = head + m[0] + after.split("\n", 1)[0];
      // The assignment that names it: `TTL_ATTR = "expires_at"`, `const TTL_ATTR = …`.
      if (/^\s*(?::\s*[\w.<>?\[\]]+\s*)?=(?!=)/.test(after)) continue;
      if (NOT_A_WRITE.test(head) || /^\s*import\b|^\s*from\b.*\bimport\b/.test(line)) continue;
      // An import's list, on lines of its own.
      const list = /[({,]\s*$/.test(before) || /^\s*,/.test(after) ? enclosing(code, start) : null;
      if (list && list.c !== "[" && /\bimport\s*$/.test(code.slice(Math.max(0, list.from - 40), list.from))) continue;
      // Another thing of that name: a type's, an argument's or an object's own (`ttlKey: string`).
      if (!constant && /^\s*\??:(?!:)/.test(after)) continue;
      // Taken from a module, `const { TTL_KEY: k } = require("./k")`, or given by one, `module.exports = { TTL_KEY }`.
      if (JAVASCRIPT.has(ext)) {
        const around = enclosing(code, start);
        if (around?.c === "{" && /^\s*[:,}]/.test(after) && ofPattern(code, around, ext)) continue;
        if (around?.c === "{" && /^\s*[,}]/.test(after) && /[{,]\s*$/.test(before) && /(?<![\w$.])(?:module\.)?exports\s*=\s*$/.test(code.slice(Math.max(0, around.from - 40), around.from))) continue;
      }
      // An import's alias, `ttlKey as k`.
      if (/^\s+as\s+\w/.test(after)) continue;
      // A write this reads.
      if (inWrite(start)) continue;
      // Reads: `.get(KEY`, `item[KEY]` with no assignment after, a comparison, `KEY in item`.
      if (/(?:\.get|\.pop|\.has|getItem|has|delete|del)\(\s*$/.test(before)) continue;
      if (/\[\s*$/.test(before) && /^\s*\]\s*(?!\s*(?::|=(?!=)))/.test(after) && !/^\s*\]\s*(?::|=(?!=))/.test(after)) continue;
      if (/^\s*(?:==|!=|===|!==|in\b|not\b|is\b)/.test(after) || /(?:==|!=|===|!==)\s*$/.test(before) || /\bin\s*$/.test(before)) continue;
      if (/^\s*[),\]}]?\s*(?:$|\n)/.test(after) && /\b(?:return|yield)\s*$/.test(before)) continue;
      // One is enough: it leaves the horizon not established.
      return [{ k, line: lineAt(code, start) }];
    }
  }
  return [];
}

// What reads an item by the attribute's name, or names it for something other than a write. `Map.of`,
// `setattr`, `putIfAbsent` and the like are not among them.
const READS_BY_NAME = /^(?:get\w*|getattr|hasattr|delattr|pop|has\w*|contains\w*|includes|indexOf|TryGetValue|remove\w*|delete\w*|del|unset|isset|Attr|Key|fetch|dig|select|project\w*|pick|omit|sort\w*|order\w*|filter\w*|find\w*|print\w*|log\w*|info|debug|warn\w*|error|assert\w*|expect\w*|equal\w*|eq|exists|attribute_exists|attribute_not_exists)$/i;
const MAPPER = /^(?:@?DynamoD[Bb]\w*|JsonProperty\w*|JsonPropertyName|Column|SerializedName|JsonAlias)$/;
// The name given to a table's configuration or a mapper, as a value: `AttributeName="expires_at"`.
const CONFIGURED = /["']?(?:AttributeName|attributeName|attribute_name|timeToLiveAttribute|time_to_live_attribute|ttlAttribute|alias|serialization_alias|validation_alias|attr_name|db_column|db_field)["']?\s*(?:=>|[:=])\s*$/;

/** The bracket `at` is directly inside of, looking back over `code`: { c, name, from }, the call's name for "(". */
function enclosing(code, at) {
  let depth = 0;
  for (let i = at - 1; i >= Math.max(0, at - 2000); i--) {
    const c = code[i];
    if (")]}".includes(c)) depth++;
    else if ("([{".includes(c) && depth-- === 0) return { c, from: i, name: c === "(" ? (/([A-Za-z_]\w*)\s*(?:<[^<>()]*>)?\s*$/.exec(code.slice(Math.max(0, i - 100), i))?.[1] ?? null) : null };
  }
  return null;
}

// What a DynamoDB expression, or a PartiQL statement, writes: `SET expires_at = :e`, `ADD expires_at :n`.
function expressionWrites(value, name) {
  // Longer than any expression: what it does with the name is not looked for.
  if (value.length > MAX_EXPRESSION) return /\b(?:SET|ADD|INSERT)\b/.test(value);
  const n = `(?<![\\w#:])${escape(name)}(?!\\w)`;
  return (
    new RegExp(`\\bSET\\b[\\s\\S]*${n}\\s*=(?!=)`).test(value) ||
    new RegExp(`\\bset\\b[\\s\\S]*${n}\\s*=\\s*(?::\\w|\\?|#|if_not_exists|list_append)`, "i").test(value) ||
    new RegExp(`\\bADD\\b[\\s\\S]*${n}\\s+:`, "i").test(value) ||
    new RegExp(`\\bINSERT\\b[\\s\\S]*${n}`, "i").test(value) ||
    new RegExp(`^\\s*,?\\s*${n}\\s*=\\s*(?::\\w|if_not_exists)`).test(value)
  );
}
const UPDATES = /UpdateExpression|update_item|updateItem|UpdateItem|UpdateCommand|TransactWrite|transact_write|executeStatement|execute_statement|ExecuteStatement/;

/**
 * Uses of the attribute's name in a string that are neither a write this reads nor a known read: in an
 * update expression, as the value of an alias of one (`ExpressionAttributeNames={"#e": "expires_at"}`),
 * or handed to a call (`setattr(o, "expires_at", v)`). At most one is given: it leaves the horizon not
 * established.
 */
function unreadNameUses(code, strings, attr, writes, ext) {
  const use = (at, why) => [{ k: attr, line: lineAt(code, at), why }];
  const spans = writes.map((w) => [w.start, w.at]);
  const starts = new Set(spans.flatMap(([from, to]) => (to - from < 400 ? Array.from({ length: to - from }, (_, i) => from + i) : [])));
  let checked = 0;
  for (const s of strings) {
    if (++checked > MAX_WRITES) return use(s.from, `mentions \`${attr}\` in more strings than this check reads`);
    if (s.quote === "/") continue;
    const open = s.from - s.quote.length;
    if (s.value !== attr) {
      // A docstring, or any string that stands alone, is not handed to anything.
      const line = code.slice(code.lastIndexOf("\n", open - 1) + 1, open);
      const alone = s.quote.length === 3 && /^\s*[rRbBuU]{0,2}$/.test(line) && bracketed(code)[open] === 0;
      if (!alone && new RegExp(`(?<!\\w)${escape(attr)}(?!\\w)`).test(s.value) && expressionWrites(s.value, attr)) {
        if (/(?:Filter|Condition|Projection|KeyCondition)Expression\w*["']?\s*[:=]\s*$/.test(code.slice(Math.max(0, open - 80), open)) && !/\b(?:SET|ADD|INSERT)\b/.test(s.value)) continue;
        return use(s.from, `writes \`${attr}\` in an expression this check does not read`);
      }
      continue;
    }
    if (starts.has(open)) continue;
    const before = code.slice(Math.max(0, open - WINDOW), open);
    const after = code.slice(s.from + attr.length + s.quote.length, s.from + attr.length + s.quote.length + WINDOW);
    const around = enclosing(code, open);
    const asArgument = around?.c === "(" ? around.name : null;
    if (asArgument !== null && (READS_BY_NAME.test(asArgument) || MAPPER.test(asArgument))) continue;
    if (CONFIGURED.test(before)) continue;
    // A parameter's default: how it is used is read by its name, in its own file.
    if (around?.c === "(" && /[A-Za-z_$][\w$]*\s*(?::[^=(){}\n]{0,80})?=\s*$/.test(before) && ofParameters(code, around, ext)) continue;
    // The constant's own assignment: how it is used is read by its name.
    if (around === null || around.c === "{") {
      if (/(?:^|[^=!<>:+\-*/%&|^])=\s*$/.test(before) && /^\s*(?:;|,|\n|$|\})/.test(after) && !/["']\s*=\s*$/.test(before) && /[A-Za-z_]\w*\s*(?::\s*[\w.<>?[\]]+\s*)?=\s*$/.test(before)) continue;
    }
    if (/\breturn\s*$|\byield\s*$|(?:==|!=|===|!==|\bin|\bcase|\bis)\s*$/.test(before) || /^\s*(?:==|!=|===|!==|in\b|not\b|is\b)/.test(after)) continue;
    // `row["expires_at"]`, read; and one name in a list of them.
    if (around?.c === "[" && /^\s*\]/.test(after) && /\[\s*$/.test(before)) continue;
    // A list, a tuple or a set of names, with nothing but names in it.
    if (around !== null && (around.c !== "(" || around.name === null) && onlyStrings(code.slice(around.from + 1, matching(code, around.from) - 1))) continue;
    // `{"#e": "expires_at"}`: an alias, read or written by the expression beside it.
    const alias = /["'](\s*)["']\s*:\s*$/.exec(before);
    if (alias && around?.c === "{") {
      const outer = enclosing(code, around.from);
      const from = outer ? outer.from : 0;
      const end = matching(code, from);
      const region = code.slice(from, end);
      const expressions = region.match(/\b(?:Update|Filter|Condition|KeyCondition|Projection)Expression\b/g) ?? [];
      if (expressions.length && !expressions.includes("UpdateExpression")) continue;
      if (!expressions.length && !UPDATES.test(code)) continue;
    }
    return use(s.from, `uses \`"${attr}"\` in a way this check does not read, so a write through it may not be among those it read`);
  }
  return [];
}

/** Whether what is between two brackets is strings and commas. */
const onlyStrings = (inside) => /^[\s,]*$/.test(inside.replace(/"[^"\n]*"|'[^'\n]*'|`[^`\n]*`/g, ""));

/** For each bracket that opens in a text, the index of the one that closes it. */
const closes = once((code) => {
  const at = new Map();
  const open = [];
  for (let i = 0; i < code.length; i++) {
    if ("([{".includes(code[i])) open.push(i);
    else if (")]}".includes(code[i]) && open.length) at.set(open.pop(), i);
  }
  return at;
});

/** The index past the bracket that closes the one at `from`. */
function matching(code, from) {
  if ("([{".includes(code[from])) {
    const end = closes(code).get(from) ?? code.length;
    return Math.min(end + 1, code.length, from + 20_000);
  }
  let depth = 0;
  for (let i = from; i < Math.min(code.length, from + 20_000); i++) {
    if ("([{".includes(code[i])) depth++;
    else if (")]}".includes(code[i]) && --depth === 0) return i + 1;
  }
  return Math.min(code.length, from + 20_000);
}

/** A field's default expression written as `type = default`, with `Field(default=…)` unwrapped. */
function declaredDefault(expr) {
  const annotated = /^[A-Za-z_][\w.\[\]|, ]*?\s*=(?!=)\s*([\s\S]+)$/.exec(expr);
  let e = annotated ? annotated[1].trim() : expr;
  if (/^Field\(/.test(e)) {
    const d = /\bdefault_factory\s*=\s*(?:lambda\s*:\s*)?|\bdefault\s*=\s*/.exec(e);
    if (!d) return declaresField(e) ? null : e;
    e = expressionAt(e, d.index + d[0].length).trim();
  }
  return e;
}

// A file the walk leaves out for its size is read here, up to this many bytes; past it, only whether it
// mentions the attribute, a part at a time.
const MAX_LARGE_LENGTH = 8 * 1024 * 1024;
const HUGE = Symbol("too large to read");

/**
 * The text of a file the walk did not read; HUGE past that size; null when there is none to read (a
 * link to nothing, or to a directory), and undefined when it could not be read.
 */
function largeText(full) {
  try {
    return statSync(full).size > MAX_LARGE_LENGTH ? HUGE : readFileSync(full, "utf8");
  } catch (e) {
    return e?.code === "ENOENT" || e?.code === "EISDIR" ? null : undefined;
  }
}

/** Whether a file holds one of `names`, read a part at a time; one that cannot be read is taken to. */
function mentions(full, names) {
  const part = Buffer.alloc(1024 * 1024);
  const keep = Math.max(...names.map((n) => Buffer.byteLength(n)));
  let fd = null;
  try {
    fd = openSync(full, "r");
    let tail = Buffer.alloc(0);
    for (;;) {
      const n = readSync(fd, part, 0, part.length, null);
      if (n === 0) return false;
      const chunk = Buffer.concat([tail, part.subarray(0, n)]);
      if (names.some((name) => chunk.includes(name))) return true;
      tail = Buffer.from(chunk.subarray(Math.max(0, chunk.length - keep)));
    }
  } catch {
    return true;
  } finally {
    if (fd !== null) closeSync(fd);
  }
}

/**
 * The TTL horizon `attr` is written with, in the application source under `projectDir`:
 * { days, writes, why }. `days` is the shortest horizon of every write, or null with `why` when a
 * write gives none or there is no write. `writes` is [{ file, line, expr, days }].
 */
export function ttlHorizon(projectDir, attr, { months = false } = {}) {
  monthsAsWritten = months;
  const isSource = (rel, text) => !isTestFile(rel, text);
  const skipped = [];
  const files = walk(projectDir, [], projectDir, SOURCE_EXT, skipped).filter((f) => isSource(f.rel, f.text));
  const writes = [];
  const unreadUses = [];
  const unreadFiles = [];
  const huge = [];
  for (const f of skipped.filter((x) => x.directory || isSource(x.rel, ""))) {
    // A directory git ignores and tracks nothing under, such as a container's, holds none of the project's.
    if (f.directory) {
      if (!ignoredByGit(projectDir, f.rel)) unreadFiles.push(`${f.rel}/`);
      continue;
    }
    const text = largeText(f.full);
    if (text === undefined) unreadFiles.push(f.rel);
    else if (text === HUGE) huge.push(f);
    else if (text !== null) files.push({ rel: f.rel, text });
  }
  const parsed = files.filter((f) => PARSED.has(path.extname(f.rel)));
  const read = new Map();
  const codeOf = (f) => {
    if (!read.has(f)) read.set(f, codeAndStrings(f.text, path.extname(f.rel), attr));
    return read.get(f);
  };
  // Read once for those that hold the name, and again for those that may use one of theirs by another.
  const naming = parsed.filter((f) => f.text.includes(attr));
  const sourceOf = (f) => ({ rel: f.rel, code: codeOf(f).code, text: codeOf(f).text });
  let using = new Set(naming);
  let keyed = keyConstants(naming.map(sourceOf), attr);
  for (let pass = 0; pass < 4; pass++) {
    const aliases = keyed.held.filter((v) => v.alias);
    const next = parsed.filter((f) => f.text.includes(attr) || [...keyed.names].some((k) => f.text.includes(k)) || aliases.some((v) => f.rel === v.rel || (f.text.includes(v.name) && f.text.includes(moduleName(v.rel)))));
    if (next.length === using.size) break;
    using = new Set(next);
    keyed = keyConstants(next.map(sourceOf), attr);
  }
  const common = keyed.held.filter((v) => !v.local && (COMMON.has(v.name) || v.alias));
  for (const f of huge) {
    const stems = [...new Set(common.map((v) => moduleName(v.rel)))];
    if (mentions(f.full, [attr, ...[...keyed.names].filter((n) => !COMMON.has(n))]) || (common.length && mentions(f.full, stems) && mentions(f.full, common.map((v) => v.name)))) unreadFiles.push(f.rel);
  }
  const named = new RegExp(`(?<!\\w)${escape(attr)}(?!\\w)`);
  for (const f of files.filter((x) => NOT_PARSED.has(path.extname(x.rel)))) {
    const code = f.text.includes(attr) ? withoutComments(f.text, path.extname(f.rel)) : "";
    const at = code.search(named);
    if (at >= 0) unreadUses.push({ file: f.rel, k: attr, line: lineAt(code, at), why: `mentions \`${attr}\` in a language this check does not read, so a write in it may not be among those it read` });
  }
  for (const f of parsed) {
    if (!using.has(f)) continue;
    const keys = { in: keyed.in(sourceOf(f)), names: keyed.namesIn(sourceOf(f)) };
    // Comments blanked, so a comment's `.AddDays(90)` is not read as part of the expiry, and what is
    // looked for is looked for in the code: a docstring or a template that shows a write is not one.
    const ext = path.extname(f.rel);
    const { text, code, strings } = codeOf(f);
    const consts = fileConstants(code, ext);
    const found = writesIn(code, attr, keys, ext, text);
    if (found === null) {
      unreadFiles.push(f.rel);
      continue;
    }
    const held = new Map();
    const heldBy = (name) => {
      if (!held.has(name)) held.set(name, variableExpression(code, name, ext, text));
      return held.get(name);
    };
    const taken = new Map();
    const takenBy = (name) => {
      if (!taken.has(name)) taken.set(name, takenExpression(code, name, attr, ext, text));
      return taken.get(name);
    };
    for (const use of unreadKeyUses(code, keys, found, ext)) unreadUses.push({ file: f.rel, ...use });
    for (const use of unreadNameUses(code, strings, attr, found, ext)) unreadUses.push({ file: f.rel, ...use });
    for (const w of found) {
      if (w.inPlace) {
        writes.push({ file: f.rel, line: w.line, expr: w.expr, days: null });
        continue;
      }
      // A declaration, not a write: `expires_at: int` in a dataclass or a model, `expires_at: number;`.
      if (DECLARATION.test(w.expr)) continue;
      // The constant's own assignment (`TTL_ATTR: Final = "expires_at"`) names the key, and writes nothing.
      if (/^(?:[\w.\[\]]+\s*=\s*)?["'`][^"'`]*["'`]$/.test(w.expr.trim())) continue;
      let expr = declaredDefault(w.expr);
      if (expr === null || NO_EXPIRY.test(expr.trim()) || declaresField(expr.trim())) continue;
      // A local, or a property, given what is read of the attribute: nothing new is written.
      if (w.bare && readsAttribute(expr, attr)) continue;
      // A variable named after the key, or any other bare identifier: the one expression it holds.
      if (/^[A-Za-z_]\w*$/.test(expr) && !consts.has(expr)) {
        const held = w.bare ? takenBy(expr) : heldBy(expr);
        // Taken from an object as its attribute, and given on.
        if (held === READ) continue;
        expr = held ?? expr;
      }
      // What the variable holds may be read of the attribute too.
      if (w.bare && readsAttribute(expr, attr)) continue;
      const seconds = offsetSeconds(expr, consts.forExpression(expr));
      // A parameter's default is a write when it is a time; another is only the parameter's.
      if (w.parameter && seconds === null) continue;
      writes.push({ file: f.rel, line: w.line, expr: expr.trim().slice(0, 160), days: seconds === null ? null : seconds / 86400 });
    }
  }
  if (unreadFiles.length) return { days: null, writes, why: `${unreadFiles[0]} could not be read, or is over ${MAX_LARGE_LENGTH / 1024 / 1024} MB and mentions \`${attr}\`, or writes it more than ${MAX_WRITES} times, so not every write in it was read; make it readable, split it, or keep it out of the project` };
  if (!writes.length && !unreadUses.length) return { days: null, writes, why: `nothing in the application source writes \`${attr}\`` };
  const unread = writes.filter((w) => w.days === null);
  if (unread.length) {
    const w = unread[0];
    return { days: null, writes, why: `${w.file}:${w.line} writes \`${attr}\` as \`${w.expr}\`, and no offset from the current time could be read from it` };
  }
  if (unreadUses.length) {
    const u = unreadUses[0];
    return { days: null, writes, why: `${u.file}:${u.line} ${u.why ?? `uses \`${u.k}\`, which holds \`${attr}\`, in a way this check does not read, so a write through it may not be among those it read`}` };
  }
  if (!writes.length) return { days: null, writes, why: `nothing in the application source writes \`${attr}\`` };
  return { days: Math.min(...writes.map((w) => w.days)), writes, why: null };
}
