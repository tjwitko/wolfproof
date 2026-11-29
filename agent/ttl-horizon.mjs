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
// purpose): every place the attribute's name is written as a key, `"expires_at": …`,
// `["expires_at"] = …`, `.put("expires_at", …)`, `expires_at=…`, and the expression after it, or the
// expression assigned to the variable it names. A horizon is found in that expression as an offset
// added to the current time:
//
//   Python   time.time() + N, datetime.now(...) + timedelta(days=N, hours=…, …)
//   JS/TS    Date.now() / 1000 + N (seconds), Date.now() + N (milliseconds)
//   C#       .AddDays(N), .AddHours(N), .AddMonths(N), .AddYears(N), TimeSpan.FromDays(N), …
//   Go       .Add(N * time.Hour), .AddDate(y, m, d)
//   Java     .plus(N, ChronoUnit.DAYS), Duration.ofDays(N), .plusSeconds(N), .plusDays(N), …
//
// N is arithmetic on numbers and constants assigned in the same file. Months are 30 days and years
// 365, as the task's own period is read. Every write must give a horizon, and the shortest counts:
// one write this cannot read, or no write at all, and the horizon is not established.
import path from "path";

import { walk, isTestFile, TEST_EXT } from "./source-files.mjs";

const UNIT_SECONDS = { seconds: 1, second: 1, minutes: 60, minute: 60, hours: 3600, hour: 3600, days: 86400, day: 86400, weeks: 604800, week: 604800, months: 30 * 86400, month: 30 * 86400, years: 365 * 86400, year: 365 * 86400 };
// Identifiers that are a unit wherever they appear in an offset.
const UNIT_IDENTIFIERS = { "time.Hour": 3600, "time.Minute": 60, "time.Second": 1, "time.Millisecond": 0.001 };

/**
 * The longest prefix of `text` that is arithmetic on numbers and known identifiers, as
 * { value, length }, or null when it starts with something else or names an identifier not known.
 */
export function arithmeticPrefix(text, consts = new Map()) {
  let i = 0;
  const ws = () => {
    while (i < text.length && /\s/.test(text[i])) i++;
  };
  const atom = () => {
    ws();
    if (text[i] === "(") {
      i++;
      const v = sum();
      ws();
      if (v === null || text[i] !== ")") return null;
      i++;
      return v;
    }
    if (text[i] === "-") {
      i++;
      const v = atom();
      return v === null ? null : -v;
    }
    const num = /^\d[\d_]*(?:\.\d+)?(?:[eE]\d+)?[lLfFdDmM]?/.exec(text.slice(i));
    if (num) {
      i += num[0].length;
      return Number(num[0].replace(/[_lLfFdDmM]/g, ""));
    }
    const id = /^[A-Za-z_][\w]*(?:\.[A-Za-z_]\w*)*/.exec(text.slice(i));
    if (id) {
      const name = id[0];
      const v = UNIT_IDENTIFIERS[name] ?? consts.get(name) ?? consts.get(name.split(".").pop());
      if (v === undefined) return null;
      i += name.length;
      return v;
    }
    return null;
  };
  const product = () => {
    let v = atom();
    for (;;) {
      if (v === null) return null;
      const save = i;
      ws();
      const op = text[i];
      if (op !== "*" && op !== "/") {
        i = save;
        return v;
      }
      i++;
      const r = atom();
      if (r === null) return null;
      v = op === "*" ? v * r : v / r;
    }
  };
  const sum = () => {
    let v = product();
    for (;;) {
      if (v === null) return null;
      const save = i;
      ws();
      const op = text[i];
      if (op !== "+" && op !== "-") {
        i = save;
        return v;
      }
      i++;
      const r = product();
      if (r === null) {
        i = save;
        return v;
      }
      v = op === "+" ? v + r : v - r;
    }
  };
  const value = sum();
  return value === null || !Number.isFinite(value) ? null : { value, length: i };
}

/** Constants assigned a number, or arithmetic on earlier ones, anywhere in `text`. */
export function fileConstants(text) {
  const consts = new Map();
  const assignments = [...text.matchAll(/\b([A-Za-z_]\w*)\s*(?::\s*[\w.<>?]+\s*)?:?=(?!=)\s*([^;\n]+)/g)];
  for (let pass = 0; pass < 3; pass++) {
    for (const [, name, rhs] of assignments) {
      if (consts.has(name)) continue;
      const v = arithmeticPrefix(rhs.trim(), consts);
      if (v && v.length === rhs.trim().replace(/[,)}\]]+\s*$/, "").length) consts.set(name, v.value);
    }
  }
  return consts;
}

const escape = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

/** The expression a write of `attr` is given, from `at` (the index just after its `:`, `=` or `,`). */
function expressionAt(text, at) {
  let depth = 0;
  let quote = null;
  for (let i = at; i < text.length; i++) {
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
    } else if ((c === "," || c === ";" || c === "\n") && depth === 0) return text.slice(at, i);
  }
  return text.slice(at);
}

/** The offset added to the current time in `expr`, in seconds, or null. */
export function offsetSeconds(expr, consts = new Map()) {
  const e = expr.replace(/\s+/g, " ");
  const n = (s) => {
    const v = arithmeticPrefix(s.trim(), consts);
    return v && v.length === s.trim().length ? v.value : null;
  };
  let total = 0;
  let found = false;
  const add = (seconds) => {
    if (seconds === null) return false;
    total += seconds;
    found = true;
    return true;
  };

  // Python timedelta(days=…, hours=…), or timedelta(N) for days.
  for (const m of e.matchAll(/\btimedelta\(([^()]*)\)/g)) {
    for (const part of m[1].split(",").map((p) => p.trim()).filter(Boolean)) {
      const kw = /^(\w+)\s*=\s*(.+)$/.exec(part);
      const unit = kw ? UNIT_SECONDS[kw[1]] : UNIT_SECONDS.days;
      if (!unit || !add(n(kw ? kw[2] : part) === null ? null : n(kw ? kw[2] : part) * unit)) return null;
    }
  }
  // .NET: .AddDays(N) and the like; TimeSpan.FromDays(N).
  for (const m of e.matchAll(/\.Add(Seconds|Minutes|Hours|Days|Months|Years)\(([^()]*)\)/g)) if (!add(n(m[2]) === null ? null : n(m[2]) * UNIT_SECONDS[m[1].toLowerCase()])) return null;
  for (const m of e.matchAll(/\bTimeSpan\.From(Seconds|Minutes|Hours|Days)\(([^()]*)\)/g)) if (!add(n(m[2]) === null ? null : n(m[2]) * UNIT_SECONDS[m[1].toLowerCase()])) return null;
  // Java: .plus(N, ChronoUnit.DAYS), Duration.ofDays(N), .plusSeconds(N), .plusDays(N).
  for (const m of e.matchAll(/\.plus\(([^,()]+),\s*ChronoUnit\.(SECONDS|MINUTES|HOURS|DAYS|WEEKS|MONTHS|YEARS)\s*\)/g)) if (!add(n(m[1]) === null ? null : n(m[1]) * UNIT_SECONDS[m[2].toLowerCase()])) return null;
  for (const m of e.matchAll(/\bDuration\.of(Seconds|Minutes|Hours|Days)\(([^()]*)\)/g)) if (!add(n(m[2]) === null ? null : n(m[2]) * UNIT_SECONDS[m[1].toLowerCase()])) return null;
  for (const m of e.matchAll(/\.plus(Seconds|Minutes|Hours|Days|Weeks|Months|Years)\(([^()]*)\)/g)) if (!add(n(m[2]) === null ? null : n(m[2]) * UNIT_SECONDS[m[1].toLowerCase()])) return null;
  // Go: .AddDate(years, months, days); .Add(N * time.Hour).
  for (const m of e.matchAll(/\.AddDate\(([^,()]+),([^,()]+),([^,()]+)\)/g)) {
    const [y, mo, d] = [n(m[1]), n(m[2]), n(m[3])];
    if (y === null || mo === null || d === null) return null;
    add(y * UNIT_SECONDS.years + mo * UNIT_SECONDS.months + d * UNIT_SECONDS.days);
  }
  for (const m of e.matchAll(/\.Add\(([^()]*(?:\([^()]*\)[^()]*)*)\)/g)) {
    if (!/time\.(?:Hour|Minute|Second|Millisecond)\b/.test(m[1])) continue;
    if (!add(n(m[1]))) return null;
  }
  if (found) return total;

  // An offset added to the epoch seconds now: time.time() + N, Date.now() / 1000 + N, Date.now() + N
  // (milliseconds), time.Now().Unix() + N, Instant.now().getEpochSecond() + N,
  // DateTimeOffset.UtcNow.ToUnixTimeSeconds() + N.
  const now = /(?:\btime\.time\(\)\)?|Date\.now\(\)\s*\/\s*1000\)?|\bDate\.now\(\)|time\.Now\(\)\.Unix\(\)|Instant\.now\(\)\.getEpochSecond\(\)|DateTimeOffset\.UtcNow\.ToUnixTimeSeconds\(\)|\bnow\(\))\s*\)?\s*\+\s*/.exec(e);
  if (now) {
    const v = arithmeticPrefix(e.slice(now.index + now[0].length), consts);
    if (!v) return null;
    const ms = /\bDate\.now\(\)\s*\)?\s*\+/.test(now[0]) && !/\/\s*1000/.test(now[0]);
    return ms ? v.value / 1000 : v.value;
  }
  return null;
}

// A type where a value would be: the attribute declared, not written.
const DECLARATION = /^(?:int|float|str|bytes|bool|number|Number|string|bigint|Decimal|long|Long|Integer|int64|uint64|int32|datetime|Optional\[[^\]]*\]|[\w.\[\]]+\s*\|\s*None|(?:int|float|number)\s*=\s*.*Field\(.*)$/;

// Where the attribute's name is written as a key: `"expires_at": `, `['expires_at'] = `,
// `.put("expires_at", `, `expires_at: ` and `expires_at=` (a keyword argument or an assignment).
function writesIn(text, attr) {
  const a = escape(attr);
  const out = [];
  const forms = [
    new RegExp(`["'\`]${a}["'\`]\\s*\\]?\\s*(?::|=(?!=)|=>)\\s*`, "g"),
    new RegExp(`\\.(?:put|Add|set|with|withNumber|item)\\(\\s*["']${a}["']\\s*,\\s*`, "g"),
    new RegExp(`(?<![\\w."'])${a}\\s*(?::(?!:)|=(?!=))\\s*`, "g"),
  ];
  for (const re of forms) {
    for (const m of text.matchAll(re)) {
      const at = m.index + m[0].length;
      if (out.some((o) => o.at === at)) continue;
      out.push({ at, line: text.slice(0, m.index).split("\n").length, expr: expressionAt(text, at).trim() });
    }
  }
  return out;
}

/**
 * The TTL horizon `attr` is written with, in the application source under `projectDir`:
 * { days, writes, why }. `days` is the shortest horizon of every write, or null with `why` when a
 * write gives none or there is no write. `writes` is [{ file, line, expr, days }].
 */
export function ttlHorizon(projectDir, attr) {
  const files = walk(projectDir, [], projectDir, TEST_EXT).filter((f) => !isTestFile(f.rel, f.text) && ![".tf", ".tfvars", ".yaml", ".yml", ".sql"].includes(path.extname(f.rel)));
  const writes = [];
  for (const f of files) {
    if (!f.text.includes(attr)) continue;
    // Whole-line comments blanked, not dropped, so the line numbers stay the file's.
    const text = f.text.split("\n").map((l) => (/^\s*(?:#|\/\/|\*|\/\*)/.test(l) ? "" : l)).join("\n");
    const consts = fileConstants(text);
    for (const w of writesIn(text, attr)) {
      // A declaration, not a write: `expires_at: int` in a dataclass or a model, `expires_at: number;`.
      if (DECLARATION.test(w.expr)) continue;
      let expr = w.expr;
      // A variable named after the key, or any other bare identifier: the expression assigned to it.
      const bare = /^[A-Za-z_]\w*$/.exec(expr);
      if (bare && !consts.has(expr)) {
        const before = text.slice(0, w.at);
        const assigned = [...before.matchAll(new RegExp(`\\b${escape(expr)}\\s*(?::\\s*[\\w.<>?]+\\s*)?:?=(?!=)\\s*([^;\\n]+)`, "g"))].pop();
        if (assigned) expr = assigned[1].trim();
      }
      // A string-typed number (DynamoDB's N) is the same expression inside .ToString(), str(), String(…).
      const seconds = offsetSeconds(expr, consts);
      writes.push({ file: f.rel, line: w.line, expr: expr.slice(0, 160), days: seconds === null ? null : seconds / 86400 });
    }
  }
  if (!writes.length) return { days: null, writes, why: `nothing in the application source writes \`${attr}\`` };
  const unread = writes.filter((w) => w.days === null);
  if (unread.length) {
    const w = unread[0];
    return { days: null, writes, why: `${w.file}:${w.line} writes \`${attr}\` as \`${w.expr}\`, and no offset from the current time could be read from it` };
  }
  return { days: Math.min(...writes.map((w) => w.days)), writes, why: null };
}
