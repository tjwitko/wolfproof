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
      // A term after `+` or `-` that cannot be read leaves the sum unknown: `90 * 86400 - SKEW` is
      // not 90 days. Stopping there and keeping what it had read a shorter expiry as the full one.
      const r = product();
      if (r === null) return null;
      v = op === "+" ? v + r : v - r;
    }
  };
  const value = sum();
  return value === null || !Number.isFinite(value) ? null : { value, length: i };
}

/**
 * Constants of `text`: a name every statement-level assignment of which gives the same number, or
 * arithmetic on such names. A name assigned twice with different values, or once with something that
 * is not a number here, is not a constant: which one the expiry reads is not known. Keyword arguments
 * (`timedelta(days=90)`) are not assignments.
 */
export function fileConstants(text) {
  const consts = new Map();
  const assignments = [...text.matchAll(/^[ \t]*(?:(?:export|const|let|var|final|static|private|public|protected|internal|readonly|val)\s+)*(?:[\w.<>?\[\]]+\s+)?([A-Za-z_]\w*)\s*(?::\s*[\w.<>?\[\]]+\s*)?:?=(?!=)\s*([^;\n]+)/gm)];
  const byName = new Map();
  for (const [, name, rhs] of assignments) {
    if (!byName.has(name)) byName.set(name, []);
    byName.get(name).push(rhs.trim().replace(/[,]+\s*$/, ""));
  }
  for (let pass = 0; pass < 3; pass++) {
    for (const [name, rhss] of byName) {
      if (consts.has(name)) continue;
      const vals = rhss.map((rhs) => {
        const v = arithmeticPrefix(rhs, consts);
        return v && v.length === rhs.length ? v.value : null;
      });
      if (vals.every((v) => v !== null) && vals.every((v) => v === vals[0])) consts.set(name, vals[0]);
    }
  }
  return consts;
}

const escape = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

/** A line with a `//` or `#` comment after its code cut off, outside strings. */
function trailingCommentCut(line) {
  let quote = null;
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (quote) {
      if (c === quote && line[i - 1] !== "\\") quote = null;
      continue;
    }
    if (c === '"' || c === "'" || c === "`") quote = c;
    else if ((c === "/" && line[i + 1] === "/" && line[i - 1] !== ":") || (c === "#" && /\s/.test(line[i - 1] ?? " "))) return line.slice(0, i);
  }
  return line;
}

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

// A conditional picks one offset of several: summed, `1 day or 90` read as 91. So an expression with
// one is not a horizon this reads.
const CONDITIONAL = /\bif\b|\belse\b|\bor\b|\|\||\?\?|\?(?!\.)[^?;]*:/;

/** The offset added to the current time in `expr`, in seconds, or null. */
export function offsetSeconds(expr, consts = new Map()) {
  const e = expr.replace(/\s+/g, " ");
  if (CONDITIONAL.test(e)) return null;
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
    const after = e.slice(now.index + now[0].length);
    const v = arithmeticPrefix(after, consts);
    if (!v) return null;
    // The offset runs to the end of the expression, or to the brackets that close its wrapper
    // (`int(…)`, `str(…)`, `Math.floor(…)`) and calls on the result (`.ToString()`). Anything else
    // left over is part of the expiry this did not read.
    if (!/^\s*(?:\)\s*|\.[A-Za-z_]\w*\([^()]*\)\s*)*$/.test(after.slice(v.length))) return null;
    const ms = /\bDate\.now\(\)\s*\)?\s*\+/.test(now[0]) && !/\/\s*1000/.test(now[0]);
    return ms ? v.value / 1000 : v.value;
  }
  return null;
}

// A type where a value would be: the attribute declared, not written.
const DECLARATION = /^(?:int|float|str|bytes|bool|number|Number|string|bigint|Decimal|long|Long|Integer|int64|uint64|int32|datetime|Optional\[[^\]]*\]|[\w.\[\]]+\s*\|\s*None)$/;

/**
 * Identifiers the application source assigns the attribute's name as a string literal
 * (`TTL_ATTR = "expires_at"`, `const TTL_ATTR = 'expires_at'`): a write keyed by one is a write of
 * the attribute.
 */
function keyConstants(files, attr) {
  const names = new Set();
  const re = new RegExp(`(?:^|[\\s;])(?:(?:export|const|let|var|final|static|private|public|readonly|val)\\s+)*(?:[\\w.<>?]+\\s+)?([A-Za-z_]\\w*)\\s*(?::\\s*[\\w.<>?\\[\\]]+\\s*)?=\\s*["'\`]${escape(attr)}["'\`]`, "gm");
  for (const f of files) for (const m of f.text.matchAll(re)) names.add(m[1]);
  return names;
}

// Where the attribute's name is written as a key: `"expires_at": `, `['expires_at'] = `,
// `.put("expires_at", `, `expires_at: ` and `expires_at=` (a keyword argument or an assignment).
function writesIn(text, attr, keys = new Set()) {
  const a = escape(attr);
  const out = [];
  // A constant holding the name, as a key: `TTL_ATTR: …`, `[TTL_ATTR] = …`, `[TTL_ATTR]: …`,
  // `.put(TTL_ATTR, …)`.
  const keyForms = [...keys].flatMap((k) => {
    const n = escape(k);
    return [
      new RegExp(`(?<![\\w."'])${n}\\s*:(?!:)\\s*`, "g"),
      new RegExp(`\\[\\s*${n}\\s*\\]\\s*(?::|=(?!=))\\s*`, "g"),
      new RegExp(`\\.(?:put|Add|set|with|withNumber|item)\\(\\s*${n}\\s*,\\s*`, "g"),
    ];
  });
  const forms = [
    ...keyForms,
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
  const keys = keyConstants(files, attr);
  for (const f of files) {
    if (!f.text.includes(attr) && ![...keys].some((k) => f.text.includes(k))) continue;
    // Whole-line comments blanked, not dropped, so the line numbers stay the file's; a comment after
    // code is cut off, so its `.AddDays(90)` is not read as part of the expiry.
    const text = f.text.split("\n").map((l) => (/^\s*(?:#|\/\/|\*|\/\*)/.test(l) ? "" : trailingCommentCut(l))).join("\n");
    const consts = fileConstants(text);
    for (const w of writesIn(text, attr, keys)) {
      // A declaration, not a write: `expires_at: int` in a dataclass or a model, `expires_at: number;`.
      if (DECLARATION.test(w.expr)) continue;
      // The constant's own assignment (`TTL_ATTR: Final = "expires_at"`) names the key, and writes nothing.
      if (/^(?:[\w.\[\]]+\s*=\s*)?["'`][^"'`]*["'`]$/.test(w.expr.trim())) continue;
      // An annotation with a default (`expires_at: int = …`) writes the default; a pydantic or
      // SQLModel `Field(...)` writes its `default=` or `default_factory=`, and with neither is a
      // declaration.
      const annotated = /^[A-Za-z_][\w.\[\]|, ]*?\s*=(?!=)\s*([\s\S]+)$/.exec(w.expr);
      if (annotated) w.expr = annotated[1].trim();
      if (/^Field\(/.test(w.expr)) {
        const d = /\bdefault_factory\s*=\s*(?:lambda\s*:\s*)?|\bdefault\s*=\s*/.exec(w.expr);
        if (!d) continue;
        w.expr = expressionAt(w.expr, d.index + d[0].length).trim();
      }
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
