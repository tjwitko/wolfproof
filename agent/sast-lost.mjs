// Results Semgrep gave up on: which of its errors say so, a second look at the file, and the words for
// what is still not checked after it.
//
// Semgrep drops what it found in a file, all of it, when the file has too many matches in one call, and
// when three rules have used up their time on it. It says so in an error of level "warn" and exits 0. In
// the first pass that was reported as a file that "could not be fully parsed", and in a helper pass not at
// all.
//
// So such a file is scanned again by itself, with what was asked of it in smaller parts, and only what is
// lost then too is could-not-run.

import { markerSteps } from "./fixture-markers.mjs";

// Errors about a file that was read in part, which the scan reports as such. Any other error that names a
// file, one this list does not know included, is taken for lost results.
const IN_PART = new Set(["PartialParsing", "Fixpoint timeout"]);
const READ_IN_PART = new Set(["Lexical error", "Syntax error", "Other syntax error", "AST builder error", ...IN_PART]);
const typeOf = (e) => String([e.type].flat()[0] || "an error with no type");
const TIMEOUT = "Timeout";
// The rules Semgrep lets time out on one file before it leaves the file (--timeout-threshold).
const THRESHOLD = 3;

/** Semgrep's own name for how it failed on the file `e` names, or null where the file was read in part. */
export function lostBy(e) {
  if (!e?.path) return null;
  const type = typeOf(e);
  return READ_IN_PART.has(type) ? null : type;
}

/** The errors in `errors` that lost results, by file, added to `into`. */
export function lostIn(errors, into = new Map()) {
  for (const e of errors || []) if (lostBy(e)) (into.get(e.path) || into.set(e.path, []).get(e.path)).push(e);
  return into;
}

// Semgrep's time for a file grows faster than its matches: a call just under its limit took 28 s, and
// those with an eighth of it 5 s each. So too many matches is cut in eight, and what is slow in half. The
// units are dealt out in turn, since those with the matches come one after another.
const MANY = "Too many matches";
const parts = (units, why, ways = why === MANY ? 8 : 2) => {
  const n = Math.min(units.length, ways);
  return Array.from({ length: n }, (_, i) => ({ units: units.filter((_, at) => at % n === i), why }));
};

/**
 * Scan one file again for what a call lost in it. `units` is what the call asked, a rule or the calls to
 * a helper each; `ask(units, ms)` asks it of this file alone, and gives { doc, unitsOf } with the units a
 * rule's id stands for, or what `run` gives for a call that did not finish. Too many matches, or anything
 * else that loses the whole file, is asked again in parts. Where rules ran out of time the others are
 * asked first and kept, and a rule that stands for several units is asked again in parts.
 *
 * @returns {{ kept: object[], lost: Map<any, { why: string, late: boolean }> } | { error: string }} what
 *          `ask` gave, and each unit that is still lost, with Semgrep's name for why, and `late` where the
 *          time for asking again ran out first
 */
export function again(units, errors, unitsOf, ask, allowedMs) {
  const kept = [];
  const lost = new Map();
  const until = Date.now() + allowedMs;
  const lose = (these, why, late = false) => these.forEach((u) => lost.set(u, { why, late }));
  const queue = [];
  const timedOut = (these, errs, of) => {
    const named = errs.map((e) => of(e.rule_id));
    // One whose rule is not known can be any of them.
    if (named.some((n) => !n?.length)) return lose(these, TIMEOUT);
    for (const n of named) {
      if (n.length > 1) queue.push(...parts(n, TIMEOUT));
      else lose(n, TIMEOUT);
    }
  };
  const whole = errors.find((e) => lostBy(e) !== TIMEOUT);
  if (whole) queue.push(...parts(units, lostBy(whole)));
  else {
    const slow = new Set(errors.flatMap((e) => unitsOf(e.rule_id) || units));
    // The file was left for all of them. The others first, a few at a time: what each call finds is kept,
    // whatever the slow ones then take.
    if (errors.length >= THRESHOLD) queue.push(...parts(units.filter((u) => !slow.has(u)), TIMEOUT, 4));
    queue.push({ units: [...slow], why: TIMEOUT });
  }
  while (queue.length) {
    const part = queue.shift();
    const left = until - Date.now();
    if (left <= 0) {
      lose(part.units, part.why, true);
      continue;
    }
    const r = ask(part.units, left);
    if (r.error || r.missing) return { error: r.error || "semgrep could not be run" };
    const errs = r.doc ? [...lostIn(r.doc.errors).values()].flat() : [];
    const all = r.doc ? errs.find((e) => lostBy(e) !== TIMEOUT) : r;
    if (!all) {
      kept.push({ ...r, units: part.units });
      timedOut(part.units, errs, r.unitsOf);
    } else if (r.stopped === "timeout") lose(part.units, part.why, true);
    else {
      const why = r.doc ? lostBy(all) : r.stopped || part.why;
      if (part.units.length > 1 && !r.refused) queue.push(...parts(part.units, why));
      else lose(part.units, why);
    }
  }
  return { kept, lost };
}

// Of a file that Semgrep's other parser cannot read whole, it skips a few characters or nearly all: of 80
// copies of a 34 KB file broken in one place each, 29 characters at most were skipped in 52, all of it in
// one, and 17 were not read at all. More than this share skipped is a file that was not read.
const MAX_SKIPPED = 0.01;

/** The parts of `text` that `errors`, of one file, say were skipped, as [from, to], in order and joined. */
export function skippedSpans(errors, text) {
  const starts = [0];
  for (let i = text.indexOf("\n"); i >= 0; i = text.indexOf("\n", i + 1)) starts.push(i + 1);
  const at = ({ line, col }) => (starts[line - 1] ?? text.length) + col - 1;
  const spans = errors.flatMap((e) => (typeOf(e) === "PartialParsing" ? e.type[1] || [] : [])).map((x) => [at(x.start), at(x.end)]);
  const joined = [];
  for (const [from, to] of spans.sort((a, b) => a[0] - b[0])) {
    if (joined.length && from <= joined.at(-1)[1]) joined.at(-1)[1] = Math.max(joined.at(-1)[1], to);
    else joined.push([from, to]);
  }
  return joined;
}

/** The share of `text` that `errors`, of one file, say was skipped. */
export const skippedShare = (errors, text) => (text.length ? skippedSpans(errors, text).reduce((n, [from, to]) => n + to - from, 0) / text.length : 0);

/** What `errors`, of one file, say was skipped of `text`, each part with the lines it starts and ends in. */
export const skippedText = (errors, text) =>
  skippedSpans(errors, text).map(([from, to]) => {
    const end = text.indexOf("\n", to);
    return text.slice(text.lastIndexOf("\n", Math.max(0, from - 1)) + 1, end < 0 ? text.length : end);
  }).join("\n");

/** Whether `e` names a file that was read but for the parts skippedText gives. */
export const readInPart = (e) => IN_PART.has(typeOf(e));

/**
 * `again`, for a file Semgrep may read in another way. `other()` makes `ask` read it so from then on, and
 * returns { undo, text }, what undoes that and what is read, or null where there is no other way. It is tried where rules ran out of time:
 * the time can be spent on reading the file, which every rule then waits for in turn. Where the file cannot
 * be read the other way at all, it is asked as it was.
 */
export function againAs(units, errors, unitsOf, ask, allowedMs, other) {
  const started = Date.now();
  const left = () => Math.max(0, allowedMs - (Date.now() - started));
  const way = errors.every((e) => lostBy(e) === TIMEOUT) && other();
  if (!way) return again(units, errors, unitsOf, ask, allowedMs);
  const named = (errs, of) => units.filter((u) => errs.some((e) => !of(e.rule_id)?.length || of(e.rule_id).includes(u)));
  const asked = errors.length < THRESHOLD ? named(errors, unitsOf) : units;
  const r = ask(asked, allowedMs);
  const lost = r.doc ? [...lostIn(r.doc.errors).values()].flat() : [];
  const unread = !r.doc || r.doc.errors.some((e) => e.path && !lostBy(e) && !IN_PART.has(typeOf(e))) || skippedShare(r.doc.errors, way.text) > MAX_SKIPPED;
  if (unread) {
    way.undo();
    return again(units, errors, unitsOf, ask, left());
  }
  const read = { ...r, units: asked };
  if (!lost.length) return { kept: [read], lost: new Map() };
  if (lost.some((e) => lostBy(e) !== TIMEOUT)) return again(asked, lost, r.unitsOf, ask, left());
  const rest = again(named(lost, r.unitsOf), lost, r.unitsOf, ask, left());
  return rest.error ? rest : { kept: [read, ...rest.kept], lost: rest.lost };
}

/** Whether `why`, as `again` and `readThrough` give it, is the time a rule or a function took. */
export const timedOutOrCut = ({ why, cut }) => Boolean(cut) || why === TIMEOUT;

/**
 * The functions in `file` that Semgrep stopped following for the time they took, in any of `docs`: Map from where each
 * starts, as `line:column`, to where its name stands, in bytes, or null where that is not told, as for code outside
 * all functions.
 */
export function cutAt(docs, file) {
  const out = new Map();
  for (const { location: at, message } of [docs].flat().flatMap((doc) => doc?.time?.fixpoint_timeouts || [])) {
    if (at?.path !== file) continue;
    const place = /:(\d+:\d+) \[rules/.exec(message)?.[1] ?? `${at.start?.line ?? 1}:0`;
    const named = at.end?.offset > at.start?.offset ? at.start.offset : null;
    out.set(place, out.has(place) && out.get(place) !== named ? null : named);
  }
  return out;
}

/** Those places alone. */
export const cutIn = (doc, file) => [...cutAt(doc, file).keys()];

/**
 * What is left of `before`, functions of `file` that no look at it has read to the end, after one more, `doc`. A
 * function it does not name was read, by every rule that was asked. None was where it did not get through the file, or
 * where something went wrong that is not told of one file.
 */
export function stillCut(before, doc, file) {
  if (!doc || (doc.errors || []).some((e) => (!e.path || e.path === file) && !readInPart(e))) return before;
  if (doc.paths?.scanned && !doc.paths.scanned.includes(file)) return before;
  const now = cutAt(doc, file);
  return new Map([...before].filter(([place]) => now.has(place)));
}

/** One result of two scans of a file, however each named its temporary files. */
export const sameAs = (x) => [String(x.check_id).split(".").pop(), x.start?.offset, x.end?.offset, x.extra?.message].join(" ");

/**
 * What `again` kept, read once more, while `timeLeft()` is more than 0, where Semgrep stopped following a function: that is by the clock, so
 * a second scan can go through what the first did not. Both are kept, each result once. Adds `cut` to `r`:
 * [{ units, why }], what was asked for where neither went through a function, and why that is: its place, and
 * `late` where there was no time for the second.
 */
export function readThrough(r, file, ask, timeLeft) {
  if (r.error) return r;
  const cut = [];
  const kept = r.kept.flatMap((k) => {
    const once = cutAt(k.doc, file);
    if (!once.size) return [k];
    const note = (places, late) => places.forEach((name, at) => cut.push({ units: k.units, why: { cut: [at], at: new Map([[at, name]]), late } }));
    const left = timeLeft();
    const more = left > 0 ? ask(k.units, left) : null;
    if (!more?.doc || lostIn(more.doc.errors).size) {
      note(once, !more || more.stopped === "timeout");
      return [k];
    }
    note(stillCut(once, more.doc, file), false);
    if (!cutIn(more.doc, file).length) return [{ ...more, units: k.units }];
    const seen = new Set((more.doc.results || []).map(sameAs));
    const isNew = (x) => !seen.has(sameAs(x));
    return [{ ...k, doc: { ...k.doc, results: (k.doc.results || []).filter(isNew) }, ...(k.found ? { found: k.found.filter(({ x }) => isNew(x)) } : {}) }, { ...more, units: k.units }];
  });
  return { ...r, kept, cut };
}

// With less than this a file is not scanned again to any use. Where there are many, the first get it.
const LEAST_MS = 30_000;

/**
 * `each(file, errors, allowedMs)` for every file in `lost`, with an equal part of what is left of
 * `spent.left`, so that one file cannot take what the others need. What `spent.apart` counts up while `each`
 * runs has a limit elsewhere and is not taken off this one.
 */
export function eachLost(lost, spent, each, leastMs = LEAST_MS) {
  let files = lost.size;
  for (const [file, errors] of lost) {
    const started = Date.now();
    const apart = spent.apart?.() ?? 0;
    const r = each(file, errors, Math.floor(Math.min(spent.left, Math.max(leastMs, spent.left / files--))));
    spent.left = Math.max(0, spent.left - (Date.now() - started - ((spent.apart?.() ?? 0) - apart)));
    if (r?.error) return r;
  }
  return {};
}

// What each kind can let through, for a reader who does not know its name.
const ALLOWS = {
  "command injection": "request data run as a command on the server",
  "SQL injection": "request data that changes a database query",
  "code injection": "request data run as code",
  SSRF: "the server made to call an address the caller picks",
  "path traversal": "request data that opens a file outside its folder",
  XXE: "an XML document that reads files on the server",
  "format string": "request data used as a printf format, which reads and writes memory",
  "buffer overflow": "input longer than the memory it is read into",
  "hardcoded credential": "a password or key written in the code",
  "error distinction": "a caller's mistake answered as a server failure",
  "error detail": "internal error text sent to the caller",
};
const ORDER = Object.keys(ALLOWS);
const atCalls = (lines) => {
  const all = [...(lines || [])].sort((a, b) => a - b);
  return all.length ? ` in the call${all.length > 1 ? "s" : ""} on line ${all.slice(0, 5).join(", ")}${all.length > 5 ? `, +${all.length - 5} more` : ""}` : "";
};
/** `categories` in words, without what those in `said` allow, which the line has said already, and the lines of `calls`. */
const kinds = (categories, said = [], calls = new Map()) =>
  [...new Set(categories)]
    .sort((a, b) => ORDER.indexOf(a) - ORDER.indexOf(b) || a.localeCompare(b, "en"))
    .map((c) => (ALLOWS[c] && !said.includes(c) ? `${c} (${ALLOWS[c]})` : c) + atCalls(calls.get(c)))
    .join(", ");

/** The kinds in `also` the line has not `named`: rules for them ran out of time too, and no search told of their calls. */
const andMore = (also, named) => {
  const more = [...new Set(also)].filter((c) => !named.includes(c));
  if (!more.length) return "";
  return ` That may not be all: rules for ${kinds(more, more).replace(/, ([^,]*)$/, " and $1")} ran out of time there as well, so calls of ${more.length > 1 ? "those kinds" : "that kind"} may be unread too.`;
};

const REASON = {
  [TIMEOUT]: "semgrep ran out of the 30 seconds it gives each rule on one file",
  [MANY]: "semgrep reached its limit on matches in one file and dropped its results for it",
};
const reason = (whys, allowed) => {
  const cut = new Set(whys.flatMap(({ cut }) => cut ?? []));
  const lines = [...new Set([...cut].map((at) => Number.parseInt(at, 10)))].sort((a, b) => a - b);
  const early = cut.size ? [`semgrep stopped reading ${cut.size} function(s) in it early (at line ${lines.slice(0, 5).join(", ")}${lines.length > 5 ? `, +${lines.length - 5} more` : ""})`] : [];
  const first = [...new Set([...whys.filter(({ cut: c }) => !c).map(({ why }) => REASON[why] || (/^SIG[A-Z0-9]+$/.test(why) ? `semgrep was stopped by ${why}` : `semgrep failed with "${why}"`)), ...early])].sort().join(", ");
  // Files semgrep only stopped early in have a time of their own, and then `late` says which.
  const late = whys.map((w) => w.late).find(Boolean);
  return late
    ? `${first}, and the ${typeof late === "string" ? late : allowed} for scanning such files again, all of them together, ran out before this was done`
    : `${first}, and scanning the file again by itself did not help`;
};

/**
 * Whether a file reads as minified or generated, which nobody mends by splitting a function. It chooses
 * between two pieces of advice, and nothing else.
 */
export function looksBuilt(file, text) {
  if (/[.-]min\.\w+$|\.bundle\.\w+$/.test(file)) return true;
  if (/@generated\b|\b(?:auto-?|code )?generated (?:by|from|file|code)\b|\bdo not edit\b/i.test(text.slice(0, 1000))) return true;
  return text.split("\n").some((line) => line.length > 5000);
}
// Said of every file here: what kept it from being read is in the file. A disk that is full or a Semgrep
// that is missing is told in other lines, without this.
export const WARNING =
  "Warning: treat this file as suspicious until someone has read it. Padding or unusual formatting that a security check can't read is a known way to get past security controls, or to hide something worse.";
/** What to do about `files`, which look minified or generated, after what they are called. */
export const builtSteps = (files) => {
  const [looks, it] = files.length === 1 ? ["looks", "it"] : ["look", "them"];
  return `${looks} minified or generated, so stop committing ${it} and install ${it} as a package or build ${it} in CI. ${markerSteps(files)}`;
};
const fix = (built, files) =>
  `To fix: ${built ? `${files.length === 1 ? "it" : "they"} ${builtSteps(files)}` : "split its longest functions, or move them to files of their own, and run again."} ${WARNING}`;

const MAX_LINES = 10;
// A line for each of the first files, and one for each group of the others that can be told alike.
const each = (lost, one, many) => {
  const files = [...lost].sort(([a], [b]) => (a < b ? -1 : 1));
  const groups = new Map();
  for (const [file, l] of files.slice(MAX_LINES)) {
    const key = `${l.built ? "built" : ""} ${many(l)}`;
    (groups.get(key) || groups.set(key, { names: [], rest: many(l), built: l.built }).get(key)).names.push(file);
  }
  return [
    ...files.slice(0, MAX_LINES).map(([file, l]) => `${one(file, l)} ${fix(l.built, [file])}`),
    ...[...groups.values()].map(({ names, rest, built }) => ({ names, rest: `${rest} ${fix(built, names)}` })),
  ];
};

/**
 * What to say of the files the first pass lost results in. `lost` maps a name to { whys, direct, helpers,
 * built, calls, also }: the kinds of injection not looked for in it, those its own functions were not read for,
 * looksBuilt's answer, and for `direct` and `helpers` the lines of the calls that are unread, by kind. `also` are
 * the kinds whose rules ran out of time without anything telling whether the file holds such a call. `allowed` is
 * the time there was for scanning again, in words.
 */
export function lostLines(lost, allowed) {
  const rest = ({ whys, direct, helpers, calls: at, because, also = [] }) => {
    const calls = helpers.length ? `${direct.length ? "; and in calls to its functions, from any file: " : "in calls to its functions, from any file: "}${kinds(helpers, direct, at?.helpers)}` : "";
    return `Reason: ${reason(whys, allowed)}. May be missed: ${kinds(direct, [], at?.direct)}${calls}.${andMore(also, [...direct, ...helpers])}${because ? ` ${because}` : ""}`;
  };
  return each(lost, (file, l) => `${file} was not fully checked for injection. ${rest(l)}`, rest).map((l) =>
    l.names ? `${l.names.length} more file(s) were not fully checked for injection: ${l.names.join(", ")}. ${l.rest}` : l
  );
}

/**
 * The same for a helper pass. `lost` maps a file to { whys, direct, through, lines, built, also }, `through` the
 * helpers calls to which were not checked in it, as `run (lib.js:2)`, and `lines` where those calls are.
 */
export function lostCallLines(lost, allowed) {
  const rest = ({ whys, direct, through, lines, because, also = [] }, named) => {
    const names = [...new Set(through)].sort();
    const by = named ? ` through ${names.slice(0, 5).join(", ")}${names.length > 5 ? `, +${names.length - 5} more` : ""}${lines?.size ? "," + atCalls(lines) : ""}` : "";
    return `Reason: ${reason(whys, allowed)}. May be missed: ${kinds(direct)}${by}.${andMore(also, direct)}${because ? ` ${because}` : ""}`;
  };
  return each(lost, (file, l) => `calls to project helpers in ${file} were not all checked. ${rest(l, true)}`, (l) => rest(l, false)).map((l) =>
    l.names ? `calls to project helpers in ${l.names.length} more file(s) were not all checked: ${l.names.join(", ")}. ${l.rest}` : l
  );
}
