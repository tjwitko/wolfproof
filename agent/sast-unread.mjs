// Functions Semgrep stopped reading early: whether something can be left unread in them.
//
// Semgrep limits, by the clock, the time it follows data through one function. A file where it reached
// that limit is read again (sast.mjs), and what is unread after that is told by what the file holds, which
// does not change with how busy the machine is:
//
// - no dangerous call for a rule: the rule had nothing to find, and nothing is said;
// - a dangerous call the rule did not report, and request data that could reach it: could-not-run;
// - such a call, and no request data in that language anywhere in the project: an advisory, because the
//   rules do not know every framework.
//
// Calls and request data are searched for with the rules' own patterns and without following data, which has
// no such limit.

import { givenTo, isGiven, namesOf, wordsOf, withoutComments } from "./given-to.mjs";
import { charOffset, LANG_OF_EXT, SEP } from "./sast-hops.mjs";
import { builtSteps, lostBy, readInPart, skippedSpans, skippedText, WARNING } from "./sast-lost.mjs";
import path from "path";

const positive = ["pattern", "patterns", "pattern-either", "pattern-inside", "pattern-regex"];

/** A list of sources or sinks without what a search rule does not take, such as `by-side-effect`. */
const asSearch = (items) =>
  (items || []).map((item) => Object.fromEntries(["pattern", "patterns", "pattern-either", "pattern-regex"].filter((k) => item[k]).map((k) => [k, item[k]])));

/**
 * Search rules for the sources and the sinks of `rules`, each list once: { rules, meaning }, `meaning` from a
 * rule's id to { kind: "source" | "sink", ids }, the rules the list belongs to. `sourcesOf(rule)` gives the
 * list of request data that stands for a rule.
 */
export function searchRules(rules, sourcesOf, kinds = ["source", "sink"]) {
  const lists = new Map();
  for (const kind of kinds) {
    for (const r of rules) {
      const items = asSearch(kind === "source" ? sourcesOf(r) : r["pattern-sinks"]);
      if (!items.length) continue;
      const key = JSON.stringify([kind, r.languages, items]);
      (lists.get(key) || lists.set(key, { kind, ids: [], languages: r.languages, items }).get(key)).ids.push(r.id);
    }
  }
  const out = [];
  const meaning = new Map();
  for (const { kind, ids, languages, items } of lists.values()) {
    const id = `search-${out.length}`;
    out.push({ id, languages, severity: "INFO", message: kind, "pattern-either": items });
    meaning.set(id, { kind, ids });
  }
  return { rules: out, meaning };
}

// How each language writes a function with a name, for where one that semgrep stopped early in ends. The name alone is
// what semgrep gives of it.
const JS_FUNCTIONS = ["function $F(...) { ... }", "$F = function (...) { ... }"];
const C_FUNCTIONS = ["$RET $F(...) { ... }"];
const FUNCTIONS = {
  python: ["def $F(...):\n  ...", "async def $F(...):\n  ..."],
  javascript: JS_FUNCTIONS,
  typescript: JS_FUNCTIONS,
  java: ["$RET $F(...) { ... }", "$F(...) { ... }"],
  csharp: ["$RET $F(...) { ... }"],
  kotlin: ["fun $F(...) { ... }", "fun $F(...) = $E"],
  go: ["func $F(...) { ... }", "func ($R $RT) $F(...) { ... }"],
  ruby: ["def $F(...)\n  ...\nend", "def self.$F(...)\n  ...\nend"],
  php: ["function $F(...) { ... }"],
  rust: ["fn $F(...) { ... }"],
  c: C_FUNCTIONS,
  cpp: C_FUNCTIONS,
};
// Semgrep takes out every line of each function it finds, so a function costs it the length of its lines. In a
// minified file those are most of the file for each, and the search takes minutes: 50 s for 170 MB in all. Where
// functions end is not looked for in such a file, and then all of it counts.
const MOST_IN_FUNCTIONS = 2_000_000;
const FUNCTION_WORD = { python: "def", ruby: "def", javascript: "function", typescript: "function", php: "function", go: "func", kotlin: "fun", rust: "fn" };

/** Whether the lines of the functions in `text`, each with all of its own, are more than `most` characters together. It is an estimate. */
export function muchInFunctions(text, lang, most = MOST_IN_FUNCTIONS) {
  const lines = (from, to) => {
    const end = text.indexOf("\n", to);
    return (end < 0 ? text.length : end) - (from ? text.lastIndexOf("\n", from - 1) + 1 : 0);
  };
  const word = FUNCTION_WORD[lang] && `(?<!\\w)${FUNCTION_WORD[lang]}(?!\\w)`;
  const ends = lang === "python" || lang === "ruby" ? "" : `[^{}]{0,2000}\\{${/script$/.test(lang) ? "|=>\\s*\\{?" : ""}|[{}]`;
  const open = [];
  let sum = 0;
  for (const m of text.matchAll(word ? new RegExp(word + ends, "g") : /\)[^(){};]{0,500}\{|[{}]/g)) {
    if (m[0] === "{") open.push(null);
    else if (m[0] === "}") {
      const from = open.pop();
      if (from != null) sum += lines(from, m.index);
    } else if (m[0].endsWith("{")) open.push(m.index);
    else sum += lines(m.index, m.index);
    if (sum > most) return true;
  }
  return sum + open.reduce((all, from) => all + (from == null ? 0 : lines(from, text.length)), 0) > most;
}
const functionRule = (lang) => ({ id: `functions-${lang}`, languages: [lang], severity: "INFO", message: "function", "pattern-either": FUNCTIONS[lang].map((pattern) => ({ pattern })) });

/**
 * Whether a call could be in a function semgrep stopped early in. `cut` has where the names of those stand, as cutAt
 * (sast-lost.mjs) gives them, and `functions` is where the functions of the file start and end, or null where that is
 * not known. Every call could be where one of them is not found, as for code outside all functions. Otherwise one
 * could that is in such a function, in any function inside it, or in none that was read to its end.
 */
export function inCut(cut, functions) {
  const all = () => true;
  if (!cut || !functions) return all;
  const ranges = [];
  for (const name of cut.values()) {
    // The smallest around its name: its own, or that of one it stands in.
    const [own] = name == null ? [] : functions.filter((f) => f.start <= name && name < f.end).sort((a, b) => a.end - a.start - (b.end - b.start));
    if (!own) return all;
    ranges.push(own);
  }
  return ({ start, end, line }) => {
    if (start != null) return ranges.some((f) => start < f.end && end > f.start) || !functions.some((f) => f.start <= start && end <= f.end);
    // One told by its line alone, in a part that could not be parsed, which is said of the file in any case.
    return ranges.some((f) => f.from <= line && line <= f.to) || !functions.some((f) => f.from < line && line < f.to);
  };
}

const C_QUALIFIERS = new Set("const volatile restrict register static extern inline".split(" "));
const C_TYPES = new Set("void char short int long float double signed unsigned struct union enum".split(" "));
const constant = (w) => /^[A-Z][A-Z0-9_]*$/.test(w) && w !== "FILE" && w !== "DIR";

/**
 * The names of all the parameters of the C function whose name stands at `name` in `code`, a text without its comments,
 * and whose range is [start, end]. Null where that is not certain, and where one of them is given a value in it.
 */
export function cParameters(code, name, [start, end]) {
  const word = /^[A-Za-z_]\w*/.exec(code.slice(name, end))?.[0];
  if (!word) return null;
  // A type and no more before the name, a list with no brackets of its own after it, and then the body: no macro, no
  // pointer to a function, and no old-style definition, whose types stand between the two.
  const before = code.slice(start, name);
  const list = /^\s*\(([\w\s*,]*)\)\s*\{/.exec(code.slice(name + word.length, end))?.[1];
  if (!/^(?:[A-Za-z_]\w*[\s*]+)+$/.test(before) || list == null) return null;
  const names = list.split(",").map((p) => {
    const words = p.match(/\w+|\*/g) || [];
    const own = words.at(-1);
    const type = words.slice(0, -1).filter((w) => w !== "*" && !C_QUALIFIERS.has(w));
    return /^[A-Za-z_]\w*$/.test(own || "") && !C_TYPES.has(own) && !C_QUALIFIERS.has(own) && type.length && !/^(?:struct|union|enum)$/.test(type.at(-1)) ? own : null;
  });
  if (names.some((n) => !n) || new Set(names).size !== names.length) return null;
  const defined = new Set([...code.matchAll(/^[ \t]*#[ \t]*define[ \t]+(\w+)/gm)].map((m) => m[1]));
  const macro = (w) => constant(w) || defined.has(w);
  if ([word, ...`${before} ${list}`.match(/\w+/g)].some(macro)) return null;
  const body = code.slice(name + word.length, end).slice(list.length);
  // A function inside it, which only GNU C has, and assembly, which can write to anything.
  if ([...body.matchAll(/\w[\s*]+(\w+)\s*\([^;{}]*\)\s*\{/g)].some((m) => !/^(?:if|for|while|switch)$/.test(m[1])) || /(?<!\w)(?:__)?asm(?:__)?(?!\w)/.test(body)) return null;
  // `p->a = b` and `&p->a` leave p as it was. A macro given it can do anything with it.
  const given = (n) =>
    new RegExp(`(?<![\\w.]|->)${n}[\\s)]*(?:=(?!=)|[-+*/%&|^]=|<<=|>>=|\\+\\+|--)|(?:\\+\\+|--|(?<!&)&(?!&))[\\s(]*${n}(?!\\w|\\s*->)`).test(body) ||
    [...body.matchAll(/(?<!\w)([A-Za-z_]\w*)\s*\(([^;{}]*)/g)].some((m) => macro(m[1]) && new RegExp(`(?<![\\w.]|->)${n}(?!\\w|\\s*->)`).test(m[2]));
  return names.some(given) ? null : names;
}

// ---------------------------------------------------------------------------------------------
// The same question asked of text, for what Semgrep did not read
// ---------------------------------------------------------------------------------------------

const escape = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

/** One of a rule's expressions for a name, as one that finds such a name in a text: a whole word where it is anchored. */
function wordLike(regex) {
  const flags = regex.startsWith("(?i)") ? "i" : "";
  const body = regex.replace(/^\(\?i\)/, "").replace(/^\^/, "(?<![\\w$])").replace(/\$$/, "(?![\\w$])").replace(/^\.\*/, "");
  try {
    return new RegExp(body, flags);
  } catch {
    return /(?:)/; // one JavaScript cannot read rules nothing out
  }
}

// Words of a pattern that are its language's, which every file has.
const KEYWORDS = new Set("def async public func fun fn new return".split(" "));

const wholeWord = (w) => new RegExp(`(?<![\\w])${escape(w)}(?![\\w])`);

// `(java.sql.Statement $S)`: a variable of that type. The type is named where the variable is declared.
const TYPED = /\(([\w.]+)\s+(\$[A-Z][A-Z0-9_]*)\)/g;

/** The types `pattern` gives its variables, by the name they have without their package. One of the language's own, as `string`, can go unsaid. */
const typesOf = (pattern) => [...pattern.matchAll(TYPED)].map((m) => m[1].split(".").pop()).filter((t) => /^[A-Z]/.test(t));

/**
 * What is fixed in `pattern`, in its order: its words, and its metavariables that `regexes` says the text of. The
 * list's `name` is the last of them outside all brackets, which is what the call is called by, or the first.
 */
function tokensOf(pattern, regexes) {
  const out = [];
  let quoted = false;
  const code = pattern.replace(TYPED, "$2");
  for (const { index, 1: server, 2: name, 3: word } of code.matchAll(/\$_([A-Z]+)\b|(\$(?:\.\.\.)?[A-Z_][A-Z0-9_]*)|([A-Za-z_]\w*|`)/g)) {
    // PHP's `$_GET` is written like a name of the pattern's own, and is a word of the text.
    const w = server ? `_${server}` : word;
    // A command in backticks has no word of its own.
    if (word === "`") quoted || out.push(/`/);
    quoted ||= word === "`";
    if (word === "`") continue;
    const had = out.length;
    if (name) out.push(...(regexes.get(name) || []).map(wordLike));
    else if (!KEYWORDS.has(w)) out.push(wholeWord(w));
    const before = code.slice(0, index);
    if (out.length > had && before.split(/[([{]/).length === before.split(/[)\]}]/).length) out.name = out.at(-1);
  }
  out.name ??= out[0];
  return out;
}

/** The ways to match `node`, a source or a sink, each as { patterns, insides, regexes: [name, regex][], texts }. */
export function waysOf(node) {
  let ways = [{ patterns: [], insides: [], regexes: [], texts: [] }];
  const and = (more) => (ways = ways.flatMap((w) => more.map((m) => Object.fromEntries(Object.keys(w).map((k) => [k, [...w[k], ...(m[k] || [])]])))));
  if (typeof node.pattern === "string") and([{ patterns: [node.pattern] }]);
  if (typeof node["pattern-inside"] === "string") and([{ insides: [node["pattern-inside"]] }]);
  if (typeof node["pattern-regex"] === "string") and([{ texts: [node["pattern-regex"]] }]);
  if (node["metavariable-regex"]) and([{ regexes: [[node["metavariable-regex"].metavariable, node["metavariable-regex"].regex]] }]);
  if (node["pattern-either"]) and(node["pattern-either"].flatMap(waysOf));
  for (const n of node.patterns || []) if (n["metavariable-regex"] || positive.some((k) => n[k])) and(waysOf(n));
  return ways;
}

/**
 * The ways to match one of `items`, each as what every text it matches has: `call`, the parts of what is matched
 * itself, in order, and `around`, the others. `types` are those of its variables, where nothing else is fixed in it.
 */
function needsOf(way) {
  const regexes = new Map();
  for (const [name, regex] of way.regexes) regexes.set(name, [...(regexes.get(name) || []), regex]);
  const patterns = way.patterns.map((p) => tokensOf(p, regexes));
  const insides = way.insides.map((p) => tokensOf(p, regexes));
  const texts = way.texts.map((r) => wordLike(r));
  const types = [...new Set([...way.patterns, ...way.insides].flatMap(typesOf))];
  const named = types.map(wholeWord);
  const call = [...patterns, ...insides, texts, named].find((t) => t.length) || [];
  return { call, around: [...patterns, ...insides, texts, named].filter((t) => t !== call).flat(), types: call === named ? types : [], name: call.name ?? call[0] };
}
const needs = new WeakMap();
const needsIn = (items) => needs.get(items) || needs.set(items, asSearch(items).flatMap(waysOf).map(needsOf)).get(items);

/** The ways to match one of `items` that nothing in a text tells: nothing is fixed in them. */
export const nameless = (items) => needsIn(items).filter((w) => !w.call.length);

const ESCAPE = /\\u(?:\{([0-9a-fA-F]{1,6})\}|([0-9a-fA-F]{4}))/g;
const unescaped = (text) =>
  text.replace(ESCAPE, (all, a, b) => {
    const code = parseInt(a || b, 16);
    return code <= 0x10ffff && code !== 10 ? String.fromCodePoint(code) : all;
  });

// How far apart two words of one source or call can stand in text that semgrep did not read, and how far from a
// part it did not read a call is looked for.
const STRETCH = 200;
const MARGIN = 500;
const LONGEST_WORD = 100;
// What a call is given that is strings alone, one after another.
const STRINGS = /^(?:"(?:[^"\\\n]|\\[\s\S])*"\s*)+(?=[,)])/;
const FURTHEST = 10_000;

/**
 * The next `length` characters of `text` after `from`, in three ways: as they are, without block comments, and
 * without any comment. Which of them is what the language reads cannot be told from here, as `//` in a string is
 * no comment, so a word that is near in one of them is near.
 */
function ahead(text, from, length) {
  const near = text.slice(from, from + FURTHEST);
  const block = near.replace(/\/\*[\s\S]*?\*\//g, " ");
  const line = near.replace(/\/\*[\s\S]*?\*\/|\/\/[^\n]*|(?<=\s|^)#[^\n]*/g, " ");
  return [...new Set([near.slice(0, length), ...[block, line].map((t) => t.replace(/\s+/g, " ").slice(0, length))])];
}

/** Whether all of `words` stand in one stretch of `text`, in any order, each close to the one before. */
function together(words, text) {
  const all = [...new Map(words.map((r) => [String(r), r])).values()].map((r) => new RegExp(r.source, `${r.flags}g`));
  if (all.length < 2) return true;
  const reach = (STRETCH + LONGEST_WORD) * (all.length - 1);
  const allIn = (first, after) => {
    const met = new Set([first]);
    for (let at = 0; met.size < all.length; ) {
      let next = null;
      for (const r of all) {
        r.lastIndex = at;
        const m = r.exec(after);
        if (m?.[0] && m.index <= at + STRETCH && !(next && next.m.index <= m.index)) next = { r, m };
      }
      if (!next) return false;
      met.add(next.r);
      at = next.m.index + next.m[0].length;
    }
    return true;
  };
  return all.some((first) => [...text.matchAll(first)].some((m) => ahead(text, m.index + m[0].length, reach).some((t) => allIn(first, t))));
}

/**
 * The words by which `text` could hold a match of one of `items`, a rule's sources: all that every form the rule
 * matches has, in any order, since `req["query"]` and `const { query } = req` are request data as well. Null where
 * it could hold none. With `near`, for text semgrep did not read, the source's own words stand close together.
 */
export function wordsHeld(items, text, { near = false } = {}) {
  const read = unescaped(text);
  for (const { call, around } of needsIn(items)) {
    const found = [...call, ...around].map((r) => r.exec(read)?.[0]);
    if (found.every((w) => w != null) && (!near || together(call, read))) return [...new Set(found)];
  }
  return null;
}

/**
 * The lines of `text` where a call of one of `items`, a rule's sinks, could stand in one of `spans`, the parts
 * semgrep did not read, or near one: where its words stand in the pattern's order, each close to the one before.
 *
 * Without `spans` semgrep read nothing of the file, and the lines are those with the name of what is called where
 * the call's other words are anywhere in the file. `import subprocess as sp` can stand far above `sp.run(c, …,
 * shell=True)`, and nobody else says that such a call was not read.
 *
 * `defines` says of a place in `text` whether the name there is that of a function where it is defined, and no call.
 */
export function linesHeld(items, text, spans = null, defines = () => false) {
  const lines = new Set();
  const parts = [];
  for (const [start, end] of spans || [[0, text.length]]) {
    let from = Math.max(0, start - MARGIN);
    while (from > 0 && /\w/.test(text[from - 1])) from--; // not in the middle of a word
    const to = Math.min(text.length, end + MARGIN);
    if (parts.length && from <= parts.at(-1)[1]) parts.at(-1)[1] = Math.max(parts.at(-1)[1], to);
    else parts.push([from, to]);
  }
  const whole = unescaped(text);
  for (const { call, around, types, name } of needsIn(items)) {
    if (!call.length || ![...around, ...(spans ? [] : call)].every((r) => r.test(whole))) continue;
    // Any method of a variable of that type: where one is called, or the type is named where that is not told.
    const variables = types.flatMap((t) => [...whole.matchAll(new RegExp(`(?<![\\w])${t}\\s+(\\w+)|(\\w+)\\s*:\\s*${t}(?![\\w])`, "g"))].map((m) => m[1] || m[2]));
    const [first, ...others] = variables.length ? [new RegExp(`(?<![\\w])(?:${[...new Set(variables)].join("|")})\\s*\\.\\s*\\w+\\s*\\(`)] : spans ? call : [name];
    const then = others.length && new RegExp(`^${others.map((r) => `[\\s\\S]{0,${STRETCH}}?(?:${r.source})`).join("")}`, others.some((r) => r.flags) ? "i" : "");
    for (const [from, to] of parts) {
      const part = unescaped(text.slice(from, to));
      const read = part + unescaped(text.slice(to, to + FURTHEST));
      const before = text.slice(0, from).split("\n").length;
      const placed = part.length === to - from;
      for (const m of part.matchAll(new RegExp(first.source, `${first.flags}g`))) {
        if (then && !ahead(read, m.index + m[0].length, (STRETCH + LONGEST_WORD) * others.length).some((t) => then.test(t))) continue;
        if (placed && defines(from + m.index)) continue;
        lines.add(before + part.slice(0, m.index).split("\n").length - 1);
      }
    }
  }
  return [...lines].sort((a, b) => a - b);
}

const DEFINES = {
  python: /(?<![\w.])def[ \t]+$/,
  ruby: /(?<![\w.])def[ \t]+(?:self\.)?$/,
  javascript: /(?<![\w.$])function(?:[ \t]+|[ \t]*\*[ \t]*)$/,
  typescript: /(?<![\w.$])function(?:[ \t]+|[ \t]*\*[ \t]*)$/,
  php: /(?<![\w$>:])function[ \t]+&?[ \t]*$/i,
  go: /(?<![\w.])func[ \t]+(?:\([\w \t*.[\],]*\)[ \t]*)?$/,
  kotlin: /(?<![\w.])fun[ \t]+$/,
  rust: /(?<![\w.])fn[ \t]+$/,
};
const NO_TYPE = /(?<!\w)(?:else|return|do|case|goto|throw|new|await|yield|co_return|co_yield|co_await|delete|typeof|sizeof)(?!\w)/;

/**
 * For linesHeld: whether the name at a place in `code` is that of a function where it is defined. A language with a word
 * for that has it just before, on the same line. In the others it is where semgrep placed a function, `functions` as [start, end], with
 * nothing but the words of a type before its name.
 */
export function definitions(code, lang, functions) {
  if (DEFINES[lang]) return (at) => DEFINES[lang].test(code.slice(Math.max(0, at - 200), at));
  const names = new Set();
  for (const [start, end] of functions) {
    const head = /^((?:[A-Za-z_]\w*[\s*]+)+)[A-Za-z_]\w*\s*\(/.exec(code.slice(start, end))?.[1];
    if (head && !NO_TYPE.test(head)) names.add(start + head.length);
  }
  return (at) => names.has(at);
}

/** Whether a name in `code` is written with an escape, as `qu\\u0065ry`. */
export const hasEscapedName = (code) => new RegExp(`[\\w$]${ESCAPE.source}|${ESCAPE.source}[\\w$]`).test(withoutStrings(code));

// ---------------------------------------------------------------------------------------------
// Whether all that could reach a dangerous call was reported
// ---------------------------------------------------------------------------------------------

/** `text` without what its strings say, but for the values they are given: `${x}`, `#{x}`, `{x}` and `$x`. */
function withoutStrings(text) {
  return text.replace(/"(?:[^"\\]|\\[\s\S])*"|'(?:[^'\\]|\\[\s\S])*'|`(?:[^`\\]|\\[\s\S])*`/g, (s) => {
    const inside = s.slice(1, -1);
    // Where a brace is left without its other half it is not told where a value ends, and every word is one.
    if (/[{}]/.test(inside.replace(/\{[^{}]*\}/g, ""))) return ` ${inside} `;
    return ` "" ${[...inside.matchAll(/\{([^{}]*)\}|(\$[\p{L}_]\w*)/gu)].map((m) => `; ${m[1] ?? m[2]} ${m[2] ? `; ${m[2].slice(1)}` : ""}`).join("")} `;
  });
}

/**
 * What a rule for helpers left unread at one dangerous call: "none", "maybe" or "open". `value` is the text
 * at the call, `params` the parameters it was reported for there, `scope` the text of the function, or of the
 * file where that is not known.
 *
 * A function around the call, however far out, or a variable outside all of them shows as a name in the value,
 * or in what is given to one. "maybe" is where such a name is only what a method is called on. "none" is only for
 * where that could be told of every mention of every name (given-to.mjs), in `lang`, the language of both.
 */
export function leftAt(value, params, scope, lang = "javascript") {
  if (!params.size) return "open";
  const known = (names) => [...names].every((n) => params.has(n));
  const at = readAs(value, lang);
  const list = readAs(scope, lang);
  if (!at || !list) return "open";
  const names = namesOf(at);
  // A function that was itself given to the code can give back anything.
  const gives = (called) => [...called].some((n) => !params.has(n) && isGiven(n, list, lang));
  if (!known(names.values) || !known(names.receivers) || gives(names.called)) return "open";
  let maybe = false;
  // Those it is given, and those these are given in turn.
  const asked = new Set([...names.values, ...names.receivers, ...names.called].filter((n) => params.has(n)));
  for (const name of asked) {
    const given = givenTo(name, list, lang);
    if (!given) return "open";
    for (const part of given) {
      const from = namesOf(part);
      if (!known(from.values) || gives(from.called)) return "open";
      if (!known(from.receivers)) maybe = true;
      for (const n of [...from.values, ...from.receivers, ...from.called]) if (params.has(n)) asked.add(n);
    }
  }
  return maybe ? "maybe" : "none";
}

// The functions of a file are asked about many times over.
const lastRead = new Map();
function readAs(text, lang) {
  const key = `${lang} ${text}`;
  const had = lastRead.get(key);
  if (had !== undefined) return had;
  const list = wordsOf(text, lang);
  if (lastRead.size > 15) lastRead.delete(lastRead.keys().next().value);
  lastRead.set(key, list);
  return list;
}

// ---------------------------------------------------------------------------------------------
// Asked of a project
// ---------------------------------------------------------------------------------------------

const idOf = (x) => String(x.check_id).split(".").pop();
const FILES_PER_SEARCH = 200;

/**
 * Searches a project for request data and dangerous calls.
 *
 * `files` are those the scan reads; `aside` those it was told not to (a fixture's), and `unsearched` those it
 * cannot give to Semgrep, which can hold request data all the same. `textOf(file)` is a file's text as it is
 * scanned, or null. `scan(files, rules)` runs Semgrep: { doc }, or anything else where it did not finish.
 */
export function unreadIn({ taint, files, aside = [], unsearched = [], partRead = new Map(), textOf, scriptOf, scan }) {
  const byId = new Map(taint.map((r) => [r.id, r]));
  const sources = (r) => r["pattern-sources"];
  const present = new Map();

  // The searches Semgrep ran out of time on, by file. Where that is more than one it is the file itself that it
  // does not get through in the time a rule has, whatever it is asked, and its text is what tells, as it would
  // after waiting that long again.
  const outOfTime = new Map();
  const tooSlow = (f) => outOfTime.get(f)?.size > 1;
  const searchFor = (these, searches) => {
    const listOf = new Map(searches.map((s) => [s.id, JSON.stringify(s["pattern-either"])]));
    const r = scan(these, searches);
    for (const e of r.doc?.errors || []) {
      if ([e.type].flat()[0] !== "Timeout" || !e.path) continue;
      const list = listOf.get(String(e.rule_id).split(".").pop());
      if (list) (outOfTime.get(e.path) || outOfTime.set(e.path, new Set()).get(e.path)).add(list);
    }
    return r;
  };

  // A file's text without its comments: what stands in one is no code.
  const codes = new Map();
  const codeOf = (f) => {
    if (!codes.has(f)) codes.set(f, withoutComments(textOf(f), LANG_OF_EXT[path.extname(f)]));
    return codes.get(f);
  };

  /**
   * Whether the text of any of `these` could hold request data of `rule`: the first that could, as { file, names }
   * or { file, why }, with `more`, how many others could.
   */
  function inText(rule, these) {
    const could = (file) => {
      const text = textOf(file);
      if (text == null) return { file, why: "it could not be read as text" };
      const names = wordsHeld(sources(rule), codeOf(file), { near: true });
      if (names) return { file, names };
      const js = rule.languages.includes("javascript");
      const errors = partRead.get(file);
      if (js && hasEscapedName(errors?.every(readInPart) ? skippedText(errors, text) : text)) return { file, why: "a name in it is written with an escape" };
      return null;
    };
    const [first, ...others] = [...these].sort().map(could).filter(Boolean);
    return first ? { ...first, more: others.length } : null;
  }

  function search(rule) {
    const mine = (f) => rule.languages.includes(LANG_OF_EXT[path.extname(f)]);
    // Those semgrep is not given, or did not read all of, are told by their text alone.
    const byText = [...unsearched, ...partRead.keys()].filter(mine);
    const held = [];
    // Those that hold the words, and that a search did not get through: what they hold is not known.
    const unfinished = [];
    for (const f of [...files, ...aside].filter(mine)) {
      const text = textOf(f);
      const slow = tooSlow(f);
      if (text == null || slow) byText.push(f);
      // Semgrep decides what this one holds, however far apart the words stand.
      if (text != null && wordsHeld(sources(rule), text)) (slow ? unfinished : held).push(f);
    }
    const { rules } = searchRules([rule], sources, ["source"]);
    for (let i = 0; i < held.length; i += FILES_PER_SEARCH) {
      const these = held.slice(i, i + FILES_PER_SEARCH);
      const { doc } = searchFor(these, rules);
      const x = doc?.results?.[0];
      if (x) return { file: x.path, line: x.start.line };
      const wrong = new Map(unreadOf(doc?.errors));
      byText.push(...these.filter((f) => !doc || wrong.has(f)));
      const done = new Set(doc && [...wrong.keys()].every((f) => these.includes(f)) && !doc.errors?.some((e) => !e.path) ? doc.paths?.scanned : []);
      unfinished.push(...these.filter((f) => !done.has(f) || (wrong.has(f) && !wrong.get(f).every(readInPart))));
    }
    const told = inText(rule, new Set(byText));
    if (told || !unfinished.length) return told;
    return { file: unfinished.sort()[0], why: "the search for it did not finish there", more: unfinished.length - 1 };
  }

  /**
   * The request data that rule `id` knows and that a file of the project, in the rule's language, holds or could
   * hold: { file, line } where semgrep found it, { file, names } or { file, why } where only its text tells.
   */
  function inProject(id) {
    const rule = byId.get(id);
    const key = JSON.stringify([rule.languages, sources(rule)]);
    if (!present.has(key)) present.set(key, search(rule));
    return present.get(key);
  }

  /**
   * Finds where the functions of `these` start and end, once for each, in a search of its own: what goes wrong in it
   * says nothing of the calls.
   */
  function placeFunctions(these) {
    const unplaced = [];
    for (const f of these.filter((x) => !functions.has(x))) {
      if (!FUNCTIONS[LANG_OF_EXT[path.extname(f)]] || textOf(f) == null || muchInFunctions(textOf(f), LANG_OF_EXT[path.extname(f)])) functions.set(f, null);
      else unplaced.push(f);
    }
    if (!unplaced.length) return;
    const { doc } = searchFor(unplaced, [...new Set(unplaced.map((f) => LANG_OF_EXT[path.extname(f)]))].map(functionRule));
    for (const f of unplaced) {
      const through = doc?.paths?.scanned?.includes(f) && !(doc.errors || []).some((e) => (!e.path || e.path === f) && !readInPart(e));
      functions.set(f, through ? (doc.results || []).filter((x) => x.path === f).map((x) => ({ start: x.start.offset, end: x.end.offset, from: x.start.line, to: x.end.line })) : null);
    }
  }

  /**
   * The calls each of `rules` takes for dangerous in each of `these` files, and which of the rules has request
   * data in the file itself: Map of file to { calls: Map of id to [{ start, end, line }], sources: Set of id,
   * told: Set of id }. A call with no start is one the text could hold where Semgrep did not read it. `told` are
   * the rules whose calls in the file are all in `calls`: Semgrep read the whole file for them, and said so.
   */
  // Where the functions of a file start and end, or null where a search for them did not get through it.
  const functions = new Map();
  function callsIn(these, rules, sourcesOf = sources) {
    const out = new Map(these.map((f) => [f, { calls: new Map(), sources: new Set(), told: new Set() }]));
    const { rules: searches, meaning } = searchRules(rules, sourcesOf);
    const given = these.filter((f) => !tooSlow(f));
    const { doc } = given.length ? searchFor(given, searches) : {};
    placeFunctions(given.filter((f) => !tooSlow(f)).filter((f) => !doc || (doc.errors || []).some((e) => !e.path || e.path === f) || doc.results?.some((x) => x.path === f && meaning.get(idOf(x))?.kind === "sink")));
    const note = (f, id, call) => {
      const { kind, ids } = meaning.get(id);
      const of = out.get(f);
      for (const i of ids) {
        if (kind === "source") of.sources.add(i);
        else (of.calls.get(i) || of.calls.set(i, []).get(i)).push(call);
      }
    };
    // A file semgrep did not read all of: request data by the words in it, and a call only where semgrep placed
    // none for the rule.
    const fromText = (f, errors) => {
      const text = textOf(f);
      const lang = LANG_OF_EXT[path.extname(f)];
      const defines = text == null ? null : definitions(codeOf(f), lang, (functions.get(f) || []).map((x) => [charOffset(text, x.start), charOffset(text, x.end)]));
      const spans = text != null && errors?.every(readInPart) ? skippedSpans(errors, text) : null;
      for (const s of searches.filter((s) => s.languages.includes(lang))) {
        const { kind, ids } = meaning.get(s.id);
        const items = s["pattern-either"];
        if (text == null) note(f, s.id, {});
        else if (kind === "source") wordsHeld(items, codeOf(f), { near: true }) && note(f, s.id);
        else if (!ids.some((i) => out.get(f).calls.has(i))) for (const line of linesHeld(items, codeOf(f), spans, defines)) note(f, s.id, { line });
      }
    };
    for (const f of doc ? these.filter((f) => !given.includes(f)) : these) fromText(f);
    for (const x of doc?.results || []) if (out.has(x.path)) note(x.path, idOf(x), { start: x.start.offset, end: x.end.offset, line: x.start.line });
    for (const [f, errors] of unreadOf(doc?.errors)) if (out.has(f)) fromText(f, errors);
    // Anything Semgrep says went wrong leaves it open: in one of these files for that file, and anywhere else for all.
    const wrong = doc?.errors || [];
    if (doc && wrong.every((e) => out.has(e.path))) {
      const withError = new Set(wrong.map((e) => e.path));
      const asked = [...meaning.values()].filter((m) => m.kind === "sink").flatMap((m) => m.ids);
      for (const f of doc.paths?.scanned || []) if (out.has(f) && !withError.has(f)) for (const id of asked) out.get(f).told.add(id);
    }
    return out;
  }

  /**
   * What rule `r` left unread in `file` at `calls`, given the `results` it reported there: { stop, note }, the
   * calls request data could reach unseen, and those to be read by a person where no such data was found. Where
   * `cut` is given, the functions semgrep stopped early in, a call that none of them could hold was read. `others`
   * are those of them that a look without the rules for parameters stopped in as well, or null for no such look.
   * `follows` is whether the rule follows a function's parameters, and not request data itself; `base` the
   * project's rule it is made from, and `here` whether that one has request data in this file.
   */
  function leftIn(file, { base, follows, here, cut = null, others = null }, all, results) {
    // That look is one of the rule itself, where it follows no parameters.
    const calls = all.filter(inCut(!follows && others ? others : cut, functions.get(file)));
    const at = (x) => `${x.start.offset}:${x.end.offset}`;
    const said = new Map();
    for (const x of results) (said.get(at(x)) || said.set(at(x), new Set()).get(at(x))).add(String(x.extra?.message || "").split(SEP)[2]);
    const text = textOf(file);
    const lang = LANG_OF_EXT[path.extname(file)];
    // Nothing reaches a call that is given only strings and numbers.
    const varies = calls.filter((c) => text == null || c.start == null || (readAs(valueOf(text, c, lang), lang)?.some((x) => x.k === "word") ?? true));
    if (!follows) {
      const unsaid = varies.filter((c) => !said.has(`${c.start}:${c.end}`));
      return here ? { stop: unsaid, note: [] } : { stop: [], note: unsaid };
    }
    const open = [];
    const maybe = [];
    for (const c of varies) {
      const params = said.get(`${c.start}:${c.end}`) || new Set();
      if (cut && others && params.size && text != null && allReported(file, text, c, params, cut, others)) continue;
      const how = !params.size || text == null ? "open" : leftAt(valueOf(text, c, lang), params, scopeOf(file, text, charOffset(text, c.start), params), lang);
      if (how !== "none") (how === "open" ? open : maybe).push(c);
    }
    if (open.length && inProject(base)) return { stop: open, note: maybe };
    return { stop: [], note: [...open, ...maybe] };
  }

  /**
   * Whether a rule that follows parameters has nothing more to say of a call in a C function: each parameter was
   * reported there. C has no function inside another that could hold more, and what the other rules look for is for
   * them to say, so none of them may have stopped in it. Not for a header, which can be C++.
   */
  function allReported(file, text, c, params, cut, others) {
    if (c.start == null || path.extname(file) !== ".c") return false;
    const all = functions.get(file) || [];
    const [own] = all.filter((f) => f.start <= c.start && c.end <= f.end).sort((a, b) => a.end - a.start - (b.end - b.start));
    if (!own || all.some((f) => f !== own && f.start <= own.end && f.end >= own.start && !(f.start === own.start && f.end === own.end))) return false;
    const here = [...cut].filter(([, name]) => name != null && own.start <= name && name < own.end);
    if (here.length !== 1 || others.has(here[0][0])) return false;
    const names = cParameters(codeOf(file), charOffset(text, here[0][1]), [charOffset(text, own.start), charOffset(text, own.end)]);
    return Boolean(names?.every((n) => params.has(n)));
  }

  // Semgrep ends a template string before the backtick that closes it, and the brace of a value it ends with.
  function valueOf(text, c, lang) {
    const end = charOffset(text, c.end);
    const from = charOffset(text, c.start);
    const value = text.slice(from, end);
    // And it ends one of several strings that C puts together inside the last of them.
    const strings = (lang === "c" || lang === "cpp") && STRINGS.exec(text.slice(from, from + FURTHEST))?.[0];
    if (strings && strings.length > value.length) return strings;
    const open = value.replace(/\\[\s\S]/g, "").split("`").length % 2 === 0;
    return open ? value + (/^\s*\}?`/.exec(text.slice(end, end + 200))?.[0] || "") : value;
  }

  const takes = (param, name) => readAs(param, "javascript")?.some((x) => x.k === "word" && x.v === name);

  // The functions around the call that have those parameters, or the whole file where that is not known.
  function scopeOf(file, text, at, params) {
    const around = (scriptOf(file)?.functions || []).filter((f) => f.from <= at && at < f.to);
    const named = [...params].map((p) => around.filter((f) => f.params.some((q) => takes(q, p))).sort((a, b) => a.to - a.from - (b.to - b.from))[0]);
    return named.every(Boolean) ? named.map((f) => text.slice(f.from, f.to)).join("\n;") : text;
  }

  return { inProject, callsIn, leftIn };
}

/**
 * Those of `rules`, which follow data, that can report something in a file of `held`, what `callsIn` gives of each:
 * the ones with a dangerous call there, and every one for which it is not told that there is none. A rule for
 * helpers looks for the calls of the rule it is made from.
 */
export const rulesFor = (rules, held) =>
  rules.filter((r) => {
    const base = r.id.replace(/--summary$/, "");
    return held.some(({ calls, told }) => calls.has(base) || !told.has(base));
  });

/** The errors that name a file, by file: those of one read in part, and those of one that was not read. */
export function unreadOf(errors) {
  const by = new Map();
  for (const e of errors || []) if (e.path && String([e.type].flat()[0]) !== "Fixpoint timeout" && (readInPart(e) || lostBy(e) || e.level)) (by.get(e.path) || by.set(e.path, []).get(e.path)).push(e);
  return [...by];
}

const listed = (names, most = 10) => names.slice(0, most).join(", ") + (names.length > most ? `, +${names.length - most} more` : "");

/**
 * One advisory for all the calls that were not followed to the end and that no request data was found for, and
 * one, which factory mode stops on, for those in a project that does hold request data.
 * `notes` maps a file's name to { calls: Map of category to a Set of lines, languages: Set, found, others, built },
 * `found` where the project does hold request data and only what a method was called on is unread, `built` where
 * the file looks minified or generated (sast-lost.mjs), which says how to have it read, and `others`
 * where rules for other calls ran out of time on the file, and no search told whether it holds any. `tracked`
 * names the folders no check reads that hold code in those languages the project keeps in git.
 * `notListed` is why git could not tell that, and `tracked` is then every folder no check reads.
 */
export function unreadAdvisory(notes, tracked = [], notListed = null) {
  const say = (these) =>
    listed(
      [...these].sort(([a], [b]) => (a < b ? -1 : 1)).map(([file, { calls }]) => {
        // In the same order whichever pass came to a call first, as the time each took decides that.
        const inOrder = [...calls].sort(([a], [b]) => a.localeCompare(b, "en"));
        const kinds = inOrder.map(([category, lines]) => `${category}${lines.size ? ` at line ${listed([...lines].sort((a, b) => a - b), 5)}` : ""}`);
        return `${file} (${kinds.join("; ")})`;
      })
    );
  const none = [...notes].filter(([, n]) => !n.found);
  const found = [...notes].filter(([, n]) => n.found);
  const others = (these) => {
    const late = these.filter(([, n]) => n.others).map(([file]) => file).sort();
    return late.length ? ` These are not all the calls there may be: rules for other kinds of calls ran out of time on ${listed(late)}, so calls of those kinds in ${late.length > 1 ? "these files" : "this file"} may be unread as well.` : "";
  };
  const languages = [...new Set(none.flatMap(([, n]) => [...n.languages]))].sort().join(", ");
  // Rules can know different forms, so the sentence is about those whose calls are named.
  const rules = new Set(none.flatMap(([, n]) => [...n.languages].flatMap((l) => [...n.calls.keys()].map((c) => `${l} ${c}`)))).size > 1 ? "those rules know" : "that rule knows";
  const names = listed([...tracked].sort(), 5);
  const folders = !tracked.length ? "" : notListed ? `; not searched, as no check reads them: ${names}, and whether the project keeps code there could not be told (${notListed})` : `; not searched, as no check reads them, but in the project's git: ${names}`;
  const fix = () => {
    const of = (built) => found.filter(([, n]) => Boolean(n.built) === built).map(([file]) => file).sort();
    const [built, own] = [of(true), of(false)];
    const split = `split the longest functions, or move them to files of their own, and run again.`;
    if (!built.length) return `To fix: ${split}`;
    // The warning is about the files that look built, so it names them where "this file" could be another.
    const warning = built.length === 1 && !own.length ? WARNING : WARNING.replace("this file", () => listed(built)).replace("read it", built.length === 1 ? "read it" : "read them");
    if (!own.length) return `To fix: ${built.length === 1 ? "it" : "they"} ${builtSteps(built)} ${warning}`;
    return `To fix: in ${listed(own)}, ${split} ${listed(built)} ${builtSteps(built)} ${warning}`;
  };
  return [
    ...(none.length
      ? [`sast: semgrep stopped early in ${none.length} file(s), so what reaches these calls was not followed to the end: ${say(none)}. No request data in a form ${rules} was found in this project's ${languages}${folders}. If a framework hands it over in another form, have someone read these calls.${others(none)}`]
      : []),
    ...(found.length
      ? [`sast: semgrep stopped early in ${found.length} file(s), so what reaches these calls was followed only in part: ${say(found)}. The function around each call was read, and what its value is built with was not. Have someone read these calls.${others(found)} ${fix()}`]
      : []),
  ];
}
