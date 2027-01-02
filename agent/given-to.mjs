// What a name is given in a piece of source, for sast-unread.mjs: whether all that could reach a dangerous call
// was reported there.
//
// The answer that matters is "nothing else", since the call is then not named. So it is only given where every
// mention of the name is one that is known here: a place that reads it, or an assignment whose value was read
// whole. A form nobody thought of, a string that does not end or a bracket without its other half is "cannot be
// told" (null), and never "nothing".
//
// It is not a parser. The source is read into words, strings, brackets and signs, with comments left out and with
// what a string is given (`${x}`, `#{x}`, `{x}`, `$x`) kept as words. Each mention is then judged by what stands
// around it.
//
// It asks what the rules would have asked of the same source, read to its end: a call is named for what they would
// have said, and not for more.

import { jsComments, maskedJs } from "./literals.mjs";

const SLASHES = { line: ["//"], block: true };
// `ends`: what a line break ends: every statement (but in brackets), one that could end there, or none.
// `commas`: `a, b = c` gives each. `typed`: `name: type = value`. `inside`: how a string is given a value.
const LANGUAGES = {
  python: { line: ["#"], triple: ['"""', "'''"], quotes: "\"'", ends: "always", commas: true, typed: true },
  go: { ...SLASHES, quotes: "\"'", raw: "`", ends: "could", commas: true },
  ruby: { line: ["#"], quotes: "\"'`", multiline: true, ends: "could", commas: true, inside: { '"': ["#{"], "`": ["#{"] } },
  php: { line: ["//", "#"], block: true, quotes: "\"'`", multiline: true, ends: "never", inside: { '"': ["{$", "${", "$"], "`": ["{$", "${", "$"] } },
  java: { ...SLASHES, triple: ['"""'], quotes: "\"'", ends: "never" },
  csharp: { ...SLASHES, triple: ['"""'], quotes: "\"'", ends: "never" },
  kotlin: { ...SLASHES, nested: true, triple: ['"""'], quotes: "\"'", ends: "could", typed: true, inside: { '"': ["${", "$"] } },
  rust: { ...SLASHES, nested: true, quotes: '"', multiline: true, ends: "never", typed: true },
  c: { ...SLASHES, quotes: "\"'", ends: "never", fills: true },
  cpp: { ...SLASHES, quotes: "\"'", ends: "never", fills: true },
  javascript: { ends: "could", typed: true, js: true },
  typescript: { ends: "could", typed: true, js: true },
};

// Longest first. Those of one language only are taken apart in the others.
const SIGNS = (
  ">>>= === !== **= <<= >>= >>> &&= ||= ??= ... <=> ..= ..< -> => == != <= >= && || ?? ?. :: := += -= *= /= %= &= |= ^= << >> ** ++ -- .."
).split(" ");
const SIGNS_OF = { php: ["?->", ".=", "?:"], kotlin: ["!!", "?:"], ruby: ["&.", "=~"], python: ["//=", "//", "@="], go: ["<-", "&^="] };
const ASSIGNS = new Set("= := += -= *= /= %= **= &= |= ^= <<= >>= >>>= &&= ||= ??= .= //= @= &^=".split(" "));
const ACCESS = new Set([".", "?.", "->", "?->", "&.", "::"]);
const CLOSES = { "(": ")", "[": "]", "{": "}" };
const WORDS = new Set("true false null undefined None nil True False new typeof await void in of instanceof not and or if else return NULL nullptr".split(" "));

const IDENT = /[\p{L}_$][\p{L}\w$]*/uy;
const NUMBER = /\d[\w.]*/y;
const at = (re, text, i) => ((re.lastIndex = i), re.exec(text)?.[0]);

const sign = (v) => ({ k: "sign", v });
const word = (v) => ({ k: "word", v });
const STRING = { k: "string", v: '""' };
const LINE = { k: "line", v: "\n" };

/** JavaScript, whose strings, comments and regular expressions maskedJs has blanked. */
function readJs(text) {
  const masked = maskedJs(text) ?? maskedJs(text, { jsx: true });
  if (masked == null) return null;
  const out = [];
  // What each open brace is: a value given to a template, or one of the code.
  const open = [];
  for (let i = 0; i < masked.length; ) {
    const ch = masked[i];
    if (open.at(-1) === "`" && ch !== "`") {
      if (ch === "$" && masked[i + 1] === "{") {
        out.push(sign("+"), sign("("));
        open.push("${");
        i += 2;
      } else i++;
    } else if (ch === "`") {
      if (open.at(-1) === "`") open.pop();
      else {
        open.push("`");
        out.push(STRING);
      }
      i++;
    } else if (ch === "}" && open.at(-1) === "${") {
      open.pop();
      out.push(sign(")"));
      i++;
    } else if (ch === '"' || ch === "'") {
      const end = masked.indexOf(ch, i + 1);
      if (end < 0) return null;
      out.push(STRING);
      i = end + 1;
    } else {
      if (ch === "{") open.push("{");
      if (ch === "}") open.pop();
      i = plain(masked, i, out, "javascript");
    }
  }
  return open.length ? null : out;
}

/** One word, number, line break or sign of `text` at `i`, put in `out`; where the next one starts. */
function plain(text, i, out, lang) {
  if (text[i] === "\n") {
    out.push(LINE);
    return i + 1;
  }
  if (/\s/.test(text[i])) return i + 1;
  const name = at(IDENT, text, i);
  if (name) {
    out.push(lang === "go" && name === "range" ? sign(name) : word(name));
    return i + name.length;
  }
  const number = at(NUMBER, text, i);
  if (number) {
    // `1..n` and `1.upto` end before the point.
    const n = /^\d[\w]*(?:\.\d\w*)?/.exec(number)[0];
    out.push({ k: "number", v: n });
    return i + n.length;
  }
  const v = [...(SIGNS_OF[lang] || []), ...SIGNS].find((s) => text.startsWith(s, i)) || text[i];
  // PHP's point joins two strings.
  // `tight`: with nothing before it, as in Ruby's `a.empty?`, which is no `a ? b : c`.
  out.push({ ...sign(lang === "php" && v === "." ? "+" : v), tight: /\S/.test(text[i - 1] || " ") });
  return i + v.length;
}

/**
 * The other languages. Null where a string or a comment does not end as the language ends it. `comments`, when
 * given, is filled with where each comment stands, as [from, to], but for Ruby's `=begin`.
 */
function readCode(text, lang, comments = null) {
  const is = LANGUAGES[lang];
  const out = [];
  const n = text.length;
  // Where the text of the here-documents that this line starts ends.
  let after = 0;
  const lastIs = (re) => out.length > 0 && re.test(out.at(-1).v);
  // Whether what stands before is a value, so that a slash divides it.
  const operand = () => out.length > 0 && (["number", "string"].includes(out.at(-1).k) || lastIs(/^[)\]}]$/) || (out.at(-1).k === "word" && !WORDS.has(out.at(-1).v) && !/^(?:when|unless|while|until|puts|elsif|then|do)$/.test(out.at(-1).v)));
  const given = (names) => names.forEach((v) => out.push(sign("+"), word(v)));

  // Code up to the brace that closes a value a string is given.
  const value = (i) => {
    out.push(sign("+"), sign("("));
    const end = code(i, true);
    out.push(sign(")"));
    return end;
  };
  // A string from `i`, past its opening quote, to `close`.
  const string = (i, close, { ways = [], escapes = true, lines = false, twice = false, words = false }) => {
    out.push(STRING);
    const from = i;
    for (;;) {
      if (i < 0 || i >= n) return -1;
      if (escapes && text[i] === "\\") {
        i += 2;
        continue;
      }
      if (twice && text.startsWith(close + close, i)) {
        i += 2 * close.length;
        continue;
      }
      if (text.startsWith(close, i)) break;
      if (text[i] === "\n" && !lines) return -1;
      const way = ways.find((w) => text.startsWith(w, i));
      if (way === "{" && text[i + 1] === "{") i += 2;
      else if (way === "$") {
        IDENT.lastIndex = i + (lang === "kotlin" ? 1 : 0);
        const name = IDENT.exec(text)?.[0];
        if (name && name !== "$") given([name]);
        i += Math.max(1, (name?.length || 0) + (lang === "kotlin" ? 1 : 0));
      } else if (way === "{$") i = value(i + 1);
      else if (way) i = value(i + way.length);
      else i++;
    }
    // A string another function gives its values, by the names in it.
    if (words) for (const m of text.slice(from, i).matchAll(/\{([^{}]*)\}/g)) given(m[1].match(/[\p{L}_][\p{L}\w]*/gu) || []);
    return i + close.length;
  };
  // A text of its own lines, from the line after `i` to one that holds only `name`.
  const document = (i, name, inside) => {
    const start = Math.max(after, text.indexOf("\n", i) + 1);
    const end = new RegExp(`^[ \\t]*${name}(?![\\p{L}\\w])`, "mu");
    const m = start > 0 && end.exec(text.slice(start));
    if (!m) return -1;
    const [stop, was] = [start + m.index, i];
    if (!inside) out.push(STRING);
    else {
      const read = readString(text.slice(start, stop), lang);
      if (!read) return -1;
      out.push(...read);
    }
    after = stop + m[0].length;
    return was;
  };

  function code(i, inValue = false) {
    let depth = 0;
    while (i >= 0 && i < n) {
      const ch = text[i];
      const next = text[i + 1];
      if (ch === "\n" && after > i) {
        out.push(LINE);
        i = after;
        continue;
      }
      if (inValue && ch === "{") depth++;
      if (inValue && ch === "}" && depth-- === 0) return i + 1;
      if (ch === "\\" && (next === "\n" || next === "\r")) {
        i = text.indexOf("\n", i) + 1;
        continue;
      }
      const lineStart = i === 0 || text[i - 1] === "\n";
      if (is.line.some((l) => text.startsWith(l, i)) && !(lang === "php" && next === "[") && !(lang === "python" && ch === "/")) {
        const end = text.indexOf("\n", i);
        const tag = lang === "php" ? text.indexOf("?>", i) : -1;
        const from = i;
        i = Math.min(...[end, tag].filter((x) => x >= 0), n);
        comments?.push([from, i]);
        continue;
      }
      if (is.block && ch === "/" && next === "*") {
        let open = 1;
        const from = i;
        for (i += 2; open > 0; ) {
          const end = text.indexOf("*/", i);
          if (end < 0) return -1;
          const more = is.nested ? text.indexOf("/*", i) : -1;
          if (more >= 0 && more < end) [open, i] = [open + 1, more + 2];
          else [open, i] = [open - 1, end + 2];
        }
        comments?.push([from, i]);
        continue;
      }
      if (lang === "ruby" && lineStart && text.startsWith("=begin", i)) {
        const end = text.indexOf("\n=end", i);
        if (end < 0) return -1;
        i = end + 5;
        continue;
      }
      if (lang === "ruby" && lineStart && /^__END__\s/.test(text.slice(i, i + 8))) return n;
      if (lang === "csharp" && ch === "#" && !text.slice(text.lastIndexOf("\n", i - 1) + 1, i).trim()) {
        const end = text.indexOf("\n", i);
        i = end < 0 ? n : end;
        continue;
      }
      if (lang === "php" && ch === "?" && next === ">") {
        out.push(sign(";"));
        i = tagAt(i);
        continue;
      }
      // Here-documents: `<<~SQL` in Ruby, `<<<SQL` in PHP.
      const here = lang === "ruby" ? /^<<[~-]?(["'`]?)([A-Z_]\w*)\1/.exec(text.slice(i, i + 80)) : lang === "php" ? /^<<<[ \t]*(["']?)([A-Za-z_]\w*)\1/.exec(text.slice(i, i + 80)) : null;
      if (here && !(lang === "ruby" && operand() && text[i + 2] !== "~" && text[i + 2] !== "-")) {
        i = document(i + here[0].length, here[2], here[1] !== "'");
        // PHP's ends the line it starts on.
        if (i >= 0 && lang === "php") i = after;
        continue;
      }
      if (lang === "ruby") {
        const list = !operand() || /\s/.test(text[i - 1] || " ") ? /^%([wWiIqQrx]?)([([{<|!/])/.exec(text.slice(i, i + 3)) : null;
        if (list && !(operand() && !list[1])) {
          const [o, c] = [list[2], { "(": ")", "[": "]", "{": "}", "<": ">" }[list[2]] || list[2]];
          let d = 1;
          let j = i + list[0].length;
          for (; j < n && d > 0; j++) {
            if (text[j] === "\\") j++;
            else if (text[j] === c) d--;
            else if (text[j] === o) d++;
          }
          if (d > 0) return -1;
          const read = readString(text.slice(i + list[0].length, j - 1), lang);
          if (!read) return -1;
          out.push(...read);
          i = j;
          continue;
        }
        if (ch === "/" && (!operand() || (out.at(-1).k === "word" && /\s/.test(text[i - 1]) && !/\s/.test(next)))) {
          i = string(i + 1, "/", { ways: ["#{"] });
          continue;
        }
        const char = !operand() && /^\?(?:\\?[^\s\w]|\w)(?![\w])/.exec(text.slice(i, i + 4));
        if (char) {
          out.push(STRING);
          i += char[0].length;
          continue;
        }
        const symbol = ch === ":" && next !== ":" && !/[\w:)\]]/.test(text[i - 1] || " ") && /^:[\p{L}_]\w*[?!]?/u.exec(text.slice(i, i + 200));
        if (symbol) {
          out.push(STRING);
          i += symbol[0].length;
          continue;
        }
      }
      if (lang === "rust") {
        const raw = /^b?r(#*)"/.exec(text.slice(i, i + 20));
        if (raw && !/[\w]/.test(text[i - 1] || " ")) {
          i = string(i + raw[0].length, `"${raw[1]}`, { escapes: false, lines: true, words: true });
          continue;
        }
        if (ch === "'") {
          const char = /^'(?:\\[^\n]{1,10}?|[^\\'\n]{1,2})'/u.exec(text.slice(i, i + 14));
          // A lifetime, `'a`, is part of a type.
          if (char) out.push(STRING);
          i += char ? char[0].length : /^'\w*/.exec(text.slice(i, i + 80))[0].length;
          continue;
        }
      }
      // What stands before a string and says how it is read.
      const prefix = lang === "python" ? /^[rRbBuUfFtT]{1,2}(?=["'])/.exec(text.slice(i, i + 3)) : lang === "csharp" ? /^(?:\$+@?|@\$?)(?=")/.exec(text.slice(i, i + 6)) : null;
      if (prefix && !/[\p{L}\w]/u.test(text[i - 1] || " ")) i += prefix[0].length;
      const p = prefix?.[0] || "";
      const q = text[i];
      if (is.raw === q) {
        i = string(i + 1, q, { escapes: false, lines: true });
        continue;
      }
      if (is.quotes.includes(q)) {
        const formatted = (lang === "python" && /[ft]/i.test(p)) || (lang === "csharp" && p.includes("$"));
        const ways = formatted ? ["{"] : is.inside?.[q] || [];
        const words = lang === "rust" || (lang === "python" && !formatted);
        // C's `R"x(...)x"`, and C#'s `$$"""` and `""""`, are ended in ways that are not read here.
        if (lang === "cpp" && /(?:^|[^\w])(?:u8|[uUL])?R$/.test(text.slice(Math.max(0, i - 5), i))) return -1;
        if (p.length > 2 || (lang === "csharp" && (text.startsWith('""""', i) || (p.startsWith("$$") && text.startsWith('"""', i))))) return -1;
        const triple = is.triple?.find((t) => text.startsWith(t, i));
        if (triple) i = string(i + 3, triple, { ways, escapes: !["csharp", "kotlin"].includes(lang), lines: true, words });
        else {
          const verbatim = lang === "csharp" && p.includes("@");
          i = string(i + 1, q, { ways, escapes: !verbatim, twice: verbatim, lines: is.multiline || verbatim, words });
        }
        continue;
      }
      i = plain(text, i, out, lang);
    }
    return inValue ? -1 : i;
  }
  // Where PHP starts again after `i`: before that the file is a page.
  const tagAt = (i) => {
    const m = /<\?(?:php(?![\w])|=)?/.exec(text.slice(i));
    return m ? i + m.index + m[0].length : n;
  };
  // A whole file starts with a tag, or as a page. A piece of one does not.
  const start = lang === "php" && text.includes("<?") && /^\s*</.test(text) ? tagAt(0) : 0;
  return code(start) < 0 ? null : out;
}

// A piece of Ruby or PHP that is all inside a string which can be given values.
const readString = (text, lang) => readCode(`"${text.replace(/(\\[\s\S])|"/g, (m, escaped) => escaped || " ")}"`, lang);

// What can make a comment end, or start, where it is not seen to here: a line break that is not one everywhere, and
// for each language what it reads before its comments, or in a way of its own.
const LINE_BREAKS = /\r(?!\n)|[\u0085\u2028\u2029]/;
const C_COMMENTS = /\/\\[ \t]*\r?\n|\?\?\/|#[ \t]*include[ \t]*<[^>\n]*\/[/*]|(?<![\w])(?:u8|[uUL])?R"/;
// A file that says it is written in another way than as UTF-8 can hold line breaks that are not seen here.
const ENCODED = /^(?:[^\n]*\n)?[^\n]*coding[:=](?![ \t]*(?:utf-?8|ascii|us-ascii|latin-?1)(?![-\w]))/i;
const UNSURE = {
  python: ENCODED,
  ruby: ENCODED,
  c: C_COMMENTS,
  cpp: C_COMMENTS,
  // A tag that not every server reads as one.
  php: /<\?(?!php(?![\w])|=)/i,
  // `"`, `'`, `*`, `/`, `\` and the line breaks, written as Java reads them before all else.
  java: /\\u+00(?:2[27aAfF]|5[cC]|0[aAdD])/,
  // The start of an HTML comment, in a form Semgrep's own parser does not take for one in this file.
  javascript: /<!-{2}|^[ \t]*-->/m,
  typescript: /<!-{2}|^[ \t]*-->/m,
};
const MOST_READ_FOR_COMMENTS = 2 * 1024 * 1024;

/**
 * `text` with its comments blanked, each place and line where it was. Only what is surely a comment is: where the
 * text cannot be read to its end, or holds what could move where a comment ends, it is given back as it is.
 */
export function withoutComments(text, lang) {
  const is = LANGUAGES[lang];
  if (!is || text.length > MOST_READ_FOR_COMMENTS || LINE_BREAKS.test(text) || UNSURE[lang]?.test(text)) return text;
  // PHP outside its tags is a page, and not read as code.
  const from = lang === "php" ? text.indexOf("<?") : 0;
  if (from < 0) return text;
  const comments = [];
  const code = text.slice(from);
  if (is.js) {
    // The text of an element can hold `//`, and only one reading knows an element. What is a comment in both is one.
    const plain = jsComments(code);
    const jsx = /<\/|\/>/.test(code) ? jsComments(code, { jsx: true }) : plain;
    if (!plain || !jsx) return text;
    const also = new Set(jsx.map(String));
    comments.push(...plain.filter((c) => also.has(String(c))));
  } else if (!readCode(code, lang, comments)) return text;
  const isOne = ([a, b]) => {
    if (code[a] !== "#" || lang !== "ruby") return true;
    // Ruby's strings and regular expressions are told apart by what stands around them, and `#{` is what one is given.
    return code[a + 1] !== "{" && !/["'`/%?]/.test(code.slice(code.lastIndexOf("\n", a) + 1, a));
  };
  // A line comment in C goes on where its line ends in a backslash.
  if ((lang === "c" || lang === "cpp") && comments.some(([a, b]) => code[a + 1] === "/" && /\\[ \t\r]*$/.test(code.slice(a, b)))) return text;
  let out = text.slice(0, from);
  let at = 0;
  for (const [a, b] of comments.filter(isOne)) {
    out += code.slice(at, a) + code.slice(a, b).replace(/[^\r\n]/g, " ");
    at = b;
  }
  return out + code.slice(at);
}

/** `text` as [{ k, v, other }], `other` the place of a bracket's other half, or null where it cannot be followed. */
export function wordsOf(text, lang) {
  const is = LANGUAGES[lang];
  const read = !is ? null : is.js ? readJs(text) : readCode(text, lang);
  if (!read) return null;
  const out = read.map((t) => ({ ...t }));
  const open = [];
  for (const [i, t] of out.entries()) {
    if (t.k !== "sign") continue;
    if (CLOSES[t.v]) open.push(i);
    else if (t.v === ")" || t.v === "]" || t.v === "}") {
      const o = open.pop();
      if (o == null || CLOSES[out[o].v] !== t.v) return null;
      t.other = o;
      out[o].other = i;
    }
  }
  if (open.length) return null;
  const inside = [];
  for (const [i, t] of out.entries()) {
    if (t.other != null && t.other < i) inside.pop();
    t.within = inside.at(-1) ?? -1;
    if (t.other > i) inside.push(i);
  }
  return out;
}

/**
 * The names a value is made of: `values`, and `receivers`, those a method is only called on, as `$` in
 * `$.trim(x)`. A property's name and a function's own are neither, and the second are in `called`, where the
 * function can be what a name was given. `list` is what wordsOf gives.
 */
export function namesOf(list) {
  const values = new Set();
  const receivers = new Set();
  const called = new Set();
  const t = list.filter((x) => x.k !== "line");
  for (let i = 0; i < t.length; i++) {
    if (t[i].k !== "word" || WORDS.has(t[i].v) || (t[i - 1]?.k === "sign" && ACCESS.has(t[i - 1].v))) continue;
    if (t[i + 1]?.v === "(") {
      called.add(t[i].v);
      continue;
    }
    let j = i + 1;
    while (t[j]?.k === "sign" && ACCESS.has(t[j].v) && t[j + 1]?.k === "word") j += 2;
    (j > i + 1 && t[j]?.v === "(" ? receivers : values).add(t[i].v);
  }
  return { values, receivers, called };
}

// Where a variable and a function of one name are told apart by how they are written.
const APART = new Set(["java", "ruby"]);

/** Whether what is called `name` in `list` can be a value it was given: it is mentioned other than to call it. */
export function isGiven(name, list, lang) {
  if (APART.has(lang) || (lang === "php" && !name.startsWith("$"))) return false;
  const t = list.filter((x) => x.k !== "line");
  return t.some((x, i) => x.k === "word" && x.v === name && t[i + 1]?.v !== "(" && !(t[i - 1]?.k === "sign" && ACCESS.has(t[i - 1].v)));
}

// Words after which a name is read, and that are no type.
const READS = new Set(
  ("return typeof new await yield throw in not and or xor is if elif elsif else unless while until assert del print echo puts case when delete void instanceof of then do go defer raise from " +
    "let var const val auto mut global nonlocal static final readonly function def fn func lambda catch public private protected internal async use import export default extends implements match switch with as ref out inout params vararg").split(" ")
);
// Those that can stand after a value.
const READS_ON = new Set("end rescue to downTo step shl shr within for satisfies".split(" "));
// Those that begin a value which can go on for lines without a bracket.
const LONG = { ruby: new Set("if unless case begin while until for".split(" ")), kotlin: new Set("if when try".split(" ")) };
// Signs that leave the value beside them as it is, where none of what is asked before says otherwise.
const LEAVES = new Set([...SIGNS, ...Object.values(SIGNS_OF).flat(), ..."()[]{};,:.?!+-*/%&|^~<>=", "range"]);
const SIGNS_ON = new Set("+ - * / % & | ^ ? : < > == != === !== <= >= && || ?? ?: . ?. -> ?-> &. :: << >> >>> ** => , = =~ .. ..< ( [ {".split(" "));
// Words that cannot end a value: what they are for comes after them, on the next line too.
const WORDS_ON = new Set("await typeof void delete new not and or in instanceof as is if unless while until rescue else then".split(" "));

// Methods that only read what they are called on, whatever is done with their result.
const READERS = new Set(
  ("at charAt charCodeAt codePointAt slice substring substr indexOf lastIndexOf search match matchAll test includes contains startsWith endsWith split trim trimStart trimEnd toLowerCase toUpperCase toString padStart " +
    "padEnd localeCompare equals equalsIgnoreCase hasOwnProperty has get find findIndex findLast filter map flatMap some every reduce join keys values entries forEach isEmpty length size " +
    "startswith endswith strip lstrip rstrip lower upper rfind items count index format encode decode start_with? end_with? include? each select any? all? dig fetch").split(" ")
);
// How many words and signs are looked through for the start of what a name is part of.
const FAR = 400;

/**
 * What `name` is given in `list` (see wordsOf, of `lang`), as lists of the same kind, or null where a mention of it
 * is not one that is known here.
 */
export function givenTo(name, list, lang) {
  const is = LANGUAGES[lang];
  const out = [];
  const v = (i) => (list[i]?.k === "sign" ? list[i].v : null);
  const isWord = (i, w) => list[i]?.k === "word" && (w == null || list[i].v === w);
  const back = (i) => {
    do i--;
    while (list[i]?.k === "line");
    return i;
  };
  const on = (i) => {
    do i++;
    while (list[i]?.k === "line");
    return i;
  };
  const operand = (i) => i >= 0 && (["number", "string"].includes(list[i]?.k) || [")", "]", "}"].includes(v(i)) || (list[i]?.k === "word" && !READS.has(list[i].v)));
  const inBrackets = (i) => ["(", "["].includes(v(list[i]?.within));

  // Whether what is at `i` can be the end of a value.
  const finishes = (i) =>
    list[i]?.k === "word" ? !WORDS_ON.has(list[i].v) : [")", "]", "}", "++", "--", "!!"].includes(v(i)) || (["!", "?"].includes(v(i)) ? list[i].tight && operand(i - 1) : ["number", "string"].includes(list[i]?.k));
  // Whether the line break at `i` ends the value, or the type, before it.
  const isEnd = (i) => {
    if (inBrackets(i) || is.ends === "never") return false;
    if (is.ends === "always") return true;
    const [b, a] = [back(i), on(i)];
    if (!finishes(b) || (v(b) === "?" && lang !== "ruby")) return false;
    // A sign that starts the next line can carry it on.
    if (lang === "ruby" || lang === "go") return !(ACCESS.has(v(a)) || v(a) === "&&" || v(a) === "||");
    return !(SIGNS_ON.has(v(a)) || (list[a]?.k === "string" && is.js) || (isWord(a) && /^(?:in|instanceof|as|is)$/.test(list[a].v)));
  };
  // What is from `from` to `to`, or null where that is no whole value: nothing, or one that stops at a sign.
  const whole = (from, to) => {
    const last = back(to);
    return last >= from && finishes(last) ? list.slice(from, to) : null;
  };

  // The value that starts at `i`, given by the sign at `op`.
  const valueFrom = (i, op, commas) => {
    const from = i;
    // `if name := f(); ok {` and `if let Some(name) = b {`: the block after it is not the value.
    const headed = ["go", "rust"].includes(lang) && before(op).some((t) => t.k === "word" && /^(?:if|for|switch|while)$/.test(t.v));
    for (; i < list.length; i++) {
      if (list[i].k === "line") {
        if (!isEnd(i)) continue;
        // A word that goes on with the value.
        if (lang === "kotlin" && isWord(on(i), "else")) return null;
        break;
      }
      if (v(i) === ";" || (headed && v(i) === "{") || (v(i) === "," && !commas) || (list[i].other != null && list[i].other < from)) break;
      if (lang === "ruby" && isWord(i, "do")) return null;
      if (isWord(i) && LONG[lang]?.has(list[i].v) && !operand(back(i))) return null;
      if (list[i].other > i) i = list[i].other;
    }
    return whole(from, i);
  };
  // Everything from the start of the statement, or of the bracket around it, to `i`.
  const before = (i) => {
    const within = list[i].within;
    let j = i - 1;
    for (; j > within; j--) {
      if (v(j) === ";" || (list[j].k === "line" && !inBrackets(i) && is.ends !== "never")) break;
      if (list[j].other != null && list[j].other < j) j = list[j].other;
    }
    return list.slice(j + 1, i);
  };
  // What a target is made of: `const [a, { b: c }]`, `(String k, v)`, `$k => $v`, `["k" => $v]`.
  const TARGET = new Set([",", "*", "&", "...", ":", "=>", "<", ">", "?", "|", ".", "->", "(", ")", "[", "]", "{", "}"]);
  const inTarget = (i) => i >= 0 && i < list.length && (list[i].k !== "sign" || TARGET.has(list[i].v));

  // The sign that gives a value to what ends at `j`, or -1: next to it, after its type, or after others beside it.
  const givesTo = (j, within) => {
    const a = on(j);
    if (ASSIGNS.has(v(a))) return a;
    const from = list[j].other < j ? list[j].other : j;
    if ((is.typed && v(a) === ":") || (lang === "go" && (isWord(a) || v(a) === "*" || v(a) === "[") && list[a - 1]?.k !== "line")) {
      // `Map<K, V>`
      let angles = 0;
      for (let x = v(a) === ":" ? a + 1 : a; x < list.length; x++) {
        if (list[x].k === "line") {
          // `case name:` has the next statement after it.
          if (isEnd(x) || (back(x) === a && before(j).some((t) => t.k === "word" && t.v === "case"))) break;
          continue;
        }
        angles += { "<": 1, ">": -1, ">>": -2, ">>>": -3 }[v(x)] || 0;
        if ((v(x) === "," && angles <= 0) || v(x) === ";" || (list[x].other != null && list[x].other < x)) break;
        if (v(x) === "=") return x;
        if (list[x].other > x) x = list[x].other;
      }
    }
    if (is.commas && v(a) === "," && !["(", "["].includes(v(within))) {
      let x = a;
      while (inTarget(x) && !(list[x].k === "line" && isEnd(x)) && !(list[x].other < from)) x = list[x].other > x ? list[x].other + 1 : x + 1;
      if (ASSIGNS.has(v(x))) return x;
    }
    return -1;
  };

  for (let i = 0; i < list.length; i++) {
    if (!isWord(i, name) || ACCESS.has(v(back(i)))) continue;
    const p = back(i);
    const within = list[i].within;
    // Whether the result of a call on what starts at `from` is read. If not, it is made for what it does.
    const isRead = (from) => {
      const q = back(from);
      if (list[from - 1]?.k === "line" && !inBrackets(from)) return false;
      if (isWord(q)) return READS.has(list[q].v) && !["else", "do", "then"].includes(list[q].v);
      return v(q) != null && !["{", "}", ";", ")", ":", "=>", "->", "&&", "||", "?"].includes(v(q)) && (v(q) !== "," || inBrackets(from));
    };
    // Along what is written after what ends at `j`: `.x`, `["x"]`, `.set("x", other)`. -1 where that is not known here.
    const along = (from, j) => {
      for (const start = j; ; ) {
        const a = on(j);
        const beside = a === j + 1 || is.js || is.ends === "never";
        if (ACCESS.has(v(a))) {
          // `.x`, `.#x`, `.@x`, and Rust's `.0`; `?.[0]`, `?.(b)` and Go's `.(T)`; PHP's `->{"x"}`.
          const x = on(a);
          if (isWord(x) || list[x]?.k === "number") j = x;
          else if (["#", "@"].includes(v(x)) && isWord(x + 1)) j = x + 1;
          else if (v(x) === "{" || (v(x) === "(" && lang === "go")) j = list[x].other;
          else if (v(x) === "(" || v(x) === "[") j = a;
          else return -1;
        } else if (v(a) === "[" && beside) j = list[a].other;
        else if (v(a) === "{" && lang === "cpp" && (j === start || v(j) === "]")) {
          // `std::string name{other}`, `char name[9]{other}`
          out.push(list.slice(a + 1, list[a].other));
          j = list[a].other;
        } else if (v(a) === "{" && lang === "php" && name.startsWith("$")) {
          // `$name{0}`, as `$name[0]` could be written before PHP 8.
          j = list[a].other;
        } else if (v(a) === "(" && beside) {
          // A method may put what it is given in the object. Where its result is read, a setter does, and `concat`.
          if (j > start && ((!READERS.has(list[j].v) && !isRead(from)) || /^(?:set(?![a-z])|concat$)/.test(list[j].v))) out.push(list.slice(a + 1, list[a].other));
          // `std::string name(other)`
          if (j === start && lang === "cpp") out.push(list.slice(a + 1, list[a].other));
          j = list[a].other;
        } else if (["!!", "++", "--"].includes(v(a)) || (a === j + 1 && ((v(a) === "!" && (is.js || lang === "csharp")) || (v(a) === "?" && v(a + 1) === "[" && lang === "csharp")))) j = a;
        else return j;
      }
    };
    const j = along(i, i);
    if (j < 0) return null;

    // Given by `=` and the like: the name, or what is around it: `[a, [name]] = b`, `({ a: { b: name } } = c)`,
    // `list($a, $name) = $b`, `(name as T).x = b`.
    let given = false;
    let op = givesTo(j, within);
    for (let [o, end] = [within, j]; ; [end, o] = [list[o].other, list[o].within]) {
      if (op >= 0) {
        const value = valueFrom(op + 1, op, is.commas && !inBrackets(end));
        if (!value) return null;
        out.push(value);
        given = true;
      }
      // An index is read.
      if (o < 0 || (v(o) === "[" && operand(back(o)))) break;
      const close = list[o].other;
      // C++'s `auto& [a, name](b)`. Without the `auto` it is what a function takes from around it.
      const [from, to] = [["&", "&&"].includes(v(back(o))) ? back(back(o)) : back(o), on(close)];
      if (lang === "cpp" && isWord(from, "auto") && (v(to) === "(" || v(to) === "{")) {
        out.push(list.slice(to + 1, list[to].other));
        given = true;
      }
      const last = v(o) === "(" && !operand(back(o)) ? along(o, close) : close;
      if (last < 0) return null;
      op = givesTo(last, list[o].within);
    }
    if (given) continue;

    // Go's `name <- value`, and `<<`, which puts a value in the object in Ruby and C++. There `>>` fills it.
    const a = on(j);
    if (v(a) === "<-" || (v(a) === "<<" && ["ruby", "cpp"].includes(lang))) {
      const value = valueFrom(a + 1, a, false);
      if (!value) return null;
      out.push(value);
      continue;
    }
    if (v(p) === ">>" && lang === "cpp") return null;

    // `for (const [a, name] of b)`, `for name in b`, `for (String name : b)`, C#'s `from name in b`.
    let f = p;
    while (inTarget(f) && !(isWord(f) && /^(?:for|foreach|from|as|is|in|of|return|if|while)$/.test(list[f].v)) && i - f < FAR) f = (list[f].other < f ? list[f].other : f) - 1;
    if (i - f >= FAR) return null;
    if (isWord(f) && /^(?:for|foreach|from)$/.test(list[f].v)) {
      let x = on(i);
      while (inTarget(x) && !isWord(x, "in") && !isWord(x, "of") && !(v(x) === ":" && ["java", "cpp"].includes(lang))) x = (list[x].other > x ? list[x].other : x) + 1;
      if (isWord(x, "in") || isWord(x, "of") || v(x) === ":") {
        const from = x + 1;
        for (x = from; x < list.length; x++) {
          if (v(x) === "{" || v(x) === ";" || list[x].other < from || (list[x].k === "line" && isEnd(x)) || (lang === "python" && v(x) === ":") || isWord(x, "do")) break;
          if (list[x].other > x) x = list[x].other;
        }
        const value = whole(from, x);
        if (!value) return null;
        out.push(value);
        continue;
      }
    }
    // `with b as name`, `foreach ($b as $k => $name)`, and C#'s `b is string name`.
    // Elsewhere what follows `as` is a type.
    if ((isWord(f, "as") && ["python", "php"].includes(lang)) || (isWord(f, "is") && lang === "csharp")) {
      out.push(before(f));
      continue;
    }
    // Its address, or the name itself, for a function to fill.
    const byName = (k) => isWord(k) && ["ref", "out", "inout"].includes(list[k].v);
    const byAddress = (v(p) === "&" && !operand(back(p))) || (isWord(p, "mut") && v(back(p)) === "&") || byName(p) || (isWord(p) && byName(back(p)));
    if (byAddress || (is.fills && v(within) === "(" && operand(back(within)))) {
      if (v(within) !== "(") return null;
      out.push([...list.slice(within + 1, i), ...list.slice(i + 1, list[within].other)]);
      continue;
    }

    // Read, then, where what stands on each side is known to leave it as it is.
    const next = list[a];
    const apart = !next || a > j + 1;
    const beside = apart || next.k === "sign" || (isWord(a) && (READS.has(next.v) || READS_ON.has(next.v) || v(p) === "(" || v(p) === ","));
    const behind = p < 0 || list[p].k === "sign" || p < i - 1 || (isWord(p) && (READS.has(list[p].v) || apart || [",", ")", ";", ":", "{", "->", "=>"].includes(v(a))));
    const leaves = (k) => v(k) == null || LEAVES.has(v(k));
    if (!beside || !behind || !leaves(a) || !leaves(p)) return null;
  }
  return out;
}
