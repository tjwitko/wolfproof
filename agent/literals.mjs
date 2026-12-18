// Reading a code file that is over the size limit because of its string literals: a module that
// holds base64 data, a CSV or an embedded document in a string. Over the limit, every source check
// skipped it and the run exited 3, and none of the ways out fitted a data module.
//
// Such a file is read with its longest data literals' text replaced, until what is left is under the
// limit. The code around them is read whole, and each literal keeps its quotes and its lines, so line
// numbers hold. Only a literal that holds data is replaced: one whose text has no bracket, brace or
// semicolon. A string can hold code -- a webpack development bundle is its modules' source in
// eval("...") strings, and CTFd commits two of 1.5 and 3 MB -- and the checks that match text read
// code in a string as code; replacing such a literal would read less than a smaller file is read. No
// check decodes base64, so a literal of data says the same to them at any length.
//
// The literals are found by a tokenizer, not a pattern, because what it gets wrong decides what is
// read. Anything it cannot follow -- a string or regular expression that runs past its line, one
// that does not end, brackets that do not balance -- gives null, and the file is skipped as before.
// Brackets catch the usual failure: a quote read in the wrong place swaps code and string from
// there on, and the brackets in the code it swallowed no longer balance.

const JS = "js";
const PY = "py";

// Extensions whose strings this reads, and how.
export const LITERAL_LANGUAGES = {
  ".js": JS, ".mjs": JS, ".cjs": JS, ".jsx": JS, ".ts": JS, ".tsx": JS,
  ".py": PY,
};

// The text a replaced literal holds. A word, so the code reads as it did: an empty string would turn
// `token === "<data>"` into a comparison with nothing.
const PLACEHOLDER = "literal";

// After these words a slash starts a regular expression, not a division.
const BEFORE_REGEX = new Set(["return", "typeof", "instanceof", "in", "of", "new", "delete", "void", "throw", "case", "do", "else", "yield", "await"]);
const IDENT_START = /[A-Za-z_$\u0080-￿]/;
const IDENT = /[\w$\u0080-￿]/;

/**
 * The string literals of JavaScript or TypeScript source, as [{ start, end, block }] (the text between
 * the quotes; for a template, each stretch of text between its substitutions), or null when the
 * source cannot be followed.
 */
function jsSpans(text) {
  const spans = [];
  const n = text.length;
  let i = 0;
  let depth = 0;
  // The bracket depth at each open template substitution: a `}` at that depth ends it.
  const subs = [];
  let regexOK = true;
  if (text.startsWith("#!")) i = text.includes("\n") ? text.indexOf("\n") : n;

  // From just past a backtick, or past the `}` of a substitution, to the next one or the end.
  const template = () => {
    const s = i;
    while (i < n) {
      const c = text[i];
      if (c === "\\") i += 2;
      else if (c === "`") {
        spans.push({ start: s, end: i, block: true });
        i++;
        return "end";
      } else if (c === "$" && text[i + 1] === "{") {
        spans.push({ start: s, end: i, block: true });
        i += 2;
        subs.push(depth);
        return "sub";
      } else i++;
    }
    return null;
  };

  while (i < n) {
    const c = text[i];
    if (c === " " || c === "\t" || c === "\n" || c === "\r") {
      i++;
    } else if (c === "/" && text[i + 1] === "/") {
      const nl = text.indexOf("\n", i);
      i = nl < 0 ? n : nl;
    } else if (c === "/" && text[i + 1] === "*") {
      const end = text.indexOf("*/", i + 2);
      if (end < 0) return null;
      i = end + 2;
    } else if (c === '"' || c === "'") {
      let j = i + 1;
      while (j < n && text[j] !== c) {
        if (text[j] === "\\") j += text[j + 1] === "\r" && text[j + 2] === "\n" ? 3 : 2;
        else if (text[j] === "\n") return null;
        else j++;
      }
      if (j >= n) return null;
      spans.push({ start: i + 1, end: j, block: false });
      i = j + 1;
      regexOK = false;
    } else if (c === "`") {
      i++;
      const r = template();
      if (!r) return null;
      regexOK = r === "sub";
    } else if (c === "/") {
      if (!regexOK) {
        i++;
        regexOK = true;
        continue;
      }
      let j = i + 1;
      let inClass = false;
      while (j < n) {
        const ch = text[j];
        if (ch === "\\") j += 2;
        else if (ch === "\n") return null;
        else if (inClass) {
          if (ch === "]") inClass = false;
          j++;
        } else if (ch === "[") {
          inClass = true;
          j++;
        } else if (ch === "/") break;
        else j++;
      }
      if (j >= n) return null;
      i = j + 1;
      while (i < n && /[a-z]/i.test(text[i])) i++;
      regexOK = false;
    } else if (c === "(" || c === "[" || c === "{") {
      depth++;
      i++;
      regexOK = true;
    } else if (c === "}") {
      if (subs.length && subs.at(-1) === depth) {
        subs.pop();
        i++;
        const r = template();
        if (!r) return null;
        regexOK = r === "sub";
        continue;
      }
      if (--depth < 0) return null;
      i++;
      regexOK = true;
    } else if (c === ")" || c === "]") {
      if (--depth < 0) return null;
      i++;
      regexOK = false;
    } else if (IDENT_START.test(c)) {
      const s = i;
      while (i < n && IDENT.test(text[i])) i++;
      regexOK = BEFORE_REGEX.has(text.slice(s, i));
    } else if (c >= "0" && c <= "9") {
      while (i < n && /[\w.]/.test(text[i])) i++;
      regexOK = false;
    } else {
      i++;
      regexOK = true;
    }
  }
  if (depth !== 0 || subs.length) return null;
  return spans;
}

// A Python string prefix: r, u, b, f and their pairs, in either case.
const PY_PREFIX = /^(?:[rRuUbBfF]|[rR][bBfF]|[bBfF][rR])$/;

/**
 * The string literals of Python source, as [{ start, end, block }], or null when the source cannot be
 * followed. An f-string's code is in braces, which make it code-shaped (CODE_SHAPED), so it is never
 * replaced.
 */
function pySpans(text) {
  const spans = [];
  const n = text.length;
  let i = 0;
  let depth = 0;

  const string = () => {
    const q = text[i];
    if (text[i + 1] === q && text[i + 2] === q) {
      const close = q + q + q;
      let j = i + 3;
      while (j < n && !text.startsWith(close, j)) j += text[j] === "\\" ? 2 : 1;
      if (j >= n) return false;
      spans.push({ start: i + 3, end: j, block: true });
      i = j + 3;
      return true;
    }
    let j = i + 1;
    while (j < n && text[j] !== q) {
      if (text[j] === "\\") j += text[j + 1] === "\r" && text[j + 2] === "\n" ? 3 : 2;
      else if (text[j] === "\n") return false;
      else j++;
    }
    if (j >= n) return false;
    spans.push({ start: i + 1, end: j, block: false });
    i = j + 1;
    return true;
  };

  while (i < n) {
    const c = text[i];
    if (c === "#") {
      const nl = text.indexOf("\n", i);
      i = nl < 0 ? n : nl;
    } else if (c === '"' || c === "'") {
      if (!string()) return null;
    } else if (c === "(" || c === "[" || c === "{") {
      depth++;
      i++;
    } else if (c === ")" || c === "]" || c === "}") {
      if (--depth < 0) return null;
      i++;
    } else if (/[A-Za-z_\u0080-￿]/.test(c)) {
      const s = i;
      while (i < n && /[\w\u0080-￿]/.test(text[i])) i++;
      const word = text.slice(s, i);
      if ((text[i] === '"' || text[i] === "'") && PY_PREFIX.test(word) && !string()) return null;
    } else i++;
  }
  if (depth !== 0) return null;
  return spans;
}

/** The literals of `text` in `lang` (see LITERAL_LANGUAGES), or null when it cannot be followed. */
export function literalSpans(text, lang) {
  if (lang === JS) return jsSpans(text);
  if (lang === PY) return pySpans(text);
  return null;
}

// The placeholder for one literal: the word, and the literal's line breaks after it. A quoted
// string's line breaks are continuations, so each keeps its backslash.
function placeholderFor(content, block) {
  let lines = 0;
  for (let k = content.indexOf("\n"); k >= 0; k = content.indexOf("\n", k + 1)) lines++;
  return PLACEHOLDER + (block ? "\n" : "\\\n").repeat(lines);
}

// Text that could be code: a call, a block or a statement's end. Base64, hex and most CSV have none.
const CODE_SHAPED = /[(){};]/;

/**
 * `text` with its longest data literals' contents replaced, longest first, until it is no more than
 * `limit` bytes: { text, literals } with the number replaced. The text itself when it is under the
 * limit already, and null when it cannot be followed or is still over with every data literal
 * replaced. A literal whose text is code-shaped is never replaced.
 */
export function withoutLiterals(text, lang, limit) {
  let bytes = Buffer.byteLength(text);
  if (bytes <= limit) return { text, literals: 0 };
  const spans = literalSpans(text, lang);
  if (!spans) return null;
  const sized = spans
    .filter((s) => s.end > s.start)
    .map((s) => ({ ...s, content: text.slice(s.start, s.end) }))
    .filter((s) => !CODE_SHAPED.test(s.content))
    .map((s) => ({ ...s, size: Buffer.byteLength(s.content), placeholder: placeholderFor(s.content, s.block) }))
    .sort((a, b) => b.size - a.size);
  const chosen = [];
  for (const s of sized) {
    if (bytes <= limit) break;
    const saved = s.size - s.placeholder.length;
    if (saved <= 0) continue;
    bytes -= saved;
    chosen.push(s);
  }
  if (bytes > limit) return null;
  chosen.sort((a, b) => a.start - b.start);
  let out = "";
  let at = 0;
  for (const s of chosen) {
    out += text.slice(at, s.start) + s.placeholder;
    at = s.end;
  }
  return { text: out + text.slice(at), literals: chosen.length };
}
