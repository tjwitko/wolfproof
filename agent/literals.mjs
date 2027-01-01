// Reading a code file that is over the size limit because of its string literals: a module that
// holds base64 data, a CSV or an embedded document in a string. Over the limit, every source check
// skipped it and the run exited 3, and none of the ways out fitted a data module.
//
// Such a file is read with its longest data literals' text replaced, until what is left is under the
// limit. The code around them is read whole, and each literal keeps its quotes and its lines, so line
// numbers hold. Only a literal that is base64 or hex text is replaced (isData). A string can hold
// code -- a webpack development bundle is its modules' source in eval("...") strings, and CTFd commits
// two of 1.5 and 3 MB; `new Function("return process.env.X")` needs no bracket at all -- and the
// checks that match text read code in a string as code, so replacing one would read less than a
// smaller file is read. Text that is code cannot be told from CSV or prose by its characters, so those
// are not replaced either. Factory mode replaces fewer: only base64 or hex that decodes to media
// (isMedia), so there a module of any other base64 is skipped as before.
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

// The text a replaced literal holds starts with this word, so the code reads as it did: an empty string
// would turn `token === "<data>"` into a comparison with nothing. See placeholders().
const PLACEHOLDER = "literal";

// After these words a slash starts a regular expression, not a division.
const BEFORE_REGEX = new Set(["return", "typeof", "instanceof", "in", "of", "new", "delete", "void", "throw", "case", "do", "else", "yield", "await"]);
const IDENT_START = /[A-Za-z_$\u0080-￿]/;
const IDENT = /[\w$\u0080-￿]/;

/**
 * The string literals of JavaScript or TypeScript source, as [{ start, end, block }] (the text between
 * the quotes; for a template, each stretch of text between its substitutions), or null when the
 * source cannot be followed. `rest`, when given, is filled with the comments and regular expressions,
 * and with `jsx` the text and tags of JSX elements, which are not followed without it.
 */
function jsSpans(text, rest = null, jsx = false) {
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

  // The JSX elements around the text being read, innermost last: how many tags are open in each, and
  // whether a `{` was met in a tag or between two. An element reads as a value in brackets: its first
  // `<` and last `>` become `(` and `)`, and all but the code in its braces is blank.
  const elements = [];
  const element = () => {
    const e = elements.at(-1);
    let s = i;
    const upTo = (k) => {
      if (k > s) rest.push({ start: s, end: k });
    };
    while (i < n) {
      const c = text[i];
      if (c === "{") {
        upTo(i);
        i++;
        depth++;
        subs.push({ depth, element: true });
        return "sub";
      }
      if (e.inTag) {
        if (c === '"' || c === "'") {
          i = text.indexOf(c, i + 1);
          if (i < 0) return null;
          i++;
        } else if (c === "/" && (text[i + 1] === "/" || text[i + 1] === "*")) {
          const line = text[i + 1] === "/";
          i = text.indexOf(line ? "\n" : "*/", i + 2);
          if (i < 0) return null;
          if (!line) i += 2;
        } else if (c === "<") {
          // The type arguments of a component: `<List<Item> of={...}>`.
          const args = /^<[^<>{}()=;]*(?:<[^<>{}()=;]*>[^<>{}()=;]*)*>/.exec(text.slice(i, i + 400));
          if (!args) return null;
          i += args[0].length;
        } else if (c === ">") {
          const own = text[i - 1] === "/";
          e.inTag = false;
          if (own || e.closing) e.open--;
          if (e.open === 0) {
            upTo(i);
            rest.push({ start: i, end: i + 1, put: ")" });
            i++;
            elements.pop();
            return "end";
          }
          i++;
        } else i++;
      } else if (c === "<") {
        e.inTag = true;
        e.closing = text[i + 1] === "/";
        if (!e.closing) e.open++;
        i += e.closing ? 2 : 1;
      } else i++;
    }
    return null;
  };

  while (i < n) {
    const c = text[i];
    if (c === " " || c === "\t" || c === "\n" || c === "\r") {
      i++;
    } else if (jsx && c === "<" && regexOK && /^<(?:>|[A-Za-z_$][\w$.:-]*(?!\s*(?:,|extends\b|=))[\s/><])/.test(text.slice(i, i + 200))) {
      rest.push({ start: i, end: i + 1, put: "(" });
      elements.push({ open: 1, inTag: true, closing: false });
      i++;
      const r = element();
      if (!r) return null;
      regexOK = r === "sub";
    } else if (c === "/" && text[i + 1] === "/") {
      const nl = text.indexOf("\n", i);
      rest?.push({ start: i, end: nl < 0 ? n : nl, comment: true });
      i = nl < 0 ? n : nl;
    } else if (c === "/" && text[i + 1] === "*") {
      const end = text.indexOf("*/", i + 2);
      if (end < 0) return null;
      rest?.push({ start: i, end: end + 2, comment: true });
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
      // The slashes stay, so that a value still stands there.
      rest?.push({ start: i + 1, end: j });
      i = j + 1;
      while (i < n && /[a-z]/i.test(text[i])) i++;
      regexOK = false;
    } else if (c === "(" || c === "[" || c === "{") {
      depth++;
      i++;
      regexOK = true;
    } else if (c === "}") {
      if (subs.length && subs.at(-1).element && subs.at(-1).depth === depth) {
        subs.pop();
        depth--;
        i++;
        const r = element();
        if (!r) return null;
        regexOK = r === "sub";
        continue;
      }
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
  if (depth !== 0 || subs.length || elements.length) return null;
  return spans;
}

// What a slash can divide or start a regular expression after, as jsSpans tells it by the last word or sign alone:
// `if (a) /[/*]/.test(b)` and `i++ / 2`.
const EITHER = /(?:[)}]|\+\+|--|[\w$)\]]!|\.\s*[a-z]+)\s*$/;

/**
 * Where the comments of JavaScript or TypeScript source stand, as [from, to] in order. Null when the source cannot be
 * followed, and when a slash in it could be read in two ways: one of them can hide where a comment starts.
 */
export function jsComments(text, { jsx = false } = {}) {
  const rest = [];
  if (!jsSpans(text, rest, jsx)) return null;
  const code = maskedJs(text, { jsx });
  for (let at = code.indexOf("/"); at >= 0; at = code.indexOf("/", at + 1)) {
    const end = text.indexOf("\n", at);
    const more = text.indexOf("/", at + 1);
    if (more < 0 || (end >= 0 && more > end)) continue;
    if (EITHER.test(code.slice(Math.max(0, at - 200), at))) return null;
  }
  return rest.filter((r) => r.comment).map((r) => [r.start, r.end]).sort((a, b) => a[0] - b[0]);
}

/**
 * JavaScript or TypeScript source with the text of its strings, templates and regular expressions, and
 * its comments, blanked: every offset and line holds. With `jsx`, so are JSX elements but for the code
 * in their braces. Null when the source cannot be followed.
 */
export function maskedJs(text, { jsx = false } = {}) {
  const rest = [];
  const spans = jsSpans(text, rest, jsx);
  if (!spans) return null;
  const parts = [];
  let at = 0;
  for (const { start, end, put } of [...spans, ...rest].sort((a, b) => a.start - b.start)) {
    parts.push(text.slice(at, start), put || text.slice(start, end).replace(/[^\n]/g, " "));
    at = end;
  }
  parts.push(text.slice(at));
  return parts.join("");
}

// A Python string prefix: r, u, b, f and their pairs, in either case.
const PY_PREFIX = /^(?:[rRuUbBfF]|[rR][bBfF]|[bBfF][rR])$/;

/**
 * The string literals of Python source, as [{ start, end, block }], or null when the source cannot be
 * followed. An f-string's code is in braces, which are not data (isData), so it is never replaced.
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

// The placeholder for one literal: its leading slash, if it has one, its name, and its line breaks.
// The slash keeps a route's path a path: a route whose path has none is not read as a route. A quoted
// string's line breaks are continuations, so each keeps its backslash.
function placeholderFor(name, content, block) {
  let lines = 0;
  for (let k = content.indexOf("\n"); k >= 0; k = content.indexOf("\n", k + 1)) lines++;
  return (content.startsWith("/") ? "/" : "") + name + (block ? "\n" : "\\\n").repeat(lines);
}

/**
 * A name for each of `count` literals, or null. Checks compare strings: a route's path with the prefix
 * an app.use guards, a header with a name. So no two names are equal, none starts another (one width),
 * none occurs anywhere in `text`, so none equals, starts or holds a string kept in it; and no string
 * kept (`kept`, each literal's text) starts one, with or without the slash placeholderFor keeps, but
 * the slash itself, which started the literal too. A relation the literals had with each other or
 * with the rest is lost, which can only leave a route less covered than it was.
 */
function placeholders(text, kept, count) {
  const width = String(Math.max(count - 1, 0)).length;
  const starts = kept.filter((k) => k.length);
  // The word first; then other first letters, since a kept "l" starts every name the word begins.
  const firsts = [PLACEHOLDER[0], ..."abcdefghijkmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"];
  for (let n = 0; n < 1000; n++) {
    const tag = `${firsts[n % firsts.length]}${PLACEHOLDER.slice(1)}${n >= firsts.length ? Math.floor(n / firsts.length).toString(36) : ""}x`;
    if (text.includes(tag)) continue;
    // A kept string that starts a name is no longer than it, or it would hold the tag.
    if (starts.some((k) => k.length <= tag.length + 1 && (tag.startsWith(k) || (k !== "/" && `/${tag}`.startsWith(k))))) continue;
    return Array.from({ length: count }, (_, i) => tag + String(i).padStart(width, "0"));
  }
  return null;
}

// The shortest literal replaced. A route's path, a header's or a variable's name is base64-shaped too,
// and a check reads it; bulk data is longer than any of them.
const MIN_DATA_CHARS = 4096;

// The characters of base64 (standard and URL-safe) and hex.
const DATA_CHAR = /[A-Za-z0-9+/=_-]/;

/**
 * Whether a literal's text is data: on each line, one run of base64 or hex characters, with spaces
 * or tabs only before or after it. Lines may be broken by a newline, written or escaped (\n, \r, or
 * a continuation), and JSON's `\/` is a slash. Any other escape is not data: `\x28` spells a bracket.
 * One word to a line is no code a check would read: no call, no member, no index, no statement of
 * two words.
 */
export function isData(text) {
  // 0: before the run, 1: in it, 2: after it.
  let state = 0;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (c === "\n" || c === "\r") {
      state = 0;
    } else if (c === "\\") {
      const d = text[i + 1];
      if (d === "n" || d === "r" || d === "\n") {
        state = 0;
        i++;
      } else if (d === "\r" && text[i + 2] === "\n") {
        state = 0;
        i += 2;
      } else if (d === "/" && state !== 2) {
        state = 1;
        i++;
      } else return false;
    } else if (c === " " || c === "\t") {
      if (state === 1) state = 2;
    } else if (DATA_CHAR.test(c) && state !== 2) {
      state = 1;
    } else return false;
  }
  return true;
}

// The media formats factory mode replaces (withoutLiterals' mediaOnly), by the bytes a file of each
// starts with: images, fonts, PDF, audio and video. A module of them is the same bytes as a .png or
// .woff2 beside it, which no check reads either. Not WebAssembly, which is code, and not gzip, zip or
// zlib, which can hold anything. Base64 or hex of anything else, a CSV say, is replaced outside
// factory mode only.
const bytesAt = (b, i, sig) => (typeof sig === "string" ? [...sig].map((c) => c.charCodeAt(0)) : sig).every((x, k) => b[i + k] === x);
const MEDIA = [
  (b) => bytesAt(b, 0, [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), // PNG
  (b) => bytesAt(b, 0, [0xff, 0xd8, 0xff]), // JPEG
  (b) => bytesAt(b, 0, "GIF87a") || bytesAt(b, 0, "GIF89a"),
  (b) => bytesAt(b, 0, "RIFF") && bytesAt(b, 8, "WEBP"),
  (b) => bytesAt(b, 0, [0x00, 0x00, 0x01, 0x00]), // ICO
  (b) => bytesAt(b, 0, "wOFF") || bytesAt(b, 0, "wOF2"),
  (b) => bytesAt(b, 0, [0x00, 0x01, 0x00, 0x00]) || bytesAt(b, 0, "OTTO") || bytesAt(b, 0, "true"), // TTF, OTF
  (b) => bytesAt(b, 0, "%PDF-"),
  (b) => bytesAt(b, 0, "ID3") || (b[0] === 0xff && [0xfb, 0xfa, 0xf3, 0xf2, 0xe3, 0xe2].includes(b[1])), // MP3
  (b) => bytesAt(b, 4, "ftyp"), // MP4 and its family
  (b) => bytesAt(b, 0, "OggS"),
  (b) => bytesAt(b, 0, [0x1a, 0x45, 0xdf, 0xa3]), // WebM
];

/**
 * Whether a data literal's text (isData) decodes, as base64 or as hex, to a file that starts as one of
 * the media formats above. Only its start is decoded, with the line breaks and escapes isData allows
 * taken out first; the n of an escaped \n would otherwise read as base64. Node's base64 decoder reads
 * base64url's - and _ too, and skips the backslash of JSON's \/.
 */
export function isMedia(text) {
  const run = text.slice(0, 4096).replace(/\\(?:\r\n|[\r\nnr])|[\r\n \t]/g, "").slice(0, 64);
  const decoded = [Buffer.from(run, "base64")];
  if (/^[0-9a-fA-F]+$/.test(run)) decoded.push(Buffer.from(run, "hex"));
  return decoded.some((b) => b.length >= 8 && MEDIA.some((is) => is(b)));
}

/**
 * `text` with its longest data literals' contents replaced, longest first, until it is no more than
 * `limit` bytes: { text, literals } with the number replaced. The text itself when it is under the
 * limit already, and null when it cannot be followed or is still over with every data literal
 * replaced. A literal whose text is not data (isData) is never replaced, and with `mediaOnly`
 * (factory mode) neither is one that does not decode to a media file (isMedia).
 */
export function withoutLiterals(text, lang, limit, { mediaOnly = false } = {}) {
  let bytes = Buffer.byteLength(text);
  if (bytes <= limit) return { text, literals: 0 };
  const spans = literalSpans(text, lang);
  if (!spans) return null;
  const all = spans.map((s) => ({ ...s, content: text.slice(s.start, s.end) }));
  const data = all.filter((s) => s.content.length >= MIN_DATA_CHARS && isData(s.content) && (!mediaOnly || isMedia(s.content)));
  // Names are fixed before choosing, so a literal's saving is known; which literals stay is not, so
  // every literal's text counts as kept. One that is replaced only makes the test stricter.
  const names = placeholders(text, all.map((s) => s.content), data.length);
  if (!names) return null;
  const sized = data
    .map((s) => ({ ...s, size: Buffer.byteLength(s.content) }))
    .sort((a, b) => b.size - a.size);
  const chosen = [];
  for (const s of sized) {
    if (bytes <= limit) break;
    const placeholder = placeholderFor(names[chosen.length], s.content, s.block);
    const saved = s.size - placeholder.length;
    if (saved <= 0) continue;
    bytes -= saved;
    chosen.push({ ...s, placeholder });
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
