// Rails routing for the authentication check. See authentication.mjs for the rules every adapter
// follows; this file answers "which controller action does each route in config/routes.rb reach" and
// "does a guard run before that action".
//
// Rails routing is data, and whether a route requires sign-in is decided somewhere else: in the
// controller the route names, by its `before_action` callbacks, the `skip_before_action` lines that
// take them away again, their `only:`/`except:`/`if:`/`unless:` options, and everything the
// controller inherits -- ApplicationController, an intermediate base, the concerns it includes. Until
// this file, none of that was resolved, and every Rails route was reported as not checked. Before
// that, a `before_action :authenticate_user!` anywhere marked every route protected, Mastodon's
// public profile page among them.
//
// So each route is followed to its action, and judged by what runs before that action:
//   - The routes file is read as Rails reads it: `resources`/`resource` (with `only`, `except`,
//     `controller`, `path`, `param`, `module`, nested blocks, `member`/`collection`), the verbs and
//     `match` with `to:`/`controller:`/`action:` or the "path" => "c#a" shorthand, `root`,
//     `namespace`, `scope`, `controller`, `with_options`, `concern`/`concerns`, `draw`, and Devise's
//     `authenticate`/`authenticated` blocks, which protect every route inside them.
//   - The controller is the file Rails would load for it (app/controllers/<path>_controller.rb), and
//     its class chain is followed through the project: superclasses, and the concerns each includes,
//     whose `included do` blocks add callbacks where the `include` stands.
//   - An action is a public method in that chain, or a view template with its name (Rails renders
//     one without a method). A route to an action that is neither is not an endpoint: Rails answers
//     it with 404, so it is left out rather than reported.
//   - The callbacks are replayed in order for the action, as Rails keeps them: a callback added
//     again replaces the earlier one (so `before_action :x, only: :show` after an inherited
//     `before_action :x` runs it for show alone), and a skip removes it for the actions it names.
//
// A callback counts as a guard when its code refuses a caller who is not signed in: a check that
// the caller is signed in, or that a credential verifies, which redirects, renders 401/403, or
// raises when it fails (read by auth-handler.mjs, as a handler's own check is); a callback whose name
// says it authenticates and which refuses unless something holds (`resume_session ||
// request_authentication`); or a call to one that does. Devise's `authenticate_<scope>!` counts for
// a scope the routes declare with `devise_for`, and Doorkeeper's `doorkeeper_authorize!`, HTTP basic
// and token authentication, and Clearance's `require_login` count by name.
//
// Fail closed on what is not resolved (rule 3 in authentication.mjs cuts both ways: a guard credited
// that is not one hides an open route). These are named as not checked, never credited:
//   - a controller this project does not have, or one whose class chain leaves the project
//     (`Devise::SessionsController`), since what runs before its actions is not here;
//   - a guard that runs only under a condition (`if:`, `unless:`), or is skipped under one;
//   - a callback whose name says it authenticates and which is not defined in the project;
//   - routes inside a routing constraint that may decide who reaches them (a lambda or class that
//     names a user, a session or a role), a mounted application outside Devise's `authenticate`,
//     a route built at run time, and route macros this file does not expand (`devise_for`,
//     `use_doorkeeper`, a project's own).

import { readdirSync } from "fs";
import path from "path";
import { handlerGuard } from "./auth-handler.mjs";

// --- masking -------------------------------------------------------------------------------------
//
// Structure is read from a copy with the contents of strings, symbols written as strings, regular
// expressions, %-literals, heredocs and comments blanked: same length, newlines kept, so every index
// and line in the copy is the same in the original, where values are read.

const PAIRS = { "(": ")", "[": "]", "{": "}", "<": ">" };
// A `/` or `%(` begins a literal, not a division or a modulo, after one of these.
const LITERAL_AFTER = /(?:^|[(,=[{|!&;~?:]|=>|\b(?:when|if|unless|and|or|not|return|elsif|then|in))\s*$/;

/** The index of the quote closing a string that opens at `i`, interpolation included. */
function stringEnd(text, i, q) {
  for (let k = i + 1; k < text.length; k++) {
    const c = text[k];
    if (c === "\\") { k++; continue; }
    if (q !== "'" && c === "#" && text[k + 1] === "{") { k = braceEnd(text, k + 1); continue; }
    if (c === q) return k;
  }
  return text.length - 1;
}

/** The index of the `}` closing the `{` at `i`, strings inside it skipped. */
function braceEnd(text, i) {
  let depth = 0;
  for (let k = i; k < text.length; k++) {
    const c = text[k];
    if (c === "'" || c === '"') { k = stringEnd(text, k, c); continue; }
    if (c === "{") depth++;
    else if (c === "}" && --depth === 0) return k;
  }
  return text.length - 1;
}

/** The index of the delimiter closing a %-literal or regular expression body that starts at `i`. */
function delimitedEnd(text, i, open) {
  const close = PAIRS[open] || open;
  let depth = 1;
  for (let k = i; k < text.length; k++) {
    const c = text[k];
    if (c === "\\") { k++; continue; }
    if (close !== open && c === open) depth++;
    else if (c === close && --depth === 0) return k;
  }
  return text.length - 1;
}

export function maskRuby(text) {
  return maskRubyRead(text).masked;
}

/**
 * maskRuby, and the offset of the first literal that runs to the end of the file without closing
 * (-1 when every one closes): everything after it is blanked, so not read.
 */
function maskRubyRead(text) {
  let unclosed = -1;
  const out = text.split("");
  const n = text.length;
  const blank = (a, b) => {
    for (let k = a; k < b; k++) if (out[k] !== "\n") out[k] = " ";
  };
  let heredocs = [];
  let lineStart = 0;
  for (let i = 0; i < n; i++) {
    const c = text[i];
    if (i === lineStart && c === "=" && /^=begin(?:\s|$)/.test(text.slice(i, i + 7))) {
      // A block comment runs to a line that starts with =end.
      const e = text.slice(i).search(/\n=end(?:\s|$)/);
      const stop = e < 0 ? n : text.indexOf("\n", i + e + 1) < 0 ? n : text.indexOf("\n", i + e + 1);
      if (e < 0) unclosed = i;
      blank(i, stop);
      i = stop - 1;
      continue;
    }
    if (i === lineStart && c === "_" && /^__END__[ \t]*(?:\r?\n|$)/.test(text.slice(i, i + 10))) {
      // Ruby stops reading the file here.
      blank(i, n);
      break;
    }
    if (c === "\n") {
      lineStart = i + 1;
      // A heredoc's body starts on the line after the one that names it, and ends at its terminator.
      for (const id of heredocs) {
        let j = i + 1;
        for (;;) {
          const e = text.indexOf("\n", j);
          const lineEnd = e < 0 ? n : e;
          if (text.slice(j, lineEnd).trim() === id || e < 0) {
            if (e < 0 && text.slice(j, lineEnd).trim() !== id && unclosed < 0) unclosed = i;
            blank(i + 1, lineEnd);
            i = lineEnd - 1;
            break;
          }
          j = e + 1;
        }
      }
      heredocs = [];
      continue;
    }
    // What comes before on the line, as far as the tests on it read: the trailing whitespace and the
    // dozen characters ahead of it. Copying the whole line for every character was quadratic in its
    // length.
    const before = () => {
      let p = i;
      while (p > lineStart && /\s/.test(text[p - 1])) p--;
      const from = Math.max(lineStart, p - 12);
      return (from > lineStart ? "\u0001" : "") + text.slice(from, i);
    };
    if (c === "#") {
      const e = text.indexOf("\n", i);
      const stop = e < 0 ? n : e;
      blank(i, stop);
      i = stop - 1;
      continue;
    }
    if (c === "`" && text[i - 1] === ":") continue; // the symbol :`
    if (c === "'" || c === '"' || c === "`") {
      const end = stringEnd(text, i, c);
      if (end === n - 1 && text[end] !== c && unclosed < 0) unclosed = i;
      blank(i + 1, end);
      i = end;
      continue;
    }
    if (c === "%" && LITERAL_AFTER.test(before())) {
      const m = /^%([qQwWiIrs]?)([^\w\s])/.exec(text.slice(i, i + 3));
      if (m) {
        const start = i + 1 + m[0].length - 1;
        const end = delimitedEnd(text, start, m[2]);
        if (end === n - 1 && text[end] !== (PAIRS[m[2]] || m[2]) && unclosed < 0) unclosed = i;
        blank(start, end);
        i = end;
        continue;
      }
    }
    if (c === "/" && LITERAL_AFTER.test(before())) {
      const e = text.indexOf("\n", i);
      const lineEnd = e < 0 ? n : e;
      let k = i + 1;
      let inClass = false;
      for (; k < lineEnd; k++) {
        const d = text[k];
        if (d === "\\") { k++; continue; }
        if (d === "[") inClass = true;
        else if (d === "]") inClass = false;
        else if (d === "/" && !inClass) break;
      }
      if (k < lineEnd) {
        blank(i + 1, k);
        i = k;
        continue;
      }
    }
    // `<<~ID`, `<<-ID` and `<<"ID"` after a space are heredocs even after a word (`long_desc <<-DESC`,
    // `raise <<~MSG`); a bare `<<ID` after a word or a bracket is a shift.
    if (c === "<" && text[i + 1] === "<" && (/(?:^|[\s(,=])$/.test(before()) || !/[\w)\]]\s*$/.test(before()))) {
      const m = /^<<([~-]?)(["'`]?)([A-Za-z_]\w*)\2/.exec(text.slice(i, i + 80));
      if (m && (m[1] || m[2] || (/^[A-Z_]+$/.test(m[3]) && !/[\w)\]]\s*$/.test(before())))) {
        heredocs.push(m[3]);
        i += m[0].length - 1;
      }
    }
  }
  return { masked: out.join(""), unclosed };
}

// --- statements ----------------------------------------------------------------------------------
//
// A statement that opens a block (`do`, `if` at the start of a statement, `class`, `def`...) runs to
// the `end` that closes it, found by counting block keywords in the masked copy rather than by
// indentation: Rails code often aligns a block's `end` under a continuation line. A modifier
// (`return if x`, `y unless z`) opens nothing. A block whose `end` is not found is reported, not
// guessed at.

const SEPARATOR = /^\s*(?:else|elsif|when|in|rescue|ensure|then)\b/;
const BLOCK_WORD = /(?<![.:\w$@])(do|end|if|unless|while|until|case|begin|def|class|module|for)(?![\w?!:])/g;
const STATEMENT_START = /^\s*(?:(?:private|protected|public|private_class_method|module_function)\s+)?$/;
const EXPRESSION_START = /(?:[^=!<>]=|\(|\|\||&&|\[)\s*$/;

/** The block keywords of masked text, in order: { word, at, opens, closes }. */
function blockTokens(m) {
  const out = [];
  let loopLine = -1;
  // Where the statement each keyword is in starts, found by one pass, and the part of it before the
  // keyword the tests read: all of it when it is short enough to be a statement start, else its tail.
  // Slicing the whole line for every keyword was quadratic in its length.
  let lineStart = 0;
  let scanned = 0;
  for (const t of m.matchAll(BLOCK_WORD)) {
    const w = t[1];
    for (; scanned < t.index; scanned++) if (m[scanned] === "\n" || m[scanned] === ";") lineStart = scanned + 1;
    let p = t.index;
    while (p > lineStart && /\s/.test(m[p - 1])) p--;
    const before = p - lineStart <= 40 ? m.slice(lineStart, t.index) : `\u0001${m.slice(p - 12, t.index)}`;
    if (w === "end") { out.push({ at: t.index, closes: true }); continue; }
    if (w === "do") {
      // `while x do` is one block, opened by `while`.
      if (loopLine !== lineStart) out.push({ at: t.index, opens: true, word: "do" });
      continue;
    }
    const start = STATEMENT_START.test(before);
    if (w === "def" || w === "class" || w === "module") {
      if (!start) continue;
      if (w === "def" && /^def\s+[\w.]+[?!=]?\s*(?:\([^)]*\))?\s*=(?![=~>])/.test(m.slice(t.index))) continue; // endless
      out.push({ at: t.index, opens: true, word: w });
      continue;
    }
    if (!start && !EXPRESSION_START.test(before)) continue; // a modifier
    if (w === "while" || w === "until" || w === "for") loopLine = lineStart;
    out.push({ at: t.index, opens: true, word: w });
  }
  return out;
}

const netOpens = (m) => blockTokens(m).reduce((d, t) => d + (t.opens ? 1 : -1), 0);

/** The line holding the `end` that brings `depth` open blocks to zero, from line `from`, or -1. */
function findEnd(masked, from, to, depth) {
  for (let k = from; k < to; k++) {
    for (const t of blockTokens(masked[k])) {
      depth += t.opens ? 1 : -1;
      if (depth === 0) return k;
    }
  }
  return -1;
}

function depthOf(masked) {
  let d = 0;
  for (const ch of masked) {
    if (ch === "(" || ch === "[" || ch === "{") d++;
    else if (ch === ")" || ch === "]" || ch === "}") d--;
  }
  return d;
}

function continues(head, next) {
  if (next === undefined) return false;
  if (depthOf(head) > 0) return true;
  const t = head.trimEnd();
  if (/(?:,|\\|\|\||&&|=>|[+(.=]|\band|\bor)$/.test(t) && !/\bdo\s*(?:\|[^|]*\|)?$/.test(t)) return true;
  return /^\s*(?:&?\.\w|\?|:(?!:))/.test(next) && !/^\s*:\w+\s*(?:,|=>|$)/.test(next);
}

/**
 * The statements of lines [from, to): { line, end, head, mhead, block: { from, to } | null, opener,
 * broken }. `src` is { lines, masked }.
 */
export function readStatements(src, from, to) {
  const { lines, masked } = src;
  const out = [];
  let i = from;
  while (i < to) {
    const m = masked[i];
    if (!m.trim() || SEPARATOR.test(m) || /^\s*end\b/.test(m) || /^\s*[)\]}]/.test(m)) { i++; continue; }
    let j = i;
    let mh = m;
    let oh = lines[i];
    while (j + 1 < to && continues(mh, masked[j + 1])) {
      j++;
      mh += "\n" + masked[j];
      oh += "\n" + lines[j];
    }
    const net = netOpens(mh);
    if (net > 0) {
      const first = blockTokens(mh).find((t) => t.opens);
      const k = findEnd(masked, j + 1, to, net);
      out.push({ line: i, end: j, head: oh, mhead: mh, block: { from: j + 1, to: k < 0 ? to : k }, opener: first.word, broken: k < 0 });
      i = k < 0 ? to : k + 1;
      continue;
    }
    out.push({ line: i, end: j, head: oh, mhead: mh, block: null, opener: null });
    i = j + 1;
  }
  return out;
}

export function sourceOf(text) {
  const { masked, unclosed } = maskRubyRead(text);
  // The line of a literal that never closes, or -1.
  const open = unclosed < 0 ? -1 : text.slice(0, unclosed).split("\n").length - 1;
  return { lines: text.split("\n"), masked: masked.split("\n"), unclosed: open };
}

// --- values --------------------------------------------------------------------------------------
//
// Arguments are read as the few Ruby values routes and callbacks are written with. Anything else is
// kept as `raw`, which every reader below treats as not resolved.

/** Split masked text at its top-level commas: [start, end) pairs. */
function splitTop(masked, from = 0, to = masked.length) {
  const parts = [];
  let depth = 0;
  let start = from;
  for (let k = from; k < to; k++) {
    const ch = masked[k];
    if ("([{".includes(ch)) depth++;
    else if (")]}".includes(ch)) depth--;
    else if (ch === "|" && depth === 0) {
      // `->(x) { }` and `{ |x| }` params never reach depth 0, but a bare `do |x|` does not get here.
    } else if (ch === "," && depth === 0) {
      parts.push([start, k]);
      start = k + 1;
    }
  }
  if (masked.slice(start, to).trim()) parts.push([start, to]);
  return parts;
}

function words(body, kind) {
  return body.trim().split(/\s+/).filter(Boolean).map((w) => (kind === "i" ? { sym: w } : { str: w }));
}

/** One Ruby value, from its original text and masked copy. */
export function parseValue(text, masked = maskRuby(text)) {
  const lead = text.length - text.trimStart().length;
  const t = text.trim();
  const m = masked.slice(lead, lead + t.length);
  if (!t) return { raw: "" };
  let k;
  if ((k = /^:(\w+[?!=]?)$/.exec(t))) return { sym: k[1] };
  if ((k = /^:(["'])(.*)\1$/s.exec(t))) return { sym: k[2], dynamic: k[1] === '"' && k[2].includes("#{") };
  if ((k = /^(["'])(.*)\1$/s.exec(t)) && stringEnd(t, 0, t[0]) === t.length - 1) return { str: k[2], dynamic: k[1] === '"' && k[2].includes("#{") };
  if ((k = /^%([wWiI])([^\w\s])([\s\S]*)([^\w\s])$/.exec(t)) && delimitedEnd(t, 3, k[2]) === t.length - 1) return { arr: words(k[3], k[1].toLowerCase()), dynamic: /[WI]/.test(k[1]) && k[3].includes("#{") };
  if (t[0] === "[" && m.lastIndexOf("]") === m.length - 1 && delimitedEnd(m, 1, "[") === m.length - 1) {
    return { arr: splitTop(m, 1, m.length - 1).map(([a, b]) => parseValue(t.slice(a, b), m.slice(a, b))) };
  }
  if (t[0] === "{" && delimitedEnd(m, 1, "{") === m.length - 1) return { hash: parseOptions(t.slice(1, -1), m.slice(1, -1)).options, text: t };
  if (/^\/.*\/\w*$/s.test(t) || /^%r/.test(t)) return { regex: t };
  if (/^(?:->|lambda\b|proc\b|Proc\.new\b)/.test(t)) return { lambda: t, body: lambdaBody(t, m) };
  if (/^(?:true|false|nil)$/.test(t)) return { lit: t };
  if (/^-?\d[\d_.]*$/.test(t)) return { num: t };
  if ((k = /^(?:::)?[A-Z]\w*(?:::[A-Z]\w*)*$/.exec(t))) return { const: t.replace(/^::/, "") };
  if ((k = /^([a-z_]\w*[?!]?)\s*(?:\(|\{|\bdo\b|$|\s)/.exec(t))) return { call: k[1], text: t };
  return { raw: t };
}

function lambdaBody(t, m) {
  const open = m.search(/\{|\bdo\b/);
  if (open < 0) return "";
  if (m[open] === "{") return t.slice(open + 1, delimitedEnd(m, open + 1, "{"));
  return t.slice(open + 2).replace(/\bend\s*$/, "");
}

/**
 * A call's arguments: { positional: [value], options: Map(name -> value), shorthand: [[key, value]] }.
 * `key: v` and `:key => v` are options; `"path" => "c#a"` and `Engine => "/at"` are the shorthand.
 */
export function parseOptions(text, masked = maskRuby(text)) {
  const positional = [];
  const options = new Map();
  const shorthand = [];
  let splat = false;
  let posSplat = false; // `*names`, not `**options`
  for (const [a, b] of splitTop(masked)) {
    const part = text.slice(a, b);
    const mpart = masked.slice(a, b);
    const lead = part.length - part.trimStart().length;
    const label = /^\s*(\w+[?!]?):(?!:)\s*/.exec(mpart) || /^\s*(["'])(\w+)\1:\s+/.exec(part);
    if (label) {
      const name = label[2] || label[1];
      options.set(name, parseValue(part.slice(label[0].length), mpart.slice(label[0].length)));
      continue;
    }
    const arrow = mpart.indexOf("=>");
    if (arrow >= 0 && depthOf(mpart.slice(0, arrow)) === 0) {
      const key = parseValue(part.slice(0, arrow), mpart.slice(0, arrow));
      const value = parseValue(part.slice(arrow + 2), mpart.slice(arrow + 2));
      if (key.sym !== undefined && !key.dynamic) options.set(key.sym, value);
      else shorthand.push([key, value]);
      continue;
    }
    if (/^\s*\*\*?/.test(mpart)) {
      splat = true;
      if (/^\s*\*(?!\*)/.test(mpart)) posSplat = true;
      continue;
    }
    positional.push(parseValue(part.slice(lead), mpart.slice(lead)));
  }
  return { positional, options, shorthand, splat, posSplat };
}

/**
 * A statement as a call: { recv, name, args (text), margs (masked), modifier, params }. The trailing
 * `do |x|` and an `if`/`unless` modifier are taken off. Null for anything that is not a call.
 */
export function asCall(head, mhead) {
  let t = head;
  let m = mhead;
  let params = [];
  const d = /\s*\bdo\s*(?:\|([^|]*)\|)?\s*$/.exec(m);
  if (d) {
    params = (head.slice(d.index).match(/\|([^|]*)\|/)?.[1] || "").split(",").map((s) => s.trim()).filter(Boolean);
    t = t.slice(0, d.index);
    m = m.slice(0, d.index);
  }
  // A modifier at depth 0: `get "x" => "y#z" if Feature.on?`.
  let modifier = null;
  let depth = 0;
  for (let k = 0; k < m.length; k++) {
    const ch = m[k];
    if ("([{".includes(ch)) depth++;
    else if (")]}".includes(ch)) depth--;
    else if (depth === 0 && /\s/.test(ch)) {
      const w = /^\s+(if|unless)\s+/.exec(m.slice(k));
      if (w && k > 0) {
        modifier = { kind: w[1], cond: t.slice(k + w[0].length).trim() };
        t = t.slice(0, k);
        m = m.slice(0, k);
        break;
      }
    }
  }
  const c = /^\s*((?:(?:::)?[A-Z]\w*(?:::[A-Z]\w*)*|[a-z_]\w*)(?:\.[a-z_]\w*)*\.)?([a-z_]\w*[?!]?)(?=[\s(]|$)/.exec(m);
  if (!c) return null;
  // An assignment is not a call.
  if (/^\s*[\w.@:]+\s*(?:\|\||&&|[+\-*/])?=(?![=~>])/.test(m)) return null;
  let args = t.slice(c[0].length);
  let margs = m.slice(c[0].length);
  const open = /^\(/.exec(margs);
  if (open) {
    const close = delimitedEnd(margs, 1, "(");
    if (!margs.slice(close + 1).trim()) {
      args = args.slice(1, close);
      margs = margs.slice(1, close);
    }
  }
  return { recv: c[1] ? c[1].slice(0, -1) : null, name: c[2], args, margs, modifier, params };
}

// --- inflection ----------------------------------------------------------------------------------

export function pluralize(w) {
  if (/(?:s|news|data|equipment|information|series|species|sheep|fish|media)$/i.test(w)) return w;
  if (/[^aeiou]y$/i.test(w)) return w.slice(0, -1) + "ies";
  if (/(?:x|ch|sh)$/i.test(w)) return w + "es";
  return w + "s";
}

export function singularize(w) {
  if (/ies$/i.test(w)) return w.slice(0, -3) + "y";
  if (/(?:ss|us|news|data|series|species)$/i.test(w)) return w;
  if (/(?:xes|ches|shes|sses|uses)$/i.test(w)) return w.slice(0, -2);
  if (/s$/i.test(w)) return w.slice(0, -1);
  return w;
}

const join = (...parts) => {
  const segs = parts.filter((p) => p !== undefined && p !== null && p !== "").map((p) => String(p).replace(/^\/+|\/+$/g, "")).filter(Boolean);
  return "/" + segs.join("/");
};
const joinModule = (...parts) => parts.filter(Boolean).map((p) => String(p).replace(/^\/+|\/+$/g, "")).filter(Boolean).join("/");

// --- the routes ------------------------------------------------------------------------------------

const VERBS = new Set(["get", "post", "put", "patch", "delete", "options", "head"]);
const DEFAULT_ACTIONS = ["index", "create", "new", "edit", "show", "update", "destroy"];
const SINGULAR_ACTIONS = ["create", "new", "edit", "show", "update", "destroy"];
// What a routing constraint can decide that has to do with who is calling.
const CALLER_CONSTRAINT = /warden|session|cookie|current_?user|\buser\b|auth|admin|sign|token|role|staff|login|password|permission/i;
// Route-file calls that define nothing, or nothing a request reaches.
const INERT = new Set(["require", "require_relative", "direct", "resolve", "extend", "include", "default_url_options", "puts", "raise", "warn", "redirect"]);
const PASSIVE_BLOCKS = new Set(["if", "unless", "case", "begin", "while", "until", "for"]);

const val = (v) => (v === undefined ? undefined : v.sym !== undefined ? v.sym : v.str !== undefined ? v.str : undefined);
const listOf = (v) => {
  if (v === undefined) return undefined;
  if (v.arr) return v.arr.every((x) => val(x) !== undefined) ? v.arr.map(val) : null;
  const one = val(v);
  return one === undefined ? null : [one];
};

/** The text a value was written as, for a reason. */
const shown = (v) => (v ? v.const || v.raw || v.text || v.lambda || v.regex || val(v) || "" : "");

/**
 * Every route the routes files of a project declare, before any controller is read: { method, path,
 * controller, action, file, line, declaration, auth, why }. `why` says what was not resolved.
 */
export function readRoutes(files, rootRel) {
  const byRel = new Map(files.map((f) => [f.rel, f]));
  const routes = [];
  const concerns = new Map();
  const deviseScopes = new Set();
  const drawn = new Set([rootRel]);
  const root = path.posix.dirname(rootRel); // the config directory

  const item = (scope, st, file, why, extra = {}) =>
    routes.push({ method: null, path: null, file, line: st.line + 1, declaration: st.head.trim().split("\n")[0], why, ...extra });

  const emit = (scope, st, file, method, routePath, controller, action, extra = {}) => {
    const why = extra.why || scope.why || null;
    routes.push({
      method,
      path: routePath,
      controller: controller ? controller.replace(/^\/+/, "") : controller,
      action,
      file,
      line: st.line + 1,
      declaration: st.head.trim().split("\n")[0],
      auth: scope.auth || null,
      why,
    });
  };

  function interpret(src, stmts, scope, file) {
    for (const st of stmts) {
      if (st.broken) {
        item(scope, st, file, `the block opened here has no \`end\` at its indentation, so the routes from here were not read`);
        continue;
      }
      if (st.opener && PASSIVE_BLOCKS.has(st.opener)) {
        // Routes inside a condition exist whenever it holds; all of them are read.
        interpret(src, readStatements(src, st.block.from, st.block.to), scope, file);
        continue;
      }
      if (st.opener === "def" || st.opener === "class" || st.opener === "module") continue;
      const call = asCall(st.head, st.mhead);
      if (!call) {
        // `%w[a b].each do |n| get n ... end`: routes made in a loop.
        if (st.block) item(scope, st, file, `routes inside \`${/\.(\w+[?!]?)\s*(?:\(|do\b|\{|$)/.exec(st.mhead)?.[1] || "a block"}\`, which this check does not run`);
        continue;
      }
      let { name } = call;
      if (call.recv) {
        // `Rails.application.routes.draw do`, and `o.get` on a with_options block's parameter.
        if (/\.routes$|^routes$/.test(call.recv) && /^(?:draw|prepend|append)$/.test(name) && st.block) {
          interpret(src, readStatements(src, st.block.from, st.block.to), scope, file);
          continue;
        }
        if (!scope.params.includes(call.recv)) {
          if (st.block || VERBS.has(name)) item(scope, st, file, `a call this check does not read (\`${call.recv}.${name}\`)`);
          continue;
        }
      }
      const args = parseOptions(call.args, call.margs);
      const opts = new Map([...scope.opts, ...args.options]);
      const blockStmts = () => (st.block ? readStatements(src, st.block.from, st.block.to) : []);
      const inner = (next) => interpret(src, blockStmts(), { ...scope, ...next, params: [...scope.params, ...call.params] }, file);
      const dynamic = args.positional.some((v) => v.dynamic) || [...args.options.values()].some((v) => v.dynamic);
      const constraint = constraintWhy(opts.get("constraints"));
      const here = constraint ? { ...scope, why: scope.why || constraint } : scope;

      if (INERT.has(name) && !st.block) continue;
      if (dynamic) {
        item(scope, st, file, "a route built at run time (an interpolated string), which this check does not evaluate");
        continue;
      }
      switch (name) {
        case "draw": {
          const which = val(args.positional[0]);
          const rel = which && path.posix.join(root, "routes", `${which}.rb`);
          const f = rel && byRel.get(rel);
          if (!f) {
            item(scope, st, file, `\`draw\` of ${which ? `config/routes/${which}.rb` : shown(args.positional[0])}, which is not in this project`);
            continue;
          }
          drawn.add(rel);
          const s = sourceOf(f.text);
          interpret(s, readStatements(s, 0, s.lines.length), scope, rel);
          if (s.unclosed >= 0) item(scope, { line: s.unclosed, head: s.lines[s.unclosed] }, rel, UNCLOSED);
          continue;
        }
        case "namespace": {
          const n = val(args.positional[0]);
          if (n === undefined) { item(scope, st, file, `a namespace this check does not read (${shown(args.positional[0])})`); continue; }
          const p = args.options.has("path") ? val(args.options.get("path")) : n;
          const mod = args.options.has("module") ? val(args.options.get("module")) : n;
          inner({
            ...here,
            path: join(base(scope), p),
            module: joinModule(scope.module, mod),
            resource: null,
            level: null,
            opts: withoutRouteOpts(scope.opts),
            shallowPath: join(scope.shallowPath, p),
          });
          continue;
        }
        case "scope": {
          const p = args.positional.length ? val(args.positional[0]) : args.options.has("path") ? val(args.options.get("path")) : undefined;
          if (args.positional.length && p === undefined) { item(scope, st, file, `a scope this check does not read (${shown(args.positional[0])})`); continue; }
          const next = { ...here, path: join(base(scope), p), resource: p ? null : scope.resource, level: p ? null : scope.level };
          if (args.options.has("module")) next.module = joinModule(scope.module, val(args.options.get("module")));
          if (args.options.has("controller")) next.controller = val(args.options.get("controller"));
          if (args.options.has("action")) next.action = val(args.options.get("action"));
          next.opts = withoutRouteOpts(scope.opts);
          inner(next);
          continue;
        }
        case "controller": {
          const c = val(args.positional[0]);
          if (c === undefined) { item(scope, st, file, `a controller scope this check does not read`); continue; }
          inner({ ...here, controller: c, action: args.options.has("action") ? val(args.options.get("action")) : scope.action });
          continue;
        }
        case "constraints": {
          const v = args.positional.length ? args.positional[0] : args.options.size ? { hash: args.options } : undefined;
          const why = constraintWhy(v);
          inner({ ...scope, why: scope.why || why });
          continue;
        }
        case "defaults":
        case "devise_scope":
        case "as":
        case "unauthenticated":
          inner(here);
          continue;
        case "with_options":
          inner({ ...here, opts: new Map([...scope.opts, ...args.options]) });
          continue;
        case "authenticate":
        case "authenticated": {
          const s = val(args.positional[0]) || "user";
          inner({ ...here, auth: `Devise's \`${name} :${s}\` block in the routes` });
          continue;
        }
        case "concern": {
          const n = val(args.positional[0]);
          if (n !== undefined) concerns.set(n, st.block ? { src, from: st.block.from, to: st.block.to, file } : null);
          continue;
        }
        case "concerns":
          for (const n of args.positional.map(val)) applyConcern(n, here, st, file);
          continue;
        case "member":
        case "collection":
        case "nested":
        case "new":
          if (!scope.resource) { item(scope, st, file, `\`${name}\` outside a resource`); continue; }
          inner({ ...here, level: name });
          continue;
        case "shallow":
          inner({ ...here, shallow: true });
          continue;
        case "resources":
        case "resource":
          resources(name === "resource", args, opts, here, st, file, src);
          continue;
        case "root": {
          const target = val(args.positional[0]) || val(opts.get("to"));
          const [c, a] = target && target.includes("#") ? target.split("#") : [val(opts.get("controller")), val(opts.get("action")) || "index"];
          if (!c) { item(scope, st, file, "a root route this check does not resolve to a controller"); continue; }
          emit(here, st, file, "GET", join(scope.path, "/"), controllerPath(c, scope), a);
          continue;
        }
        case "match":
        default: {
          if (name === "match" || VERBS.has(name)) {
            verb(name, args, opts, here, st, file);
            continue;
          }
          if (name === "mount") { mount(args, here, st, file); continue; }
          if (name === "devise_for") {
            for (const s of args.positional.map(val).filter(Boolean)) deviseScopes.add(singularize(s));
            item(scope, st, file, `the routes Devise generates for ${args.positional.map((v) => `:${val(v)}`).join(", ")} (sign-in, registration, password reset), whose controllers are not in this project unless \`controllers:\` names them`);
            continue;
          }
          if (name === "use_doorkeeper") { item(scope, st, file, "the OAuth routes Doorkeeper generates, whose controllers are not in this project"); continue; }
          if (st.block) {
            // An iterator or a project's own macro: the routes inside may be repeated or changed.
            item(scope, st, file, `routes inside \`${name}\`, which this check does not run`);
            continue;
          }
          item(scope, st, file, `a call this check does not read as routes (\`${name}\`), which may declare some`);
        }
      }
    }
  }

  function applyConcern(n, scope, st, file) {
    const c = concerns.get(n);
    if (!c) {
      item(scope, st, file, `the routing concern :${n}, which this check does not resolve`);
      return;
    }
    interpret(c.src, readStatements(c.src, c.from, c.to), scope, c.file);
  }

  // The path routes in this scope hang off: a resource's nested path, or the scope's own.
  function base(scope) {
    if (!scope.resource) return scope.path;
    const r = scope.resource;
    switch (scope.level) {
      case "member": return r.member;
      case "collection": return r.collection;
      case "new": return join(r.collection, "new");
      default: return r.nested;
    }
  }

  function controllerPath(c, scope) {
    if (c.startsWith("/")) return c.slice(1);
    return joinModule(scope.module, c);
  }

  function resources(singular, args, opts, scope, st, file, src) {
    const names = args.positional.map(val);
    if (!names.length || names.some((n) => n === undefined)) {
      item(scope, st, file, `a resource this check does not read (${args.positional.map(shown).join(", ")})`);
      return;
    }
    const only = listOf(opts.get("only"));
    const except = listOf(opts.get("except"));
    if (only === null || except === null) {
      item(scope, st, file, "a resource whose `only:` or `except:` this check does not read");
      return;
    }
    for (const n of names) {
      const segment = opts.has("path") ? val(opts.get("path")) : n;
      const mod = opts.has("module") ? joinModule(scope.module, val(opts.get("module"))) : scope.module;
      const ctrlName = opts.has("controller") ? val(opts.get("controller")) : singular ? pluralize(n) : n;
      if (ctrlName === undefined || segment === undefined) {
        item(scope, st, file, `a resource whose controller or path this check does not read`);
        continue;
      }
      const controller = ctrlName.startsWith("/") ? ctrlName.slice(1) : joinModule(mod, ctrlName);
      const param = val(opts.get("param")) || "id";
      const parent = base(scope);
      const shallow = Boolean(opts.get("shallow")?.lit === "true" || scope.shallow) && scope.resource;
      const collection = join(parent, segment);
      const memberBase = shallow ? join(scope.shallowPath || "", segment) : collection;
      const member = singular ? collection : join(memberBase, `:${param}`);
      const actions = (singular ? SINGULAR_ACTIONS : DEFAULT_ACTIONS).filter((a) => (!only || only.includes(a)) && (!except || !except.includes(a)));
      const at = {
        index: ["GET", collection],
        create: ["POST", collection],
        new: ["GET", join(collection, "new")],
        edit: ["GET", join(member, "edit")],
        show: ["GET", member],
        update: ["PATCH", member],
        destroy: ["DELETE", member],
      };
      for (const a of actions) emit(scope, st, file, at[a][0], at[a][1], controller, a);
      const nestedParam = singular ? null : `:${singularize(n)}_${param}`;
      const resource = {
        controller,
        collection,
        member,
        nested: singular ? collection : join(collection, nestedParam),
      };
      const next = { ...scope, resource, level: null, module: mod, opts: withoutRouteOpts(scope.opts) };
      for (const c of listOf(opts.get("concerns")) || []) applyConcern(c, next, st, file);
      if (st.block) interpret(src, readStatements(src, st.block.from, st.block.to), { ...next, params: scope.params }, file);
    }
  }

  function verb(name, args, opts, scope, st, file) {
    let methods;
    if (name === "match") {
      const via = listOf(opts.get("via"));
      if (!via) { item(scope, st, file, "a `match` route with no `via:` this check reads"); return; }
      methods = via.includes("all") ? ["ANY"] : via.map((v) => v.toUpperCase());
    } else methods = [name.toUpperCase()];

    let pathPart = args.positional.length ? args.positional[0] : undefined;
    let to = opts.get("to");
    if (args.shorthand.length) {
      [pathPart, to] = args.shorthand[0];
    }
    const written = val(pathPart);
    if (pathPart !== undefined && written === undefined) { item(scope, st, file, `a route path this check does not read (${shown(pathPart)})`); return; }
    if (to && (to.call && /redirect/.test(to.call))) return; // a redirect runs no controller
    if (to && (to.const || to.lambda || to.raw || to.call)) {
      emit(scope, st, file, methods[0], join(base(scope), written), null, null, { why: `a Rack application (\`${shown(to)}\`), not a controller action` });
      return;
    }
    let controller = null;
    let action = null;
    const target = val(to);
    if (target !== undefined) {
      if (target.includes("#")) [controller, action] = target.split("#");
      else if (to.sym !== undefined) action = target;
      else controller = target;
    }
    if (opts.has("controller")) controller = val(opts.get("controller"));
    if (opts.has("action")) action = val(opts.get("action"));
    const on = val(opts.get("on"));
    let routePath;
    if (scope.resource) {
      const level = on || scope.level || "nested";
      const r = scope.resource;
      const b = level === "member" ? r.member : level === "collection" ? r.collection : level === "new" ? join(r.collection, "new") : r.nested;
      routePath = join(b, written);
      if (!controller) controller = "/" + r.controller;
      if (!action && written !== undefined && /^\w+$/.test(written)) action = written;
    } else {
      routePath = join(scope.path, written);
      if (!controller && scope.controller) controller = scope.controller;
      if (!action && scope.action) action = scope.action;
      if (!controller && !action && written !== undefined) {
        // `get "photos/search"` with nothing else is photos#search.
        const parts = written.replace(/^\/+/, "").split("/");
        if (parts.length >= 2 && parts.every((p) => /^\w+$/.test(p))) {
          action = parts.pop();
          controller = parts.join("/");
        }
      }
      if (controller && !action && written !== undefined && /^\w+$/.test(written.replace(/^\/+/, ""))) action = written.replace(/^\/+/, "");
    }
    if (!controller || !action) {
      emit(scope, st, file, methods[0], routePath, null, null, { why: "a route this check does not resolve to a controller and action" });
      return;
    }
    const full = controllerPath(controller, scope);
    for (const m of methods) emit(scope, st, file, m, routePath, full, action);
  }

  function mount(args, scope, st, file) {
    let app;
    let at;
    if (args.shorthand.length) [app, at] = args.shorthand[0];
    else {
      app = args.positional[0];
      at = args.options.get("at");
    }
    const where = join(scope.path, val(at) ?? "");
    if (scope.auth && !scope.why) {
      emit(scope, st, file, "ANY", where, null, null, { mounted: shown(app) });
      return;
    }
    item(scope, st, file, `${shown(app)} mounted at ${where}, an application this check does not read`, { method: "ANY", path: where });
  }

  const f = byRel.get(rootRel);
  const s = sourceOf(f.text);
  interpret(s, readStatements(s, 0, s.lines.length), { path: "", module: "", controller: null, action: null, resource: null, level: null, auth: null, why: null, opts: new Map(), params: [], shallowPath: "" }, rootRel);
  if (s.unclosed >= 0) item({}, { line: s.unclosed, head: s.lines[s.unclosed] }, rootRel, UNCLOSED);
  return { routes, deviseScopes, drawn };
}

const UNCLOSED = "a string or literal that does not close, so what follows it in the file was not read";

// Options a scope passes on to the routes inside it, as with_options does; a nested scope starts again.
function withoutRouteOpts(opts) {
  const out = new Map(opts);
  for (const k of ["to", "only", "except", "controller", "action", "path", "param", "as"]) out.delete(k);
  return out;
}

/** Why a routing constraint makes the routes behind it not resolved, or null when it cannot. */
function constraintWhy(v) {
  if (!v) return null;
  // A hash constrains the request's parts (a format, a host, a parameter's pattern), not its caller.
  if (v.hash || v.regex || (v.raw && /^\(?\s*\{/.test(v.raw))) return null;
  const text = shown(v);
  if (v.lambda && !CALLER_CONSTRAINT.test(v.lambda)) return null;
  if (v.const && !CALLER_CONSTRAINT.test(v.const)) return null;
  return `behind a routing constraint (\`${text.replace(/\s+/g, " ").slice(0, 80)}\`) that may decide who reaches it, which this check does not evaluate`;
}

// --- controllers -----------------------------------------------------------------------------------

const FRAMEWORK_BASES = new Set(["ActionController::Base", "ActionController::API", "ActionController::Metal"]);

/**
 * Every class and module the project's Ruby files declare: Map(fqn -> { kind, fqn, superRef,
 * nesting, decls: [{ file, src, stmts, nesting }] }).
 */
export function indexRuby(files) {
  const index = new Map();
  const bodies = new Map(); // file -> [[from, to]] lines inside a class or module body
  for (const f of files) {
    if (!/\b(?:class|module)\s+[A-Z]/.test(f.text)) continue;
    const src = sourceOf(f.text);
    const visit = (stmts, nesting) => {
      for (const st of stmts) {
        if (!st.block) continue;
        const d = /^\s*(class|module)\s+((?:::)?[A-Z]\w*(?:::[A-Z]\w*)*)(?:\s*<\s*((?:::)?[A-Z][\w:]*))?/.exec(st.mhead);
        if (!d) {
          if (st.opener && PASSIVE_BLOCKS.has(st.opener)) visit(readStatements(src, st.block.from, st.block.to), nesting);
          continue;
        }
        const fqn = d[2].startsWith("::") ? d[2].slice(2) : [...nesting.slice(-1), d[2]].filter(Boolean).join("::");
        const body = readStatements(src, st.block.from, st.block.to);
        let entry = index.get(fqn);
        if (!entry) index.set(fqn, (entry = { kind: d[1], fqn, superRef: null, decls: [] }));
        if (d[3] && !entry.superRef) {
          entry.superRef = d[3];
          entry.superNesting = nesting;
        }
        // Ruby resolves a constant in the lexical scopes open where it is written: each enclosing
        // module, then the top level.
        entry.decls.push({ file: f.rel, src, stmts: body, nesting: [...nesting, fqn], broken: st.broken, line: st.line + 1, unclosed: src.unclosed });
        if (!bodies.has(f.rel)) bodies.set(f.rel, []);
        bodies.get(f.rel).push([st.block.from, st.block.to, fqn]);
        visit(body, [...nesting, fqn]);
      }
    };
    visit(readStatements(src, 0, src.lines.length), []);
  }
  index.fromOutside = fromOutside(files, bodies);
  Object.assign(index, usedOutside(files, bodies));
  return index;
}

// What reaches into the callback chain itself. A mention anywhere, a string included, may change any
// controller's chain, except `set_callback`/`reset_callbacks` naming a chain other than
// `:process_action` by a literal symbol (`set_callback :handle, ...` in an admin action class), which
// is not the one Rails runs before an action.
const OTHER_CHAIN = /^(?:set|reset)_callbacks?\s*\(?\s*:(?!process_action\b)\w/;
const CALLBACK_INTERNALS = /\b(?:_process_action_callbacks|__callbacks|set_callback|reset_callbacks)\b/g;
// Class methods that read a controller and change nothing: `ApplicationController.renderer`.
const READ_ONLY_USE = /^\s*\.\s*(?:renderer|helpers|controller_path|action_methods|render)\b(?!\s*=[^=~>])/;

/**
 * Where a class's constant is used outside its own body, by the name it is written with: called on
 * (`PostsController.alias_method`), assigned (`X = PostsController`) or passed as a value
 * (`[PostsController].each`). What such code does to the class is not read, so the class and its
 * subclasses are not checked. Its own body, a reopening of it, a `class ... < PostsController` line
 * and the read-only class methods above do not count. `internals` is the first mention of what
 * changes the callback chain directly, which may reach any controller.
 */
function usedOutside(files, bodies) {
  const used = new Map();
  let internals = null;
  let lookup = null;
  for (const f of files) {
    const masked = maskRuby(f.text);
    // Line starts, found once: counting lines from the top for every constant was quadratic.
    const starts = [0];
    for (let k = masked.indexOf("\n"); k >= 0; k = masked.indexOf("\n", k + 1)) starts.push(k + 1);
    const lineAt = (at) => {
      let lo = 0;
      let hi = starts.length - 1;
      while (lo < hi) {
        const mid = (lo + hi + 1) >> 1;
        if (starts[mid] <= at) lo = mid;
        else hi = mid - 1;
      }
      return lo + 1;
    };
    let lines = null;
    const where = (at) => {
      lines ||= f.text.split("\n");
      return `\`${lines[lineAt(at) - 1].trim().slice(0, 80)}\` (${f.rel}:${lineAt(at)})`;
    };
    // A constant looked up by name, `Object.const_get(:PostsController)` or
    // `"PostsController".constantize`, is a use of the class it names; one looked up by a name that
    // is not written out may reach any class. The method name must be code, not a comment or a string.
    const isCode = (at, word) => masked.slice(at, at + word.length) === word;
    for (const m of f.text.matchAll(/\bconst_get\b\s*\(?\s*/g)) {
      if (!isCode(m.index, "const_get")) continue;
      const rest = f.text.slice(m.index + m[0].length, m.index + m[0].length + 200);
      const lit = /^(?::([A-Z]\w*)|(["'])((?:::)?[A-Z]\w*(?:::[A-Z]\w*)*)\2)\s*[,)\n;]/.exec(rest);
      if (lit) { const name = (lit[1] ?? lit[3]).replace(/^::/, ""); if (!used.has(name)) used.set(name, where(m.index)); }
      else if (changesLookedUp(f.text, masked, m.index, m.index + m[0].length + closeAt(rest))) lookup ||= where(m.index);
    }
    for (const m of f.text.matchAll(/\.\s*(?:safe_)?constantize\b/g)) {
      const at = m.index + m[0].search(/(?:safe_)?constantize/);
      if (!isCode(at, "constantize") && !isCode(at, "safe_constantize")) continue;
      const lit = /(["'])((?:::)?[A-Z]\w*(?:::[A-Z]\w*)*)\1\s*$/.exec(f.text.slice(Math.max(0, m.index - 200), m.index));
      if (lit) { const name = lit[2].replace(/^::/, ""); if (!used.has(name)) used.set(name, where(m.index)); }
      else if (changesLookedUp(f.text, masked, m.index, m.index + m[0].length)) lookup ||= where(m.index);
    }
    if (!internals) {
      for (const m of f.text.matchAll(CALLBACK_INTERNALS)) {
        // In code or in a string, not in a comment: the masked run the mention sits in starts at `#`.
        if (masked.slice(m.index, m.index + m[0].length) !== m[0]) {
          let k = m.index;
          while (k > 0 && masked[k - 1] === " " && f.text[k - 1] !== "\n") k--;
          while (k < m.index && /[ \t]/.test(f.text[k])) k++;
          if (f.text[k] === "#" || /^(?:=begin|__END__)/.test(f.text.slice(k))) continue;
        }
        if (OTHER_CHAIN.test(f.text.slice(m.index))) continue;
        internals = where(m.index);
        break;
      }
    }
    const ranges = bodies.get(f.rel) || [];
    for (const m of masked.matchAll(/(?<![\w:@$.])(?:::)?[A-Z]\w*(?:::[A-Z]\w*)*/g)) {
      // A class line is short ahead of the name it declares; a longer stretch is not one.
      const ls = starts[lineAt(m.index) - 1];
      const before = m.index - ls <= 200 ? masked.slice(ls, m.index) : "";
      if (/^\s*(?:class|module)\s+$/.test(before) || /^\s*class\s+(?:::)?[A-Z][\w:]*\s*<\s*$/.test(before)) continue;
      if (READ_ONLY_USE.test(masked.slice(m.index + m[0].length, m.index + m[0].length + 40))) continue;
      const line = lineAt(m.index) - 1;
      const path = m[0].replace(/^::/, "");
      const parts = path.split("::");
      // `Api::BaseController::LIMIT` uses Api::BaseController too: each leading part of the path.
      for (let k = 1; k <= parts.length; k++) {
        const name = parts.slice(0, k).join("::");
        const own = ranges.some(([a, b, fqn]) => line >= a && line < b && (fqn === name || fqn.endsWith(`::${name}`)));
        if (!own && !used.has(name)) used.set(name, where(m.index));
      }
    }
  }
  return { usedOutside: used, callbackInternals: internals, lookupByName: lookup };
}

// A call that changes a class, or may: reopening it, defining or removing methods, mixing in, setting
// its state, calling a private method by name, changing its callbacks.
const CLASS_CHANGE = /^\s*&?\.\s*(?:class_eval|class_exec|module_eval|module_exec|instance_eval|instance_exec|define_method|define_singleton_method|alias_method|remove_method|undef_method|instance_variable_set|class_variable_set|const_set|prepend|include|extend|send|public_send|__send__|method|instance_method|tap|then|yield_self|skip_\w+|reset_callbacks|set_callback|\w*before_action|\w*around_action|before_filter)\b/;

/** Where a call's argument list that starts at `rest` ends: after `(...)`, or 0 without parentheses. */
function closeAt(rest) {
  if (!rest.startsWith("(") && !/^[^\n]*\)/.test(rest)) return 0;
  const end = rest.indexOf(")");
  return end < 0 ? 0 : end + 1;
}

/**
 * Is a class looked up by a name not written out changed: the lookup ending at `end` followed by a
 * call in CLASS_CHANGE, or assigned on its own to a variable that receives one in the same file?
 * `name.constantize.find_by(...)` and `klass = name.constantize; klass.new` read it and change
 * nothing.
 */
function changesLookedUp(text, masked, at, end) {
  if (CLASS_CHANGE.test(masked.slice(end, end + 80))) return true;
  const lineStart = masked.lastIndexOf("\n", at - 1) + 1;
  const lineEnd = masked.indexOf("\n", end) < 0 ? masked.length : masked.indexOf("\n", end);
  const v = /^\s*(@{0,2}[a-z_]\w*)\s*(?:\|\|)?=(?![=~>])/.exec(masked.slice(lineStart, at));
  if (!v || masked.slice(end, lineEnd).trim()) return false;
  const esc = v[1].replace(/\$/g, "\\$");
  for (const u of masked.matchAll(new RegExp(`(?<![\\w@])${esc}\\b`, "g"))) {
    if (CLASS_CHANGE.test(masked.slice(u.index + v[1].length, u.index + v[1].length + 80))) return true;
  }
  return false;
}

// What can take a callback away: a skip, or a reset of the chain.
const SKIP_WORDS = /\bskip_(?:before|around)_(?:action|filter)\b|\bskip_action_callback\b|\bskip_callback\b|\breset_callbacks\b/;
// A class changed from outside its own body: `NotesController.skip_before_action ...` in an
// initializer's `to_prepare`, `NotesController.class_eval { ... }`, `.send(:include, M)`.
const CHANGED_FROM_OUTSIDE = /\b((?:::)?[A-Z]\w*(?:::[A-Z]\w*)*)\s*\.\s*(skip_(?:before|around)_(?:action|filter)|skip_action_callback|skip_callback|reset_callbacks|class_eval|class_exec|module_eval|instance_eval|send|public_send|__send__|include|prepend)\b/g;

/**
 * Where each class is changed from outside its body, by the name it is written with:
 * Map(name -> "`text` (file:line)"). `*` holds `ActiveSupport.on_load(:action_controller)` blocks
 * that skip a callback, which reach every controller.
 */
function fromOutside(files, bodies = new Map()) {
  const out = new Map();
  const global = (why) => { if (!out.has("*")) out.set("*", why); };
  for (const f of files) {
    if (!/[A-Z]\w*\s*\.\s*(?:skip_|reset_|class_|module_|instance_|send|public_send|__send__|include|prepend)|on_load/.test(f.text) && !SKIP_WORDS.test(f.text)) continue;
    const masked = maskRuby(f.text);
    const where = (at) => {
      const line = masked.slice(0, at).split("\n").length;
      return `\`${f.text.split("\n")[line - 1].trim().slice(0, 80)}\` (${f.rel}:${line})`;
    };
    for (const m of masked.matchAll(CHANGED_FROM_OUTSIDE)) {
      const name = m[1].replace(/^::/, "");
      if (!out.has(name)) out.set(name, where(m.index));
    }
    const load = /\bon_load\s*\(\s*:action_controller(?:_base|_api)?\b/.exec(masked);
    if (load && SKIP_WORDS.test(f.text)) global(where(load.index));
    // Any other skip that is not a class's own line: on a receiver that is not a class's name as
    // written (`c.skip_before_action` in a loop, `"X".constantize.skip_before_action`), named as a
    // symbol or string (`.send(:skip_before_action)`), or written outside every class body. Which
    // controllers it reaches is not known here, so it may reach any of them.
    if (!SKIP_WORDS.test(f.text)) continue;
    const text = f.text.replace(/^[ \t]*#.*$/gm, (c) => " ".repeat(c.length));
    const ranges = bodies.get(f.rel) || [];
    const evals = [...masked.matchAll(/\b[A-Z][\w:]*\s*\.\s*(?:class_eval|class_exec|module_eval|instance_eval)\b/g)].map((m) => m.index);
    for (const m of text.matchAll(new RegExp(SKIP_WORDS.source, "g"))) {
      const before = text.slice(Math.max(0, m.index - 200), m.index);
      const line = text.slice(0, m.index).split("\n").length - 1;
      const inClass = ranges.some(([a, b]) => line >= a && line < b);
      const dot = /\.\s*$/.test(before);
      const quoted = /[:"'%]\s*$/.test(before);
      if (!dot && !quoted && inClass) continue; // the class's own; read with it
      if (dot && /(?:^|[^\w.:])(?:::)?[A-Z]\w*(?:::[A-Z]\w*)*\s*\.\s*$/.test(before)) continue; // `NotesController.skip_...`, keyed above
      if (quoted && /(?:^|[^\w.:])(?:::)?[A-Z]\w*(?:::[A-Z]\w*)*\s*\.\s*(?:send|public_send|__send__)\s*\(\s*[:"']$/.test(before)) continue;
      if (quoted && inClass) continue; // `send(:skip_before_action)` in a class body: read with it
      if (!dot && !quoted && evals.some((at) => at < m.index)) continue; // inside `NotesController.class_eval`
      global(where(m.index));
    }
  }
  return out;
}

/** The fqn a constant written in `nesting` resolves to, or null. */
function resolveConst(index, ref, nesting) {
  if (ref.startsWith("::")) return index.has(ref.slice(2)) ? ref.slice(2) : null;
  for (let k = nesting.length - 1; k >= 0; k--) {
    const fqn = `${nesting[k]}::${ref}`;
    if (index.has(fqn)) return fqn;
  }
  return index.has(ref) ? ref : null;
}

const CALLBACK_ADD = /^(?:prepend_|append_)?before_(?:action|filter)$|^around_(?:action|filter)$/;
const CALLBACK_SKIP = /^skip_before_(?:action|filter)$|^skip_action_callback$|^skip_around_(?:action|filter)$/;
// A callback's name, or a class macro's, that says it is about who is calling.
const AUTH_NAME = /authenticat|authoriz|signed_?in|sign_?in|logged_?in|log_?in|login|require_(?:user|admin|account|login|session|staff)|current_user|doorkeeper|api_?key|access_?token|http_basic|session|signature/i;
// A method named for verifying a secret, ending in `!`: Ruby's convention for one that raises when the
// check fails (`validate_signature!`, `verify_webhook_token!`). Not `verify_authenticity_token`,
// which is Rails' CSRF check and does not end in `!`.

/**
 * A controller's class-level statements in the order Rails runs them, through its superclasses and
 * included concerns: { stmts: [{ call, args, block, owner, src, line, file, cond }], defs, broken,
 * external, includes }. `defs` is every method, nearest definition first.
 */
function chainOf(index, fqn, seen = new Set()) {
  const cls = index.get(fqn);
  const out = { stmts: [], defs: [], unresolved: null, includes: [], dynamic: false, classMacros: new Map(), classes: [], unreadSkips: [], externalIncludes: [], aliases: [] };
  if (!cls || seen.has(fqn)) return out;
  seen.add(fqn);
  if (cls.superRef) {
    const ref = cls.superRef.replace(/^::/, "");
    if (!FRAMEWORK_BASES.has(ref)) {
      const sup = resolveConst(index, cls.superRef, cls.superNesting.length ? cls.superNesting : []);
      if (!sup) {
        out.unresolved = `${fqn} inherits from ${ref}, which is not in this project`;
      } else {
        const up = chainOf(index, sup, seen);
        out.stmts.push(...up.stmts);
        out.defs.push(...up.defs);
        out.includes.push(...up.includes);
        out.unresolved = up.unresolved;
        out.dynamic ||= up.dynamic;
        out.classes.push(...up.classes);
        out.unreadSkips.push(...up.unreadSkips);
        out.externalIncludes.push(...up.externalIncludes);
        for (const [k, v] of up.classMacros) out.classMacros.set(k, v);
      }
    }
  }
  const own = [];
  for (const decl of cls.decls) {
    if (decl.unclosed >= 0) out.unresolved ||= `${decl.file}:${decl.unclosed + 1} has ${UNCLOSED}`;
    if (decl.broken) out.unresolved ||= `the class ${fqn} in ${decl.file} is not laid out so this check can read where it ends`;
    collect(index, decl, decl.stmts, fqn, out, own, false, seen);
  }
  // Nearer definitions shadow inherited ones.
  out.defs = [...own.reverse(), ...out.defs];
  // `alias_method :list, :index`: the same method, its visibility as well, under a second name. One
  // whose original is not in the project is an action of unknown body.
  for (const a of out.aliases.splice(0).reverse()) {
    const orig = out.defs.find((d) => d.name === a.of);
    out.defs.unshift({ ...(orig || { visibility: "public", body: "" }), name: a.name, owner: fqn, file: a.file, line: a.line, ...(a.visibility ? { visibility: a.visibility } : {}) });
  }
  out.classes.unshift(fqn);
  // Written `NotesController` inside `module Admin` it may be Admin::NotesController: a name the class's
  // own ends with counts. `Avo::ApplicationController` is not the project's ApplicationController.
  const parts = fqn.split("::");
  const outside = parts.map((_, k) => index.fromOutside?.get(parts.slice(k).join("::"))).find(Boolean) || index.fromOutside?.get("*");
  if (outside && !out.unreadSkips.includes(outside)) out.unreadSkips.push(outside);
  // A class whose constant other code uses is changed, or may be, by code not read here.
  if (cls.kind === "class") {
    const used = parts.map((_, k) => index.usedOutside?.get(parts.slice(k).join("::"))).find(Boolean);
    if (index.callbackInternals) out.unresolved ||= `${index.callbackInternals} reaches into the callback chain, which may change any controller's`;
    else if (index.lookupByName) out.unresolved ||= `${index.lookupByName} changes a class it looks up by a name this check does not read, which may be any controller`;
    else if (used) out.unresolved ||= `${fqn} is used outside its own body at ${used}, by code that may change it`;
  }
  return out;
}

function collect(index, decl, stmts, owner, out, own, cond, seen, extra = null) {
  let visibility = "public";
  for (const st of stmts) {
    const m = st.mhead;
    if (st.opener && PASSIVE_BLOCKS.has(st.opener) && st.block) {
      collect(index, decl, readStatements(decl.src, st.block.from, st.block.to), owner, out, own, true, seen, extra);
      continue;
    }
    if (/^\s*class\s*<<\s*self\b/.test(m)) {
      for (const s of st.block ? readStatements(decl.src, st.block.from, st.block.to) : []) {
        const d = /^\s*def\s+([\w]+[?!]?)/.exec(s.mhead);
        if (d) out.classMacros.set(d[1], { body: bodyOf(decl.src, s), owner });
      }
      continue;
    }
    const vis = /^\s*(private|protected|public)\s*$/.exec(m);
    if (vis) { visibility = vis[1]; continue; }
    const def = /^\s*(?:(private|protected|public)\s+)?def\s+(self\.)?([\w]+[?!=]?)/.exec(m);
    if (def) {
      const body = bodyOf(decl.src, st);
      if (def[2]) out.classMacros.set(def[3], { body, owner });
      else own.push({ name: def[3], visibility: def[1] || visibility, body, owner, file: decl.file, line: st.line + 1 });
      continue;
    }
    if (/^\s*(?:class|module)\s/.test(m)) {
      // A nested `module ClassMethods` gives the including class its macros.
      if (/^\s*module\s+ClassMethods\b/.test(m) && st.block) {
        for (const s of readStatements(decl.src, st.block.from, st.block.to)) {
          const d = /^\s*def\s+(?:self\.)?([\w]+[?!]?)/.exec(s.mhead);
          if (d) out.classMacros.set(d[1], { body: bodyOf(decl.src, s), owner });
        }
      }
      continue;
    }
    const al = /^\s*alias\s+:?([\w]+[?!]?)\s+:?([\w]+[?!]?)\s*$/.exec(m);
    if (al) { out.aliases.push({ name: al[1], of: al[2], file: decl.file, line: st.line + 1 }); continue; }
    const call = asCall(st.head, st.mhead);
    // A statement that may skip a callback in a way this check does not read: in a loop, through
    // `send` or `class_eval`, inside a block it does not open.
    const known = call && !call.recv && (CALLBACK_SKIP.test(call.name) || CALLBACK_ADD.test(call.name) || /^(?:with_options|included|prepended|class_methods)$/.test(call.name));
    if (!known) {
      const text = st.block ? `${st.head}\n${decl.src.lines.slice(st.block.from, st.block.to).join("\n")}` : st.head;
      if (SKIP_WORDS.test(text)) out.unreadSkips.push(`\`${st.head.trim().split("\n")[0].slice(0, 80)}\` (${decl.file}:${st.line + 1})`);
    }
    if (!call || call.recv) continue;
    const args = parseOptions(call.args, call.margs);
    if (call.name === "alias_method") {
      const [a, b] = args.positional.map(val);
      if (a && b) out.aliases.push({ name: a, of: b, file: decl.file, line: st.line + 1 });
      continue;
    }
    if (/^(?:private|protected|public)$/.test(call.name)) {
      // `private :a, :b`, or `private def x` already read above.
      for (const n of args.positional.map(val).filter(Boolean)) {
        const d = own.find((x) => x.name === n);
        if (d) d.visibility = call.name;
        for (const a of out.aliases) if (a.name === n) a.visibility = call.name;
      }
      continue;
    }
    if (call.name === "define_method" || call.name === "method_missing" || call.name === "action_missing") out.dynamic = true;
    if (call.name === "include" || call.name === "prepend") {
      for (const v of args.positional) {
        if (!v.const) continue;
        const mod = resolveConst(index, v.const, decl.nesting);
        out.includes.push(mod || v.const);
        if (!mod && !/^(?:::)?(?:ActionController|AbstractController|ActionView|ActiveSupport|ActiveModel|Rails)::/.test(v.const)) out.externalIncludes.push({ mod: v.const.replace(/^::/, ""), owner });
        if (!mod || seen.has(mod)) continue;
        seen.add(mod);
        includeModule(index, mod, out, own, seen);
      }
      continue;
    }
    if ((call.name === "included" || call.name === "prepended") && st.block) {
      // Only reached when this declaration is itself a module being included.
      collect(index, decl, readStatements(decl.src, st.block.from, st.block.to), owner, out, own, cond, seen);
      continue;
    }
    if (call.name === "with_options" && st.block) {
      // `with_options only: :assume_role do before_action ... end`: the options go to each line.
      collect(index, decl, readStatements(decl.src, st.block.from, st.block.to), owner, out, own, cond, seen, new Map([...(extra || []), ...args.options]));
      continue;
    }
    if (call.name === "class_methods" && st.block) {
      for (const s of readStatements(decl.src, st.block.from, st.block.to)) {
        const d = /^\s*def\s+(?:self\.)?([\w]+[?!]?)/.exec(s.mhead);
        if (d) out.classMacros.set(d[1], { body: bodyOf(decl.src, s), owner });
      }
      continue;
    }
    if (extra) args.options = new Map([...extra, ...args.options]);
    out.stmts.push({ call, args, block: st.block ? decl.src.lines.slice(st.block.from, st.block.to).join("\n") : null, text: decl.src.lines.slice(st.line, st.block ? st.block.to + 1 : st.end + 1).join("\n"), owner, line: st.line + 1, file: decl.file, cond: cond || Boolean(call.modifier), src: decl.src });
  }
}

function includeModule(index, mod, out, own, seen) {
  const m = index.get(mod);
  if (!m) return;
  for (const decl of m.decls) collect(index, decl, decl.stmts, mod, out, own, false, seen);
}

/** A `def` statement's whole text. */
function bodyOf(src, st) {
  const to = st.block ? Math.min(st.block.to + 1, src.lines.length) : st.end + 1;
  return src.lines.slice(st.line, to).join("\n");
}

// --- callbacks -------------------------------------------------------------------------------------

/** Does an `only:`/`except:` filter take in `action`? true, false, or null when it cannot be read. */
function filterTakes(args, action) {
  const only = args.options.get("only");
  const except = args.options.get("except");
  if (only !== undefined) {
    const l = listOf(only);
    return l === null ? null : l.includes(action);
  }
  if (except !== undefined) {
    const l = listOf(except);
    return l === null ? null : !l.includes(action);
  }
  return true;
}

/**
 * The condition text of an `if:`/`unless:` option as Ruby, or null for none. `unless:
 * :devise_controller?`, which Devise's docs pair with authenticate_user! in ApplicationController, is
 * true only in Devise's own controllers, which are not in the project: in every project controller
 * the callback runs, so it is no condition.
 */
function conditionOf(args) {
  const parts = [];
  for (const [k, neg] of [["if", false], ["unless", true]]) {
    const v = args.options.get(k);
    if (!v) continue;
    if (neg && (v.sym === "devise_controller?" || (v.lambda && /^\s*devise_controller\?\s*$/.test(v.body)))) continue;
    const exprs = (v.arr || [v]).map((x) => (x.sym !== undefined ? x.sym : x.lambda ? x.body.trim() : x.str !== undefined ? x.str : shown(x)));
    parts.push(...exprs.map((e) => (neg ? `!(${e})` : `(${e})`)));
  }
  return parts.length ? parts.join(" && ") : null;
}

/** Callback names, or a block's body, from a before_action statement. */
function callbacksOf(s) {
  const out = [];
  for (const v of s.args.positional) {
    if (val(v) !== undefined) out.push({ key: val(v), name: val(v) });
    else if (v.lambda) out.push({ key: `${s.file}:${s.line}`, body: `def callback\n${v.body}\nend` });
  }
  if (!s.args.positional.length && s.block !== null) out.push({ key: `${s.file}:${s.line}`, body: `def callback\n${s.block}\nend` });
  return out;
}

// What refuses inside a callback: Rails halts the chain once a callback has rendered or redirected,
// so a `redirect_to` or `render` there ends the request though it does not return.
const RAILS_REFUSAL = /\bredirect_to\b|\bhead\s*\(?\s*(?::(?:unauthorized|forbidden|not_found|bad_request|unprocessable_entity)|40[0-9])\b|\brender\b[^\n]*\bstatus:\s*(?::(?:unauthorized|forbidden|not_found|unprocessable_entity)|4\d\d|\w*(?:failure|unauthorized|forbidden|denied)\w*)\b|\braise\b|\brequest_http_(?:basic|token|digest)_authentication\b/;
const SELF_REFUSING_CALL = /^(?:authenticate_or_request_with_http_(?:basic|token|digest)|request_http_(?:basic|token|digest)_authentication)$/;
// A statement that refuses by itself when the caller is not allowed: HTTP authentication, and a
// constant-time comparison that raises (`SecureCompareRotator#secure_compare!`). Not Pundit's
// `authorize` or CanCanCan's `authorize!`: a policy decides, and Mastodon's let an anonymous caller
// read public posts, so crediting them took 206 of its 248 open routes away.
const HTTP_AUTH_STATEMENT = /^\s*(?:authenticate_or_request_with_http_(?:basic|token|digest)|request_http_(?:basic|token|digest)_authentication)(?=[\s(]|$)/;
/**
 * The methods a statement calls on a receiver, when the statement is one chain of calls from its
 * start, its result assigned or not: `Rotator.new(ENV.fetch("ID")).secure_compare!(x)` gives
 * ["new", "secure_compare!"]. Read in one pass, brackets by depth, so a long chain costs its length.
 */
function chainCalls(masked) {
  let i = /^\s*(?:[@\w]+\s*=(?![=~>])\s*)?/.exec(masked)[0].length;
  const primary = /^[@\w:]+/.exec(masked.slice(i, i + 200));
  if (!primary) return [];
  i += primary[0].length;
  const names = [];
  while (i < masked.length) {
    while (masked[i] === " " || masked[i] === "\t") i++;
    const ch = masked[i];
    if (ch === "." || (ch === "&" && masked[i + 1] === ".")) {
      i += ch === "." ? 1 : 2;
      while (masked[i] === " ") i++;
      const m = /^\w+[?!]?/.exec(masked.slice(i, i + 200));
      if (!m) break;
      names.push(m[0]);
      i += m[0].length;
    } else if (ch === "(" || ch === "[") {
      const close = ch === "(" ? ")" : "]";
      let depth = 0;
      for (; i < masked.length; i++) {
        if (masked[i] === ch) depth++;
        else if (masked[i] === close && --depth === 0) break;
      }
      i++;
    } else break;
  }
  return names;
}
// A raising check whose name says it verifies a credential.
const CREDENTIAL_BANG = /^(?:secure_compare|verify_\w*(?:signature|token|hmac|jwt|digest|password|secret)\w*)!$/;
/**
 * Does the statement refuse by itself, whatever the caller sent: HTTP authentication, or a raising
 * call named for verifying a credential, as handlerGuard reads `verify_signature(...)`.
 */
const refusesItself = (masked) => {
  if (hasModifier(masked) || /\srescue\b/.test(masked)) return false;
  if (HTTP_AUTH_STATEMENT.test(masked)) return true;
  const calls = chainCalls(masked);
  return calls.some((n) => CREDENTIAL_BANG.test(n));
};
/**
 * A method's statements before its own `rescue`/`else`/`ensure`, and whether a `rescue` clause lets
 * the request through: one that neither refuses nor raises again.
 */
function guardedPart(stmts, refuses = refusal) {
  const src = stmts[0]?.src;
  if (!src) return { stmts, swallows: false };
  // The method's own clauses sit at the indentation of its `def`, outside any statement read.
  const inside = new Set();
  for (const st of stmts) for (let l = st.line; l <= (st.block ? st.block.to : st.line); l++) inside.add(l);
  const clauses = [];
  src.masked.forEach((l, n) => {
    const m = /^\s*(rescue|else|ensure)\b/.exec(l);
    if (m && n > 0 && !inside.has(n)) clauses.push({ line: n, kind: m[1] });
  });
  if (!clauses.length) return { stmts, swallows: false };
  let swallows = false;
  for (const [k, c] of clauses.entries()) {
    if (c.kind !== "rescue") continue;
    const next = clauses[k + 1]?.line ?? Infinity;
    const section = stmts.filter((st) => st.line > c.line && st.line < next);
    if (!section.some((st) => !hasModifier(st.masked) && refuses(st.text.trim()))) swallows = true;
  }
  return { stmts: stmts.filter((st) => st.line < clauses[0].line), swallows };
}
/** A modifier `if`/`unless` at the statement's top level. */
const hasModifier = (masked) => {
  let depth = 0;
  for (let k = 0; k < masked.length; k++) {
    const ch = masked[k];
    if ("([{".includes(ch)) depth++;
    else if (")]}".includes(ch)) depth--;
    else if (depth === 0 && /\s(?:if|unless)\s/.test(masked.slice(k, k + 8)) && k > 0) return true;
  }
  return false;
};
// What an action that serves nothing answers every request with.
const ALWAYS_REFUSES =
  /^\s*(?:head\s*\(?\s*(?::(?:unauthorized|forbidden|not_found|gone|bad_request|method_not_allowed|not_acceptable|unprocessable_entity|not_implemented|service_unavailable)|[45]\d\d)\b|render\b[\s\S]*\bstatus:\s*(?::(?:unauthorized|forbidden|not_found|gone|bad_request|method_not_allowed|not_implemented)|[45]\d\d)\b|raise\b)/;

/** Top-level statements of a method body: { text, masked } each, continuation lines joined. */
function topStatements(body) {
  const src = sourceOf(body);
  const first = src.masked.findIndex((l, n) => n > 0 && l.trim());
  if (first < 0) return [];
  // The last line is the method's own `end`.
  let last = src.masked.length - 1;
  while (last > first && !src.masked[last].trim()) last--;
  return readStatements(src, first, /^\s*end\b/.test(src.masked[last]) ? last : last + 1).map((st) => ({ text: st.head, masked: st.mhead, block: st.block, src, line: st.line }));
}

// --- what a condition rests on ------------------------------------------------------------------------
//
// A refusal counts when the condition it is guarded by is, by its structure, a sign-in or credential
// check: handlerGuard credits it, or what it rests on is a credential the request carries. What it
// rests on is read through the assignments before it and the project methods it calls, a few steps
// deep, so `unless @api_key` reads `@api_key = ApiKey.find_by_hashed_key(...)` and the header that
// came from, and `unless signed_in?` reads the project's `signed_in?`.

// An assignment statement: the name assigned and what it is given.
const ASSIGN = /^\s*(@?[A-Za-z_]\w*[?!]?)\s*(?:\|\||&&)?=(?![=~>])\s*([\s\S]+)$/;
// How far a condition is read: rounds of names, project methods, and characters. Past any of them
// the condition is not proven, never credited.
const EXPAND_ROUNDS = 4;
const EXPAND_DEFS = 16;
const EXPAND_CHARS = 200_000;
const ivarMemo = new WeakMap();

/**
 * What fills each instance variable, by name: every assignment to it in the chain's methods and in
 * its class-level statements, so callbacks written as lambdas or blocks too (`before_action -> {
 * @current_user = ... }`), a multiple assignment, and `self.x =` for an attribute writer. `unproven`
 * holds the variables set or read by `instance_variable_set`/`instance_variable_get` with their name
 * written out; `all` is set when one is called with a name that is not, which may be any variable.
 */
function ivarsOf(chain) {
  let out = ivarMemo.get(chain);
  if (out) return out;
  out = { assigned: new Map(), unproven: new Set(), all: null, session: new Set(), sessionAll: null };
  const add = (name, rhs) => out.assigned.set(name, [...(out.assigned.get(name) || []), rhs]);
  // A callback that is neither a method named by a symbol nor a block or lambda written here (a
  // constant, `Loader.new`, a variable) is an object whose `before` runs code not read here, and it
  // may set any variable: `controller.instance_variable_set(:@current_user, ...)`.
  for (const st of chain.stmts) {
    if (!CALLBACK_ADD.test(st.call.name)) continue;
    const object = st.args.positional.find((v) => v.sym === undefined && v.lambda === undefined);
    if (object) out.all ||= `${st.call.name} ${object.const ?? object.text ?? object.raw ?? object.str ?? "..."}`.slice(0, 80);
  }
  const texts = [...chain.defs.map((d) => d.body), ...chain.stmts.map((st) => st.text || "")];
  for (const text of texts) {
    // The controller handed as a value to code outside the chain (`UserLoader.call(self)`,
    // `Loader.new(self)`, `yield self`) may set any of its variables.
    const masked = maskRuby(text);
    const handed = /(?<![\w.:@$])(?<!<<\s*)self\b(?!\s*(?:&?\.|::|[?!]))/.exec(masked);
    if (handed) out.all ||= text.slice(Math.max(0, masked.lastIndexOf("\n", handed.index) + 1), masked.indexOf("\n", handed.index) < 0 ? undefined : masked.indexOf("\n", handed.index)).trim().slice(0, 80);
    for (const line of text.split("\n")) {
      // `@a = x`, `@a ||= x`, `@a, @b = x, y`, `self.a = x`, with `->{` or `do` and the like ahead.
      for (const a of line.matchAll(/(?:^|[;{(]|\bdo\b|\bthen\b|->\s*\{?)\s*((?:@[A-Za-z_]\w*|self\s*\.\s*[a-z_]\w*|[a-z_]\w*)(?:\s*,\s*(?:@[A-Za-z_]\w*|self\s*\.\s*[a-z_]\w*|[a-z_]\w*))*)\s*(?:\|\||&&|[-+*\/])?=(?![=~>])\s*(.+)$/g)) {
        for (const lhs of a[1].split(",")) {
          const t = lhs.trim();
          const self = /^self\s*\.\s*([a-z_]\w*)$/.exec(t);
          if (t.startsWith("@")) add(t, a[2]);
          else if (self) add(`@${self[1]}`, a[2]);
        }
      }
      // A session key written from request input holds what the caller sent.
      const w = /(?<![\w.])session\s*\[\s*(?::(\w+)|["'](\w+)["']|([^\]]+))\s*\]\s*(?:\|\|)?=(?![=~>])\s*(.+)$/.exec(line);
      if (w && requestInputs(w[4]).some((r) => !r.credential)) {
        if (w[3] !== undefined) out.sessionAll ||= line.trim().slice(0, 80);
        else out.session.add(w[1] ?? w[2]);
      }
      if (/(?<![\w.])session\s*\.\s*(?:merge!|update|store|\[\]=)\s*\(?/.test(line) && requestInputs(line).some((r) => !r.credential)) out.sessionAll ||= line.trim().slice(0, 80);
      for (const m of line.matchAll(/\binstance_variable_(?:set|get)\s*\(?\s*(?::(@[A-Za-z_]\w*)|["'](@[A-Za-z_]\w*)["'])?/g)) {
        const name = m[1] ?? m[2];
        if (name) out.unproven.add(name);
        else out.all ||= line.trim().slice(0, 80);
      }
    }
  }
  ivarMemo.set(chain, out);
  return out;
}

// Attribute readers of the chain: `attr_reader :current_user` reads `@current_user`.
function attrReadersOf(chain) {
  const out = new Set();
  for (const st of chain.stmts) {
    if (!/^attr_(?:reader|accessor)$/.test(st.call.name)) continue;
    for (const v of st.args.positional) if (v.sym !== undefined) out.add(v.sym);
  }
  return out;
}

/**
 * The condition with what its names were assigned before it, what fills the instance variables it
 * reads anywhere in the chain, and the bodies of the project methods it calls: { text, unread }.
 * `unread` when the reading stopped at one of its limits with something left to read, so the
 * condition is not proven.
 */
function expandCondition(chain, before, cond) {
  const assigned = new Map();
  for (const st of before) {
    const a = ASSIGN.exec(st.text);
    if (a) assigned.set(a[1], [...(assigned.get(a[1]) || []), a[2]]);
  }
  const ivars = ivarsOf(chain);
  const readers = attrReadersOf(chain);
  const expandable = (name) => assigned.has(name) || (name.startsWith("@") ? ivars.assigned.has(name) : chain.defs.some((d) => d.name === name) || readers.has(name));
  const names = (text) => new Set(maskRuby(text).match(/@?[A-Za-z_]\w*[?!]?/g) || []);
  let text = cond;
  let frontier = cond;
  let unread = false;
  const seen = new Set();
  let defs = 0;
  // Names given a credential's value itself (`key = request.headers["Authorization"] || ""`): handed
  // on to a call, they are the credential looked up.
  const aliases = new Set();
  const alias = (name, rhs) => {
    if (requestInputs(rhs).some((r) => r.credential && !r.presence && !r.lookedUp)) aliases.add(name);
  };
  for (let round = 0; round < EXPAND_ROUNDS && frontier; round++) {
    let next = "";
    for (const name of names(frontier)) {
      if (seen.has(name)) continue;
      seen.add(name);
      for (const rhs of assigned.get(name) || []) {
        next += `\n${rhs}`;
        alias(name, rhs);
      }
      // A variable set by name, or any when one is set by a name not written out: not proven.
      const ivar = name.startsWith("@") ? name : !chain.defs.some((d) => d.name === name) && readers.has(name) ? `@${name}` : null;
      if (ivar) {
        if (ivars.all || ivars.unproven.has(ivar)) unread = true;
        for (const rhs of ivars.assigned.get(ivar) || []) {
          next += `\n${rhs}`;
          alias(name, rhs);
        }
        continue;
      }
      const def = chain.defs.find((d) => d.name === name);
      if (!def) continue;
      if (defs >= EXPAND_DEFS) { unread = true; continue; }
      defs++;
      next += `\n${def.body.split("\n").slice(1, -1).join("\n")}`;
    }
    text += next;
    frontier = next;
    if (text.length > EXPAND_CHARS) return { text, unread: true, aliases };
  }
  if (frontier && [...names(frontier)].some((n) => !seen.has(n) && expandable(n))) unread = true;
  for (const r of text.matchAll(/(?<![\w.])(?:request\s*\.\s*)?session\s*(?:\[\s*(?::(\w+)|["'](\w+)["'])?|\.\s*(?:fetch|dig)\s*\(\s*(?::(\w+)|["'](\w+)["'])?)/g)) {
    const key = r[1] ?? r[2] ?? r[3] ?? r[4];
    if (ivars.sessionAll || (key !== undefined && ivars.session.has(key))) unread = true;
  }
  return { text, unread, aliases };
}

/**
 * Request input is every read through `request`, `params` or `cookies` (`self.` or `controller.` ahead too), by
 * any method or key, with five exceptions, the credentials: `request.authorization`, the
 * `Authorization` header (`request.headers[...]` or `request.env["HTTP_AUTHORIZATION"]`), a cookie
 * read through `signed`, `encrypted` or `signed_or_encrypted` (after `permanent` too) on `cookies` or
 * `request.cookie_jar`, and `request.session`. Read in the text with its strings blanked, so a word in a
 * string is not a read, with the key taken from the text itself.
 */
const REQUEST_READ = /(?<![\w@:$])(?<!(?<!\b(?:controller|self))\.)(?<!\.\s+)(request|params|cookies)\b(?![?!]|\s*:(?!:)|\s*(?:\|\||&&|[-+*\/])?=(?![=~>]))((?:\s*&?\.\s*[A-Za-z_]\w*[?!]?)*)/g;
const KEY_AFTER = /^\s*(?:\[\s*(?::(\w+)|["']([^"'\n]{0,80})["'])\s*\]|\(\s*(?::(\w+)|["']([^"'\n]{0,80})["'])\s*\))/;
const SEALED = new Set(["signed", "encrypted", "signed_or_encrypted"]);
const PRESENCE = /^(?:present\?|blank\?|nil\?|empty\?|presence|any\?|none\?)$/;
const PRESENCE_AFTER = /^\s*&?\.\s*(?:present\?|blank\?|nil\?|empty\?|presence|any\?|none\?|to_s\s*\.\s*(?:empty|blank|present)\?)/;
// Is what starts at `at` an argument to a call, a hash value in one, or a key looked up? Read back
// over the masked text: `f(`, `, `, `key: `, `=> `, `X[`, or a command call `decode `.
function handedOn(masked, at) {
  const before = masked.slice(Math.max(0, at - 60), at);
  if (/[\w?!)\]]\s*\(\s*$/.test(before)) return true;
  if (/,\s*$/.test(before)) return true;
  if (/\b[a-z_]\w*:\s+$|=>\s*$/.test(before)) return true;
  if (/[\w)\]]\[\s*$/.test(before)) return true;
  const word = /(?:^|([^\w:@$]))([a-z_]\w*[?!]?)[ \t]+$/.exec(before);
  return Boolean(word && !/^(?:if|unless|and|or|not|return|while|until|then|else|elsif|when|do|end|raise|puts|defined\?)$/.test(word[2]));
}
const sealedThrough = (names) => {
  for (const n of names) {
    if (SEALED.has(n)) return true;
    if (n !== "permanent") return false;
  }
  return false;
};

/**
 * The request input in the text: { at, end, credential, lookedUp } each. A header or cookie
 * credential is `lookedUp` when its value is handed to something that can check it, an argument to a
 * call or a key looked up (`decode(request.authorization)`, `find_by(token: ...)`, `KEYS[...]`), not
 * when only its presence is tested (`unless request.authorization`, `.present?`). The session is the
 * server's own, so a key present in it is the sign-in check, and counts as it is.
 */
function requestInputs(text) {
  const out = [];
  const masked = maskRuby(text);
  for (const m of masked.matchAll(REQUEST_READ)) {
    const names = m[2].split(".").map((n) => n.replace(/[\s&]/g, "")).filter(Boolean);
    let end = m.index + m[0].length;
    const k = KEY_AFTER.exec(text.slice(end, end + 120));
    const key = k ? k[1] ?? k[2] ?? k[3] ?? k[4] : undefined;
    if (k) end += k[0].length;
    let credential = false;
    if (m[1] === "cookies") credential = sealedThrough(names);
    else if (m[1] === "request") {
      const [first, ...rest] = names;
      if (first === "authorization" || first === "session") credential = true;
      else if (first === "cookie_jar") credential = sealedThrough(rest);
      else if ((first === "headers" || first === "env") && key !== undefined && rest.length <= 1 && rest.every((n) => n === "fetch" || n === "dig") && /^(?:HTTP_)?AUTHORIZATION$/i.test(key)) credential = true;
    }
    const presence = PRESENCE.test(names.at(-1) ?? "") || PRESENCE_AFTER.test(masked.slice(end, end + 40));
    const session = m[1] === "request" && names[0] === "session";
    out.push({ at: m.index, end, credential, presence, lookedUp: session || (!presence && handedOn(masked, m.index)) });
  }
  return out;
}

/**
 * Does what the condition rests on, read through its assignments and the project methods it calls,
 * include request input that is not a credential? Then the caller may supply it, and the condition
 * may let them through on it: `session[:user_id] || params[:user_id]`, `User.find_by(id: params[:id])`.
 */
const wayThrough = (expanded) => expanded.unread || requestInputs(expanded.text).some((r) => !r.credential);

/**
 * Is a refusal guarded by `cond` a sign-in or credential check? `before` are the statements ahead of
 * it, `refuseWhenTrue` the refusal's direction (`refuse if cond`, or `unless cond`).
 */
function conditionGuards(ctx, chain, before, cond, refuseWhenTrue, soundInput = true) {
  const expanded = expandCondition(chain, before, cond);
  if (soundInput && wayThrough(expanded)) return false;
  const block = `def callback\n${before.map((x) => x.text).join("\n")}\n  ${refuseWhenTrue ? "if" : "unless"} (${cond.replace(/\n/g, " ")})\n    head :unauthorized\n  end\nend`;
  if (handlerGuard([block], "ruby", { callback: RAILS_REFUSAL })) return true;
  // Refused unless the condition holds, and what it holds on came from a credential the request
  // carries: `@api_key = ApiKey.find_by_hashed_key(digest(request.headers["Authorization"]))`.
  if (refuseWhenTrue) return false;
  if (requestInputs(expanded.text).some((r) => r.credential && r.lookedUp)) return true;
  const masked = maskRuby(expanded.text);
  for (const name of expanded.aliases) {
    const word = new RegExp(`(?<![\\w@$.:])${name.replace(/[$?!]/g, "\\$&")}(?![\\w?!])`, "g");
    for (const m of masked.matchAll(word)) {
      if (handedOn(masked, m.index) && !PRESENCE_AFTER.test(masked.slice(m.index + name.length, m.index + name.length + 40))) return true;
    }
  }
  return false;
}

/** Does the statement only refuse: redirect, render a 4xx, head a 4xx, raise? */
const refusal = (text) => RAILS_REFUSAL.test(text);
// A refusal of access, not an answer that there is no such thing: a redirect, 401 or 403, HTTP
// authentication, or a raise of anything but a not-found or bad-request error. A 404, 410 or 400
// under a condition is a lookup or a check of the input, not a guard.
const ACCESS_REFUSAL =
  /\bredirect_to\b|\bhead\s*\(?\s*(?::(?:unauthorized|forbidden)|40[13])\b|\brender\b[^\n]*\bstatus:\s*(?::(?:unauthorized|forbidden)|40[13]|\w*(?:failure|unauthorized|forbidden|denied)\w*)\b|\braise\b(?!\s*\(?\s*(?:[\w:]*::)?(?:RoutingError|RecordNotFound|NotFound\w*|BadRequest|ParameterMissing|UnknownFormat)\b)|\brequest_http_(?:basic|token|digest)_authentication\b/;
const accessRefusal = (text) => ACCESS_REFUSAL.test(text);

/**
 * Judge a project-defined or library callback by name. Returns { reason } for a guard, { maybe } for
 * one that cannot be decided, or null.
 */
function judgeName(ctx, chain, name, depth) {
  const def = chain.defs.find((d) => d.name === name);
  if (def) return judgeBody(ctx, chain, def.body, name, depth, def.owner);
  const devise = /^authenticate_(\w+)!$/.exec(name);
  if (devise && ctx.deviseScopes.has(devise[1])) return { reason: `Devise's \`${name}\`` };
  if (name === "doorkeeper_authorize!") return { reason: "Doorkeeper's `doorkeeper_authorize!`" };
  if (name === "require_login" && chain.includes.some((i) => /^Clearance::/.test(i))) return { reason: "Clearance's `require_login`" };
  if (SELF_REFUSING_CALL.test(name)) return { reason: "HTTP authentication" };
  if (AUTH_NAME.test(name)) return { maybe: `\`${name}\` is not defined in this project, so whether it refuses a caller is not known here` };
  return null;
}


/** How a callback is named in a reason: `name` in Owner, or the block by what it says. */
function labelOf(body, name, owner) {
  const said = body.split("\n").slice(1, -1).join(" ").replace(/\s+/g, " ").trim();
  return name ? `\`${name}\`${owner ? ` in ${owner}` : ""}` : `\`-> { ${said.length > 60 ? `${said.slice(0, 57)}...` : said} }\`${owner ? ` in ${owner}` : ""}`;
}

/**
 * Judge a callback body: { reason } when it is a guard, { maybe } when it refuses but under a
 * condition this check cannot prove is about the caller, null when it refuses no one. Open is kept
 * for a callback with no refusal in it at all.
 */
function judgeBody(ctx, chain, body, name, depth, owner) {
  const r = creditBody(ctx, chain, body, name, depth, owner);
  if (r || depth > 4 || body.split("\n").some((l) => l.length > 2000)) return r;
  return undecided(ctx, chain, body, labelOf(body, name, owner), depth);
}

/**
 * A callback that refuses only under a condition, where the condition was not credited: undecided,
 * with what the condition rests on named when it is request input that is not a credential. A body
 * that refuses every time is left to its caller, which reads the condition it is added with.
 */
function undecided(ctx, chain, body, label, depth) {
  const stmts = topStatements(body);
  const lines = maskRuby(body).split("\n").slice(1, -1);
  const refuser = (l) => l.trim().replace(/^return\s+/, "").replace(/\s+(?:if|unless)\s[\s\S]*$/, "").replace(/^[\s\S]*?(?:\|\||\bor\b)\s*/, "");
  const refusing = lines.some((l) => accessRefusal(l) || refusesCall(ctx, chain, refuser(l), depth + 1, accessRefusal));
  const always = (st) => !hasModifier(st.masked) && !/\|\||\bor\b/.test(st.masked) && refusesCall(ctx, chain, st.text.trim(), depth + 1);
  if (!refusing || (stmts.some(always) && stmts.every((st) => quiet(st.text) || always(st)))) return null;
  // The condition of the first refusal written as one: `refuse unless C`, `C || refuse`,
  // `return if C` before a refusal, `unless C ... refuse ... end`.
  // `refuseWhenTrue` is the refusal's direction: it runs when the condition holds.
  let cond = null;
  let before = [];
  let refuseWhenTrue = false;
  for (const [k, st] of stmts.entries()) {
    const t = st.text.trim();
    const m = /^return\s+(if|unless)\s+([\s\S]+)$/.exec(t) || /^(if|unless)\s+([^\n]+)/.exec(t) || /^[\s\S]+?\s+(unless|if)\s+([\s\S]+)$/.exec(t) || /^()([\s\S]+?)\s*(?:\|\||\bor\b)\s*[\s\S]+$/.exec(t);
    if (m) {
      cond = m[2];
      before = stmts.slice(0, k);
      refuseWhenTrue = t.startsWith("return") ? m[1] === "unless" : m[1] === "if";
      break;
    }
  }
  // A check of the caller pointed the other way, refusing only a caller it has identified, however
  // it identified them, lets an unknown caller in: no refusal of one.
  if (cond !== null && conditionGuards(ctx, chain, [], cond, !refuseWhenTrue, false)) return null;
  const { text: expanded } = expandCondition(chain, before, cond ?? lines.join("\n"));
  const input = requestInputs(expanded).find((x) => !x.credential);
  if (input) return { maybe: `${label} refuses, but on a condition that rests on \`${expanded.slice(input.at, input.end).replace(/\s+/g, " ")}\`, request input that is not a credential` };
  return { maybe: `${label} refuses only under a condition this check cannot prove is about the caller` };
}

function creditBody(ctx, chain, body, name, depth, owner) {
  if (depth > 4) return null;
  const label = labelOf(body, name, owner);
  // A line too long to read earns no credit.
  if (body.split("\n").some((l) => l.length > 2000)) return null;
  const guarded = guardedPart(topStatements(body), (t) => refusesCall(ctx, chain, t, depth + 1));
  if (guarded.swallows) return null;
  const stmts = guarded.stmts;
  // A bare `return` ahead of the first refusal ends the callback for whoever it lets through: in a
  // handler it answers with nothing, in a callback it lets the action run.
  const firstRefusal = stmts.findIndex((st) => refusal(st.text));
  const bypass = stmts.some((st, n) => (firstRefusal < 0 || n < firstRefusal) && /^\s*return\s*(?:$|\s(?:if|unless)\s)/.test(st.masked));
  // A check that the caller is signed in, or that a credential verifies, refusing when it fails.
  const structural = !bypass && handlerGuard([body], "ruby", { callback: RAILS_REFUSAL }) && !wayThrough(expandCondition(chain, stmts, body.split("\n").slice(1, -1).join("\n")));
  if (structural) return { reason: label };
  // A refusal written as `refuse unless C`, `C || refuse`, or `return if C` then a refusal, where
  // `refuse` may be a project method that does nothing else, is read as the block it amounts to,
  // `unless C ... refuse ... end`, with the statements before it, and credited only when that block
  // is: when C is, by its structure, a sign-in or credential check. What the callback is called
  // earns nothing.
  const asBlock = (k, cond, refuseWhenTrue) => conditionGuards(ctx, chain, stmts.slice(0, k), cond, refuseWhenTrue);
  let passedOn = null; // `return if C` read: the refusal after it runs unless C
  for (const [k, st] of stmts.entries()) {
    const t = st.text.trim();
    const ret = /^return\s+(if|unless)\s+([\s\S]+)$/.exec(t);
    if (ret && !passedOn) { passedOn = { k, cond: ret[2], refuseWhenTrue: ret[1] === "unless" }; continue; }
    if (passedOn) {
      if (!hasModifier(st.masked) && refusesCall(ctx, chain, t, depth + 1) && asBlock(passedOn.k, passedOn.cond, passedOn.refuseWhenTrue)) return { reason: label };
      if (quiet(t)) continue;
      return null;
    }
    const or = /^(.+?)\s*(?:\|\||\bor\b)\s*(.+)$/s.exec(t);
    const mod = /^(.+?)\s+(unless|if)\s+(.+)$/s.exec(t);
    const [refuser, cond, whenTrue] = mod ? [mod[1], mod[3], mod[2] === "if"] : or && !/^[\w@.[\]"'\s]+=[^=~>]/.test(or[1]) ? [or[2], or[1], false] : [null, null, false];
    if (refuser && refusesCall(ctx, chain, refuser.replace(/^return\s+/, ""), depth + 1) && asBlock(k, cond, whenTrue)) return { reason: label };
    // `return` ahead of the guard, conditional or not, is a way around it.
    if (/^return\b/.test(t) && !refusesCall(ctx, chain, t.replace(/^return\s+/, "").replace(/\s+(?:if|unless)\s[\s\S]*$/, ""), depth + 1)) return null;
    const call = asCall(st.text, st.masked);
    if (refusesItself(st.masked)) return { reason: label };
    if (call && !call.modifier && !call.recv) {
      if (call.name === "super") {
        const up = chain.defs.filter((d) => d.name === name)[1];
        const r = up ? judgeBody(ctx, chain, up.body, name, depth + 1, up.owner) : null;
        if (r?.reason) return { reason: label };
        continue;
      }
      if (call.name !== name) {
        const r = judgeName(ctx, chain, call.name, depth + 1);
        if (r?.reason) return { reason: label };
        if (r?.maybe) return r;
      }
    }
  }
  return null;
}

/** Is the text a refusal, or a call to a project method that does nothing but refuse? */
function refusesCall(ctx, chain, text, depth, is = refusal) {
  if (depth > 4) return false;
  if (is(text)) return true;
  const c = /^\s*([a-z_]\w*[?!]?)\s*(?:\(|$|\s)/.exec(text);
  if (!c) return false;
  const def = chain.defs.find((d) => d.name === c[1]);
  if (!def) return false;
  const stmts = topStatements(def.body);
  const refuses = (s) => refusesCall(ctx, chain, s.text.trim(), depth + 1, is) || respondsRefusing(s, is);
  return stmts.some(refuses) && stmts.every((s) => quiet(s.text) || refuses(s));
}

/** `respond_to do |format| format.json { head 401 } end`: a refusal in every format it answers. */
function respondsRefusing(st, is = refusal) {
  if (!st.block || !/^\s*respond_to\b/.test(st.masked)) return false;
  const lines = st.src.lines.slice(st.block.from, st.block.to).filter((l) => /^\s*format\./.test(l));
  return lines.length > 0 && lines.every((l) => is(l));
}

// An assignment, a flash or log line, a response header: nothing a caller could want done.
const quiet = (text) => /^\s*(?:[@\w.[\]:"'\s]+?)\s*(?:\|\|)?=(?![=~>])/.test(text) || /^\s*(?:flash|logger|Rails\.logger|response\.headers)\b/.test(text);


const IS_CALLBACK = (name) => CALLBACK_ADD.test(name) || CALLBACK_SKIP.test(name) || name === "http_basic_authenticate_with";
const NOT_A_GUARD_MACRO = /^(?:protect_from_forgery|skip_forgery_protection|helper_method|skip_after_action|after_action|rescue_from|layout|respond_to|before_action|skip_before_action)$/;

/**
 * The callback lines a class-level statement amounts to: itself when it is one, or the lines a class
 * macro defined in the project expands to when its body is nothing else, with the options it is
 * called with passed on where the body forwards them (`**`, `**options`). rubygems.org's
 * `verify_session_before` adds four callbacks this way, and Rails 8's `allow_unauthenticated_access`
 * skips one. A macro whose name says it is about the caller and which cannot be expanded is recorded
 * in `state` as undecided.
 */
function callbackLines(chain, s, state) {
  const { name } = s.call;
  if (IS_CALLBACK(name)) return [{ name, args: s.args }];
  const macro = chain.classMacros.get(name);
  if (macro) {
    const inner = topStatements(macro.body).map((x) => asCall(x.text, x.masked));
    if (inner.length && inner.every((c) => c && !c.recv && IS_CALLBACK(c.name))) {
      return inner.map((c) => {
        const own = parseOptions(c.args, c.margs);
        return { name: c.name, args: { positional: own.positional, options: own.splat ? new Map([...s.args.options, ...own.options]) : own.options, shorthand: [], splat: false, posSplat: own.posSplat } };
      });
    }
    // A macro that skips in a way not expanded here (in a loop, say) may take any guard away.
    if (SKIP_WORDS.test(macro.body)) return [{ name: "unread skip", why: `\`${name}\` (${s.file}:${s.line}), a class macro that skips callbacks` }];
  }
  if (AUTH_NAME.test(name) && !NOT_A_GUARD_MACRO.test(name)) {
    state.set(`macro:${s.file}:${s.line}`, { maybe: `\`${name}\` in ${s.owner}, a class macro this check does not ${macro ? "expand" : "read"}` });
  }
  return [];
}

/**
 * What runs before `action` in a controller: { reason } when a guard runs unconditionally, { maybe }
 * when one may or may not, or null when none does.
 */
function judgeAction(ctx, chain, action) {
  const state = new Map(); // key -> { cb, stmt, cond, skipCond, unknown } | { maybe } | { reason } | null
  for (const s of chain.stmts) {
    for (const { name, args, why } of callbackLines(chain, s, state)) {
      if (why) {
        for (const [k, cur] of state) if (cur?.cb) state.set(k, { ...cur, skipUnread: why });
        continue;
      }
      const s2 = { ...s, args };
      const takes = filterTakes(args, action);
      const cond = conditionOf(args) || (s.cond ? (s.call.modifier ? `${s.call.modifier.kind} ${s.call.modifier.cond}` : "a condition around it") : null);
      if (name === "http_basic_authenticate_with") {
        if (takes === false) continue;
        state.set(`http_basic:${s.file}:${s.line}`, { reason: `\`http_basic_authenticate_with\` in ${s.owner}`, cond, unknown: takes === null || Boolean(args.splat) });
        continue;
      }
      if (CALLBACK_ADD.test(name)) {
        for (const cb of callbacksOf(s2)) {
          // Added again, a callback replaces the one before it, even for the actions it now leaves out.
          // `before_action :x, **GUARD`: its only:/except:/if: are in the splat, not read here.
          state.set(cb.key, takes === false ? null : { cb, stmt: s2, cond, unknown: takes === null || Boolean(args.splat) });
        }
        continue;
      }
      if (args.splat || args.posSplat || args.positional.some((v) => val(v) === undefined)) {
        // `skip_before_action(*PUBLIC_CALLBACKS)`: which callbacks it names is not read here.
        for (const [k, cur] of state) if (cur?.cb) state.set(k, { ...cur, skipUnread: `\`${name}\` with callbacks named at run time (${s.file}:${s.line})` });
        continue;
      }
      for (const cb of callbacksOf(s2)) {
        const cur = state.get(cb.key);
        if (!cur || takes === false) continue;
        if (takes === null || cond) state.set(cb.key, { ...cur, skipCond: takes === null ? "an `only:`/`except:` this check does not read" : cond });
        else state.set(cb.key, null);
      }
    }
  }
  let maybe = null;
  for (const entry of state.values()) {
    if (!entry) continue;
    if (entry.maybe) { maybe ||= entry.maybe; continue; }
    let verdict;
    if (entry.reason) verdict = { reason: entry.reason };
    else if (entry.cb.name) verdict = judgeName(ctx, chain, entry.cb.name, 0);
    else verdict = judgeBody(ctx, chain, entry.cb.body, null, 0, entry.stmt.owner);
    if (!verdict) {
      // A callback with a condition can be a guard together with it:
      // `before_action :redirect_to_signin, unless: :signed_in?`.
      if (entry.cond && entry.cb && !entry.skipCond && !entry.unknown) {
        const body = entry.cb.name ? chain.defs.find((d) => d.name === entry.cb.name)?.body : entry.cb.body;
        if (body && refusesOnlyBody(ctx, chain, body)) {
          const inner = body.split("\n").slice(1, -1).join("\n");
          const synthetic = `def callback\n  if ${entry.cond.replace(/\n/g, " ")}\n${inner}\n  end\nend`;
          if (handlerGuard([synthetic], "ruby", { callback: RAILS_REFUSAL }) && !wayThrough(expandCondition(chain, [], entry.cond))) {
            return { reason: `${entry.stmt.call.name} \`${entry.cb.name || "a callback block"}\` ${conditionLabel(entry.stmt.args)} in ${entry.stmt.owner}` };
          }
          // It refuses under a condition this check cannot prove is about the caller: undecided, not
          // open and not protected, whatever it is called. Open when what it refuses is not access
          // (a 404), or when the condition is a check of the caller pointed the other way.
          const opposite = `def callback\n  unless ${entry.cond.replace(/\n/g, " ")}\n${inner}\n  end\nend`;
          if (!refusesOnlyBody(ctx, chain, body, accessRefusal) || handlerGuard([opposite], "ruby", { callback: RAILS_REFUSAL })) continue;
          const { text: expanded } = expandCondition(chain, [], entry.cond);
          const input = requestInputs(expanded).find((x) => !x.credential);
          const on = input ? `, on a condition that rests on \`${expanded.slice(input.at, input.end).replace(/\s+/g, " ")}\`, request input that is not a credential` : " only under a condition this check does not evaluate";
          maybe ||= `${entry.stmt.call.name} \`${entry.cb.name || "a callback block"}\` ${conditionLabel(entry.stmt.args)} in ${entry.stmt.owner} refuses${on}`;
        }
      }
      continue;
    }
    if (verdict.maybe) {
      // Added only for a caller it has identified (`if: :user_signed_in?`), a callback that may refuse
      // never refuses an unknown one.
      if (!(entry.cond && entry.cb && onlyIdentified(entry.cond))) maybe ||= verdict.maybe;
      continue;
    }
    const by = entry.stmt ? `${entry.stmt.call.name} ${verdict.reason}` : verdict.reason;
    // An around callback runs the action where it yields, after any refusal that does not return.
    if (entry.stmt && /^around_/.test(entry.stmt.call.name) && entry.cb) {
      const body = entry.cb.name ? chain.defs.find((d) => d.name === entry.cb.name)?.body : entry.cb.body;
      if (body && !aroundHoldsBack(body)) { maybe ||= `${by} may run the action after it refuses (a \`yield\` past a refusal that does not return)`; continue; }
    }
    // Run only for a caller it has identified, a guard never refuses an unknown one, whichever actions
    // it runs for and whether or not it is skipped.
    if (entry.cond && entry.cb && onlyIdentified(entry.cond)) continue;
    if (entry.unknown) { maybe ||= `${by} runs for actions named by an \`only:\`/\`except:\` this check does not read`; continue; }
    if (entry.skipCond) { maybe ||= `${by} is skipped when ${entry.skipCond}, a condition this check does not evaluate`; continue; }
    const unreadSkip = entry.skipUnread || chain.unreadSkips[0];
    if (unreadSkip) { maybe ||= `${by} may be taken away by ${unreadSkip}, which this check does not read`; continue; }
    if (entry.cond) { maybe ||= `${by} runs only when ${entry.cond}, a condition this check does not evaluate`; continue; }
    return { reason: entry.stmt && entry.stmt.owner && !verdict.reason.includes(" in ") ? `${by} in ${entry.stmt.owner}` : by };
  }
  return maybe ? { maybe } : null;
}

/**
 * Does an around callback keep the action from a caller it refuses? An around callback runs the action
 * where it yields (`yield`, or `block.call` for its `&block`), whatever it rendered first, so a refusal
 * that does not return, followed by a yield, lets everyone in. It holds back when every yield comes
 * after the refusals, each refusal returns or raises (`return redirect_to ... unless current_user`,
 * `head :unauthorized and return`), or the yield and the refusal sit in the two branches of one
 * `if`/`unless`, the yield where the condition holds. One that never yields never runs the action.
 */
export function aroundHoldsBack(body) {
  const src = sourceOf(body);
  const sig = src.masked[0] || "";
  const amp = /&\s*(\w+)/.exec(sig);
  // A block or lambda callback's parameters are not kept: any `x.call` in it may run the action.
  const callee = amp ? amp[1].replace(/[$]/g, "") : /^\s*def\s+callback\s*$/.test(sig) ? "[a-z_]\\w*" : null;
  const runs = new RegExp(`\\byield\\b${callee ? `|\\b${callee}\\s*(?:&?\\.\\s*(?:call\\b|\\()|\\[)` : ""}`);
  const first = src.masked.findIndex((l, n) => n > 0 && l.trim());
  if (first < 0) return true;
  let last = src.masked.length - 1;
  while (last > first && !src.masked[last].trim()) last--;
  const stmts = readStatements(src, first, /^\s*end\b/.test(src.masked[last]) ? last : last + 1);
  let refused = false; // a refusal has been passed
  let open = false; // one that went on past itself
  for (const st of stmts) {
    const to = st.block ? Math.min(st.block.to + 1, src.masked.length) : st.end + 1;
    const lines = src.masked.slice(st.line, to);
    const full = lines.join("\n");
    const refuses = RAILS_REFUSAL.test(full);
    const yields = runs.test(full);
    if (!refuses) {
      if (yields && (!refused || open)) return false;
      continue;
    }
    if (yields) {
      // Both in one statement: an if/unless with the yield in one branch and the refusal in the other.
      if (!st.block || !/^(?:if|unless)$/.test(st.opener || "")) return false;
      const indent = /^\s*/.exec(src.masked[st.line])[0].length;
      const inner = src.masked.slice(st.block.from, st.block.to);
      const at = inner.findIndex((l) => /^\s*(?:else|elsif)\b/.test(l) && /^\s*/.exec(l)[0].length === indent);
      if (at < 0 || /^\s*elsif\b/.test(inner[at]) || inner.slice(at + 1).some((l) => /^\s*(?:else|elsif)\b/.test(l) && /^\s*/.exec(l)[0].length === indent)) return false;
      const head = src.masked[st.line];
      const [held, refusing] = st.opener === "if" ? [[head, ...inner.slice(0, at)], inner.slice(at + 1)] : [inner.slice(at + 1), [head, ...inner.slice(0, at)]];
      const heldText = held.join("\n").replace(/^\s*if\b/, "");
      if (RAILS_REFUSAL.test(heldText) || runs.test(refusing.join("\n")) || !RAILS_REFUSAL.test(refusing.join("\n"))) return false;
      if (open) return false;
      refused = true;
      continue;
    }
    if (open && yields) return false;
    refused = true;
    if (!/(?:^|[\s;(])return\b|\braise\b/.test(full)) open = true;
  }
  return true;
}

/** Does the condition hold only for a caller identified by a sign-in check? */
const onlyIdentified = (cond) => Boolean(handlerGuard([`def callback\n  unless ${cond.replace(/\n/g, " ")}\n    head :unauthorized\n  end\nend`], "ruby", { callback: RAILS_REFUSAL }));

function conditionLabel(args) {
  const text = (v) => (v.sym !== undefined ? `:${v.sym}` : shown(v));
  return ["if", "unless"].filter((k) => args.options.has(k)).map((k) => `${k}: ${text(args.options.get(k))}`).join(", ");
}

/** Does a callback body do nothing but refuse (with quiet lines around it)? */
function refusesOnlyBody(ctx, chain, body, is = refusal) {
  const stmts = topStatements(body);
  const refuses = (s) => refusesCall(ctx, chain, s.text.trim(), 1, is);
  return stmts.length > 0 && stmts.some(refuses) && stmts.every((s) => quiet(s.text) || refuses(s));
}

// --- the routes judged ---------------------------------------------------------------------------

/** The Rails app a routes file belongs to: the folder holding its `config/`, "" for the top. */
function appRootOf(rel) {
  const at = rel.search(/(?:^|\/)config\//);
  return at <= 0 ? "" : rel.slice(0, at);
}

/** A controller class's `controller_path`: `Admin::BaseController` -> admin/base. */
const controllerPathOf = (fqn) =>
  fqn
    .replace(/Controller$/, "")
    .split("::")
    .map((p) => p.replace(/([A-Z]+)([A-Z][a-z])/g, "$1_$2").replace(/([a-z\d])([A-Z])/g, "$1_$2").toLowerCase())
    .join("/");

/** The controller class for a route's controller path, by the file Rails would load. */
function controllerFor(ctx, controllerPath, routesRel) {
  const want = `app/controllers/${controllerPath}_controller.rb`;
  const exact = path.posix.join(appRootOf(routesRel), want);
  // Only in the app the routes file belongs to: another app's controller of the same name (an
  // engine's, say) is not the one this route reaches.
  const file = ctx.byRel.has(exact) ? exact : null;
  if (!file) return null;
  // The class the file declares whose name ends in the controller's own.
  const last = controllerPath.split("/").pop().replace(/(?:^|_)(\w)/g, (_, c) => c.toUpperCase()).toLowerCase() + "controller";
  for (const [fqn, cls] of ctx.index) {
    if (cls.kind === "class" && cls.decls.some((d) => d.file === file) && fqn.split("::").pop().toLowerCase() === last) return { fqn, file };
  }
  return null;
}

/** View templates under app/views/<path>/, by action name. */
function templates(ctx, routesRel, controllerPath) {
  const key = `${routesRel}|${controllerPath}`;
  if (ctx.views.has(key)) return ctx.views.get(key);
  const dir = path.join(ctx.root, appRootOf(routesRel), "app", "views", ...controllerPath.split("/"));
  let names = new Set();
  try {
    names = new Set(readdirSync(dir).filter((n) => !n.startsWith("_")).map((n) => n.split(".")[0]));
  } catch {
    /* no views */
  }
  ctx.views.set(key, names);
  return names;
}


/**
 * Rails routes, judged: one entry per route a request can reach, as the authentication check's
 * adapters return them, plus `unresolved` entries for what was not resolved. Memoized per run.
 */
let memo = { key: null, value: null };
export function railsRoutes(texts, rels, root) {
  if (memo.key === texts) return memo.value;
  const files = rels.map((rel, i) => ({ rel, text: texts[i] }));
  const roots = files.filter((f) => /\.routes\.(?:draw|append|prepend)\b/.test(f.text) || /(?:^|\/)config\/routes\.rb$/.test(f.rel));
  const ctx = {
    root,
    rels: files.map((f) => f.rel),
    byRel: new Map(files.map((f) => [f.rel, f])),
    index: null,
    views: new Map(),
    deviseScopes: new Set(),
  };
  const read = roots.map((f) => readRoutes(files, f.rel));
  for (const r of read) for (const s of r.deviseScopes) ctx.deviseScopes.add(s);
  const out = [];
  // Every Ruby file is indexed, the routes files too: one that also reopens a controller or reaches
  // into it (`class PostsController ... skip_before_action`, beside `routes.append`) is read for that.
  if (read.some((r) => r.routes.length)) ctx.index = indexRuby(files);
  for (const [n, r] of read.entries()) {
    for (const route of r.routes) out.push(...judgeRoute(ctx, route, roots[n].rel));
  }
  memo = { key: texts, value: out };
  return out;
}

function judgeRoute(ctx, r, routesRel) {
  const where = (extra = "") => `${r.method ? `${r.method} ${r.path} ` : ""}(${r.file}:${r.line}${r.controller ? `, ${r.controller}#${r.action}` : ""}${extra})`;
  const base = { method: r.method || "ANY", route: r.path, line: r.line, declaration: r.declaration, context: r.declaration, framework: "Rails", judged: true, rel: r.file, to: r.controller ? `${r.controller}#${r.action}` : undefined };
  if (r.why && !r.auth) return [{ ...base, unresolved: `${where()}: ${r.why}` }];
  if (r.auth) return [{ ...base, auth: r.auth }];
  if (!r.controller) return [{ ...base, unresolved: `${where()}: ${r.why || "not resolved to a controller"}` }];
  const found = controllerFor(ctx, r.controller, routesRel);
  if (!found) return [{ ...base, unresolved: `${where()}: no ${path.posix.join(appRootOf(routesRel), `app/controllers/${r.controller}_controller.rb`)} declaring its controller in the app this routes file belongs to` }];
  const chain = chainOf(ctx.index, found.fqn);
  if (chain.unresolved) return [{ ...base, unresolved: `${where()}: ${chain.unresolved}, so what runs before its actions is not known here` }];
  const found0 = chain.defs.find((d) => d.name === r.action);
  // Rails looks for an action's template under each class's controller_path in the chain
  // (`_prefixes`): admin/pages, then admin/base, then application.
  const viewed = (!found0 || found0.visibility !== "public") && chain.classes.some((fqn) => templates(ctx, routesRel, controllerPathOf(fqn)).has(r.action));
  // A method that is not public is no action, but its template is rendered without running it.
  const def = found0 && (found0.visibility === "public" || !viewed) ? found0 : null;
  if (def && def.visibility !== "public") return [];
  if (!def && !viewed) {
    if (chain.dynamic) return [{ ...base, unresolved: `${where()}: no method or template for the action, and the controller defines methods at run time` }];
    const ext = chain.externalIncludes[0];
    if (ext) return [{ ...base, unresolved: `${where()}: no method or template for the action in this project, and ${ext.owner} includes ${ext.mod}, which is not in this project and may define it` }];
    return []; // Rails answers 404: not an endpoint
  }
  const whole = def ? guardedPart(topStatements(def.body), (t) => refusesCall(ctx, chain, t, 1)) : { stmts: [], swallows: false };
  const stmts = whole.stmts;
  // An action that answers every request with an error serves nothing: Mastodon's catch-all route to
  // `raise_not_found`, rubygems.org's retired `api_keys#show` (410).
  if (stmts.length && stmts.every((st) => ALWAYS_REFUSES.test(st.text) && !hasModifier(st.masked))) return [];
  const verdict = judgeAction(ctx, chain, r.action);
  if (verdict?.maybe) return [{ ...base, unresolved: `${where()}: ${verdict.maybe}` }];
  if (!verdict) {
    // A statement at the top of the action that refuses by itself, with nothing but assignments
    // before it. Listed as a check inside the handler, for a person to confirm.
    for (const st of stmts) {
      const call = asCall(st.text, st.masked);
      if (!whole.swallows && refusesItself(st.masked)) {
        return [{ ...base, auth: `\`${st.text.trim().split(/[\s(]/)[0]}\` at the top of the action`, inHandler: true }];
      }
      // Pundit's `authorize`, CanCanCan's `authorize!`: a policy decides, and whether it refuses a
      // caller who is not signed in is not read here. Mastodon's admin actions refuse one; its public
      // API's let one read public posts.
      if (call && !call.modifier && !call.recv && /^authorize!?$/.test(call.name)) {
        return [{ ...base, unresolved: `${where()}: the action begins with \`${call.name}\`, and whether its policy refuses a caller who is not signed in is not read here` }];
      }
      if (!quiet(st.text)) break;
    }
  }
  return [{ ...base, auth: verdict?.reason || null, body: def?.body || "" }];
}

export function _resetRailsMemo() {
  memo = { key: null, value: null };
}
