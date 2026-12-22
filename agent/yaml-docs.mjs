// Reading a YAML file as Kubernetes documents, shared by the three checks that do.
//
// `parseAllDocuments` never throws, and a document's `toJS()` does not either (short of the alias
// limit): a document that failed to parse comes back with `errors` set and whatever the parser
// salvaged. The three readers caught exceptions that never came and consulted `errors` never, so a
// broken manifest was read as a complete one with some of its fields gone. A Helm or Go template is
// the same case from the other side: `{{ .Values.image }}` parses as nested flow mappings, not as a
// string, so a template's `securityContext` came through as a shape that matched nothing, and the
// `${...}` rule, which exists for exactly this -- a value the cluster will receive unexpanded -- did
// not see it. Neither is read any more; the caller is told which files it did not read, and says so.
//
// What makes a file a template is braces that are YAML structure, and the parsed document decides
// it, not the text. The first version of this file tested the text for `{{`, and one comment --
// `# rendered from chart {{ .Chart.Name }}` -- switched all three checks off for a Deployment whose
// `${TAG}` image blocks, while a workflow's `echo "${{ github.sha }}"` turned a missing variable
// into an unknown. `{{` in a comment, in a quoted or plain scalar, or in a block scalar (a
// Prometheus rule, an Argo parameter, a container argument, `${{ }}` in a workflow) is text, the
// file parses as what it says, and it is read. A template whose every expression is quoted parses
// as a manifest holding those strings and is read as one too, as it was before this file existed.
//
// An ERB file, Rails' `config/database.yml` say, is the same case in Ruby's syntax: `<% if %>` on a
// line of its own, or `<%= { a: 1 }.to_json %>` as a value, does not parse, and the parser's message
// told its author nothing they could act on. Such a file is named as an ERB template when it does not
// parse and does once its tags are taken out, a key twice aside: an output tag (`<%= %>`) within a line left as a plain
// word, any other tag (`<% %>`, `<%# %>`, an output tag on a line of its own) left as nothing. That
// the tags parse away is what says they broke it. A file that still does not parse without them is
// broken for another reason and keeps the parser's message, and so does `<%` in a comment of a file
// broken elsewhere. A file whose tags parse as they stand (`password: <%= ENV["DB_PASSWORD"] %>`) is
// read as before, those values as the text they are.
//
// A truncated document that still parses is not caught here: there is nothing in the text that says
// it is incomplete. That is a limit, named in docs/checks.md.
import { parseAllDocuments, visit, isMap, isSeq, isAlias, isScalar } from "yaml";

const TEMPLATE_WHY = "a Helm or Go template, which is not a manifest until it is rendered";
const ERB_WHY = "an ERB template, which is not YAML until it is rendered";
const QUOTED_WHY = "a template with a value inside a quoted string that a quote the value prints would end, with YAML after it, so it is not YAML until it is rendered";
const FLOW_WHY = "a template with a value in a flow collection that a comma or bracket the value prints would add to, so it is not YAML until it is rendered";
const KEY_WHY = "a template with a value in a key, or where a colon the value prints would start one, so it is not YAML until it is rendered";

// `{{ x }}` where YAML expects a node is a flow mapping whose key is a flow mapping, the two opening
// braces adjacent. `{ {a: 1}: 2 }` is legal YAML and not a template, hence the adjacency; `{{a: 1}: 2}`
// is legal and unheard of, and a Helm template is in half the repositories with a chart. Asked of
// the document the parser built, salvaged or not: a control line (`{{- if .Values.x }}`) leaves
// errors behind and its two mappings with them.
function isTemplate(doc) {
  let found = false;
  visit(doc, {
    Map(_, node) {
      if (!node.flow || !node.range) return undefined;
      const braces = node.items.some((p) => isMap(p.key) && p.key.flow && p.key.range && p.key.range[0] === node.range[0] + 1);
      if (!braces) return undefined;
      found = true;
      return visit.BREAK;
    },
  });
  return found;
}

// Whether only spaces and tabs lie from i to the end of its line, stepping by `step` (1 forward, -1
// back). Stops at the first other character, so it costs no more than the blanks it passes.
function blankTo(text, i, step) {
  for (; i >= 0 && i < text.length; i += step) {
    if (text[i] === "\n" || text[i] === "\r") return true;
    if (text[i] !== " " && text[i] !== "\t") return false;
  }
  return true;
}

// Whether the text, which did not parse, parses with its ERB tags taken out (see the top of the file).
// A tag may span lines; `<%%` is a literal `<%` in ERB, not a tag. An output tag within a line is
// left as a word, since it renders to one there (a value, a key, part of a string); one on a line of
// its own renders to lines nothing here can know, so it goes, as a control tag does. A key twice is
// not an error here: the branches of `<% if %> … <% else %> … <% end %>` each set the same key, and
// only one of them is rendered. One pass with
// indexOf, so a file of unclosed `<%` costs no more than its length.
function isErbTemplate(text) {
  let bare = "";
  let from = 0;
  for (let at = text.indexOf("<%"); at !== -1; at = text.indexOf("<%", from)) {
    if (text[at + 2] === "%") {
      bare += text.slice(from, at + 3);
      from = at + 3;
      continue;
    }
    const close = text.indexOf("%>", at + 2);
    if (close === -1) break;
    const end = close + 2;
    bare += text.slice(from, at);
    if (text[at + 2] === "=" && !(blankTo(text, at - 1, -1) && blankTo(text, end, 1))) bare += "erb";
    from = end;
  }
  bare += text.slice(from);
  return parseAllDocuments(bare, { uniqueKeys: false }).every((d) => !d.errors?.length);
}

/**
 * The documents in a YAML file, as plain objects, with the reason the file was not read instead
 * when it was not: { docs, unread }. `docs` is every document that parsed, `unread` is null or one
 * sentence. `file` is the path from the project's root, which says whether GitHub reads it (see
 * githubFile).
 */
export function yamlDocs(text, { maxAliasCount = -1, file = "" } = {}) {
  const parsed = parseAllDocuments(text);
  // Before the errors: a template's control lines do not parse, and "a template" is the reason that
  // tells its author what to do about it.
  if (parsed.some(isTemplate)) return { docs: [], unread: TEMPLATE_WHY };
  // Not when a key twice is the only error: the tags parsed as they stand, and the duplicate is the
  // file's own.
  const errors = parsed.flatMap((d) => d.errors || []);
  if (errors.some((e) => e.code !== "DUPLICATE_KEY") && isErbTemplate(text)) return { docs: [], unread: ERB_WHY };
  const docs = [];
  for (const d of parsed) {
    if (d.errors?.length) {
      const first = String(d.errors[0].message || d.errors[0]).split("\n")[0].replace(/:$/, "");
      return { docs: [], unread: `did not parse as YAML (${first})` };
    }
    let obj;
    try {
      obj = d.toJS?.({ maxAliasCount });
    } catch (e) {
      return { docs: [], unread: `did not parse as YAML (${e?.message || e})` };
    }
    docs.push(obj);
  }
  // A value inside a quoted string a quote it prints would end with YAML after it, or in a flow
  // collection (see openValue): read as written, that is text in the string or one entry. Not in a
  // document a check reads as written (a manifest, or one with a `spec`): that is read as before.
  // Another document in the file is judged all the same. Where a key could start, a value that prints
  // only a number prints no colon (see printsNumber), and the reading is made again without it.
  const asWritten = parsed.filter((d, i) => (docs[i]?.kind && docs[i]?.apiVersion) || docs[i]?.spec).map((d) => d.range);
  const outside = (t) => !asWritten.some(([from, , to]) => t.at >= from && t.at < to);
  const github = githubFile(file, parsed);
  let open = valueInOpenQuote(text, outside, github);
  if (open && !open.quoted && !open.flow) open = valueInOpenQuote(text, (t) => outside(t) && !printsNumber(text, t), github);
  if (open) return { docs: [], unread: open.quoted ? QUOTED_WHY : open.flow ? FLOW_WHY : KEY_WHY };
  return { docs, unread: null };
}
// In a file GitHub reads (`github`), GitHub fills in a `${{ }}` after it has read the YAML, so it is
// text: one of GitHub's shape (below). Anywhere else it is a Go or Jinja value after a `$`.
// Go and Jinja render no file with a tag that does not close, but for one inside a raw block, which
// Jinja prints as text up to the block's end; ERB prints what follows an open `<%` as text. Where
// one renders, the whole file is read, with that tag as text. Only a value whose tag `markable` says
// yes to counts.
function valueInOpenQuote(text, markable, github) {
  const tags = readTags(text).tags.filter((t) => !(github && t.kind === "{{" && text[t.at - 1] === "$" && GITHUB_EXPRESSION.test(text.slice(t.at + 2, t.end - 2))));
  const last = tags.at(-1);
  if (!last?.unclosed) return openValue(text, tags, markable);
  if (!text.startsWith("<%", last.at) && !inRaw(text, last.at)) return null;
  return openValue(text, tags.slice(0, -1), markable);
}
// A GitHub expression starts with one of its contexts and a `.` or `[`, or one of its functions and
// a `(`, and has no `|` but in `||`. A Go value starts with a `.` or a `$`, or calls a function with
// no brackets, and a Go or Jinja value pipes or filters with one `|`.
const GITHUB_EXPRESSION = /^\s*!?\s*(?:(?:github|env|vars|job|jobs|steps|runner|secrets|strategy|matrix|needs|inputs)\s*[.[]|(?:contains|startsWith|endsWith|format|join|toJSON|fromJSON|hashFiles|success|always|cancelled|failure)\s*\()[^|]*(?:\|\|[^|]*)*$/;
// Whether GitHub reads the file: a workflow or an action under `.github/`, or a file shaped as a
// workflow, one document whose mapping has the keys `on` and `jobs`, inside a `.github`, `.gitea`
// or `.forgejo` directory at any depth (a theme's own `.github/workflows/`, a Forgejo workflow).
// A Jinja or Ansible template that holds `${{ vars.x }}` is neither, and there it prints a `$` and
// the value, which may be a mapping or lines of text. The shape is asked of the parsed document,
// not the text: `on:` and `jobs:` lines inside a quoted string, or in another document of the
// file, are no workflow's keys. Outside those directories the shape counts for nothing: a template
// in `config/` with the keys `on` and `jobs` is still a template, and Jinja prints its `${{ }}`.
const GITHUB_DIRS = /^\.github\/(?:workflows|actions)\//;
const WORKFLOW_DIRS = new Set([".github", ".gitea", ".forgejo"]);
function githubFile(file, parsed) {
  const path = file.split("\\").join("/");
  if (GITHUB_DIRS.test(path)) return true;
  if (!path.split("/").slice(0, -1).some((d) => WORKFLOW_DIRS.has(d))) return false;
  const top = parsed.length === 1 ? parsed[0].contents : null;
  if (!isMap(top)) return false;
  const keys = new Set(top.items.map((p) => (isScalar(p.key) ? p.key.value : null)));
  return keys.has("on") && keys.has("jobs");
}
// Whether `at` is inside a `{% raw %}` block.
function inRaw(text, at) {
  let open = false;
  for (const m of text.slice(0, at).matchAll(/\{%[-+]?\s*(end)?raw\s*[-+]?%\}/g)) open = !m[1];
  return open;
}

// --- lost coverage or a valid skip ------------------------------------------------------------------
//
// A file that was not read is a problem only if it could hold what the check reads. Rails'
// config/database.yml, an ERB template of database settings, holds no Kubernetes manifest, and saying
// "nothing in it was checked" of it, in a line factory mode blocks on, is a line that is never true
// and never goes away. So each unread file is put in one of two groups by what its text shows:
//
//   lost coverage   the text names what the check reads (a manifest: `kind:` and `apiVersion:`; for
//                   the IAM check, the IRSA role annotation), or it is a template that could write it
//                   when rendered. Blocks in factory mode, as every unread file did before.
//   a valid skip    nothing in the text is what the check reads, and nothing in it could write it.
//                   Named, with that reason, and never blocks.
//
// A template could write a key when rendered through a tag standing where a key goes
// (`{{ .Values.k }}: v`, `<%= k %>: v`), or an output tag alone on its line, which renders to lines
// nothing here can know (`{{ include "deployment" . }}`, `<%= manifest %>`). Either one makes the
// file lost coverage, and so does a tag that does not close or an output tag that runs over lines:
// what is uncertain is lost. Control tags (`<% if %>`, `{{- end }}`, `{{/* */}}`) write nothing, and an
// output tag used as a value writes a value only when it is one of the shapes `plainValue` knows
// prints one line: an ENV read, a variable path, a local assigned from one of these in the same
// file, a literal, a comparison, and filters and methods that keep a scalar (`quote`, `default`,
// `upcase`, `&.to_json` on an ENV string). Anything else (a function this does not know, a line
// break however it is spelled, a serialiser that writes a mapping on one line) may print what the
// check reads, and is lost. An ERB control tag that is not a condition, an `end` or an assignment
// may print too, as `<% concat(...) %>` does, and is lost. A file that is neither a
// template nor parseable YAML cannot be applied either, so the text test alone decides it.
//
// The text is read as it stands: `kind:` in a comment counts. Being wrong that way costs a line that
// blocks; being wrong the other way would pass a manifest nobody read.
//
// Then the keys as the parser reads them, which no list of spellings can match: a key `kind` or
// `apiVersion` (for the IAM check, the role annotation) anywhere in the documents, a template's
// read with its tags taken out, makes the file lost coverage. So does a template that does not
// parse once they are out. A file that is no template and does not parse is judged by the keys the
// parser salvaged: nothing can apply it as it stands.

// A quoted key may have its value right after the colon, as compact JSON does (`"kind":"Pod"`); a
// plain one needs a space or the end of the line, or it is part of a longer word.
const KEY = (name) => new RegExp(`(?:^|[\\n{,])[ \\t]*(?:#[ \\t]*)?(?:-[ \\t]+)*(?:\\?[ \\t]+)?(?:(["'])${name}\\1[ \\t]*:|${name}[ \\t]*:(?=[\\s,}]|$))`);
const WANTS = {
  manifest: { what: "a manifest", lacks: "no `kind:` or `apiVersion:` in it", has: (t) => KEY("kind").test(t) && KEY("apiVersion").test(t), named: "it names `kind:` and `apiVersion:`", keys: ["kind", "apiVersion"] },
  // For the manifest contract: what could set an environment variable, a container's `env` or
  // `envFrom`, in a manifest or a fragment of one (a Helm partial, a Kustomize patch).
  env: { what: "an environment variable", lacks: "no `env:`, `envFrom:` or `containers:` in it", has: (t) => ["env", "envFrom", "containers"].some((k) => KEY(k).test(t)), named: "it names `env:`, `envFrom:` or `containers:`", keys: ["env", "envFrom", "containers"] },
  irsa: { what: "an IRSA role annotation", lacks: "no IRSA role annotation in it", has: (t) => /eks\.amazonaws\.com\/role-arn/.test(t), named: "it names the IRSA role annotation", keys: ["eks.amazonaws.com/role-arn"] },
};

// Go, Helm and Jinja control words: what follows them writes nothing itself.
const GO_CONTROL = /^(?:if|else|end|range|with|define|break|continue)\b|^\/\*|^\$\w*\s*:?=/;
const JINJA_CONTROL = /^(?:if|elif|else|endif|for|endfor|set|endset|macro|endmacro|with|endwith|raw|endraw|comment|endcomment)\b/;

/**
 * The template tags in the text: { at, end, output } each, or { at, unclosed: true } for one that
 * does not close, or an ERB tag holding `%%>`, which renderers may end apart (`split`; the scan
 * stops there). `{{ }}`, `{% %}`, `{# #}` and ERB's `<% %>`; `<%%` is a
 * literal `<%`. One pass, each tag found with indexOf.
 */
function templateTags(text) {
  const out = [];
  const opener = /\{\{|\{%|\{#|<%/g;
  const seen = { end: -2 };
  for (let m = opener.exec(text); m; m = opener.exec(text)) {
    const at = m.index;
    if (m[0] === "<%" && text[at + 2] === "%") { opener.lastIndex = at + 3; continue; }
    const closer = { "{{": "}}", "{%": "%}", "{#": "#}", "<%": "%>" }[m[0]];
    const close = m[0] === "{{" || m[0] === "{%" ? tagClose(text, at + 2, closer, seen) : text.indexOf(closer, at + 2);
    if (close === -1) { out.push({ at, unclosed: true }); break; }
    // Inside an ERB tag `%%>` is a literal `%>` to ERB, which reads on to the next `%>`, and the end of
    // the tag to a scanner that takes the first `%>`: where it ends is not known, so the scan stops.
    if (m[0] === "<%" && text[close - 1] === "%") { out.push({ at, unclosed: true, split: true }); break; }
    const end = close + 2;
    const inner = text.slice(at + 2, close).replace(/^[-=~+]?/, (c) => (m[0] === "<%" ? c : "")).trim();
    let output;
    if (m[0] === "{{") output = !GO_CONTROL.test(inner);
    else if (m[0] === "{%") output = !JINJA_CONTROL.test(inner.replace(/^[-+]\s*/, ""));
    else if (m[0] === "{#") output = false;
    else output = inner.startsWith("=");
    out.push({ at, end, output, kind: m[0] });
    opener.lastIndex = end;
  }
  return out;
}

// The tags, and whether the file is Go's alone: Jinja could not render it at all, since one tag Jinja
// cannot parse stops it printing anything. That is no `{% %}` or `{# #}` tag, which says Jinja, and some
// `{{ }}` tag `jinjaCannotParse` holds. Anywhere else Jinja may render it, and to Jinja every `{{ }}`
// prints: Go's control words (`end`, `range`, `define`) are names it may have bound to anything. So
// there each `{{ }}` is an output tag, held to the value shapes.
function readTags(text) {
  const tags = templateTags(text);
  const jinja = tags.some((t) => t.kind === "{%" || t.kind === "{#");
  const go = !jinja && tags.some((t) => t.kind === "{{" && jinjaCannotParse(text.slice(t.at + 2, t.end - 2)));
  if (!go) for (const t of tags) if (t.kind === "{{") t.output = true;
  return { tags, go };
}

// Where a `{{ }}` or `{% %}` tag that opens before `from` closes, found as Jinja's and Go's lexers
// find it, or -1. A closer inside a string literal (`"…"` or `'…'`, a backslash escaping the next
// character, or Go's raw `…`) is part of the string to both, and Jinja reads on past one inside an
// open bracket, where Go rejects the tag. A Go comment, `{{/* … */}}`, ends at the `*/` before its
// closer; one with no `*/`, or anything else after it, neither engine renders (Jinja cannot start an
// expression with `/`), so the first closer will do. A string that does not close is a tag that does
// not close. Each character is looked at once: `seen` keeps the last `*/` found, as tags come in order.
const GO_COMMENT = /-?\s*\/\*/y;
const GO_COMMENT_END = /\s*-?\}\}/y;
function tagClose(text, from, closer, seen) {
  GO_COMMENT.lastIndex = from;
  if (closer === "}}" && GO_COMMENT.test(text)) {
    if (seen.end !== -1 && seen.end < GO_COMMENT.lastIndex) seen.end = text.indexOf("*/", GO_COMMENT.lastIndex);
    GO_COMMENT_END.lastIndex = seen.end + 2;
    if (seen.end !== -1 && GO_COMMENT_END.test(text)) return GO_COMMENT_END.lastIndex - 2;
    return text.indexOf(closer, from);
  }
  let depth = 0;
  for (let i = from; i < text.length; i++) {
    const c = text[i];
    if (depth === 0 && c === closer[0] && text[i + 1] === closer[1]) return i;
    if (c === '"' || c === "'" || c === "`") {
      let j = i + 1;
      while (j < text.length && text[j] !== c) j += text[j] === "\\" && c !== "`" ? 2 : 1;
      i = j;
    } else if (c === "(" || c === "[" || c === "{") depth++;
    else if ((c === ")" || c === "]" || c === "}") && depth) depth--;
  }
  return -1;
}

// A file is rendered by one engine, and each reads only its own tags: ERB `<% %>`, Go `{{ }}`, Jinja
// `{{ }}`, `{% %}` and `{# #}`. So where a tag holds the opening of a tag another engine reads at that place,
// that engine renders what the tag here hides: `<% %>` holding `{{` or `{%`, any other tag holding
// `<%`, and `{% %}` or `{# #}` holding `{{`, which Go reads and Jinja does not. Jinja reads what is
// between `{% raw %}` and `{% endraw %}` as text, so an `{% endraw %}` inside a tag here ends a block
// whose tag runs on in this reading. Either is lost coverage. A `{% raw %}` with no end Jinja rejects;
// one inside a raw block is text, and looking for its end again would make this quadratic. Where it
// finds none, it marks each `{% raw %}` and `{% endraw %}` `edge`, and each other tag Jinja reads
// between them `raw`, for the keys read as Jinja renders the file.
const HOLDS = { "<%": /\{[{%]/, "{{": /<%/, "{%": /<%|\{\{/, "{#": /<%|\{\{/ };
const RAW = /^\{%[-+]?\s*raw\s*[-+]?%\}$/;
const END_RAW = /\{%[-+]?\s*endraw\s*[-+]?%\}/g;
function hiddenTag(text, tags) {
  let rawEnd = -1;
  for (const t of tags) {
    if (t.unclosed) break;
    if (t.at === rawEnd) t.edge = true;
    else if (t.at < rawEnd && t.kind !== "<%") t.raw = true;
    if (t.at < rawEnd && t.end > rawEnd) return `an \`{% endraw %}\` inside a tag, at line ${lineNo(text, rawEnd)}`;
    const open = text.slice(t.at, t.at + 2);
    if (HOLDS[open].test(text.slice(t.at + 2, t.end - 2))) return `a tag holding another kind of tag, at line ${lineNo(text, t.at)}`;
    if (t.at >= rawEnd && open === "{%" && RAW.test(text.slice(t.at, t.end))) {
      END_RAW.lastIndex = t.end;
      const end = END_RAW.exec(text);
      if (!end) return `a \`{% raw %}\` with no end, at line ${lineNo(text, t.at)}`;
      rawEnd = end.index;
      t.edge = true;
    }
  }
  return null;
}

// The first mapping colon in a line (`: ` or `:` at its end, outside quotes and a comment), or -1.
function keyColon(line) {
  let quote = null;
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (quote) {
      if (c === quote) quote = null;
      continue;
    }
    if (c === '"' || c === "'") quote = c;
    else if (c === "#" && (i === 0 || /\s/.test(line[i - 1]))) return -1;
    else if (c === ":" && (i + 1 === line.length || /[\s,}\]]/.test(line[i + 1]))) return i;
  }
  return -1;
}

const lineNo = (text, at) => text.slice(0, at).split("\n").length;

/**
 * Could a template's tags write a key when it is rendered? The first reason they could, or null:
 * a tag that does not close, an output tag over several lines, one alone on its line, or one where
 * a key goes.
 */
function tagCouldWriteKey(text, tags, go) {
  const hidden = hiddenTag(text, tags);
  if (hidden) return hidden;
  // Tags come in order, so those on one line are a run of them: each line is built once.
  for (let i = 0; i < tags.length; ) {
    const first = tags[i];
    if (first.split) return `an ERB tag holding \`%%>\`, which ERB reads as \`%>\` and not the tag's end, at line ${lineNo(text, first.at)}`;
    if (first.unclosed) return `a tag that does not close, at line ${lineNo(text, first.at)}`;
    const start = text.lastIndexOf("\n", first.at - 1) + 1;
    let stop = text.indexOf("\n", first.end);
    if (stop === -1) stop = text.length;
    let j = i;
    while (j < tags.length && !tags[j].unclosed && tags[j].at < stop) j++;
    const run = tags.slice(i, j);
    i = j;
    const multi = run.find((t) => t.output && text.slice(t.at, t.end).includes("\n"));
    if (multi) return `an output tag over several lines, at line ${lineNo(text, multi.at)}`;
    if (!run.some((t) => t.output)) continue;
    // The line with each tag on it blanked: an output tag as a word, a control tag as nothing.
    let line = "";
    let from = start;
    for (const u of run) {
      line += text.slice(from, u.at) + (u.output ? "\u0001".repeat(u.end - u.at) : " ".repeat(u.end - u.at));
      from = u.end;
    }
    line += text.slice(from, stop);
    if (!line.replace(/[\u0001\s]/g, "")) return `an output tag alone on line ${lineNo(text, first.at)}, which renders to lines nothing here can know`;
    // Where a key goes: ahead of the line's mapping colon, just before a colon of its own, on a `?`
    // line, or opening a flow mapping's entry. Each asked once of the whole line.
    const colon = keyColon(line);
    const firstOutput = line.indexOf("\u0001");
    if (
      (colon !== -1 && firstOutput < colon) ||
      /\u0001["']?[ \t]*:(?:[\s,}]|$)/.test(line) ||
      /^\s*\?\s/.test(line) ||
      /[{,][ \t]*["']?\u0001/.test(line)
    )
      return `a tag where a key goes, at line ${lineNo(text, first.at)}`;
  }
  return tagValues(text, tags, go);
}

// --- what a tag's value can be ----------------------------------------------------------------------
//
// An output tag that stands for a value prints one line only when its expression is a shape known to
// print one. These are the shapes; everything else may print a block of lines (a serialised
// document, a partial, a file, a captured block, a line break built some way), or a mapping on one
// line (`{"kind":"Pod"}` from a JSON serialiser), and is lost.
//
//   ERB      ENV["X"], ENV.fetch(...) (with a `{ }` fallback in an allowed shape), ENV.key?(...);
//            Rails.env; Random.rand(...) given a literal integer or integer range, the whole
//            expression; a local assigned in this file from an allowed shape; literals (a string's
//            `#{...}` an allowed shape); true, false, nil; == != < > <= >= || && ! ? : + ( ) [ ] ,;
//            and the methods in RB_METHODS, which keep a scalar, `&.` or `.`, on anything but ENV.
//   {{ }}    a Go path (`.Values.a.b`, `$`, `$x` assigned from an allowed shape), not through
//            `.Files`, and not from `.` inside a `with`, `range` or `define` over anything else;
//            literals; comparisons, `~`, `+`; the functions and filters in TPL_FUNCS. A name followed
//            by arguments is a call, and only those are known. A Jinja name, which may hold a dict,
//            only in the shape `scalarPipeline` allows.
//
// No backslash or backtick anywhere in the tag: escapes, raw strings and commands are all spelled
// with them. No string literal holding YAML structure or a line break (STRUCTURE): it prints as it
// stands. A local set from anything else is not allowed where it is used, and an ERB local never
// assigned in the file may be a helper, so it is not allowed either.
const RB_METHODS = new Set(["to_s", "to_i", "to_f", "to_sym", "to_json", "upcase", "downcase", "capitalize", "strip", "lstrip", "rstrip", "presence", "present?", "blank?", "nil?", "empty?", "include?", "start_with?", "end_with?", "length", "size"]);
const ENV_METHODS = new Set(["fetch", "key?", "has_key?", "include?"]);
const RB_WORDS = new Set(["true", "false", "nil", "if", "unless", "else", "then", "and", "or", "not"]);
const TPL_FUNCS = new Set([
  // Go templates and Sprig
  "quote", "squote", "default", "upper", "lower", "title", "untitle", "trim", "trimPrefix", "trimSuffix", "toString", "int", "int64", "float64", "atoi",
  "eq", "ne", "lt", "le", "gt", "ge", "and", "or", "not", "empty", "required", "b64enc", "sha256sum", "len", "ternary", "coalesce", "index", "kebabcase", "snakecase", "camelcase", "trunc",
  // Jinja filters
  "d", "capitalize", "string", "float", "bool", "length", "count", "wordcount", "mandatory",
]);
const TPL_WORDS = new Set(["true", "false", "nil", "none", "None", "True", "False", "and", "or", "not", "if", "else", "in", "is"]);
const RB_OPS = new Set(["(", ")", "[", "]", ",", "==", "!=", "<", ">", "<=", ">=", "||", "&&", "!", "?", ":", "+", "&."]);
const TPL_OPS = new Set(["(", ")", "[", "]", ",", "|", "==", "!=", "<", ">", "<=", ">=", "!", "~", "+"]);
const TOKEN = /\s+|"[^"]*"|'[^']*'|\d+(?:\.\d+)?|&\.|\|\||&&|==|!=|<=|>=|:=|<<|::|\$\w*|@+\w+|\.\w+[?!]?|[A-Za-z_]\w*[?!]?|[^\s]/gy;

function tokens(expr) {
  const out = [];
  let ws = false;
  TOKEN.lastIndex = 0;
  for (let m = TOKEN.exec(expr); m; m = TOKEN.exec(expr)) {
    if (/^\s/.test(m[0])) { ws = true; continue; }
    out.push({ t: m[0], ws });
    ws = false;
  }
  return out;
}
const isStr = (t) => /^["']/.test(t);
// A literal's text is printed as it stands (`default`, `ENV.fetch`'s fallback, a `+` or `~`), so one
// holding what makes YAML structure, a key or a line break, may write one: `"{kind: Pod}"`,
// `"!!str kind"`, a real line break assigned to a local. Each piece of a split literal that would
// build a key holds one of these.
const STRUCTURE = /[{}[\]:,?!&*|>#\n\r]/;
// Scalars whatever they are given: a Jinja variable may hold a dict, which prints as
// `{'kind': 'Pod'}`, a flow mapping, and filters that work on its text (`lower`, `string`) keep it.
const JINJA_SCALAR = new Set(["int", "float", "bool", "length", "count", "wordcount", "quote"]);
const isIdent = (t) => /^[A-Za-z_]/.test(t);
const isField = (t) => /^\.\w/.test(t);
const startsOperand = (t) => isStr(t) || /^\d/.test(t) || isField(t) || t[0] === "$" || (isIdent(t) && !TPL_WORDS.has(t)) || t === "(";
// Is the function name at `i` given an argument the way Go writes one? A name, a space, then an operand
// is Go: Jinja does not juxtapose. But Jinja reads `name (x)` as `name(x)`, a call, so a bracket counts
// only when what opens it is something Jinja cannot write: a `.Field` path, `.`, a `$` variable, or a
// function, itself judged by this where it stands. Go's `not`, `and` and `or` are Jinja words too, and
// `(not "a")` is Jinja, so one of those needs one of the others after it. Jinja's lexer also skips the
// space before `.`, so `quote .x` is the attribute `quote.x`: in a file Jinja may render (`go` false),
// a function's name is one only after `|`.
const goOnly = (t = "") => isField(t) || t === "." || t[0] === "$";
function goArgument(ts, i, go) {
  if (!go) return false;
  const next = ts[i + 1];
  if (!next?.ws) return false;
  if (next.t !== "(") return next.t === "." || startsOperand(next.t);
  const t = ts[i + 2]?.t ?? "";
  return goOnly(t) || (TPL_FUNCS.has(t) && (!TPL_WORDS.has(t) || goOnly(ts[i + 3]?.t)));
}

// Whether an ERB expression is one of the shapes above.
function plainRuby(expr, locals) {
  if (/[\\`]/.test(expr)) return false;
  if (RB_RAND.test(expr.trim())) return true;
  // `ENV.fetch("X") { 5 }`: the block is the fallback, and stands for its value.
  let blocks = true;
  expr = expr.replace(/(ENV\s*\.\s*fetch\s*\([^()]*\))\s*\{([^{}]*)\}/g, (_, call, body) => {
    if (!plainRuby(body, locals)) blocks = false;
    return call;
  });
  if (!blocks) return false;
  const ts = tokens(expr);
  for (let i = 0; i < ts.length; i++) {
    const { t } = ts[i];
    const prev = ts[i - 1]?.t;
    const next = ts[i + 1]?.t;
    if (isStr(t)) {
      if (t[0] === '"') for (const inner of t.matchAll(/#\{([^{}]*)\}/g)) if (!plainRuby(inner[1], locals)) return false;
      if (STRUCTURE.test(t.slice(1, -1).replace(/#\{[^{}]*\}/g, ""))) return false;
      continue;
    }
    if (/^\d/.test(t)) continue;
    // A method: `.name` or `&. name`, on the token before it. `Rails.env` is a string, and asking it
    // `production?` a boolean.
    const method = isField(t) ? t.slice(1) : prev === "&." && isIdent(t) ? t : null;
    if (method !== null) {
      const on = isField(t) ? prev : ts[i - 2]?.t;
      if (on === "Rails") continue; // `.env`, which is all the name `Rails` is allowed before
      else if (on === ".env" && ts[i - 2]?.t === "Rails") {
        if (!/^\w+\?$/.test(method) && !RB_METHODS.has(method)) return false;
      } else if (on === "ENV" ? !ENV_METHODS.has(method) : !RB_METHODS.has(method)) return false;
      continue;
    }
    if (isIdent(t)) {
      if (RB_WORDS.has(t)) continue;
      if (t === "Rails" && next === ".env") continue;
      if (t === "ENV" && (next === "[" || (next && isField(next)))) continue;
      if (locals.get(`erb:${t}`) === true && next !== "(") continue;
      return false;
    }
    if (!RB_OPS.has(t)) return false;
    // A ternary's `?` and `:` stand apart. Joined to what follows, `?:` is a character literal that
    // prints `:`, and `:a` a symbol.
    if ((t === "?" || t === ":") && next !== undefined && !ts[i + 1].ws) return false;
  }
  return true;
}

// Whether a `{{ }}` expression, Go template or Jinja, is one of the shapes above.
// `dot`: whether Go's `.` is a plain path here, which a `with` or `range` over anything else rebinds it
// away from.
function plainTemplate(expr, locals, dot, go) {
  if (/[\\`]/.test(expr)) return false;
  const ts = tokens(expr);
  let jinjaName = false;
  for (let i = 0; i < ts.length; i++) {
    const { t } = ts[i];
    const prev = ts[i - 1];
    const next = ts[i + 1];
    if (/^\d/.test(t)) continue;
    if (isStr(t)) {
      if (STRUCTURE.test(t.slice(1, -1))) return false;
      continue;
    }
    // `.` itself, or a path from it: Go's dot, unless it continues a name, a variable or a bracket.
    const chained = prev && !ts[i].ws && (isIdent(prev.t) || prev.t[0] === "$" || isField(prev.t) || prev.t === ")" || prev.t === "]");
    if (t === "." || (isField(t) && !chained)) {
      if (!dot) return false;
      if (t === ".") continue;
    }
    if (isField(t)) {
      if (t === ".Files") return false;
      continue;
    }
    if (t[0] === "$") {
      if (t !== "$" && locals.get(t) !== true) return false;
      continue;
    }
    if (isIdent(t)) {
      if (TPL_WORDS.has(t)) {
        // Where Jinja may render it, `nil` is a name, and so is a Jinja operator word where no operator
        // can stand (`{{ if }}`; `{{ if .x }}`, which is `if.x`): a variable, which may hold anything.
        // Beside an `is` test such a word is the test's argument, and a test prints true or false.
        if (!go && (t === "nil" || ((JINJA_OP_WORDS.has(t) || t === "not") && takesAttribute(ts, i, false)))) jinjaName = true;
        continue;
      }
      // A known function or filter is one only where it is used as one: after `|`, or given an
      // argument, as Go writes it. `{{ count }}` alone is a variable that happens to share the name,
      // and `{{ quote(m) }}` or `{{ quote (m) }}` calls one, in Jinja a global or a variable, either of
      // which may be anything.
      if (TPL_FUNCS.has(t) && (prev?.t === "|" || goArgument(ts, i, go))) continue;
      // Any other name: a Jinja variable, which may hold anything, or a function this does not know,
      // called (`include "x" .`, `lookup(...)`, `| toJson`). Either way only `scalarPipeline` passes it.
      jinjaName = true;
      continue;
    }
    if (!TPL_OPS.has(t)) return false;
  }
  return !jinjaName || scalarPipeline(ts);
}

// A Jinja variable may hold a dict, which prints as `{'kind': 'Pod'}`, a flow mapping, and a filter
// that works on its text (`lower`, `string`) keeps it. So a value that names one is one operand, its
// attributes and indexes, then filters, the last of which gives a scalar whatever it is given. Filters
// bind tighter than operators, so `a ~ b | int` prints `a` as it is: an operator outside brackets is
// not this shape.
function scalarPipeline(ts) {
  // Brackets as single units.
  const units = [];
  for (let i = 0; i < ts.length; i++) {
    if (ts[i].t !== "(" && ts[i].t !== "[") { units.push(ts[i].t); continue; }
    let open = 0;
    let j = i;
    for (; j < ts.length; j++) {
      if (ts[j].t === "(" || ts[j].t === "[") open++;
      else if ((ts[j].t === ")" || ts[j].t === "]") && --open === 0) break;
    }
    if (j === ts.length) return false;
    units.push(ts[i].t === "(" ? "()" : "[]");
    i = j;
  }
  let i = 1;
  for (; isField(units[i] ?? "") || units[i] === "[]"; i++);
  let last = null;
  while (i < units.length) {
    if (units[i] !== "|") return false;
    last = units[i + 1];
    i += 2;
    if (units[i] === "()") i++;
  }
  return JINJA_SCALAR.has(last);
}

// Each tag in order, its locals as they are assigned: the first output tag whose value is not a known
// shape, or ERB control tag that is not a condition, an `end` or an assignment.
function tagValues(text, tags, go) {
  // A local is plain only if every assignment to it is, wherever it stands: a branch not taken, or a
  // loop's next pass, prints what a later one set. So read the file until no local changes, each
  // once found not plain staying so. A pass can carry a change one assignment back along a chain of
  // locals set from each other, so a long chain would take as many passes, each over every tag: past
  // MAX_PASSES the file is lost coverage, which keeps this linear in the file.
  const locals = new Map();
  for (let pass = 1; ; pass++) {
    const before = [...locals].join();
    const lost = scanTags(text, tags, locals, go);
    if (lost || [...locals].join() === before) return lost;
    if (pass === MAX_PASSES) return "locals set from each other too deeply to follow, so what they print is not known";
  }
}
const MAX_PASSES = 8;

// Text Jinja's parser rejects: an expression starting with `.`, a `$` (Go's variables), a bracket
// opening with `.` or any `.x` after what cannot take an attribute (`(.x`, `not .x`, `a + .x`), a `.`
// with no name after it, a `/*` comment, a backtick, and two operands side by side (`default "a" .x`),
// which Go's calls are and Jinja never has, but for adjacent strings, which it joins, and a test's
// argument (`a is eq "b"`). `quote .x` and `with .x` are not among them: Jinja reads each as an
// attribute. Checked against Jinja's own parser.
// Does the token before `.x` let Jinja read it as an attribute? An operand does, a `{}` included. `not`
// is an operator at the start, after `(` and after `,`, and a name after `-` or `in`; `and`, `or`, `in`,
// `is`, `if` and `else` are operators only after an operand, and names anywhere else (`{{ if .x }}` is
// `if.x`). Where it is unsure this says it does, so no file is taken for Go's that Jinja could render.
const JINJA_OP_WORDS = new Set(["and", "or", "in", "is", "if", "else"]);
const endsOperand = (t = "") => isStr(t) || /^\d/.test(t) || isField(t) || t === ")" || t === "]" || t === "}" || (isIdent(t) && !TPL_WORDS.has(t));
function takesAttribute(ts, i, test) {
  const t = ts[i]?.t ?? "";
  if (t === "not") return !(i === 0 || ts[i - 1].t === "(" || ts[i - 1].t === ",");
  // A test takes a word after it as its argument (`a is eq if`), so beside one a word is a name.
  if (JINJA_OP_WORDS.has(t)) return test || !endsOperand(ts[i - 1]?.t);
  return endsOperand(t) || TPL_WORDS.has(t);
}
const jinjaOperandStart = (t) => isStr(t) || /^\d/.test(t) || (isIdent(t) && !TPL_WORDS.has(t));
function jinjaCannotParse(inner) {
  inner = inner.replace(/^[-+~]/, "").replace(/\s*[-+~]$/, "").trim();
  if (inner.startsWith("/*")) return true;
  // `.5in` is one name here and `.5`, `in` to Jinja, and `0x2` or `1e5` one number to Jinja and two
  // tokens here: where a `.` meets a digit, or a number runs into a letter, prove nothing.
  if (/\.\d|(?<![\w.])\d+[A-Za-z_]/.test(inner)) return false;
  const ts = tokens(inner);
  const test = ts.some(({ t }) => t === "is");
  return ts.some(({ t }, i) => {
    const next = ts[i + 1]?.t;
    if (t[0] === "$" || t === "`" || (isField(t) && !takesAttribute(ts, i - 1, test))) return true;
    if (t === "." && !(next !== undefined && (isIdent(next) || /^\d/.test(next)))) return true;
    return !test && endsOperand(t) && next !== undefined && jinjaOperandStart(next) && !(isStr(t) && isStr(next));
  });
}

function scanTags(text, tags, locals, go) {
  const dots = [true];
  for (const t of tags) {
    const kind = text.slice(t.at, t.at + 2);
    let inner = text.slice(t.at + 2, t.end - 2);
    if (kind === "<%") {
      inner = inner.replace(/^-/, "").replace(/-$/, "").trim();
      if (t.output) {
        if (!plainRuby(inner.replace(/^==?/, ""), locals)) return `an output tag that may print a block of lines, at line ${lineNo(text, t.at)}`;
        continue;
      }
      // Only `<%#` is ERB's comment tag. In `<% # note` the Ruby comment ends at the line's end, and
      // the lines after it run.
      if (text[t.at + 2] === "#") continue;
      inner = inner.replace(/^(?:#[^\n]*(?:\n\s*|$))+/, "");
      if (!inner || /^(?:end|else|begin|ensure)$/.test(inner)) continue;
      const cond = /^(?:if|elsif|unless|while|until|when|case)\s+(.*)$/s.exec(inner);
      if (cond) {
        if (!plainRuby(cond[1], locals)) return `a tag whose condition may print, at line ${lineNo(text, t.at)}`;
        continue;
      }
      const set = /^([a-z_]\w*)\s*(\|\|)?=(?!=)\s*(.*)$/s.exec(inner);
      if (set) {
        // It prints nothing only when what it assigns is one of the shapes above, none of which calls
        // anything that writes, and the name is no buffer: ERB's is `_erbout`, Erubi's `_buf`, and a
        // renderer may name its own, so no name starting with `_`. Ruby reads a name before its first
        // assignment as a method's, so a local is one only after it, and each is judged where it stands.
        if (set[1].startsWith("_") || !plainRuby(set[3], locals)) return `an assignment that may print, at line ${lineNo(text, t.at)}`;
        locals.set(`erb:${set[1]}`, true);
        continue;
      }
      return `a control tag that may print, at line ${lineNo(text, t.at)}`;
    }
    inner = inner.replace(/^[-+~]/, "").replace(/\s*[-+~]$/, "").trim();
    if (kind === "{{") {
      const dot = dots[dots.length - 1];
      if (t.output) {
        if (!plainTemplate(inner, locals, dot, go)) return `an output tag that may print a block of lines, at line ${lineNo(text, t.at)}`;
        continue;
      }
      // An `else` branch's dot is the enclosing one, which `else with` and `else range` rebind.
      const enclosing = dots.length > 1 ? dots[dots.length - 2] : true;
      const otherwise = /^else\b\s*/.exec(inner);
      const set = /^(?:else\s+)?(?:(?:range|with|if)\s+)?(\$\w+)(?:\s*,\s*(\$\w+))?\s*:?=\s*(.*)$/s.exec(inner);
      if (set) for (const name of [set[1], set[2]]) if (name) locals.set(name, locals.get(name) !== false && plainTemplate(set[3], locals, otherwise ? enclosing : dot, go));
      if (otherwise) {
        const rebound = /^(with|range)\b\s*(.*)$/s.exec(inner.slice(otherwise[0].length));
        if (dots.length > 1) dots[dots.length - 1] = rebound ? plainTemplate(rebound[2].replace(/^\$\w+(?:\s*,\s*\$\w+)?\s*:?=\s*/, ""), locals, enclosing, go) : enclosing;
        continue;
      }
      // What `.` is inside: `with` and `range` rebind it to their argument, `define` to whatever is
      // passed in; `if` leaves it, and `end` closes the block.
      const block = /^(with|range|if|define)\b\s*(.*)$/s.exec(inner);
      if (block) {
        const arg = block[2].replace(/^\$\w+(?:\s*,\s*\$\w+)?\s*:?=\s*/, "");
        dots.push(block[1] === "if" ? dot : block[1] === "define" ? false : plainTemplate(arg, locals, dot, go));
      } else if (/^end\b/.test(inner) && dots.length > 1) dots.pop();
      continue;
    }
    // {% %}: an output one (include, call, filter, block) prints what nothing here can know. What a
    // control one sets needs no record: a Jinja name is only ever printed through a scalar filter.
    if (t.output) return `an output tag that may print a block of lines, at line ${lineNo(text, t.at)}`;
  }
  return null;
}

/**
 * Is a file that was not read lost coverage for a check that reads `wants` ("manifest" or "irsa")?
 * Returns why it is, or null when it is a valid skip (see above).
 */
export function lostCoverage(text, wants) {
  const w = WANTS[wants];
  if (w.has(text)) return w.named;
  const { tags, go } = readTags(text);
  const tagged = tagCouldWriteKey(text, tags, go);
  if (tagged) return tagged;
  // The keys themselves, as the parser reads them, so no spelling of one is missed: `? kind`,
  // `"\x6bind"`, `!!str kind`, an alias. A template is read with its tags taken out (every one left
  // is a value or a control tag by now); what does not parse that way is not known, and so is lost.
  const { key, parses } = keysIn(tags.length ? withoutTags(text, tags) : text, w.keys);
  if (key) return `it has the key \`${key}\``;
  if (tags.length && !parses) return "with its tags taken out it does not parse, so what it renders is not known";
  // Each engine prints the others' tags as text, keys inside them included, so the keys are read again
  // as each engine would render the file: with only its own tags taken out, and Jinja's not where a
  // raw block prints them as text. Go's reading is Jinja's where the file has no `{% %}` or `{# #}`
  // tag (the same `{{ }}` tags); where it has one, every `{{ }}` is a one-line value by now, and ERB's
  // reading differs from Go's only by keeping its text. Where an engine has no control tag in the file
  // (a raw block's ends are none: they print what is between them), that text is what it prints, but
  // for its values, so text that does not parse is a file it cannot render; with one, which branch
  // prints is not known, and that is lost. (A Go control tag where Jinja may render the file is lost
  // by now, as one that prints.)
  for (const engine of ENGINES) {
    const own = tags.filter((t) => engine.reads.includes(t.kind) && !t.raw);
    // With every tag its own, that is the reading above.
    if (own.length === tags.length) continue;
    const read = keysIn(withoutTags(text, own), w.keys);
    if (read.key) return `it has the key \`${read.key}\` as ${engine.name} renders it`;
    if (!read.parses && own.some((t) => !t.output && !t.edge)) return `as ${engine.name} renders it, it does not parse, so what it renders is not known`;
  }
  const open = openValue(text, tags, (t) => !printsNumber(text, t));
  return open && `an output tag ${open.quoted ? "inside a quoted string " : ""}${open.why}, at line ${lineNo(text, open.tag.at)}`;
}
// The first value inside a quoted string that a quote it prints would end with YAML after it, in the
// file read with its tags all taken out or with each engine's: a string still open at the end of the
// value's line, whose next lines are then read as YAML; a key, the rest of whose line is then (`kind":
// Pod #`); or one in a flow collection, where what follows is more of the collection (`x", "kind":
// "Pod`). In a flow collection a value outside quotes is one too: it ends its entry with a comma
// (`x, kind: Pod`). So is one outside quotes in a key, or anywhere a key could start, as a colon it
// prints makes the text before it on its line one (`kind{{ c }}` printing `: Pod`): all but a
// mapping's value on its key's line. A raw block's tags are taken out too, as Go, which has none,
// renders them. Only a value whose tag `markable` says yes to counts.
function openValue(text, tags, markable = () => true) {
  if (!tags.some((t) => t.output)) return null;
  for (const own of [tags, ...ENGINES.map((engine) => tags.filter((t) => engine.reads.includes(t.kind)))]) {
    // Each is a parse of the whole file, so not one that can find nothing new: a reading with no
    // value in it, or one with every tag (the first did that).
    if (!own.some((t) => t.output) || (own !== tags && own.length === tags.length)) continue;
    const marks = [];
    const read = withoutTags(text, own, marks);
    const kept = marks.filter((m) => markable(m.tag));
    if (!kept.length) continue;
    const { open } = keysIn(read, [], kept);
    if (open) return open;
  }
  return null;
}
// A value that prints only a number cannot print the quote, comma or bracket that would end its string
// or its entry, so it is no value for openValue. Only these shapes, each the whole expression, and
// none given anything but a literal or ENV:
//   ERB    Random.rand with a literal integer or integer range (a bare `rand` may be a helper of that
//          name); ENV["X"] or ENV.fetch("X") with a literal fallback, then `.to_i`.
//   {{ }}  an expression piped last through `int`, with no operator or word outside brackets but `|`:
//          a filter binds tighter than an operator, so `a ~ b | int` prints `a` as it is.
const RB_RAND = /^Random\s*\.\s*rand\s*\(\s*-?\d+(?:\s*\.\.\.?\s*-?\d+)?\s*\)$/;
const RB_STR = String.raw`(?:"[^"#\\]*"|'[^'\\]*')`;
const RB_TO_I = new RegExp(String.raw`^ENV\s*(?:\[\s*${RB_STR}\s*\]|\.fetch\s*\(\s*${RB_STR}(?:\s*,\s*(?:${RB_STR}|\d+))?\s*\))\s*\.to_i$`);
function printsNumber(text, t) {
  // A raw block's tag Jinja prints as the text it is. (Only a `{{ }}` or `<%= %>` value reaches here:
  // another is lost by now.)
  if (t.raw) return false;
  const kind = text.slice(t.at, t.at + 2);
  let inner = text.slice(t.at + 2, t.end - 2);
  if (kind === "<%") {
    inner = inner.replace(/-$/, "").replace(/^==?/, "").trim();
    return RB_RAND.test(inner) || RB_TO_I.test(inner);
  }
  const ts = tokens(inner.replace(/-$/, "").trim()).map((x) => x.t);
  if (ts.at(-1) !== "int" || ts.at(-2) !== "|") return false;
  let depth = 0;
  for (const x of ts) {
    if (x === "(" || x === "[") depth++;
    else if (x === ")" || x === "]") depth--;
    else if (depth === 0 && x !== "|" && (TPL_OPS.has(x) || TPL_WORDS.has(x))) return false;
  }
  return depth === 0;
}

const ENGINES = [
  { name: "ERB", reads: ["<%"] },
  { name: "Jinja", reads: ["{{", "{%", "{#"] },
];

// The text with each template tag taken out: an output tag, which by now stands for a value, as a
// word; a control tag as nothing, line breaks inside it included, as it renders. Where each value's
// word is goes in `marks`, with its tag.
function withoutTags(text, tags, marks = []) {
  let bare = "";
  let from = 0;
  for (const t of tags) {
    bare += text.slice(from, t.at);
    if (t.output) {
      marks.push({ at: bare.length, tag: t });
      bare += "tag";
    }
    from = t.end;
  }
  return bare + text.slice(from);
}

// The first of `names` that is a mapping key anywhere in the text's documents, salvaged ones
// included (a key twice allowed, as an `<% if %>`'s branches set one each), aliases resolved; and
// whether every document parsed. With `marks`, in order, also the first value (see withoutTags) in a
// quoted string that runs on past the end of the value's line, is a key or is in a flow collection,
// or outside quotes in a flow collection, a key or where a key could start (see openValue), with
// which (`why`, `quoted`, and `flow`).
function keysIn(text, names, marks = []) {
  // No error messages: building each one's line and column made a line of many errors quadratic.
  // Nor a stack for each: only whether there was one is read, and a file read as another engine
  // renders it can have one per tag.
  const limit = Error.stackTraceLimit;
  Error.stackTraceLimit = 0;
  let docs;
  try {
    docs = parseAllDocuments(text, { uniqueKeys: false, prettyErrors: false });
  } finally {
    Error.stackTraceLimit = limit;
  }
  let key = null;
  let open = null;
  const breaks = marks.length ? [...text.matchAll(/\n/g)].map((m) => m.index) : [];
  for (const doc of docs) {
    let anchored = null;
    visit(doc, {
      Scalar(at, node, path) {
        const quoted = node.type === "QUOTE_DOUBLE" || node.type === "QUOTE_SINGLE";
        if (open || (!quoted && node.type !== "PLAIN")) return undefined;
        const [start, end] = node.range;
        const first = firstAtOrAfter(marks, start, (m) => m.at);
        const mark = marks[first];
        if (!mark || mark.at >= end) return undefined;
        if (quoted && breaks[firstAtOrAfter(breaks, mark.at, (b) => b)] < end) open = { tag: mark.tag, quoted, why: "still open at the end of its line" };
        else if (quoted && at === "key") open = { tag: mark.tag, quoted, why: "that is a key" };
        else if (path.some((p) => (isMap(p) || isSeq(p)) && p.flow)) open = { tag: mark.tag, quoted, flow: true, why: "in a flow collection" };
        else if (!quoted && !afterKey(text, at === "value" ? path.at(-1) : null, mark.at)) {
          // Outside quotes a value in a key, or one that prints `: Pod` where a key could start (all
          // but a mapping's value on its key's line, which is then not YAML), makes the text before
          // it on its line, and what it prints, a key: one a check reads if that text starts one.
          for (let i = first; i < marks.length && marks[i].at < end; i++) {
            if (!keyFrom(text, start, marks[i - 1], marks[i])) continue;
            open = { tag: marks[i].tag, quoted, why: "where a key could start" };
            break;
          }
        }
        return undefined;
      },
      Pair(_, pair) {
        const k = isAlias(pair.key) ? (anchored ??= aliasTargets(doc)).get(pair.key) : pair.key;
        if (!isScalar(k) || !names.includes(String(k.value))) return undefined;
        key = String(k.value);
        return visit.BREAK;
      },
    });
    if (key) break;
  }
  return { key, parses: docs.every((d) => !d.errors?.length), open };
}

// The node each alias in `doc` names: the last one before it with that anchor, as `Alias.resolve`
// finds it. That walks the document for each alias, which a list of aliased keys made quadratic.
function aliasTargets(doc) {
  const latest = new Map();
  const targets = new Map();
  visit(doc, (_, node) => {
    if (isAlias(node)) targets.set(node, latest.get(node.source));
    else if (node?.anchor) latest.set(node.anchor, node);
  });
  return targets;
}

// The keys a check reads, any of which a value may complete.
const KEY_NAMES = [...new Set(Object.values(WANTS).flatMap((w) => w.keys))];
// Could the value `mark`, in the plain scalar at `start`, complete a key a check reads? The text
// before it on its line, in the scalar, is a key's start (`kind` ends one; `w ` or `--name=` none),
// or holds another value (`prev`, the one before it), which may print anything.
function keyFrom(text, start, prev, mark) {
  const line = text.lastIndexOf("\n", mark.at - 1) + 1;
  const from = Math.max(start, line);
  if (prev?.at >= from) return true;
  const before = text.slice(from, mark.at).trimStart();
  const key = before.trimEnd();
  return KEY_NAMES.some((k) => (key === before ? k.startsWith(key) : k === key));
}

// Is the value at `at` on its key's line, `pair` the pair whose value holds it?
function afterKey(text, pair, at) {
  const keyEnd = pair?.key?.range?.[1];
  return keyEnd !== undefined && !text.slice(keyEnd, at).includes("\n");
}

// The index of the first item whose `at` is at or after `at`, in a list sorted by it; its length if none.
function firstAtOrAfter(list, at, of) {
  let lo = 0;
  let hi = list.length;
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    if (of(list[mid]) < at) lo = mid + 1;
    else hi = mid;
  }
  return lo;
}

/**
 * A file a check did not read, as the checks list it: { file, why, lost, tagged }. `lost` is why it is
 * lost coverage, null for a valid skip; `tagged` whether it has template tags at all.
 */
export function unreadFile(file, text, why, wants) {
  return { file, why, lost: lostCoverage(text, wants), tagged: templateTags(text).length > 0 };
}

/** Why a file that was not read is a valid skip, after the reason it was not read. */
const skipped = (u, wants) => `${u.why}, with ${WANTS[wants].lacks}${u.tagged ? " and no tag that could write one" : ""}`;

const listed = (items, show) => items.slice(0, 5).map(show).join("; ") + (items.length > 5 ? `; +${items.length - 5} more` : "");

/**
 * One advisory sentence for the files a check did not read, for the three checks to share. Each of
 * `unread` is from unreadFile.
 * It leads with the two counts. With any lost coverage it says what was not checked (a line factory
 * mode blocks on); with none it says nothing was missed (information).
 */
export function unreadYamlLine(check, unread, wants, consequence) {
  const lost = unread.filter((u) => u.lost);
  const skips = unread.filter((u) => !u.lost);
  const { what } = WANTS[wants];
  if (!lost.length) {
    return `${check}: ${unread.length} YAML file(s) were not read: none may hold ${what}, so nothing was missed — ${listed(skips, (u) => `${u.file} (${skipped(u, wants)})`)}.`;
  }
  return (
    `${check}: ${unread.length} YAML file(s) were not read: ${lost.length} may hold ${what}, not checked` +
    (skips.length ? `, and ${skips.length} hold none, skipped for a valid reason` : "") +
    ` — ${listed(lost, (u) => `${u.file} (${u.why}; ${u.lost})`)}.` +
    (skips.length ? ` Skipped: ${listed(skips, (u) => `${u.file} (${skipped(u, wants)})`)}.` : "") +
    ` ${consequence} A template is checked by rendering it (\`helm template\`, or \`erb\` for an ERB template) and running the gate over the output.`
  );
}
