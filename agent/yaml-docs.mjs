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
import { parseAllDocuments, visit, isMap, isAlias, isScalar } from "yaml";

const TEMPLATE_WHY = "a Helm or Go template, which is not a manifest until it is rendered";
const ERB_WHY = "an ERB template, which is not YAML until it is rendered";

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
 * sentence.
 */
export function yamlDocs(text, { maxAliasCount = -1 } = {}) {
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
  return { docs, unread: null };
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
// output tag used as a value (`port: <%= ENV["PORT"] %>`) writes a value, unless what it calls can
// print a block of lines: `toYaml`, `nindent`, `include`, `render`, `File.read` and the rest of
// BLOCK_PRINTER, or a `\n` written in it. That one is lost too. A file that is neither a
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
  irsa: { what: "an IRSA role annotation", lacks: "no IRSA role annotation in it", has: (t) => /eks\.amazonaws\.com\/role-arn/.test(t), named: "it names the IRSA role annotation", keys: ["eks.amazonaws.com/role-arn"] },
};

// Go, Helm and Jinja control words: what follows them writes nothing itself.
const GO_CONTROL = /^(?:if|else|end|range|with|define|break|continue)\b|^\/\*|^\$\w*\s*:?=/;
// What an output tag can call to print a block of lines in place of one value: a document serialised
// as YAML or indented JSON, text indented onto new lines, another template or partial, a file's
// contents (`File.read`, or `.read` on anything), a block's output, or a line break written out. `to_json` and Helm's `toJson` print one
// line, so a value made with them is still a value.
const BLOCK_PRINTER =
  /\b(?:toYaml|toToml|toPrettyJson|to_yaml|to_nice_yaml|to_nice_json|pretty_generate|n?indent|include|tpl|template|render|partial|yield|readlines|AsConfig|AsSecrets)\b|\.Files\.|(?:\.|::)\s*(?:read|binread)\b|\bERB\s*(?:\.|::)\s*new\b|\\[nr]/;
const JINJA_CONTROL = /^(?:if|elif|else|endif|for|endfor|set|endset|macro|endmacro|with|endwith|raw|endraw|comment|endcomment)\b/;

/**
 * The template tags in the text: { at, end, output } each, or { at, unclosed: true } for one that
 * does not close (the scan stops there). `{{ }}`, `{% %}`, `{# #}` and ERB's `<% %>`; `<%%` is a
 * literal `<%`. One pass, each tag found with indexOf.
 */
function templateTags(text) {
  const out = [];
  const opener = /\{\{|\{%|\{#|<%/g;
  for (let m = opener.exec(text); m; m = opener.exec(text)) {
    const at = m.index;
    if (m[0] === "<%" && text[at + 2] === "%") { opener.lastIndex = at + 3; continue; }
    const closer = { "{{": "}}", "{%": "%}", "{#": "#}", "<%": "%>" }[m[0]];
    const close = text.indexOf(closer, at + 2);
    if (close === -1) { out.push({ at, unclosed: true }); break; }
    const end = close + 2;
    const inner = text.slice(at + 2, close).replace(/^[-=~+]?/, (c) => (m[0] === "<%" ? c : "")).trim();
    let output;
    if (m[0] === "{{") output = !GO_CONTROL.test(inner);
    else if (m[0] === "{%") output = !JINJA_CONTROL.test(inner.replace(/^[-+]\s*/, ""));
    else if (m[0] === "{#") output = false;
    else output = inner.startsWith("=");
    out.push({ at, end, output });
    opener.lastIndex = end;
  }
  return out;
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
function tagCouldWriteKey(text) {
  const tags = templateTags(text);
  // Tags come in order, so those on one line are a run of them: each line is built once.
  for (let i = 0; i < tags.length; ) {
    const first = tags[i];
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
    const block = run.find((t) => t.output && BLOCK_PRINTER.test(text.slice(t.at, t.end)));
    if (block) return `an output tag that can print a block of lines, at line ${lineNo(text, block.at)}`;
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
  const tagged = tagCouldWriteKey(text);
  if (tagged) return tagged;
  // The keys themselves, as the parser reads them, so no spelling of one is missed: `? kind`,
  // `"\x6bind"`, `!!str kind`, an alias. A template is read with its tags taken out (every one left
  // is a value or a control tag by now); what does not parse that way is not known, and so is lost.
  const tags = templateTags(text);
  const { key, parses } = keysIn(tags.length ? withoutTags(text, tags) : text, w.keys);
  if (key) return `it has the key \`${key}\``;
  if (tags.length && !parses) return "with its tags taken out it does not parse, so what it renders is not known";
  return null;
}

// The text with each template tag taken out: an output tag, which by now stands for a value, as a
// word; a control tag as nothing, line breaks inside it included, as it renders.
function withoutTags(text, tags) {
  let bare = "";
  let from = 0;
  for (const t of tags) {
    bare += text.slice(from, t.at) + (t.output ? "tag" : "");
    from = t.end;
  }
  return bare + text.slice(from);
}

// The first of `names` that is a mapping key anywhere in the text's documents, salvaged ones
// included (a key twice allowed, as an `<% if %>`'s branches set one each), aliases resolved; and
// whether every document parsed.
function keysIn(text, names) {
  const docs = parseAllDocuments(text, { uniqueKeys: false });
  let key = null;
  for (const doc of docs) {
    visit(doc, {
      Pair(_, pair) {
        const k = isAlias(pair.key) ? pair.key.resolve(doc) : pair.key;
        if (!isScalar(k) || !names.includes(String(k.value))) return undefined;
        key = String(k.value);
        return visit.BREAK;
      },
    });
    if (key) break;
  }
  return { key, parses: docs.every((d) => !d.errors?.length) };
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
