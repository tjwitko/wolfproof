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
import { parseAllDocuments, visit, isMap } from "yaml";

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

/** One advisory sentence naming the files a check did not read, for the three checks to share. */
export function unreadYamlLine(check, unread, consequence) {
  const list = unread
    .slice(0, 5)
    .map((u) => `${u.file} (${u.why})`)
    .join("; ");
  return (
    `${check}: ${unread.length} YAML file(s) were not read — ${list}${unread.length > 5 ? `; +${unread.length - 5} more` : ""}. ` +
    `${consequence} A template is checked by rendering it (\`helm template\`, or \`erb\` for an ERB template) and running the gate over the output.`
  );
}
