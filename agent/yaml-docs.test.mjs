import test from "node:test";
import assert from "node:assert/strict";

import { yamlDocs, lostCoverage, unreadFile, unreadYamlLine } from "./yaml-docs.mjs";

const TEMPLATE = "a Helm or Go template, which is not a manifest until it is rendered";

// The first version of the reader asked the text for `{{`. One comment made a Deployment "a Helm
// template" and three checks stopped reading it; a workflow's `${{ github.sha }}` did the same to
// the workflow, and the manifest contract then called a missing variable unknown. Each of these is
// text that happens to hold two braces, parses as what it says, and is read.
test("{{ in a comment, a quoted or plain scalar, or a block scalar is text, and the file is read", () => {
  const read = {
    comment: "# rendered from chart {{ .Chart.Name }}\napiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\n",
    "trailing comment": "kind: Deployment # {{ .Values.kind }}\n",
    "double-quoted": 'kind: Deployment\nmetadata:\n  name: "{{ .Release.Name }}-web"\n',
    "single-quoted": "kind: Deployment\nmetadata:\n  name: '{{ .Release.Name }}'\n",
    "workflow expression in a plain scalar": "steps:\n  - uses: actions/checkout@v4\n    with:\n      ref: ${{ github.sha }}\n",
    "workflow expression in a quoted command": 'steps:\n  - run: echo "${{ github.sha }}"\n',
    "plain scalar, braces not first": "args:\n  - --name=$(POD)-{{ .Values.suffix }}\n",
    "Prometheus rule in a block scalar":
      "kind: ConfigMap\ndata:\n  rules.yml: |\n    - alert: Down\n      annotations:\n        summary: '{{ $labels.instance }} down'\n        description: {{ $value }}\n",
    "folded scalar": "kind: ConfigMap\ndata:\n  note: >\n    {{ .Values.note }}\n",
    "Argo parameter": 'kind: Workflow\nspec:\n  templates:\n    - container:\n        args: ["{{inputs.parameters.message}}"]\n',
    // Legal YAML, and not a template: the two braces are not adjacent.
    "a flow mapping keyed by a flow mapping": "a: { {b: 1}: 2 }\n",
  };
  for (const [name, text] of Object.entries(read)) {
    const r = yamlDocs(text);
    assert.equal(r.unread, null, `${name}: ${r.unread}`);
    assert.equal(r.docs.length, 1, name);
  }
  // And what was read is what the file says, comment or not.
  assert.equal(yamlDocs(read.comment).docs[0].kind, "Deployment");
  assert.equal(yamlDocs(read["double-quoted"]).docs[0].metadata.name, "{{ .Release.Name }}-web");
});

// What `helm create` writes, cut to the lines that matter: control lines, an include piped to
// nindent, a value where a scalar belongs, a templated key, toYaml under a `with`.
const HELM_CREATE_DEPLOYMENT = [
  "apiVersion: apps/v1",
  "kind: Deployment",
  "metadata:",
  '  name: {{ include "web.fullname" . }}',
  "  labels:",
  '    {{- include "web.labels" . | nindent 4 }}',
  "spec:",
  "  {{- if not .Values.autoscaling.enabled }}",
  "  replicas: {{ .Values.replicaCount }}",
  "  {{- end }}",
  "  template:",
  "    spec:",
  "      {{- with .Values.imagePullSecrets }}",
  "      imagePullSecrets:",
  "        {{- toYaml . | nindent 8 }}",
  "      {{- end }}",
  "      containers:",
  "        - name: {{ .Chart.Name }}",
  '          image: "{{ .Values.image.repository }}:{{ .Values.image.tag | default .Chart.AppVersion }}"',
  "          resources:",
  "            {{- toYaml .Values.resources | nindent 12 }}",
  "",
].join("\n");

test("a real Helm template is still not read, whichever of its expressions is the unquoted one", () => {
  assert.deepEqual(yamlDocs(HELM_CREATE_DEPLOYMENT), { docs: [], unread: TEMPLATE });
  const structural = {
    "a value": "kind: Deployment\nspec:\n  replicas: {{ .Values.replicaCount }}\n",
    "a value, trimmed": "kind: Deployment\nspec:\n  replicas: {{- .Values.replicaCount -}}\n",
    "a control line": "{{- if .Values.enabled }}\nkind: Deployment\n{{- end }}\n",
    "an include on its own line": 'kind: Deployment\nmetadata:\n  labels:\n    {{- include "web.labels" . | nindent 4 }}\n',
    "a templated key": "kind: ConfigMap\ndata:\n  {{ .Values.key }}: value\n",
    "a sequence item": "kind: Pod\nspec:\n  containers:\n    - {{ .Values.container }}\n",
    "the second document": "kind: Service\n---\nkind: Deployment\nspec:\n  replicas: {{ .Values.replicaCount }}\n",
  };
  for (const [name, text] of Object.entries(structural)) assert.deepEqual(yamlDocs(text), { docs: [], unread: TEMPLATE }, name);
});

test("a document with errors is not read, and the reason is the parser's first line", () => {
  const r = yamlDocs("apiVersion: v1\nkind: Pod\nmetadata:\n  name: a\n bad: b\n");
  assert.deepEqual(r.docs, []);
  assert.equal(r.unread, "did not parse as YAML (All mapping items must start at the same column at line 5, column 1)");
  // One broken document among several: none of the file is read, as a half-read file is the defect.
  assert.deepEqual(yamlDocs("kind: Service\n---\nkind: Pod\n bad: b\n").docs, []);
  // The alias limit is the one thing toJS throws for.
  const bomb = "a: &a [x, x, x, x, x, x, x, x, x, x]\nb: &b [*a, *a, *a, *a, *a, *a, *a, *a, *a, *a]\nc: [*b, *b, *b, *b, *b, *b, *b, *b, *b, *b]\n";
  assert.match(yamlDocs(bomb, { maxAliasCount: 100 }).unread, /^did not parse as YAML \(/);
  assert.equal(yamlDocs(bomb).unread, null);
});

// A Rails app's `config/database.yml`, with what ERB adds that YAML cannot read: a control line on
// its own and a hash rendered as JSON. Both were "did not parse as YAML", with a parser message that
// said nothing about ERB.
const ERB = "an ERB template, which is not YAML until it is rendered";
const RAILS_DATABASE = [
  "default: &default",
  "  adapter: postgresql",
  '  pool: <%= ENV.fetch("RAILS_MAX_THREADS") { 5 } %>',
  '<% if ENV["DB_SSL"] %>',
  "  sslmode: require",
  "<% end %>",
  "",
  "production:",
  "  <<: *default",
  "  variables: <%= { statement_timeout: 5000 }.to_json %>",
  "",
].join("\n");

test("an ERB file that parses only without its tags is an ERB template, and is not read", () => {
  assert.deepEqual(yamlDocs(RAILS_DATABASE), { docs: [], unread: ERB });
  const erb = {
    "a control line": "a:\n  x: 1\n<% if x %>\n  b: 2\n<% end %>\n",
    "a hash as JSON": "production:\n  settings: <%= { a: 1 }.to_json %>\n",
    "trimmed tags": "a:\n  x: 1\n<%- if x -%>\n  b: 2\n<%- end -%>\n",
    "a comment tag": "a:\n  x: 1\n<%# a note: on its own line %>\n  b: 2\n",
    "an output tag on a line of its own": "production:\n<%= render_settings %>\n",
    "the same, with Windows line ends": "production:\r\n<%= render_settings %>\r\n",
    "the same, after a tab": "production:\n\t<%= render_settings %>\n",
    // Each branch sets the same key, so without the tags the key is there twice; only one is rendered.
    "if and else": 'production:\n  adapter: postgresql\n<% if ENV["DB_SSL"] %>\n  sslmode: require\n<% else %>\n  sslmode: disable\n<% end %>\n',
    "elsif": "production:\n<% if a %>\n  pool: 5\n<% elsif b %>\n  pool: 10\n<% else %>\n  pool: 1\n<% end %>\n",
    // A tag within a line renders to a word there: as nothing, these lists would have an empty entry.
    "a flow list over lines": "a:\n  x: 1\n<% if c %>\n  l: [\n    <%= a %>,\n    b, <%= c %>\n    , d]\n<% end %>\n",
    "a loop that writes keys": "queues:\n<% %w[a b].each do |q| %>\n  <%= q %>:\n    workers: 1\n<% end %>\n",
    "a tag across lines": "a:\n  x: 1\n<% if x &&\n   y %>\n  b: 2\n<% end %>\n",
    "the second document": "a: 1\n---\nb:\n  x: 1\n<% if x %>\n  c: 2\n<% end %>\n",
  };
  for (const [name, text] of Object.entries(erb)) assert.deepEqual(yamlDocs(text), { docs: [], unread: ERB }, name);
});

test("ERB that parses as it stands is read; a file broken without its tags keeps the parser's message", () => {
  // Rails' own default: every tag a value, which YAML reads as the text it is.
  const r = yamlDocs('default: &default\n  pool: <%= ENV.fetch("RAILS_MAX_THREADS") { 5 } %>\nproduction:\n  <<: *default\n');
  assert.equal(r.unread, null);
  assert.equal(r.docs[0].default.pool, '<%= ENV.fetch("RAILS_MAX_THREADS") { 5 } %>');
  const broken = {
    // A tag in a comment, and the file broken somewhere else.
    "ERB in a comment": "# <%= hi %>\na: 1\n b: 2\n",
    // Broken with its tags and without them.
    "broken beside its tags": "a:\n  x: 1\n<% if x %>\n  b: 2\n<% end %>\nc: 1\n d: 2\n",
    // `<%%` is a literal `<%`, not a tag.
    "an escaped tag": "a:\n  x: 1\n<%% if x %>\n  b: 2\n",
    // An opening with no close is not a tag.
    "an unclosed tag": "a:\n  x: 1\n<% if x\n  b: 2\n",
    "no ERB at all": "a: 1\n b: 2\n",
  };
  // A key twice, the only error: the tags parsed as they stand, and the duplicate is the file's own.
  broken["a key twice beside a tag that parses"] = "a: 1\na: 2\nb: <%= x %>\n";
  for (const [name, text] of Object.entries(broken)) assert.match(yamlDocs(text).unread, /^did not parse as YAML \(/, name);
  // A Helm template is a Helm template, whatever else it holds.
  assert.equal(yamlDocs("kind: Deployment\nspec:\n  replicas: {{ .Values.n }}\n<% if x %>\n  a: 1\n<% end %>\n").unread, TEMPLATE);
});

test("ERB is looked for in one pass: a file of openings with no close, or of tags, is quick", () => {
  for (const text of ["a: 1\n b: 2\n" + "<% ".repeat(200_000), "a: 1\n b: 2\n" + "<%= x %> ".repeat(60_000)]) {
    const start = process.hrtime.bigint();
    assert.match(yamlDocs(text).unread, /^did not parse as YAML/);
    const ms = Number(process.hrtime.bigint() - start) / 1e6;
    assert.ok(ms < 2000, `${ms} ms`);
  }
});

// --- lost coverage or a valid skip ---------------------------------------------------------------

// A file that was not read is lost coverage when its text names what the check reads, or a tag in it
// could write that when rendered. Otherwise it is a valid skip, and blocks nothing.
test("an unread file that holds nothing a check reads, and could write nothing, is a valid skip", () => {
  for (const text of [
    'production:\n  port: <%= ENV["PORT"] %>\n  host: "<%= ENV["HOST"] %>"\n',
    '<% user = ENV["USER"] %>\n<%# a comment %>\ndefault:\n  <% if user %>\n  ssl: true\n  <% end %>\n',
    "<%- if true -%>\na: 1\n<%- end -%>\n",
    "{{- if .Values.enabled }}\nreplicas: {{ .Values.replicas }}\n{{- end }}\n{{/* a note */}}\n{{ $x := .Values.y }}\n",
    "{% if x %}\na: {{ x | int }}\n{% endif %}\n{# note #}\n",
    "list:\n  - --item={{ .Values.item }}\n  - w <%= ENV['ITEM'] %>\n",
    'fixes:\n  - id: 1\n    explanation: "unclosed\n',
    "a: <%%= literal %>\n",
    "# kind: Deployment and nothing else\nx: 1\n",
    // Words that hold the names and are not the keys.
    'kinds: [a]\nmy_apiVersion: 1\n',
    // One string, `kind': 1, 'apiVersion`, as a key: the quotes do not pair.
    "x: {\"kind': 1, 'apiVersion\": 2}\n",
    "a:\n  - k=<%= ENV['K'] %> # note: a colon in a comment\n",
    "{{/* a chart */}}\n{{- end -}}\n{{- else -}}\n",
    // Each branch sets the key; only one is rendered.
    "<% if true %>\nport: 1\n<% else %>\nport: 2\n<% end %>\n",
    "a: 1\n{{/*\nnote\n*/}}\nb: 2\n",
  ]) assert.equal(lostCoverage(text, "manifest"), null, text);
  // For the IAM check, a manifest without the annotation is nothing it reads.
  assert.equal(lostCoverage("apiVersion: v1\nkind: ServiceAccount\nmetadata:\n  name: {{ .Values.name }}\n", "irsa"), null);
});

test("an unread file that names what the check reads, or a tag in it could write it, is lost coverage", () => {
  const cases = [
    ["apiVersion: apps/v1\nkind: Deployment\n bad: b\n", /names `kind:` and `apiVersion:`/],
    ['{"apiVersion": "v1", "kind": "Pod",\n', /names `kind:` and `apiVersion:`/],
    // Compact JSON: a quoted key's value right after the colon.
    ['{"apiVersion":"v1","kind":"Pod",\n', /names `kind:` and `apiVersion:`/],
    ["{'apiVersion':'v1','kind':'Pod',\n", /names `kind:` and `apiVersion:`/],
    ["- apiVersion: v1\n  kind: Pod\n  x: {{ .y }}\n", /names `kind:` and `apiVersion:`/],
    ["# apiVersion: v1\n# kind: Pod\n{{ bad\n", /names `kind:` and `apiVersion:`/],
    ["<%= key %>: value\n", /a tag where a key goes, at line 1/],
    ['a: 1\n"{{ .Values.k }}": v\n', /a tag where a key goes, at line 2/],
    ["x: { {{ .k }}: 1 }\n", /a tag where a key goes/],
    ["prefix_<%= k %>: v\n", /a tag where a key goes/],
    ["<%= k %>_suffix: v\n", /a tag where a key goes/],
    ["a: b <%= k %>: c\n", /a tag where a key goes/],
    ["'a: b'<%= k %>_x: c\n", /a tag where a key goes/],
    ["x: { a: 1, {{ .k }} }\n", /a tag where a key goes/],
    ["<%% x <%= k %>: v\n", /a tag where a key goes/],
    ["? {{ .k }}\n: v\n", /a tag where a key goes/],
    ["a: 1\n  <%= manifest %>\n", /an output tag alone on line 2/],
    ['{{ include "deployment" . }}\n', /an output tag alone on line 1/],
    ["{{- if .x }}{{ toYaml .Values.doc }}{{ end }}\n", /an output tag alone on line 1/],
    ["{% include 'deploy.yaml' %}\n", /an output tag alone/],
    ["<%== raw %>\n", /an output tag alone/],
    ["a: <%= one(\n  two) %>\n", /an output tag over several lines, at line 1/],
    ["a: 1\nb: {{ .Values.x\n", /a tag that does not close, at line 2/],
    // The keys as the parser reads them, however they are spelled; a template's with its tags out.
    ["{{/* a chart */}}\n{{- if .Values.on }}\n? kind\n: Deployment\n{{- end }}\n", /it has the key `kind`/],
    ['<% if true %>\n"\\x6bind": Deployment\n<% end %>\n', /it has the key `kind`/],
    ["{{/* a chart */}}\n{{- if .Values.on }}\n!!str apiVersion: apps/v1\n{{- end }}\n", /it has the key `apiVersion`/],
    ["<% if true %>\nnames: &k kind\n*k : Deployment\n<% end %>\n", /it has the key `kind`/],
    // An alias names the last node before it with its anchor, inside the anchored node too.
    ["<% if true %>\nnames: [&k x, &k kind]\n*k : Deployment\n<% end %>\n", /it has the key `kind`/],
    ["<% if true %>\nnames: &k [&j kind, *k]\n*j : Deployment\n<% end %>\n", /it has the key `kind`/],
    ["<% if true %>\nnames: [&k kind, &k x]\n*k : Deployment\n<% end %>\n", /^null$/],
    ["<% if true %>\n*k : Deployment\nnames: [&k kind]\n<% end %>\n", /^null$/],
    ["<% if true %>\nx: &j y\n*j : 1\n---\nnames: &k kind\n*k : Deployment\n<% end %>\n", /it has the key `kind`/],
    ["{% if x %}\nspec: {? {kind: 1}: 2}\n{% endif %}\n", /it has the key `kind`/],
    ["<% if true %>\nmetadata:\n  name: <%= ENV['N'] %>\n  kind: Pod\n<% end %>\n", /it has the key `kind`/],
    // No template, and broken: the keys the parser salvaged.
    ["kind: Deployment\nbroken: [\n", /it has the key `kind`/],
    // A template that does not parse with its tags out: what it renders is not known.
    ["a: 1\n<% if true %>\n  b: 2\n<% end %>\n", /with its tags taken out it does not parse/],
    ["{{/* a chart */}}\n{{- if .x }}\nx: [\n{{- end }}\n", /with its tags taken out it does not parse/],
    // A value renders as a word, and a word cannot open the lines under it; a comment's line breaks
    // render as nothing.
    ["x: <%= ENV['A'] %>\n  y: 1\n", /with its tags taken out it does not parse/],
    ["a: x {{/*\n*/}}b: 2\n", /with its tags taken out it does not parse/],
    // Every document.
    ["<% if true %>\na: 1\n---\nkind: Deployment\n<% end %>\n", /it has the key `kind`/],
  ];
  for (const [text, why] of cases) assert.match(lostCoverage(text, "manifest") ?? "null", why, text);
  assert.match(lostCoverage("metadata:\n  annotations:\n    eks.amazonaws.com/role-arn: <%= arn %>\n", "irsa"), /names the IRSA role annotation/);
  assert.match(lostCoverage("metadata:\n  annotations:\n    {{ toYaml .Values.annotations }}\n", "irsa"), /an output tag alone/);
  assert.match(lostCoverage('{{/* a chart */}}\n{{- if .x }}\nmetadata:\n  annotations:\n    "eks.amazonaws.com\\/role-arn": <%= ENV["ARN"] %>\n{{- end }}\n', "irsa"), /it has the key `eks\.amazonaws\.com\/role-arn`/);
  // A manifest key is nothing the IAM check reads.
  assert.equal(lostCoverage("{{/* a chart */}}\n{{- if .x }}\n? kind\n: Deployment\n{{- end }}\n", "irsa"), null);
});

test("the unread line leads with the two counts, and says nothing was missed when nothing could be", () => {
  const db = unreadFile("config/database.yml", "a:\n  <% if true %>\n  b: 1\n  <% end %>\n", "an ERB template, which is not YAML until it is rendered", "manifest");
  const broken = unreadFile("data/info.yml", 'x: "unclosed\n', "did not parse as YAML (Missing closing quote)", "manifest");
  const chart = unreadFile("chart/templates/deploy.yaml", "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: {{ .Release.Name }}\n", "a Helm or Go template, which is not a manifest until it is rendered", "manifest");
  assert.equal(
    unreadYamlLine("kubernetes manifests", [db, broken], "manifest", "Nothing in them was checked."),
    "kubernetes manifests: 2 YAML file(s) were not read: none may hold a manifest, so nothing was missed — config/database.yml (an ERB template, which is not YAML until it is rendered, with no `kind:` or `apiVersion:` in it and no tag that could write one); data/info.yml (did not parse as YAML (Missing closing quote), with no `kind:` or `apiVersion:` in it)."
  );
  assert.equal(
    unreadYamlLine("kubernetes manifests", [db, chart], "manifest", "Nothing in them was checked."),
    "kubernetes manifests: 2 YAML file(s) were not read: 1 may hold a manifest, not checked, and 1 hold none, skipped for a valid reason — chart/templates/deploy.yaml (a Helm or Go template, which is not a manifest until it is rendered; it names `kind:` and `apiVersion:`). Skipped: config/database.yml (an ERB template, which is not YAML until it is rendered, with no `kind:` or `apiVersion:` in it and no tag that could write one). Nothing in them was checked. A template is checked by rendering it (`helm template`, or `erb` for an ERB template) and running the gate over the output."
  );
  const many = Array.from({ length: 7 }, (_, i) => ({ ...db, file: `c${i}.yml` }));
  assert.match(unreadYamlLine("iam", many, "irsa", ""), /^iam: 7 YAML file\(s\) were not read: none may hold an IRSA role annotation, so nothing was missed — c0\.yml .*c4\.yml \([^)]*\); \+2 more\.$/);
});

// Read once per line and once per tag: a file at the size cap, of tags on one line or on many, takes
// well under a second, not the minute and a half a scan of the line for each tag took.
test("sorting an unread file is linear in its size and its tags", () => {
  // Locals each set from the next, the last from a file read: each pass over the tags would carry the
  // change one link back. Go comments with no end, and raw blocks inside a raw block. Keys that are
  // aliases, each of which the parser resolves by walking the document.
  const n = 4000;
  const chain = Array.from({ length: n }, (_, i) => `{{- $a${i} := .Values.x }}\n`).join("") +
    Array.from({ length: n - 1 }, (_, i) => `{{- $a${i} = $a${i + 1} }}\n`).join("") + `{{- $a${n - 1} = .Files.Get "k" }}\nx: {{ $a0 }}\n`;
  for (const text of ["a: {{ .x }}\n".repeat(45000), `a: ${"{{ .x }} ".repeat(58000)}\n`, `a: ${"{{.x}}".repeat(85000)}\n`, "<%= k %>: 1\n".repeat(45000), `a: "${":".repeat(500000)}" {{ .x }}\n`,
    chain, "{{/* }}\n".repeat(60000), `{% raw %}${"{% raw %}".repeat(60000)}{% endraw %}\n`, 'a: "{{ .x }}"\n'.repeat(45000),
    "- '{{ .x }}'\n".repeat(45000), "- w {{ .x }}\n".repeat(45000), `- w ${"{{ .x }} ".repeat(58000)}\n`, `a:\n${"  w {{ .x }}\n".repeat(45000)}`,
    `- &a k: 1\n${"- *a : 1\n".repeat(6000)}- {{ .x }}\n`]) {
    const t = Date.now();
    lostCoverage(text, "manifest");
    // Under two seconds here, against the 87 s the quadratic version took on one of these: the
    // budget leaves room for a slow runner, not for that.
    assert.ok(Date.now() - t < 10000, `${Date.now() - t} ms for ${text.slice(0, 20)}…`);
  }
});

// An output tag used as a value writes one line only in a shape known to; anything else may print a
// block of lines (a serialised document, indented text, another template, a file, a block, a line
// break however it is built), or a mapping on one line, as a JSON serialiser does.
test("a value tag that may print a block of lines is lost coverage; one of the known one-line shapes is not", () => {
  for (const text of [
    "spec:\n  template: {{ toYaml .Values.pod | nindent 4 }}\n",
    "x: {{ toYaml .Values.pod }}\n",
    "x: {{ .Values.text | nindent 2 }}\n",
    "x: {{ $files.AsConfig }}\n",
    "x: {{ $files.AsSecrets }}\n",
    "spec: {{ .Values.pod | toYaml | indent 2 }}\n",
    'x: {{ include "deployment" . }}\n',
    "x: {{ tpl .Values.extra . }}\n",
    'x: {{ template "pod" . }}\n',
    'x: {{ .Files.Get "deploy.yaml" }}\n',
    "x: {{ toPrettyJson .Values.pod }}\n",
    "x: {{ pod | to_nice_yaml }}\n",
    "x: <%= pod.to_yaml %>\n",
    'x: <%= render "deployment" %>\n',
    'x: <%= File.read("deploy.yml") %>\n',
    'x: <%= IO.read("deploy.yml") %>\n',
    "x: <%= ERB.new(t).result(binding) %>\n",
    "x: <%= yield %>\n",
    "x: <%= JSON.pretty_generate(pod) %>\n",
    'x: <%= "a\\nkind: Deployment\\napiVersion: apps/v1" %>\n',
    'x: {{ printf "a\\nkind: Pod" }}\n',
    'x: {{ printf "a\\rkind: Pod" }}\n',
    "x: {{ toToml .Values.pod }}\n",
    "x: {{ pod | to_nice_json }}\n",
    'x: <%= partial "pod" %>\n',
    'x: <%= File.readlines("pod").join %>\n',
    'x: {{ (.Files.Glob "k8s/*").AsConfig }}\n',
    'x: {{ (.Files.Glob "k8s/*").AsSecrets }}\n',
    'x: <%= Pathname.new("p").read %>\n',
    'x: <%= Rails.root.join("k8s", "pod.yml") . read %>\n',
    'x: <%= File::binread("p") %>\n',
    'x: <%= ERB::new(t).result %>\n',
  ]) assert.match(lostCoverage(text, "manifest") ?? "null", /an output tag that may print a block of lines, at line \d/, text);
  assert.match(lostCoverage("metadata:\n  annotations: {{ toYaml .Values.sa.annotations | nindent 4 }}\n", "irsa"), /may print a block of lines/);
  for (const text of [
    "x: {{ .Values.name | quote }}\n",
    "x: {{ .Values.renderer }}\n",
    "from_address: <%= ENV.fetch('SMTP_FROM_ADDRESS', 'notifications@localhost')&.to_json %>\n",
    'x: <%= ENV["INDENTATION"] %>\n',
    "<% user = ENV['U'] %>\nx: <%= user %>\n",
  ]) assert.equal(lostCoverage(text, "manifest"), null, text);
});

// Not a list of what prints a block, which never ends, but the shapes that print one line: everything
// else is lost. A JSON serialiser prints a mapping on one line, and a mapping can be a manifest.
test("an output tag outside the known one-line shapes, or an ERB control tag that may print, is lost coverage", () => {
  const lost = [
 "doc: {{ toJson .Values.manifest }}\n", "spec: <%= manifest.to_json %>\n", "x: {{ mustToJson .Values.m }}\n", "x: {{ toRawJson .Values.m }}\n",
 "x: <%= JSON.generate(m) %>\n", "x: <%= JSON.dump(m) %>\n", "x: <%= ENV.to_h.to_json %>\n", "x: <%= ENV.to_json %>\n", "x: <%= {kind: 'Pod'}.to_json %>\n",
 'x: {{ wrap 10 .Values.t }}\n', 'x: {{ block "x" . }}{{ end }}\n', 'x: <%= `cat k.yml` %>\n', 'x: <%= %x(cat k.yml) %>\n', 'x: <%= IO.popen("cat") %>\n',
 'x: <%= content_tag :div do %>\n', 'x: <%= capture { m } %>\n', 'x: <%= "\\x0a" %>\n', 'x: <%= "\\u000a" %>\n', 'x: <%= 10.chr %>\n', 'x: <%= "" << 10 %>\n',
 'x: <%= $/ %>\n', 'x: {{ printf "%c" 10 }}\n', '{{ $nl := printf "%c" 10 }}\nx: {{ $nl }}\n', '<% nl = 10.chr %>\nx: <%= nl %>\n', "{% set nl = '\\n' %}\nx: {{ nl }}\n",
 "{% set nl %}\n\n{% endset %}\nx: {{ nl }}\n", 'x: <%= helper %>\n', 'x: <%= "%c" % 10 %>\n', '<% concat(File.read("k")) %>\nx: 1\n', 'x: {{ .Files.Get "k" }}\n',
 'x: {{ lookup("file", "k") }}\n', "x: {{ m | tojson }}\n", "x: {{ m.read() }}\n", "x: {% include 'k' %}\n", '<% if emit(File.read("k")) %>\nx: 1\n<% end %>\n',
 '<% items.each do |i| %>\nx: <%= i %>\n<% end %>\n', "x: <%= @manifest %>\n", 'x: <%= "#{File.read(1)}" %>\n'
  ];
  for (const text of lost) assert.match(lostCoverage(text, "manifest") ?? "null", /may print/, text);
  const skips = [
 "x: <%= ENV['A'].include?('x') %>\n", "x: <%= ENV.fetch('A', nil)&.to_json %>\n", "x: <%= ENV.fetch('A', false) == 'true' ? true : nil %>\n", 'x: <%= ENV["A"] || 5 %>\n',
 '<% s = ENV.fetch("S","").upcase %>\nx: <%= ENV["#{s}_HOST"] %>\n', "x: {{ .Values.name | quote }}\n", 'x: {{ .Values.a.b | default "x" | quote }}\n', "x: {{ $.Values.a }}\n",
 "{{- $n := .Values.name }}\nx: {{ $n }}\n", "{{- range $k, $v := .Values.env }}\n- v={{ $v }}\n{{- end }}\n", "x: {{ name | int }}\n", "x: {{ item.path | quote }}\n", "x: {{ x['k'] | default('y') | length }}\n", "x: {{ name | default(1) | int(0) }}\n",
 "{% for h in hosts %}\n- h={{ h | quote }}\n{% endfor %}\n", "x: {{ (a if b else c) | bool }}\n", "x: {{ .Values.x | int }}\n", "x: {{ eq .Values.a \"b\" }}\n", "<%# note %>\nx: <%= ENV['A'] %>\n",
 "x: {{ .Release.Name }}-{{ .Chart.Version }}\n", "x: {{ index .Values \"a\" }}\n"
  ];
  for (const text of skips) assert.equal(lostCoverage(text, "manifest"), null, text);
  // The two calibration files that are templates, in their own shapes.
  const email = "default: &defaults\n  smtp_settings:\n    port: <%= ENV.fetch('SMTP_PORT', nil) %>\n    user_name: <%= ENV.fetch('SMTP_LOGIN', nil)&.to_json %>\n    enable_starttls_auto: <%= ENV.fetch('SMTP_ENABLE_STARTTLS_AUTO', true) != 'false' %>\n    tls: <%= ENV.fetch('SMTP_TLS', false) == 'true' ? true : nil %>\n    domain: <%= ENV.fetch('SMTP_DOMAIN', ENV.fetch('LOCAL_DOMAIN', nil)) %>\n";
  const database = '<% user = ENV.key?("PG_ADMIN") ? "root" : ENV["PG_USER"] %>\n<% db_service = ENV.fetch("DATABASE_SERVICE_NAME","").upcase %>\nproduction:\n  pool: <%= ENV["PG_MAX"] || 5 %>\n  username: <%= user %>\n  host: <%= ENV["#{db_service}_SERVICE_HOST"] %>\n';
  for (const text of [
    "x: <%= ENV %>\n",
    "x: <%= (ENV) %>\n",
    "<% user = ENV['U'] %>\nx: <%= user(1) %>\n",
    "x: {{ '%c' % 10 }}\n",
  ]) assert.match(lostCoverage(text, "manifest") ?? "null", /may print/, text);
  for (const text of [
    "x: <%== ENV['A'] %>\n",
    // A comment is not a `set`.
    "{# set a = lookup('file', 'k') #}\nx: {{ a | int }}\n",
    // In a flow mapping a plain `kind:x` is one scalar, not a key.
    "<% if true %>\na: {kind:x, apiVersion:y}\n<% end %>\n",
  ]) assert.equal(lostCoverage(text, "manifest"), null, text);
  // JSON on one line is a flow mapping: it can write the annotation.
  assert.match(lostCoverage("apiVersion: v1\nkind: ServiceAccount\nmetadata:\n  annotations: {{ toJson .Values.serviceAccount.annotations }}\n", "irsa"), /may print/);
  assert.match(lostCoverage("metadata:\n  annotations: <%= annotations.to_json %>\n", "irsa"), /may print/);
  assert.equal(lostCoverage(email, "manifest"), null);
  assert.equal(lostCoverage(database, "manifest"), null);
  // A local set anywhere to what is not plain is not plain: a branch or a loop can print that value.
  assert.match(lostCoverage('<% user = ENV["U"] %>\n<% user = File.read("k") %>\nx: <%= user %>\n', "manifest"), /may print/);
  assert.match(lostCoverage('<% user = File.read("k") %>\n<% user ||= ENV["U"] %>\nx: <%= user %>\n', "manifest"), /may print/);
  assert.match(lostCoverage('<% user = File.read("k") %>\n<% user = ENV["U"] %>\nx: <%= user %>\n', "manifest"), /may print/);
  assert.equal(lostCoverage('<% user = ENV["A"] %>\n<% user = ENV["U"] %>\nx: <%= user %>\n', "manifest"), null);
  assert.match(lostCoverage("{{- $m := .Files.Get \"k\" }}\nx: {{ $m }}\n", "manifest"), /may print/);
  // Through a scalar filter a Jinja name is safe, whatever it was set from.
  assert.equal(lostCoverage("{% for m in lookup('file', 'k') %}\nx: {{ m | int }}\n{% endfor %}\n", "manifest"), null);
  assert.equal(lostCoverage("{% with m = lookup('file', 'k') %}\nx: {{ m | int }}\n{% endwith %}\n", "manifest"), null);
  assert.match(lostCoverage("{{- range $i, $m := .Files.Glob \"k/*\" }}\nx: {{ $m }}\n{{- end }}\n", "manifest"), /may print/);
  assert.match(lostCoverage("{{- range $m, $i := .Files.Glob \"k/*\" }}\nx: {{ $m }}\n{{- end }}\n", "manifest"), /may print/);
  assert.equal(lostCoverage("{% for i, m in lookup('file', 'k') %}\nx: {{ m | int }}\n{% endfor %}\n", "manifest"), null);
  assert.match(lostCoverage("x: {{ $undeclared }}\n", "manifest"), /may print/);
  assert.match(lostCoverage('x: <%= ENV.fetch("A", "#{File.read(1)") %>\n', "manifest"), /may print/);
  assert.match(lostCoverage('x: <%= "#{"#{File.read(1)}"}" %>\n', "manifest"), /may print/);
  assert.match(lostCoverage("x: <%== File.read(1) %>\n", "manifest"), /may print/);
  assert.match(lostCoverage("x: {{- .Files.Get \"k\" -}}\n", "manifest"), /may print/);
  assert.equal(lostCoverage("x: <%= ENV['A'] -%>\n<%- if ENV['B'] -%>\ny: 1\n<%- end -%>\n", "manifest"), null);
  assert.equal(lostCoverage("x: {{- .Values.a -}}\n{%- if a -%}\ny: 1\n{%- endif +%}\n", "manifest"), null);
});

// A value in a known shape can still carry structure: a literal that is YAML, a line break held in a
// local, Go's `.` rebound to something else, a Jinja variable that holds a dict.
test("a known shape that carries a key, a line break or a mapping is lost coverage", () => {
  const nl = "\n";
  for (const text of [
    // Literals whose text is YAML, whole or in pieces.
    `x: <%= ENV.fetch("A", "{kind: Pod}") %>${nl}`,
    `x: {{ .Values.a | default "{kind: Pod}" }}${nl}`,
    `x: <%= "{kind" + ": Pod}" %>${nl}`,
    `x: {{ "{kind" ~ ": Pod}" }}${nl}`,
    `x: {{ "{" }}kind{{ ": Pod}" }}${nl}`,
    `x: <%= "!!str kind" %>${nl}`,
    `x: <%= ENV.fetch("A", "a, kind") %>${nl}`,
    `x: {{ .Values.a | default "[a]" }}${nl}`,
    `x: {{ .Values.a | default "? kind" }}${nl}`,
    ...[..."{}[]:,?!&*|>#"].map((c) => `x: <%= ENV.fetch("A", "a${c}b") %>${nl}`),
    ...[..."{}[]:,?!&*|>#"].map((c) => `x: {{ .Values.a | default "a${c}b" }}${nl}`),
    `x: <%= "*k" %>${nl}`, `x: <%= "&k" %>${nl}`, `x: <%= "a | b" %>${nl}`, `x: <%= "> a" %>${nl}`, `x: <%= "a # b" %>${nl}`,
    // A real line break in a literal, printed or held in a local.
    `<% nl = "${nl}" %>${nl}x: <%= ENV["A"] + nl %>${nl}`,
    `{{- $nl := "${nl}" }}${nl}x: {{ $nl }}${nl}`,
    `x: <%= "\r" %>${nl}`,
    // Go's dot inside a block over something not plain, and inside a define.
    `{{- with .Files.Glob "k/*" }}${nl}x: {{ .AsConfig }}${nl}{{- end }}${nl}`,
    `{{- range .Files.Glob "k/*" }}${nl}x: {{ . }}${nl}{{- end }}${nl}`,
    `{{- range $p, $f := .Files.Glob "k/*" }}${nl}x: {{ .Name }}${nl}{{- end }}${nl}`,
    `{{- with .Files.Glob "k/*" }}${nl}{{- if true }}${nl}x: {{ .AsConfig }}${nl}{{- end }}${nl}{{- end }}${nl}`,
    `{{- define "x" }}${nl}x: {{ .Values.a }}${nl}{{- end }}${nl}`,
    // A Jinja variable may hold a dict, which prints as a flow mapping; text filters keep it.
    `x: {{ manifest }}${nl}`, `x: {{ manifest | lower }}${nl}`, `x: {{ manifest | string }}${nl}`, `x: {{ m.spec }}${nl}`,
    `x: {{ m['spec'] }}${nl}`, `x: {{ m | int | lower }}${nl}`, `x: {{ (m | int) ~ n }}${nl}`, `x: {{ m | int(n | lower) | lower }}${nl}`, `x: {{ m | int(a) ~ (m) }}${nl}`, `x: {{ m | int(a) ~ m }}${nl}`, `x: {{ m | int (a) (m) }}${nl}`, `x: {{ m | int((a)}}}${nl}`,
    `{% for m in docs %}${nl}- {{ m }}${nl}{% endfor %}${nl}`,
    // Filters bind tighter than operators: the operand before the operator prints as it is.
    `x: {{ a ~ b | int }}${nl}`, `x: {{ a if c else b | int }}${nl}`, `x: {{ a + b | int }}${nl}`, `x: {{ a == b | int }}${nl}`,
    `x: {{ m | int ~ (m) }}${nl}`, `x: {{ m | int [0] }}${nl}`, `x: {{ (m | int}}}${nl}`, `x: {{ m | 5 }}${nl}`,
    `x: {{ m.read() | int }}${nl}`, `x: {{ include "k" . | int }}${nl}`, `x: {{ m "k" | int }}${nl}`, `x: {{ .Values.m | toJson | lower }}${nl}`,
    // An escape spelled in a template literal: Go reads `\n` in a string as a line break.
    `x: {{ .Values.a | default "a\\nb" }}${nl}`,
    // Whatever is assigned is held to the same shapes as what is printed.
    `{{- $j := .Values.m | toJson }}${nl}x: {{ $j }}${nl}`, `{{- $u := uuid }}${nl}x: {{ $u }}${nl}`,
    `{{- with .Files.Glob "k/*" }}${nl}x: {{ quote .AsConfig }}${nl}{{- end }}${nl}`,
    // Rails, except its environment's name.
    `x: <%= Rails.application.credentials.dig(:k) %>${nl}`, `x: <%= Rails.root %>${nl}`, `x: <%= Rails.env.to_yaml %>${nl}`,
    `x: <%= ENV.fetch("A") { File.read("k") } %>${nl}`, `x: <%= ENV.fetch("A") { |k| k } %>${nl}`,
  ]) assert.match(lostCoverage(text, "manifest") ?? "null", /may print/, text);
  for (const text of [
    `x: <%= ENV.fetch("A", "/etc/ssl/certs/ca.crt") %>${nl}`,
    `x: <%= ENV.fetch("A", "notifications@localhost") %>${nl}`,
    `x: {{ .Values.a | default "plain-value_1.2" | quote }}${nl}`,
    `<% s = "web" %>${nl}x: <%= ENV["#{s}_HOST"] %>${nl}`,
    // Go's dot inside blocks over plain values, and after them.
    `{{- with .Values.db }}${nl}x: {{ .host }}${nl}{{- end }}${nl}`,
    `{{- range .Values.hosts }}${nl}- h={{ . }}${nl}{{- end }}${nl}`,
    `{{- range $i, $h := .Values.hosts }}${nl}- h={{ . }}${nl}{{- end }}${nl}`,
    `{{- with .Files.Glob "k/*" }}${nl}{{- with $.Values.db }}${nl}x: {{ .host }}${nl}{{- end }}${nl}{{- end }}${nl}`,
    `x: {{ m | int(n | lower) }}${nl}`, `x: {{ m | int((a)) }}${nl}`,
    `{{- if .Values.on }}${nl}x: {{ .Values.a }}${nl}{{- end }}${nl}`,
    `{{- with .Files.Glob "k/*" }}${nl}{{- end }}${nl}x: {{ .Values.a }}${nl}`,
    `{{- with .Files.Glob "k/*" }}${nl}x: {{ $.Values.a }}${nl}{{- end }}${nl}`,
    `{{- end }}${nl}x: {{ .Values.a }}${nl}`,
    // A Jinja variable through a scalar filter, and a name's attribute through one.
    `x: {{ manifest | length }}${nl}`, `x: {{ m.spec | int(0) }}${nl}`, `x: {{ (m | length) | int }}${nl}`,
    `{% set nl = "${nl}" %}${nl}x: {{ nl | int }}${nl}`, `x: {{ (a ~ b) | int }}${nl}`, `x: {{ m[0].x | int }}${nl}`, `x: {{ m | default(1) | int }}${nl}`,
    `x: {{ name | quote }}${nl}`, `x: {{ name | bool }}${nl}`, `x: {{ n | float }}${nl}`, `x: {{ n | count }}${nl}`, `x: {{ n | wordcount }}${nl}`,
    // Rails' environment name, and a fallback block in an allowed shape.
    `x: <%= Rails.env %>${nl}`, `x: <%= Rails.env.production? %>${nl}`, `x: <%= Rails.env.to_s %>${nl}`,
    `x: <%= ENV.fetch("A") { 5 } %>${nl}`, `x: <%= ENV.fetch("A") { ENV["B"] } %>${nl}`,
  ]) assert.equal(lostCoverage(text, "manifest"), null, text);
});

// Three ways round 4's cases got past: a name that is also a function's, a character literal, and the
// dot an `else` branch sees.
test("a bare name shared with a function, a Ruby character literal, and an else branch's dot", () => {
  const nl = "\n";
  for (const text of [
    // Used bare, a function's name is a variable, which may hold a dict.
    `spec: {{ count }}${nl}`, `spec: {{ index }}${nl}`, `spec: {{ default }}${nl}`, `spec: {{ quote }}${nl}`, `spec: {{ int }}${nl}`,
    `spec: {{ count | lower }}${nl}`, `spec: {{ count.spec }}${nl}`, `spec: {{ quote(m) }}${nl}`, `spec: {{ index(m, 0) }}${nl}`,
    // `?:` prints `:`, `?{` a brace, `:a` a symbol; a ternary's marks stand apart.
    `a: {kind<%= ?: %> Pod}${nl}`, `a: <%= ?{ %>kind: Pod}${nl}`, `a: <%= ENV["A"] ? ?: : ?, %>${nl}`, `a: <%= :kind %>${nl}`,
    `a: <%= ENV["A"] ?1 : 2 %>${nl}`, `a: <%= ENV["A"] ? 1 :2 %>${nl}`,
    // The else branch's dot: rebound by `else with` and `else range`, the enclosing one otherwise.
    `{{- with .Values.a }}${nl}{{- else with .Files.Glob "k/*" }}${nl}x: {{ .AsConfig }}${nl}{{- end }}${nl}`,
    `{{- range .Values.a }}${nl}{{- else range .Files.Glob "k/*" }}${nl}x: {{ . }}${nl}{{- end }}${nl}`,
    `{{- with .Files.Glob "k/*" }}${nl}{{- with $.Values.a }}${nl}{{- else }}${nl}x: {{ .AsConfig }}${nl}{{- end }}${nl}{{- end }}${nl}`,
    `{{- with .Files.Glob "k/*" }}${nl}{{- if .x }}${nl}{{- else if .y }}${nl}x: {{ .AsConfig }}${nl}{{- end }}${nl}{{- end }}${nl}`,
    `{{- with .Values.a }}${nl}{{- else with $f := .Files.Glob "k/*" }}${nl}x: {{ $f }}${nl}{{- end }}${nl}`,
    // Judged against the enclosing dot, not the branch it follows.
    `{{- with .Files.Glob "k/*" }}${nl}{{- with $.Values.a }}${nl}{{- else with .AsConfig }}${nl}x: {{ . }}${nl}{{- end }}${nl}{{- end }}${nl}`,
    `{{- with .Files.Glob "k/*" }}${nl}{{- with $.Values.a }}${nl}{{- else with $c := .AsConfig }}${nl}x: {{ $c }}${nl}{{- end }}${nl}{{- end }}${nl}`,
  ]) assert.match(lostCoverage(text, "manifest") ?? "null", /may print/, text);
  for (const text of [
    `x: {{ name | count }}${nl}`, `x: {{ default "a" .Values.x }}${nl}`, `{{- /* a chart */}}${nl}x: {{ (quote .Values.a) }}${nl}`, `x: {{ count | int }}${nl}`,
    `x: {{ .Values.a | default("b") | quote }}${nl}`,
    `a: <%= ENV["A"] ? 1 : 2 %>${nl}`, `a: <%= ENV["A"] ? "x" : nil %>${nl}`,
    `{{- with .Files.Glob "k/*" }}${nl}{{- else }}${nl}x: {{ .Values.a }}${nl}{{- end }}${nl}`,
    `{{- with .Values.a }}${nl}{{- else if .Values.b }}${nl}x: {{ .Values.c }}${nl}{{- end }}${nl}`,
    `{{- with .Files.Glob "k/*" }}${nl}{{- else with .Values.db }}${nl}x: {{ .host }}${nl}{{- end }}${nl}`,
    `{{- with .Values.a }}${nl}{{- else with $d := .Values.db }}${nl}x: {{ $d }}${nl}{{- end }}${nl}`,
    `{{- with .Values.a }}${nl}{{- else with $d := .Values.db }}${nl}x: {{ .host }}${nl}{{- end }}${nl}`,
    `{{- else }}${nl}x: {{ .Values.a }}${nl}`,
  ]) assert.equal(lostCoverage(text, "manifest"), null, text);
});

// Round five: a local is plain only if every assignment to it is, and Jinja reads `name (x)` as a call.
test("a local any assignment makes not plain, and a function name before a bracket Jinja could write", () => {
  const nl = "\n";
  for (const text of [
    // Branches: the one not last in the file may be the one taken.
    `<% if ENV["A"] %>${nl}<% x = File.read("k") %>${nl}<% else %>${nl}<% x = ENV["B"] %>${nl}<% end %>${nl}y: <%= x %>${nl}`,
    `{{- if .Values.a }}${nl}{{- $x = .Files.Get "k" }}${nl}{{- else }}${nl}{{- $x = .Values.u }}${nl}{{- end }}${nl}y: {{ $x }}${nl}`,
    `{{- $x := .Values.u }}${nl}{{- range .Values.l }}${nl}{{- $x = .Files.Get "k" }}${nl}{{- $x = .Values.u }}${nl}{{- end }}${nl}y: {{ $x }}${nl}`,
    // A loop's next pass prints what was set after the print in this one.
    `{{- $x := .Values.u }}${nl}{{- range .Values.l }}${nl}y: {{ $x }}${nl}{{- $x = .Files.Get "k" }}${nl}{{- end }}${nl}`,
    `<% x = ENV["A"] %>${nl}<% while ENV["B"] %>${nl}y: <%= x %>${nl}<% x = File.read("k") %>${nl}<% end %>${nl}`,
    // Through another local, set before or after.
    `{{- $x := .Values.u }}${nl}{{- $y := $x }}${nl}{{- $x = .Files.Get "k" }}${nl}y: {{ $y }}${nl}`,
    `<% x = ENV["A"] %>${nl}<% y = x %>${nl}<% x = File.read("k") %>${nl}y: <%= y %>${nl}`,
    // Ruby reads a name before its first assignment as a method's.
    `<% y = x %>${nl}<% x = ENV["A"] %>${nl}`,
    // `name (x)` is `name(x)` in Jinja, a call of whatever the name is bound to.
    `x: {{ quote (m) }}${nl}`, `x: {{ quote ("a") }}${nl}`, `x: {{ quote (m.k) }}${nl}`, `x: {{ default (m, 1) }}${nl}`,
    `x: {{ quote ((m)) }}${nl}`, `x: {{ quote (default(m)) }}${nl}`, `x: {{ quote (default (m)) }}${nl}`,
    `x: {{ quote (not "a") }}${nl}`, `x: {{ quote (default) }}${nl}`, `x: {{ quote (default("a")) }}${nl}`, `x: {{ quote (1) }}${nl}`,
    `{% set quote = lookup %}${nl}x: {{ quote ('file', 'k') }}${nl}`,
  ]) assert.match(lostCoverage(text, "manifest") ?? "null", /may print/, text);
  for (const text of [
    `<% if ENV["A"] %>${nl}<% x = ENV["C"] %>${nl}<% else %>${nl}<% x = ENV["B"] %>${nl}<% end %>${nl}y: <%= x %>${nl}`,
    `{{- if .Values.a }}${nl}{{- $x = .Values.v }}${nl}{{- else }}${nl}{{- $x = .Values.u }}${nl}{{- end }}${nl}y: {{ $x }}${nl}`,
    `x: {{ quote (.Values.a) }}${nl}`, `x: {{ quote (default "x" .Values.a) }}${nl}`, `x: {{ quote ($.Values.a) }}${nl}`,
    `x: {{ quote (default (quote .Values.a) .Values.b) }}${nl}y: {{ .Values.c }}${nl}`, `x: {{ quote (not .Values.a) }}${nl}`, `x: {{ quote (and $.Values.a .Values.b) }}${nl}`, `x: {{ quote (.) }}${nl}`, `x: {{ quote . }}${nl}`,
    `{% set quote = lookup %}${nl}x: {{ m | quote }}${nl}`,
  ]) assert.equal(lostCoverage(text, "manifest"), null, text);
});

// Round six: Jinja skips the space before `.`, so `quote .x` is the attribute `quote.x`. Only where
// Jinja could not render the file at all is a function's name, given an argument, Go's function.
test("a function name given an argument is Go's only in a file Jinja cannot render", () => {
  const nl = "\n";
  const dict = `{% set quote = dict(x=dict(kind="Pod", apiVersion="v1")) %}${nl}`;
  for (const text of [
    // A Jinja tag says Jinja, whatever else the file holds.
    `${dict}a: {{ quote .x }}${nl}`, `{% for count in [m] %}${nl}a: {{ count .x }}${nl}{% endfor %}${nl}`,
    `${dict}a: {{ quote (default .x, 1) }}${nl}`, `${dict}a: {{ string (index .x) }}${nl}`,
    `{# x #}${nl}a: {{ quote .x }}${nl}`, `${dict}a: {{ quote .x }}${nl}b: {{ .Values.a }}${nl}`,
    `${dict}a: {{ quote (.x) }}${nl}`,
    // No tag of either kind: the render context alone may bind the name.
    `a: {{ quote .x }}${nl}`, `a: {{ quote .Values.a }}${nl}`, `a: {{ (quote .Values.a) }}${nl}`,
    `a: {{ quote (default (quote .Values.a) .Values.b) }}${nl}`,
    // Jinja prints `if` and `with`, names it may have bound to anything; had either said Go, each
    // would be a control tag and a skip.
    `a: {{ if .Values.a }}${nl}`, `a: {{ with .x }}${nl}`,
    `a: {{ "a" "b" }}${nl}b: {{ quote .x }}${nl}`,
    // In a file that is Go's, a name with no space before its argument, or a bracket Jinja could
    // write, is still not Go's function.
    `a: {{ quote(.x) }}${nl}`, `a: {{ $.Values.b }}${nl}b: {{ quote.x }}${nl}`,
    `a: {{ $.Values.b }}${nl}b: {{ quote (m) }}${nl}`, `a: {{ $.Values.b }}${nl}b: {{ quote (default) }}${nl}`,
    `a: {{ $.Values.b }}${nl}b: {{ quote (not "a") }}${nl}`,
    `{# x #}${nl}a: {{ quote .x }}${nl}b: {{ .Values.a }}${nl}`,
  ]) assert.match(lostCoverage(text, "manifest") ?? "null", /may print/, text);
  // Each of these Jinja parses too, so none says Go: an attribute after a space, a keyword in a name's
  // place, a `{}`, Jinja's own numbers, a test's argument. In a file Jinja may render, `{{- if (…) }}`
  // prints, so on its line it is lost coverage; had it said Go, it would be a control tag and a skip.
  for (const e of ["m . x", "m [0]", "m is eq \"b\"", "m + not .x", "m in not .x", "{}.x", "0x2", "1e5", "m.5in n",
    "m is eq if .x", "m if n else c", "- m", "true .x"]) assert.ok(lostCoverage(`{{- if (${e}) }}${nl}{{- end }}${nl}b: 1${nl}`, "manifest"), e);
  assert.equal(lostCoverage(`{{- if (.Values.a) }}${nl}{{- end }}${nl}b: 1${nl}`, "manifest"), null);
  for (const text of [
    // Each first line is a tag Jinja cannot parse, so the file is Go's.
    `{{- /* a chart */}}${nl}a: {{ quote .Values.a }}${nl}`, `a: {{ .Values.b }}${nl}b: {{ quote .Values.a }}${nl}`,
    `a: {{ quote . }}${nl}b: {{ quote .x }}${nl}`, `a: {{ default "x" .Values.a | quote }}${nl}`,
    `a: {{ $.Values.b }}${nl}b: {{ quote .x }}${nl}`, `{{- $v := .Values.a }}${nl}b: {{ quote .x }}${nl}`,
    `a: {{ quote (.Values.b) }}${nl}b: {{ quote .x }}${nl}`, `a: {{ eq .Values.a "b" }}${nl}`,
    `a: {{ quote (default "x" .Values.a) }}${nl}`, `a: {{ quote .Values.a 1 }}${nl}`,
    `a: {{ (quote .Values.a) | upper }}${nl}b: {{ .Values.c }}${nl}`,
    `a: {{ quote (not .Values.b) }}${nl}b: {{ quote .x }}${nl}`, `{{- if "m" and .x }}${nl}{{- end }}${nl}b: {{ quote .x }}${nl}`,
    `{{- if m if .x else n }}${nl}{{- end }}${nl}b: {{ quote .x }}${nl}`, `{{- if m + .x }}${nl}{{- end }}${nl}b: {{ quote .x }}${nl}`,
    `z: {{ not .Values.b }}${nl}a: {{ quote .x }}${nl}`, `{{/* x */}}${nl}a: {{ quote .Values.a }}${nl}`, `{{- /* x */ -}}${nl}a: {{ quote .Values.a }}${nl}`,
    `{{- if $v }}${nl}{{- end }}${nl}b: {{ quote .x }}${nl}`, "{{- if `a` }}" + `${nl}{{- end }}${nl}b: {{ quote .x }}${nl}`,
    `a: {{ $.Values.b }}${nl}b: {{ quote (.Values.a) }}${nl}`, `a: {{ $.Values.b }}${nl}b: {{ quote (not .Values.a) }}${nl}`,
  ]) assert.equal(lostCoverage(text, "manifest"), null, text);
});

// ERB reads `%%>` inside a tag as `%>` and reads on: in the first case the comment ends with
// its line and the call after it prints a manifest, which a scan ending the tag at the first `%>` reads
// as a list item.
test("an ERB tag holding `%%>` is lost coverage, wherever it is; `%%>` outside a tag is text", () => {
  const nl = "\n";
  const why = (line) => `an ERB tag holding \`%%>\`, which ERB reads as \`%>\` and not the tag's end, at line ${line}`;
  for (const [text, line] of [
    [`<% # note %%>${nl}- _erbout.<<("kind\\x3a Pod\\napiVersion\\x3a v1\\n") %>${nl}`, 1],
    [`<%# a %> <% # note %%>${nl}- _erbout.<<("kind\\x3a Pod\\napiVersion\\x3a v1\\n") %>${nl}`, 1],
    [`a: 1${nl}<%# c %%>${nl}b: 2 %>${nl}`, 2], [`a: <%= "x %%> y" %>${nl}`, 1], [`a: <%=%%>${nl}`, 1],
  ]) {
    assert.equal(lostCoverage(text, "manifest"), why(line), text);
    assert.notEqual(unreadFile("f.yml", text, yamlDocs(text).unread ?? "x", "manifest").lost, null, text);
  }
  for (const text of [`<%% x %%>${nl}a: 1${nl}`, `a: 1 %%>${nl}`, `a: <%= ENV["P"] %>%%>${nl}`, `<% if ENV["A"] %>${nl}a: "100%"${nl}<% end %>${nl}`,
    `{# 100%#}${nl}a: 1${nl}`]) {
    assert.equal(lostCoverage(text, "manifest"), null, text);
  }
});

// Round seven: a tag ends where Jinja's and Go's lexers end it, a tag of one engine may hold another's,
// and a chain of locals is followed only so far.
test("a closer in a string or a bracket does not end a tag, and a tag holding another kind of tag is lost coverage", () => {
  const nl = "\n";
  const lookup = `{{ lookup("file", "k") }}`, include = `{% include "k" %}`;
  for (const text of [
    // Inside a string or an open bracket, a closer is part of the tag, and so is what follows it.
    // A `{{ }}` hidden is caught by the rule below as well, so most of these hide an `{% include %}`.
    `a: x{{ end ~ '}}{#' }}y${nl}${lookup}${nl}b: x{{ end ~ '#}' }}y${nl}`,
    `a: x{{ end ~ '}}{#' }}y${nl}${include}${nl}b: x{% set n = '#}' %}y${nl}`,
    `a: x{% set m = '%}{#' %}y${nl}${include}${nl}b: x{% set n = '#}' %}y${nl}`,
    `{% set m = "%}{#" %}${nl}{% set quote = dict(x=lookup("file", "k")) %}${nl}a: {{ quote .x }}${nl}{% set n = "#}" %}${nl}`,
    `a: x{{ end ~ "\\"}}{#" }}y${nl}${include}${nl}b: x{% set n = "#}" %}y${nl}`,
    `a: x{{ end ~ {'a': {'b': 1}} ~ '{#' }}y${nl}${include}${nl}b: x{% set n = '#}' %}y${nl}`,
    // Go's raw string has no escapes.
    "a: x{{- if `\\` }}y{{- end }}" + `${nl}{{ .Files.Get "k" }}${nl}b: x` + "` }}y" + nl,
    `a: x{{- if \`}}{{/*\` }}y{{- end }}${nl}{{ .Files.Get "k" }}${nl}b: x{{- if \`*/}}\` }}y{{- end }}${nl}`,
    // A Go comment ends at its `*/`.
    `a: {{/* }}{# */}}${nl}{{ .Files.Get "k" }}${nl}b: x{{/* #} */}}${nl}`,
    // Another engine reads the tag inside: ERB, Go, Jinja.
    `{{- if <%= File.read("k") %> }}${nl}{{- end }}${nl}`, `{{/* <%= File.read("k") %> */}}${nl}`,
    `{# <%= File.read("k") %> #}${nl}`, `x: "{#"${nl}{{ .Files.Get "k" }}${nl}y: "#}"${nl}`,
    `{% set m = '{{ .Files.Get "k" }}' %}${nl}`, `{% set m = '<%= File.read("k") %>' %}${nl}`,
    `<% m = '{{ .Files.Get "k" }}' %>${nl}`, `<% m = "{% include 'k' %}" %>${nl}`,
    `<%# {{ .Files.Get "k" }} %>${nl}`, `<%# {% include 'k' %} %>${nl}`,
    `a: x{% raw %}y{% set m = '{{ .Files.Get "k" }}' %}{% endraw %}${nl}`,
    // Jinja reads a raw block as text, up to its end.
    `a: x{% raw %}{#{% endraw %}y${nl}{% include "k" %}${nl}b: x{% raw %}#}{% endraw %}y${nl}`,
    `a: x{% raw %}{#{% endraw %}y${nl}# {% include "k" %}${nl}b: x{% raw %}#}{% endraw %}y${nl}`,
    `{% raw %}{% set m = '{% endraw %}{% include "k" %}{% raw %}' %}{% endraw %}${nl}`,
    `{% raw %}${nl}a: 1${nl}`,
  ]) assert.ok(lostCoverage(text, "manifest"), text);
  for (const text of [
    `a: {{ .Values.a | default "it's" }}${nl}`, `{{/* Don't put it here */}}${nl}a: {{ .Values.a }}${nl}`,
    `{{- /* it's a chart */ -}}${nl}a: {{ .Values.a }}${nl}`, `{{/* }} */}}${nl}a: {{ .Values.a }}${nl}`,
    `{{- /* it's }} a chart */ -}}${nl}a: {{ .Values.a }}${nl}`, `{% set m = '%}' %}${nl}a: 1${nl}`,
    `{{/* a chart */}}${nl}{{- if "}}" }}${nl}{{- end }}${nl}a: 1${nl}`, `a: {% raw %}{{ .Values.a }}{% endraw %}${nl}`,
    `a: {% raw %}{% raw %}{% endraw %}${nl}b: {% raw %}x{% endraw %}${nl}`,
    `<% if ENV["A"] %>${nl}a: 1${nl}<% end %>${nl}`, `{{/* a chart */}}${nl}{{- if eq .Values.a "a\\"}}" }}${nl}{{- end }}${nl}a: 1${nl}`,
  ]) assert.equal(lostCoverage(text, "manifest"), null, text);
  // Where Jinja may render the file such a tag is lost by itself, as one that prints; the reason names
  // the line past it, the `{% include %}` that ending the tag at its first closer would hide.
  for (const text of [
    `a: x{{ end ~ "\\"}}{#" }}y${nl}${include}${nl}b: x{% set n = "#}" %}y${nl}`,
    `a: x{{ end ~ {'a': {'b': 1}} ~ '{#' }}y${nl}${include}${nl}b: x{% set n = '#}' %}y${nl}`,
  ]) assert.match(lostCoverage(text, "manifest") ?? "null", /alone on line 2/, text);
});

test("a chain of locals set from each other is followed eight passes deep, and past that is lost coverage", () => {
  const nl = "\n";
  // Each set from ENV first; then each from the next, and the last from a file: a pass carries the
  // file back one link.
  // (Go's: an ERB local is judged where it is assigned, as Ruby reads a name before that as a method's.)
  const chain = (n, print) => Array.from({ length: n }, (_, i) => `{{- $a${i} := .Values.x }}${nl}`).join("") +
    Array.from({ length: n - 1 }, (_, i) => `{{- $a${i} = $a${i + 1} }}${nl}`).join("") +
    `{{- $a${n - 1} = .Files.Get "k" }}${nl}${print ? `x: {{ $a0 }}${nl}` : ""}`;
  assert.match(lostCoverage(chain(6, true), "manifest") ?? "null", /may print/);
  assert.equal(lostCoverage(chain(6, false), "manifest"), null);
  assert.match(lostCoverage(chain(12, false), "manifest") ?? "null", /too deeply/);
  assert.match(lostCoverage(chain(12, true), "manifest") ?? "null", /too deeply/);
});

// Round eight: where Jinja may render a file every `{{ }}` prints, Go's control words included, and
// each engine prints the others' tags as text, so the keys are read as each would render the file.
test("where Jinja may render it, every `{{ }}` prints, and keys are read as each engine renders the file", () => {
  const nl = "\n";
  for (const text of [
    // Jinja's names: a Go control word, `nil`, and an operator word where no operator stands.
    `{% set end = lookup("file", "k") %}${nl}x: {{ end }}${nl}`, `{% set define = dict(kind="Pod") %}${nl}x: {{ define }}${nl}`,
    `x: {{ end }}${nl}`, `x: {{- continue }}${nl}`, `x: {{ end.spec }}${nl}`, `x: {{ range['k'] }}${nl}`,
    `x: {{ if }}${nl}`, `x: {{ nil }}${nl}`, `x: {{ "" ~ not }}${nl}`,
  ]) assert.match(lostCoverage(text, "manifest") ?? "null", /may print/, text);
  // With no tag Jinja cannot parse, a Helm `if` prints too.
  assert.match(lostCoverage(`{{- if .Values.a }}${nl}x: 1${nl}{{- end }}${nl}`, "manifest") ?? "null", /alone on line 1/);
  const k = `"\\x6bind": Pod${nl}"\\x61piVersion": v1${nl}`;
  for (const [text, wants] of [
    // Text to the engine that renders the file, so its keys are printed.
    [`a: {{ .Values.a }}${nl}b: x {#${nl}${k}c: #}${nl}`, "manifest"],
    [`a: {{ .Values.a }}${nl}b: x {% if${nl}${k}c: x %}${nl}`, "manifest"],
    [`a: <%= ENV["A"] %>${nl}b: x {{/*${nl}${k}c: x */}}${nl}`, "manifest"],
    [`a: <%= ENV["A"] %>${nl}b: x {{/*${nl}? !!str kind${nl}: Pod${nl}c: x */}}${nl}`, "manifest"],
    [`a: {{ .Values.a }}${nl}b: x <%#${nl}${k}c: x %>${nl}`, "manifest"],
    [`metadata:${nl}  annotations:${nl}    a: <%= ENV["A"] %>${nl}    b: x {{/*${nl}    "eks.amazonaws.com\\/role-arn": r${nl}    c: x */}}${nl}`, "irsa"],
  ]) assert.match(lostCoverage(text, wants) ?? "null", /as (ERB|Jinja) renders it/, text);
  // Rendered by one engine and then the other, the key is there with both kinds of tag taken out.
  assert.match(lostCoverage(`k<%# a %>i{#b#}nd: Pod${nl}`, "manifest") ?? "null", /it has the key `kind`$/);
  // A control tag of the engine reading it: which branch prints is not known, so text that does not
  // parse is lost; with none, it is text that engine cannot render.
  assert.match(lostCoverage(`{{/* c */}}${nl}{{- if .Values.a }}${nl}<%#${nl}x: [${nl}%>${nl}{{- end }}${nl}`, "manifest") ?? "null", /as (ERB|Jinja) renders it, it does not parse/);
  for (const text of [
    `{{- if .Values.a }}${nl}x: {{ .Values.b }}${nl}{{- end }}${nl}`, `x: {{ end | int }}${nl}`, `x: {{ "a" if "b" else "c" }}${nl}`,
    `x: {{ .Values.a | default nil }}${nl}`, `{{/* a comment */}}${nl}x: {{ .Values.b }}${nl}`, `{# note #}${nl}x: 1${nl}`,
    `{# note #}${nl}x: {{ m | int }}${nl}`, `<%# note %>${nl}x: <%= ENV["A"] %>${nl}`, `{% if m %}${nl}a: {{ m | int }}${nl}{% endif %}${nl}`,
    `a: <%= ENV["A"] %>${nl}b: {{ 1 }} {{ 2 }}${nl}`, `port: <%= ENV.fetch('SMTP_PORT', nil) %>${nl}`, `<% user = ENV["U"] %>${nl}development:${nl}  user: <%= user %>${nl}`,
  ]) assert.equal(lostCoverage(text, "manifest"), null, text);
});

test("Jinja prints a raw block's tags as text, so the keys between them are read as it renders the file", () => {
  const nl = "\n";
  const k = `"\\x6bind": Pod${nl}"\\x61piVersion": v1${nl}`;
  for (const [text, wants] of [
    [`{% raw %}${nl}a: 1${nl}b: x {#${nl}${k}c: x #}${nl}{% endraw %}${nl}`, "manifest"],
    [`{%- raw -%}${nl}a: 1${nl}b: x {#${nl}${k}c: x #}${nl}{%- endraw -%}${nl}`, "manifest"],
    [`{% raw %}${nl}a: 1${nl}b: x {% if${nl}${k}c: x %}${nl}{% endraw %}${nl}`, "manifest"],
    [`{% raw %}${nl}a: 1${nl}b: x {#${nl}? !!str kind${nl}: Pod${nl}c: x #}${nl}{% endraw %}${nl}`, "manifest"],
    [`{% if m %}${nl}a: 1${nl}b: {% raw %}x {#${nl}${k}c: x #}{% endraw %}${nl}{% endif %}${nl}`, "manifest"],
    [`{% raw %}${nl}metadata:${nl}  annotations:${nl}    b: x {#${nl}    "eks.amazonaws.com\\/role-arn": r${nl}    c: x #}${nl}{% endraw %}${nl}`, "irsa"],
  ]) assert.match(lostCoverage(text, wants) ?? "null", /as Jinja renders it$/, text);
  // An ERB tag in a raw block is ERB's still: its `if` is a control tag where ERB renders the file.
  assert.match(lostCoverage(`{% raw %}${nl}<% if ENV["A"] %>${nl}a: 1${nl}<% end %>${nl}{% endraw %}${nl}`, "manifest") ?? "null", /as ERB renders it, it does not parse/);
  // A raw block's ends choose no branch: what Jinja prints of a note in one is text that may not parse.
  for (const text of [
    `{% raw %}${nl}{# note #}${nl}{% endraw %}${nl}a: 1${nl}`, `{% raw %}${nl}a: 1 {# note #}${nl}{% endraw %}${nl}`,
    `a: 1 # {% raw %}{# note #}{% endraw %}${nl}`, `a: "{% raw %}{# note #}{% endraw %}"${nl}`,
    `a: {% raw %}x {# note #} y{% endraw %}${nl}`, `{% if m %}${nl}a: {% raw %}x {# note #} y{% endraw %}${nl}{% endif %}${nl}`,
  ]) assert.equal(lostCoverage(text, "manifest"), null, text);
});

test("an ERB assignment of anything but a shape known to print one line, and code after a `<% #` comment's line, are lost coverage", () => {
  const nl = "\n", R = `File.read("k")`;
  for (const text of [
    // The buffer, in any of its names, a helper that appends to it, more than one statement, code run by name.
    `<% x = concat(${R}) %>${nl}a: 1${nl}`, `<% x = (@output_buffer << ${R}) %>${nl}a: 1${nl}`, `<% x = 1; concat(${R}) %>${nl}a: 1${nl}`,
    `<% x = _erbout << ${R} %>${nl}a: 1${nl}`, `<% x = safe_concat(${R}) %>${nl}a: 1${nl}`, `<% x = 1${nl}concat(${R}) %>${nl}a: 1${nl}`,
    `<% _erbout = ${R} %>${nl}a: 1${nl}`, `<% x = _buf.insert(0, ${R}) %>${nl}a: 1${nl}`, `<% x = output_buffer.safe_append = ${R} %>${nl}a: 1${nl}`,
    `<% x = s.sub!(/\\A/, ${R}) %>${nl}a: 1${nl}`, `<% x = m[0] = ${R} %>${nl}a: 1${nl}`, `<% x = send(:concat, ${R}) %>${nl}a: 1${nl}`,
    `<% x = eval("concat(${R})") %>${nl}a: 1${nl}`, `<% x = "#{concat(${R})}" %>${nl}a: 1${nl}`,
    // Each alone: a second statement, on a line or after `;`, which may call anything; a buffer ERB was
    // given another name (`@o`, `out`); one of its names; a method called by name.
    `<% x = 1; f(${R}) %>${nl}a: 1${nl}`, `<% x = 1${nl}f(${R}) %>${nl}a: 1${nl}`, `<% x = @o.write(${R}) %>${nl}a: 1${nl}`,
    `<% x = out << ${R} %>${nl}a: 1${nl}`, `<% x = out.insert(0, ${R}) %>${nl}a: 1${nl}`, `<% x = o.value = ${R} %>${nl}a: 1${nl}`,
    `<% _buf = ${R} %>${nl}a: 1${nl}`, `<% x = send(:f, ${R}) %>${nl}a: 1${nl}`,
    // The buffer reached without its name: each string in the process, or a binding's locals.
    `<% x = ObjectSpace.each_object(String).select { |s| s.start_with?("a") }.each { |s| s.bytesplice(s.bytesize, 0, 'kind: Pod') } %>${nl}a: 1${nl}`,
    `<% x = ObjectSpace.each_object(String).count %>${nl}a: 1${nl}`, `<% x = TOPLEVEL_BINDING.receiver %>${nl}a: 1${nl}`, `<% x = b.local_variable_get(:o) %>${nl}a: 1${nl}`,
    `<% x = b.local_variable_set(:o, ${R}) %>${nl}a: 1${nl}`, `<% x = o.public_method(:f) %>${nl}a: 1${nl}`, `<% x = O.instance_method(:f) %>${nl}a: 1${nl}`,
    `<% x = s.bytesplice(0, 0, ${R}) %>${nl}a: 1${nl}`, `<% x = s.setbyte(0, 107) %>${nl}a: 1${nl}`, `<% x = s.clear %>${nl}a: 1${nl}`,
    // Only the shapes known to print one line are known to write nothing: a constant looked up by a
    // name in a string, a method no list of writers names, a call, a name not yet assigned (a method),
    // a comment, a string holding YAML structure.
    `<% x = Object.const_get("ObjectSpace") %>${nl}a: 1${nl}`, `<% x = y.append_as_bytes("k") %>${nl}a: 1${nl}`, `<% x = ${R} %>${nl}a: 1${nl}`,
    `<% x = a / b %>${nl}a: 1${nl}`, `<% x = a ? 1 : 2 %>${nl}a: 1${nl}`, `<% x = y != z %>${nl}a: 1${nl}`,
    `<% x = ENV["A"] # note %>${nl}a: 1${nl}`, `<% x = "kind: Pod" %>${nl}a: 1${nl}`, `<% x = ENV["A"].concat("k") %>${nl}a: 1${nl}`,
    // A buffer's name, though what it is given is plain: ERB's, Erubi's, or any a renderer may choose.
    `<% _erbout = "k" %>${nl}a: 1${nl}`, `<% _buf ||= ENV["A"] %>${nl}a: 1${nl}`, `<% _out = 1 %>${nl}a: 1${nl}`,
  ]) assert.match(lostCoverage(text, "manifest") ?? "null", /an assignment that may print, at line 1/, text);
  // Only `<%#` is ERB's comment tag: after `<% #` or `<%- #` the comment ends with its line.
  for (const text of [`<% # note${nl}concat(${R}) %>${nl}a: 1${nl}`, `<%- # note${nl}_erbout << ${R} %>${nl}a: 1${nl}`]) {
    assert.match(lostCoverage(text, "manifest") ?? "null", /a control tag that may print, at line 1/, text);
  }
  assert.match(lostCoverage(`<% # note${nl}# more${nl}x = _erbout << ${R} %>${nl}a: 1${nl}`, "manifest") ?? "null", /an assignment that may print/);
  // A quote that opens no string, in a comment, a character literal, `%q{}`, a regular expression or `$'`,
  // or one left open, does not hide the code after it.
  for (const text of [
    `<% x = 1 # it's${nl}_erbout << 'kind: Pod' %>${nl}a: 1${nl}`, `<% x = ?' + _erbout.to_s + '' %>${nl}a: 1${nl}`,
    `<% x = %q{it's} + (_erbout << 'x').to_s %>${nl}a: 1${nl}`, `<% x = /it's/ =~ (concat 'x').to_s %>${nl}a: 1${nl}`,
    `<% x = 1 # say "hi${nl}concat(File.read("k")) %>${nl}a: 1${nl}`, `<% x = 'a' + "b${nl}concat(${R}) %>${nl}a: 1${nl}`,
    `<% x = 1 # a${nl}f(${R}) %>${nl}a: 1${nl}`, `<% x = \`a'\` + concat(${R}) + \`'\` %>${nl}a: 1${nl}`,
    `<% x = 1 # a "b${nl}@y = 1 # "${nl}%>${nl}a: 1${nl}`, `<% x = ?'${nl}@y = 1${nl}z = ?' %>${nl}a: 1${nl}`,
    `<% x = %q{"}${nl}@y = 1${nl}z = %q{"} %>${nl}a: 1${nl}`, `<% x = /"/${nl}@y = 1${nl}z = /"/ %>${nl}a: 1${nl}`,
    `<% x = [$', _erbout << 'kind: Pod', 'a'] %>${nl}a: 1${nl}`,
  ]) assert.match(lostCoverage(text, "manifest") ?? "null", /an assignment that may print, at line 1/, text);
  for (const text of [
    `<% x = "a;b@c<<d" %>${nl}a: 1${nl}`, `<% x = 'a; #{concat}' %>${nl}a: 1${nl}`, `<% x = "it's; @a" %>${nl}a: 1${nl}`, `<% x = 'say "a;b"' %>${nl}a: 1${nl}`,
    `<% x = ENV["A"] %>${nl}<% y = x %>${nl}<% x ||= ENV.fetch("B", "c") %>${nl}<% z = y ? ENV["C"].to_i : 5 %>${nl}<% n = Random.rand(5) %>${nl}a: 1${nl}`,
    `<% x = 1 %>${nl}<% x = "a" %>${nl}<% x = nil %>${nl}<%- y = Rails.env.production? -%>${nl}a: <%= x %>${nl}`,
    `<%# note${nl}concat(${R}) %>${nl}a: 1${nl}`, `<% # note %>${nl}a: 1${nl}`, `<%- # note -%>${nl}a: 1${nl}`, `<% # note${nl}# more %>${nl}a: 1${nl}`,
    `<% if ENV["A"] %>${nl}a: 1${nl}<% # note${nl}end %>${nl}`,
  ]) assert.equal(lostCoverage(text, "manifest"), null, text);
});

test("a value inside a quoted string still open at the end of its line is lost coverage, and a file read as written with one is unread", () => {
  const nl = "\n", hide = `!!str kind: Pod${nl}!!str apiVersion: v1${nl}# "${nl}`;
  const open = /an output tag inside a quoted string still open at the end of its line, at line (\d+)/;
  // A value that prints the quote (`x": 1`) ends the string there, and the lines after it are keys.
  for (const [text, line] of [
    [`{{/* c */}}${nl}{{- if .Values.a }}${nl}"{{ .Values.c }}${nl}${hide}{{- end }}${nl}`, 3],
    [`{% if m %}${nl}"{{ c | quote }}${nl}${hide}{% endif %}${nl}`, 2],
    [`{% if m %}${nl}'{{ c | quote }}${nl}!!str kind: Pod${nl}!!str apiVersion: v1${nl}# '${nl}{% endif %}${nl}`, 2],
    [`{{/* c */}}${nl}a:${nl}  "x${nl}  w {{ .Values.c }}${nl}  y"${nl}`, 4],
    [`"{{ .Values.c }}${nl}${hide}`, 1],
  ]) assert.equal(open.exec(lostCoverage(text, "manifest") ?? "null")?.[1], String(line), text);
  // Only with ERB's tags taken out: with Jinja's comment taken out too, the string ends on the value's
  // line. And only with Jinja's: Go renders the value a raw block holds, and an ERB comment as text.
  const erb = `"<%= ENV['V'] %>{#${nl}!!str kind: Pod${nl}!!str apiVersion: v1${nl}# #}"${nl}`;
  const go = `# {% raw %}${nl}'w {{ .Values.c }}<%#${nl}!!str kind: Pod${nl}!!str apiVersion: v1${nl}# %>'${nl}# {% endraw %}${nl}`;
  assert.equal(open.exec(lostCoverage(erb, "manifest") ?? "null")?.[1], "1");
  assert.equal(open.exec(lostCoverage(go, "manifest") ?? "null")?.[1], "2");
  // And only with all the tags taken out: each engine's reading ends the string at a quote the other's
  // tag holds.
  assert.equal(open.exec(lostCoverage(`a: "w <%= '"' %> {{ '"' }}${nl}  z"${nl}`, "manifest") ?? "null")?.[1], "1");
  // Read as written, each is a string: so it is not read, and is lost coverage.
  for (const text of [`"{{ .Values.c }}${nl}${hide}`, erb, go]) {
    const { docs, unread } = yamlDocs(text);
    assert.deepEqual(docs, []);
    assert.match(unread ?? "null", /a value inside a quoted string that a quote the value prints would end, with YAML after it/);
    assert.match(unreadFile("f.yaml", text, unread, "manifest").lost ?? "null", open);
  }
  for (const text of [
    `{{/* c */}}${nl}{{- if .Values.a }}${nl}a: "{{ .Values.c }}"${nl}{{- end }}${nl}`, `{{/* c */}}${nl}a: "x${nl}  y"${nl}b: {{ .Values.c }}${nl}`,
    `{{/* c */}}${nl}a: "x${nl}  {{ .Values.c }} y"${nl}`, `{{/* c */}}${nl}a: |${nl}  "{{ .Values.c }}${nl}  y${nl}`, `a: 'x {{ c | int }}'${nl}`,
  ]) assert.equal(lostCoverage(text, "manifest"), null, text);
  // The first of two such values is named.
  assert.equal(open.exec(lostCoverage(`a: "w {{ .Values.c }}${nl}  y"${nl}b: "w {{ .Values.d }}${nl}  y"${nl}`, "manifest") ?? "null")?.[1], "1");
  // A tag found hidden there is no reason to read the file as written.
  assert.match(yamlDocs(`a: "w {{ .Values.c }} {# <% x %> #}${nl}  y"${nl}`).unread ?? "null", /quoted string/);
  // Closed on its line, or with no value in it, a quoted string is read as written, and so is a
  // document a check reads as written (a manifest, or one with a `spec`), whatever its strings hold.
  assert.equal(yamlDocs(`spec:${nl}  a: "w {{ .Values.c }}${nl}    y"${nl}`).unread, null);
  assert.deepEqual(yamlDocs(`kind: ConfigMap${nl}apiVersion: v1${nl}data:${nl}  a: "w {{ .Values.c }}${nl}    y"${nl}`), {
    docs: [{ kind: "ConfigMap", apiVersion: "v1", data: { a: "w {{ .Values.c }} y" } }], unread: null,
  });
  assert.match(yamlDocs(`kind: ConfigMap${nl}data:${nl}  a: "w {{ .Values.c }}${nl}    y"${nl}`).unread ?? "null", /quoted string/);
  assert.match(yamlDocs(`apiVersion: v1${nl}data:${nl}  a: "w {{ .Values.c }}${nl}    y"${nl}`).unread ?? "null", /quoted string/);
  for (const text of [
    `run: "echo \${{ github.sha }}"${nl}`, `a: "x${nl}  \${{ github.sha }} y"${nl}`, `a: "x${nl}  y"${nl}`, `a: "{{ x"${nl}`,
    `a: x {{ .Values.c }}${nl}b: "x${nl}  y"${nl}`, `a: "w {{ .Values.c }}${nl}  y"${nl}b: '{{ x'${nl}`,
  ]) {
    assert.equal(yamlDocs(text).unread, null, text);
  }
});

test("a value inside a quoted string in a flow collection or a key, and one in a file with a tag that renders though it does not close, are lost", () => {
  const nl = "\n", hide = `!!str kind: Pod${nl}!!str apiVersion: v1${nl}# "${nl}`;
  const why = (text) => /an output tag inside a quoted string (.*), at line (\d+)$/.exec(lostCoverage(text, "manifest") ?? "null")?.slice(1).join(" | ");
  // A value that prints `x", "kind": "Pod` closes the string inside the mapping, and adds keys to it.
  assert.equal(why(`{{/* c */}}${nl}{{- if .Values.a }}${nl}{"a": "{{ .Values.c }}"}${nl}{{- end }}${nl}`), "in a flow collection | 3");
  assert.equal(why(`{{/* c */}}${nl}a: "w {{ .Values.c }}${nl}  y"${nl}`), "still open at the end of its line | 2");
  // Read as written, each is a string, or a key: so it is not read. A key that prints `kind": Pod #`
  // is the key `kind`.
  for (const text of [
    `{"a": "{{ .Values.c }}"}${nl}`, `b:${nl}  {"a": "{{ .Values.c }}"}${nl}`, `b: ["{{ .Values.c }}"]${nl}`, `b: [{a: 'w {{ c | quote }}'}]${nl}`,
    `"{{ .Values.a }}": x${nl}"{{ .Values.b }}": y${nl}`, `a:${nl}  'w <%= ENV["A"] %>': x${nl}`, `a: {k: "$<%= ENV['A'] %>"}${nl}`,
  ]) {
    const { docs, unread } = yamlDocs(text);
    assert.deepEqual(docs, [], text);
    assert.match(unread ?? "null", /a value inside a quoted string that a quote the value prints would end/, text);
    assert.notEqual(unreadFile("f.yaml", text, unread, "manifest").lost, null, text);
  }
  // On its own line in a block mapping or list, a value that prints a quote leaves no more than a
  // comment after it; in a file GitHub reads, GitHub fills in `${{ }}` after reading the YAML.
  for (const text of [`a: "{{ .Values.c }}"${nl}`, `- '{{ .Values.c }}'${nl}`]) assert.equal(yamlDocs(text).unread, null, text);
  for (const text of [`with: { k: "\${{ secrets.X }}" }${nl}`, `"\${{ github.sha }}": x${nl}`]) {
    assert.equal(yamlDocs(text, { file: ".github/workflows/ci.yml" }).unread, null, text);
    assert.match(yamlDocs(text).unread ?? "null", /^a template with a value/, text);
  }
  // ERB prints what follows an open `<%` as text, and Jinja prints one inside a raw block as text: each
  // renders the file, so it is read whole, with that tag as text. Go and Jinja render none outside a
  // raw block.
  for (const text of [
    `a: "<%= ENV['C'] %> <% x${nl}  y"${nl}`,
    `"w <%= ENV['V'] %>${nl}${hide}# <% x = 1${nl}`, `"w {{ .Values.c }}${nl}${hide}# {% raw %}{{ x {% endraw %}${nl}`,
    `"w {{ .Values.c }}${nl}${hide}# {%- raw -%} {# x${nl}`, `"w {{ .Values.c }}${nl}${hide}# {% endraw %}{% raw %}{{ x${nl}`,
  ]) assert.match(yamlDocs(text).unread ?? "null", /quoted string/, text);
  for (const text of [
    `"w {{ .Values.c }}${nl}${hide}# {{ x${nl}`, `"w {{ .Values.c }}${nl}${hide}# {% raw %}{% endraw %}{{ x${nl}`,
    `"w {{ .Values.c }}${nl}${hide}# {% raw %} x {% endraw %} {% x${nl}`,
  ]) assert.equal(yamlDocs(text).unread, null, text);
  // A container's `env` may be set in a fragment with no `kind`, so for the manifest contract it is
  // what could be held.
  for (const text of [
    `{{/* c */}}${nl}containers:${nl}- env:${nl}  - name: A${nl}{{- range .Values.env }}${nl}  - name: {{ .name | quote }}${nl}{{- end }}${nl}`,
    `{{/* c */}}${nl}{{- if .Values.a }}${nl}env:${nl}- name: A${nl}{{- end }}${nl}`, `{{/* c */}}${nl}{{- if .Values.a }}${nl}envFrom:${nl}- secretRef: {}${nl}{{- end }}${nl}`,
    `{{/* c */}}${nl}{{- if .Values.a }}${nl}? !!str env${nl}: []${nl}{{- end }}${nl}`,
  ]) {
    assert.match(lostCoverage(text, "env") ?? "null", /^it (names|has the key)/, text);
    assert.equal(lostCoverage(text, "manifest"), null, text);
  }
  for (const key of ["env", "envFrom", "containers"]) {
    assert.equal(lostCoverage(`{{/* c */}}${nl}{{- if .Values.a }}${nl}${key}: []${nl}{{- end }}${nl}`, "env"), "it names `env:`, `envFrom:` or `containers:`");
  }
  assert.equal(lostCoverage(`{{/* c */}}${nl}{{- if .Values.a }}${nl}environment: []${nl}{{- end }}${nl}`, "env"), null);
});

test("a value outside quotes in a flow collection is lost, a document a check reads as written exempts only itself, and only GitHub's own expressions are GitHub's", () => {
  const nl = "\n";
  // A value that prints `x, kind: Pod, apiVersion: v1` ends its entry, and adds keys to the mapping.
  for (const [text, line] of [
    [`{{/* c */}}${nl}{{- if .Values.a }}${nl}x: {a: {{ .Values.c }}}${nl}{{- end }}${nl}`, 3], [`{{/* c */}}${nl}x: {a: w {{ .Values.c }}}${nl}`, 2],
    [`{{/* c */}}${nl}x: [{{ .Values.c }}]${nl}`, 2], [`x: {a: <%= ENV["C"] %>}${nl}`, 1], [`a: 1${nl}x: [b, {c: <%= ENV["C"] %>}]${nl}`, 2],
    [`{{/* c */}}${nl}x: {a: w {{ .Values.c }}${nl}  y}${nl}`, 2],
  ]) assert.equal(lostCoverage(text, "manifest"), `an output tag in a flow collection, at line ${line}`, text);
  assert.equal(yamlDocs(`x: [a, b <%= c %>]${nl}`).unread, "a template with a value in a flow collection that a comma or bracket the value prints would add to, so it is not YAML until it is rendered");
  // In a block mapping or list a plain value stays one line's value.
  for (const text of [`{{/* c */}}${nl}a: {{ .Values.c }}${nl}`, `{{/* c */}}${nl}- w {{ .Values.c }}${nl}`, `a: <%= ENV["C"] %>${nl}b: [1, 2]${nl}`]) {
    assert.equal(lostCoverage(text, "manifest"), null, text);
  }
  assert.equal(yamlDocs(`a: <%= c %>${nl}b: [1, 2]${nl}`).unread, null);
  for (const text of [`w <%= c %>: v${nl}`, `w <%= c %>: v${nl}b: "x"${nl}`]) assert.equal(yamlDocs(text).unread, null, text);
  // A manifest, or a document with a `spec`, is read as written, but only it: the other documents in
  // the file are judged.
  for (const text of [
    `kind: ConfigMap${nl}apiVersion: v1${nl}---${nl}a: "{{ .Values.c }}${nl}  y"${nl}`, `spec: {}${nl}---${nl}a: "{{ .Values.c }}${nl}  y"${nl}`,
    `a: "{{ .Values.c }}${nl}  y"${nl}---${nl}kind: ConfigMap${nl}apiVersion: v1${nl}`, `spec: {}${nl}---${nl}a: {b: <%= c %>}${nl}`,
  ]) {
    assert.match(yamlDocs(text).unread ?? "null", /^a template with a value (inside a quoted string|in a flow collection)/, text);
    assert.notEqual(unreadFile("f.yaml", text, yamlDocs(text).unread, "manifest").lost, null, text);
  }
  for (const text of [
    `kind: ConfigMap${nl}apiVersion: v1${nl}data:${nl}  a: "{{ .Values.c }}${nl}    y"${nl}`, `spec:${nl}  a: "{{ .Values.c }}${nl}    y"${nl}---${nl}spec: {b: <%= c %>}${nl}`,
  ]) assert.equal(yamlDocs(text).unread, null, text);
  // GitHub's `${{ }}` starts with a context or a function; Go and Jinja print the `$` of one that does
  // not, in a workflow too.
  const workflow = { file: ".github/workflows/ci.yml" };
  for (const text of [
    `a: "w \${{ .Values.c }}${nl}  y"${nl}`, `{"a": "\${{ .Values.c }}"}${nl}`, `{"a": "\${{ c | e }}"}${nl}`, `{"a": "\${{ join "," .Values.x }}"}${nl}`,
    `{"a": "\${{ env.A | e }}"}${nl}`, `{"a": "\${{ github }}"}${nl}`,
  ]) {
    assert.match(yamlDocs(text).unread ?? "null", /^a template with a value/, text);
    assert.match(yamlDocs(text, workflow).unread ?? "null", /^a template with a value/, text);
  }
  for (const text of [
    `with: { k: "\${{ secrets.X }}" }${nl}`, `"\${{ github.sha }}": x${nl}`, `with: { k: "\${{ inputs.a || 'b' }}" }${nl}`, `with: { k: "\${{ matrix['os'] }}" }${nl}`,
    `if: \${{ success() }}${nl}with: { k: "\${{ !cancelled() && contains(github.ref, 'x') }}", f: "\${{ format('{0}', env.A) }}" }${nl}`,
  ]) {
    assert.equal(yamlDocs(text, workflow).unread, null, text);
    assert.match(yamlDocs(text).unread ?? "null", /^a template with a value/, text);
  }
});

// GitHub fills in `${{ }}` only in what it reads: a workflow, an action, or a file shaped as a workflow.
// In a Jinja or Ansible template `${{ vars.d }}` prints `$` and the value, which may close the quote it
// stands in and add keys.
test("`${{ }}` is GitHub's only in a file GitHub reads; elsewhere it is a value like any other", () => {
  const nl = "\n";
  const texts = [`a: {k: "\${{ env.c }}"}${nl}`, `a: "\${{ vars.d }}${nl}  b"${nl}`, `with: { k: "\${{ inputs.a || 'b' }}" }${nl}`];
  const github = [".github/workflows/ci.yml", ".github/workflows/sub/ci.yaml", ".github/actions/setup/action.yml", ".github\\workflows\\ci.yml"];
  const other = ["", "deploy/vars.yml", "templates/.github/workflows/ci.yml", ".github/ISSUE_TEMPLATE/bug.yml", ".github/dependabot.yml", ".githubx/workflows/ci.yml", "github/workflows/ci.yml"];
  // Where a file shaped as a workflow is one: in a `.github`, `.gitea` or `.forgejo` directory at
  // any depth, a whole path segment.
  const workflowDirs = [".forgejo/workflows/w.yml", ".gitea/workflows/w.yml", "themes/core/.github/workflows/w.yml", ".github/skills/a/w.yml", "a\\.gitea\\w.yml"];
  const elsewhere = ["", "testdata/w.yml", "config/ci.yml", "ci/w.yml", ".githubx/w.yml", "x.github/w.yml", "a/.forgejox/w.yml", ".Forgejo/w.yml", ".forgejo", "a/.gitea", "github/w.yml"];
  const wf = workflowDirs[0];
  for (const text of texts) {
    for (const file of github) assert.equal(yamlDocs(text, { file }).unread, null, `${file}: ${text}`);
    for (const file of other) {
      const { unread } = yamlDocs(text, { file });
      assert.match(unread ?? "null", /^a template with a value (inside a quoted string|in a flow collection)/, `${file}: ${text}`);
      assert.notEqual(unreadFile(file, text, unread, "manifest").lost, null, `${file}: ${text}`);
      assert.notEqual(unreadFile(file, text, unread, "irsa").lost, null, `${file}: ${text}`);
    }
    // A file shaped as a workflow, one document whose mapping has the keys `on` and `jobs`, however
    // the keys are spelled, in a workflow directory; anywhere else it is a template like any other.
    for (const head of [`on: push${nl}jobs:${nl}  b: 1${nl}`, `"on": push${nl}'jobs' :${nl}  b: 1${nl}`, `---${nl}? on${nl}: push${nl}"\\x6aobs": {}${nl}`]) {
      for (const file of workflowDirs) assert.equal(yamlDocs(head + text, { file }).unread, null, `${file}: ${head + text}`);
      for (const file of elsewhere) {
        const { unread } = yamlDocs(head + text, { file });
        assert.match(unread ?? "null", /^a template with a value/, `${file}: ${head + text}`);
        assert.notEqual(unreadFile(file, head + text, unread, "manifest").lost, null, `${file}: ${head + text}`);
        assert.notEqual(unreadFile(file, head + text, unread, "irsa").lost, null, `${file}: ${head + text}`);
      }
    }
    // Keys as YAML reads them: under YAML 1.1 `on` is `true`, no workflow's key, so the file is judged.
    for (const head of [`on: push${nl}`, `jobs:${nl}  b: 1${nl}`, `x:${nl}  on: push${nl}  jobs: 1${nl}`, `# on: push${nl}# jobs: 1${nl}`, `onx: push${nl}jobsy: 1${nl}`, `%YAML 1.1${nl}---${nl}on: push${nl}jobs: {}${nl}`]) {
      assert.match(yamlDocs(head + text, { file: wf }).unread ?? "null", /^a template with a value/, head + text);
    }
    // Asked of the parsed document, not the text: a workflow's keys in another document of the file,
    // before or after, are not this document's.
    for (const file of [`on: push${nl}jobs: {}${nl}---${nl}${text}`, `${text}---${nl}on: push${nl}jobs: {}${nl}`]) {
      assert.match(yamlDocs(file, { file: wf }).unread ?? "null", /^a template with a value/, file);
      assert.notEqual(lostCoverage(file, "manifest"), null, file);
    }
  }
  // `on:` and `jobs:` lines inside a quoted string are text in it: the document is that string, and
  // a value that ends the quote prints keys after it.
  const inQuote = `"\${{ vars.d }}${nl}on: x${nl}jobs: y${nl}"${nl}`;
  assert.match(yamlDocs(inQuote, { file: wf }).unread ?? "null", /^a template with a value inside a quoted string/);
  assert.notEqual(lostCoverage(inQuote, "manifest"), null);
  assert.equal(yamlDocs(inQuote, { file: ".github/workflows/ci.yml" }).unread, null);
  // Shaped as a workflow outside a workflow directory, a value that prints `"}`, a line break and
  // `---` starts a document of its own, which Jinja renders.
  const shaped = `on: push${nl}jobs:${nl}  b:${nl}    with: { k: "\${{ vars.d }}" }${nl}`;
  for (const file of ["config/ci.yml", "ci/deploy.yml"]) {
    const { unread } = yamlDocs(shaped, { file });
    assert.match(unread ?? "null", /^a template with a value inside a quoted string/, file);
    assert.notEqual(unreadFile(file, shaped, unread, "manifest").lost, null, file);
  }
  for (const file of [".github/workflows/ci.yml", ...workflowDirs]) assert.equal(yamlDocs(shaped, { file }).unread, null, file);
  // A number-only value where a key could start is set aside and the file judged again: GitHub's
  // `${{ }}` is text in that reading too.
  for (const text of [`- kind<%= ENV["C"].to_i %>: x${nl}- with: { k: "\${{ secrets.X }}" }${nl}`, `steps:${nl}  - kind{{ .Values.c | int }}: x${nl}  - with: { k: "\${{ secrets.X }}" }${nl}`]) {
    assert.equal(yamlDocs(text, { file: ".github/workflows/ci.yml" }).unread, null, text);
    assert.match(yamlDocs(text).unread ?? "null", /^a template with a value inside a quoted string/, text);
  }
  // A workflow's own `${{ github.sha }}`, in a command or a plain scalar, is read where it is.
  for (const text of [`steps:${nl}  - run: echo "\${{ github.sha }}"${nl}`, `steps:${nl}  - with:${nl}      ref: \${{ github.sha }}${nl}`]) {
    for (const file of [...github, ...other]) assert.equal(yamlDocs(text, { file }).unread, null, `${file}: ${text}`);
  }
});

test("a value that prints only a number is no value a quote or comma could come from, in the shapes known to print one", () => {
  const nl = "\n";
  const lost = (text) => lostCoverage(text, "manifest");
  // Mastodon's config/sidekiq.yml: read as written each is text in a string, but not one a quote ends.
  const sidekiq = `:schedule:${nl}  a:${nl}    cron: '<%= Random.rand(0..59) %> <%= Random.rand(3..5) %> * * *'${nl}  b:${nl}    every: ['6h', first_in: '<%= Random.rand(5..60) %> minutes']${nl}`;
  assert.equal(lost(sidekiq), null);
  assert.equal(lostCoverage(sidekiq, "irsa"), null);
  assert.match(yamlDocs(sidekiq).unread, /^a template with a value inside a quoted string/);
  assert.match(yamlDocs(`a: [<%= Random.rand(5) %>]${nl}`).unread, /^a template with a value in a flow collection/);
  assert.match(yamlDocs(`a: "<%= Random.rand(5) %>${nl}  b"${nl}`).unread, /^a template with a value inside a quoted string/);
  for (const text of [
    sidekiq, `a: [<%= Random.rand(5) %>]${nl}`, `a: [<%= Random.rand(-5...60) %>]${nl}`, `a: [<%= Random.rand( 1 .. 2 ) %>]${nl}`, `a: [<%= Random.rand(-60..-5) %>]${nl}`, `a: [<%== Random.rand(5) -%>]${nl}`,
    `a: [<%= ENV["X"].to_i %>]${nl}`, `a: [<%= ENV.fetch("X", 5).to_i %>]${nl}`, `a: [<%= ENV.fetch('X', "5") .to_i %>]${nl}`,
    `a: [<%= ENV.fetch("X", 'y') .to_i %>]${nl}`, `a: [<%= ENV.fetch("X").to_i %>]${nl}`, `a: [<%= ENV [ 'X' ] .to_i %>]${nl}`,
    `{{/* c */}}${nl}a: [{{ .Values.c | int }}]${nl}`, `a: ['{{ c | int }}', b]${nl}`, `a: ['{{ (c ~ d) | int }}', b]${nl}`, `a: ['{{ c[0] | int }}', b]${nl}`,
    `{{/* c */}}${nl}a: ['{{ .Values.b | default "'" | int }}']${nl}`, `{{/* c */}}${nl}a: [{{- .Values.c | int -}}]${nl}`,
    `b: [{a: 'w {{ c | int }}'}]${nl}`,
  ]) {
    assert.equal(lost(text), null, text);
    assert.equal(unreadFile("f.yaml", text, yamlDocs(text).unread, "manifest").lost, null, text);
  }
  // In a block mapping it is a one-line value; a local given one is not a number to the rule.
  assert.equal(lost(`a: <%= Random.rand(5) %>${nl}`), null);
  assert.equal(lost(`<% n = Random.rand(5) %>${nl}a: [<%= n %>]${nl}`), "an output tag in a flow collection, at line 2");
  // Anything else, or more than the shape, is a value as before.
  for (const text of [
    `a: [<%= ENV["X"] %>]${nl}`, `a: [<%= ENV["X"].to_i.to_s + ENV["Y"] %>]${nl}`, `a: [<%= ENV["X"].to_i + 1 %>]${nl}`, `a: [<%= ENV.fetch("X") { 5 }.to_i %>]${nl}`,
    `a: [<%= ENV.fetch("X", 5, 6).to_i %>]${nl}`, `a: [<%= ENV.fetch("X", "#{5}").to_i %>]${nl}`, `a: [<%= ENV.fetch("X", 5).to_s %>]${nl}`, `a: [<%= ENV["X"]&.to_i.to_s %>]${nl}`, `a: [<%= ENV["X"]&.to_i %>]${nl}`,
    `a: [<%= ENV.fetch("X", 5.5).to_i %>]${nl}`, `a: [<%= ENV["C"] ? ENV["Y"] : ENV["X"].to_i %>]${nl}`,
  ]) assert.equal(lost(text), "an output tag in a flow collection, at line 1", text);
  for (const text of [
    `{{/* c */}}${nl}a: ['{{ "x" ~ .Values.b | int }}']${nl}`, `{{/* c */}}${nl}a: ['{{ "x" + .Values.b | int }}']${nl}`, `{{/* c */}}${nl}a: ['{{ "x" if .Values.b else "y" | int }}']${nl}`,
    `{{/* c */}}${nl}a: ['{{ .Values.b == "x" | int }}']${nl}`, `{{/* c */}}${nl}a: ['{{ .Values.b) | int }}']${nl}`, `{{/* c */}}${nl}a: ['{{ .Values.b] | int }}']${nl}`,
    `{{/* c */}}${nl}a: ['{{ .Values.b, .Values.c | int }}']${nl}`, `{{/* c */}}${nl}a: ['{{ int .Values.b }}']${nl}`, `{{/* c */}}${nl}a: ['{{ .Values.b | quote }}']${nl}`,
    `{{/* c */}}${nl}a: ['{{ .Values.b | int | quote }}']${nl}`, `{{/* c */}}${nl}a: ['{{ .Values.b }}{{ .Values.c | int }}']${nl}`, `{{/* c */}}${nl}a: ['{{ "x" | toString | int ~ "'" }}']${nl}`,
  ]) assert.equal(lost(text), "an output tag inside a quoted string in a flow collection, at line 2", text);
  // A raw block's tag Jinja prints as it stands, quote and all.
  assert.equal(lost(`a: ['{{ c | int }}', b]${nl}{% raw %}x: ['{{ "'" | int }}']{% endraw %}${nl}`), "an output tag inside a quoted string in a flow collection, at line 2");
  // Only `Random.rand`, given a literal: `rand` may be a helper, and anything else may be anything.
  for (const text of [
    `a: <%= rand(5) %>${nl}`, `a: <%= Random.rand(n) %>${nl}`, `a: <%= Random.rand(5.0) %>${nl}`, `a: <%= Random.rand(5..60) + "x" %>${nl}`, `a: <%= Random.rand %>${nl}`,
    `a: <%= Random.rand() %>${nl}`, `a: <%= Random.rand(5..n) %>${nl}`, `a: <%= Random.rand(5,6) %>${nl}`, `a: <%= x.Random.rand(5) %>${nl}`, `a: <%= Random.rand(5).x %>${nl}`,
  ]) assert.equal(lost(text), "an output tag that may print a block of lines, at line 1", text);
});

test("a value outside quotes in a key, or where a key could start, is lost when the text before it starts a key a check reads", () => {
  const nl = "\n";
  // A value that prints `: Pod` makes the text before it on its line a key: `kind{{ c }}` is `kind:`.
  for (const [text, line] of [
    [`{{/* c */}}${nl}{{- if .Values.a }}${nl}kind{{ .Values.c }}${nl}apiVersion{{ .Values.d }}${nl}{{- end }}${nl}`, 3],
    [`{{/* c */}}${nl}kind{{ .Values.c }}${nl}apiVersion{{ .Values.d }}${nl}`, 2], [`kind<%= ENV["C"] %>${nl}apiVersion<%= ENV["D"] %>${nl}`, 1],
    [`kind{{ c | quote }}${nl}`, 1], [`{{/* c */}}${nl}a:${nl}- {{ .Values.c }}${nl}`, 3], [`{{/* c */}}${nl}a:${nl}  kind{{ .Values.c }}${nl}`, 3],
    [`a:${nl}- ki<%= ENV["C"] %>${nl}`, 2], [`a:${nl}- kind <%= ENV["C"] %>${nl}`, 2], [`- env<%= ENV["C"] %>${nl}`, 1], [`- eks.amazonaws.com/<%= ENV["C"] %>${nl}`, 1],
    [`- w<%= ENV["C"] %><%= ENV["D"] %>${nl}`, 1], [`a: x${nl}  kind<%= ENV["C"] %>${nl}`, 2], [`? x${nl}: kind<%= ENV["C"] %>${nl}`, 2], [`--- <%= ENV["C"] %>${nl}`, 1],
  ]) assert.equal(lostCoverage(text, "manifest"), `an output tag where a key could start, at line ${line}`, text);
  // Not on a mapping's value's own line, which a colon makes no YAML; nor after text no such key
  // starts with; nor a value that prints only a number.
  for (const text of [
    `{{/* c */}}${nl}a: kind{{ .Values.c }}${nl}`, `{{/* c */}}${nl}- w {{ .Values.c }}${nl}`, `{{/* c */}}${nl}- --name={{ .Values.c }}${nl}`, `- kind x<%= ENV["C"] %>${nl}`,
    `- kindx<%= ENV["C"] %>${nl}`, `{{/* c */}}${nl}- {{ .Values.c | int }}${nl}`, `{{/* c */}}${nl}a:${nl}  w {{ .Values.c }}${nl}`, `- a: <%= ENV["C"] %>${nl}`,
    `a: !!str <%= ENV["C"] %>${nl}`, `- kin <%= ENV["C"] %>${nl}`, `{{/* c */}}${nl}a:${nl}  apiVersio {{ .Values.c }}${nl}`,
  ]) assert.equal(lostCoverage(text, "manifest"), null, text);
  // Read as written such a file holds the key as written, not as rendered.
  const why = "a template with a value in a key, or where a colon the value prints would start one, so it is not YAML until it is rendered";
  for (const text of [`kind<%= ENV["C"] %>${nl}apiVersion<%= ENV["D"] %>${nl}`, `kind{{ c }}: x${nl}`, `<%= Rails.env %>:${nl}  a: 1${nl}`, `a:${nl}- <%= c %>${nl}`,
    `kind<%= ENV["C"].to_i %>: x${nl}apiVersion<%= c %>: y${nl}`, `kind<%= ENV["C"]&.to_i %>: Pod${nl}apiVersion<%= ENV["D"]&.to_i %>: v1${nl}`]) {
    assert.equal(yamlDocs(text).unread, why, text);
    assert.notEqual(unreadFile("f.yaml", text, why, "manifest").lost, null, text);
  }
  // Nor where the value prints only a number.
  for (const text of [`w <%= c %>: v${nl}`, `- w <%= c %>${nl}`, `a: kind<%= c %>${nl}`, `kind: Pod${nl}apiVersion: v1${nl}a:${nl}- <%= c %>${nl}`,
    `kind{{ .Values.c | int }}: x${nl}`, `- kind<%= ENV["C"].to_i %>${nl}`, `kind: Pod${nl}apiVersion: v1${nl}a:${nl}- <%= c %>${nl}---${nl}kind<%= ENV["C"].to_i %>: x${nl}`]) {
    assert.equal(yamlDocs(text).unread, null, text);
  }
});
