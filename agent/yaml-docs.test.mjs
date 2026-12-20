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
  const r = yamlDocs('default: &default\n  pool: <%= ENV.fetch("RAILS_MAX_THREADS") { 5 } %>\n<%= Rails.env %>:\n  <<: *default\n');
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
    '<% user = ENV["USER"] %>\n<%# a comment %>\ndefault:\n  <% if x %>\n  ssl: true\n  <% end %>\n',
    "<%- if x -%>\na: 1\n<%- end -%>\n",
    "{{- if .Values.enabled }}\nreplicas: {{ .Values.replicas }}\n{{- end }}\n{{/* a note */}}\n{{ $x := .Values.y }}\n",
    "{% if x %}\na: {{ x }}\n{% endif %}\n{# note #}\n",
    "list:\n  - {{ .Values.item }}\n  - <%= item %>\n",
    'fixes:\n  - id: 1\n    explanation: "unclosed\n',
    "kind: Deployment\nbroken: [\n",
    "a: <%%= literal %>\n",
    "# kind: Deployment and nothing else\nx: 1\n",
    "a:\n  - <%= k %> # note: a colon in a comment\n",
    "{{- end -}}\n{{- else -}}\n",
  ]) assert.equal(lostCoverage(text, "manifest"), null, text);
  // For the IAM check, a manifest without the annotation is nothing it reads.
  assert.equal(lostCoverage("apiVersion: v1\nkind: ServiceAccount\nmetadata:\n  name: {{ .Values.name }}\n", "irsa"), null);
});

test("an unread file that names what the check reads, or a tag in it could write it, is lost coverage", () => {
  const cases = [
    ["apiVersion: apps/v1\nkind: Deployment\n bad: b\n", /names `kind:` and `apiVersion:`/],
    ['{"apiVersion": "v1", "kind": "Pod",\n', /names `kind:` and `apiVersion:`/],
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
  ];
  for (const [text, why] of cases) assert.match(lostCoverage(text, "manifest") ?? "null", why, text);
  assert.match(lostCoverage("metadata:\n  annotations:\n    eks.amazonaws.com/role-arn: <%= arn %>\n", "irsa"), /names the IRSA role annotation/);
  assert.match(lostCoverage("metadata:\n  annotations:\n    {{ toYaml .Values.annotations }}\n", "irsa"), /an output tag alone/);
});

test("the unread line leads with the two counts, and says nothing was missed when nothing could be", () => {
  const db = unreadFile("config/database.yml", "a:\n  <% if x %>\n  b: 1\n  <% end %>\n", "an ERB template, which is not YAML until it is rendered", "manifest");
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
// milliseconds, not the minute a scan of the line for each tag took.
test("sorting an unread file is linear in its size and its tags", () => {
  for (const text of ["a: {{ .x }}\n".repeat(45000), `a: ${"{{ .x }} ".repeat(58000)}\n`, `a: ${"{{.x}}".repeat(85000)}\n`, "<%= k %>: 1\n".repeat(45000), `a: "${":".repeat(500000)}" {{ .x }}\n`]) {
    const t = Date.now();
    lostCoverage(text, "manifest");
    assert.ok(Date.now() - t < 1500, `${Date.now() - t} ms for ${text.slice(0, 20)}…`);
  }
});
