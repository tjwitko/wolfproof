import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, mkdirSync, rmSync } from "fs";
import { tmpdir } from "os";
import path from "path";

import { checkManifestContract, manifestContractFailures } from "./manifest-contract.mjs";

function run(files, fn) {
  const dir = mkdtempSync(path.join(tmpdir(), "contract-"));
  for (const [rel, contents] of Object.entries(files)) {
    const full = path.join(dir, rel);
    mkdirSync(path.dirname(full), { recursive: true });
    writeFileSync(full, contents);
  }
  try {
    return fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

const deployment = (envNames) =>
  "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: svc\nspec:\n  template:\n    spec:\n" +
  "      containers:\n      - name: svc\n        image: svc:latest\n" +
  (envNames.length ? "        env:\n" + envNames.map((n) => `        - name: ${n}\n          value: "x"\n`).join("") : "");

// The failure this exists for: a webhook receiver authenticated both routes, passed the auth gate,
// and served every stored callback to an unauthenticated request because its Deployment never set
// SUPPORT_API_KEY. Each artifact was correct alone; the defect lived only in the gap.
test("a variable the code requires and no manifest supplies is a failure", () => {
  const { failures } = run(
    {
      "src/main.py": 'import os\nS3 = os.getenv("S3_BUCKET")\nKEY = os.getenv("SUPPORT_API_KEY")\n',
      "k8s/deployment.yaml": deployment(["S3_BUCKET"]),
    },
    manifestContractFailures
  );
  assert.equal(failures.length, 1);
  assert.match(failures[0], /SUPPORT_API_KEY/);
  assert.doesNotMatch(failures[0], /S3_BUCKET \(/, "the supplied one is not reported");
});

test("a fully supplied contract passes", () => {
  const { failures } = run(
    {
      "src/main.py": 'import os\nS3 = os.getenv("S3_BUCKET")\nKEY = os.environ["API_KEY"]\n',
      "k8s/deployment.yaml": deployment(["S3_BUCKET", "API_KEY"]),
    },
    manifestContractFailures
  );
  assert.deepEqual(failures, []);
});

// A default means the variable is optional by construction, so its absence is not a contract gap.
test("a read with a default is not required", () => {
  const { failures } = run(
    {
      "src/main.py": 'import os\nREGION = os.getenv("MY_REGION", "us-east-1")\n',
      "k8s/deployment.yaml": deployment([]),
    },
    manifestContractFailures
  );
  assert.deepEqual(failures, []);
});

// `- name:` also appears on containers, volumes and ports. Matching it as text rather than walking
// the parsed document would treat the container's own name as a supplied variable and hide a gap.
test("a container name is not mistaken for an environment variable", () => {
  const { missing } = run(
    {
      "src/main.py": 'import os\nX = os.getenv("svc")\nY = os.getenv("REAL_VAR")\n',
      "k8s/deployment.yaml": deployment([]),
    },
    checkManifestContract
  );
  assert.deepEqual(missing.map((m) => m.name), ["REAL_VAR"]);
});

// Workloads are declared through Terraform's kubernetes provider as often as through YAML in these
// projects, sometimes both in one repo.
test("a Terraform-declared workload counts as supplying its env", () => {
  const { failures } = run(
    {
      "app/main.py": 'import os\nDB = os.getenv("DATABASE_URL")\n',
      "terraform/k8s.tf":
        'resource "kubernetes_deployment" "svc" {\n  spec {\n    template {\n      spec {\n' +
        "        container {\n          env {\n            name  = \"DATABASE_URL\"\n" +
        '            value = "postgres://..."\n          }\n        }\n      }\n    }\n  }\n}\n',
    },
    manifestContractFailures
  );
  assert.deepEqual(failures, []);
});

// envFrom pulls a whole ConfigMap or Secret whose keys are not in the manifest. An undetermined
// answer is an advisory, never a pass -- every silent-success bug in this stack came from a check
// that could not run saying nothing.
test("envFrom makes the contract unknowable, and it says so", () => {
  const { failures, advisories } = run(
    {
      "src/main.py": 'import os\nK = os.getenv("SOME_KEY")\n',
      "k8s/deployment.yaml":
        "apiVersion: apps/v1\nkind: Deployment\nspec:\n  template:\n    spec:\n      containers:\n" +
        "      - name: svc\n        envFrom:\n        - secretRef:\n            name: app-secrets\n",
    },
    manifestContractFailures
  );
  assert.deepEqual(failures, []);
  assert.equal(advisories.length, 1);
  assert.match(advisories[0], /Secret\/app-secrets/);
});

test("no workload at all is reported, not passed", () => {
  const { failures, advisories } = run(
    { "src/main.py": 'import os\nK = os.getenv("SOME_KEY")\n' },
    manifestContractFailures
  );
  assert.deepEqual(failures, []);
  assert.match(advisories[0], /no Kubernetes workload was found/);
});

// Injected by the platform or by IRSA, not by the manifest author.
test("platform-provided variables are not reported as missing", () => {
  const { failures } = run(
    {
      "src/main.py":
        'import os\nR = os.getenv("AWS_REGION")\nA = os.getenv("AWS_ROLE_ARN")\nH = os.getenv("HOSTNAME")\n',
      "k8s/deployment.yaml": deployment([]),
    },
    manifestContractFailures
  );
  assert.deepEqual(failures, []);
});

// --- Helm templates ------------------------------------------------------------------------------
// A Helm chart parses as YAML but is not Kubernetes. `env:` followed by `{{- range ... }}` yields
// something that is not a list, and iterating it threw — which took the whole validation phase down
// with it, because a check that throws was not isolated from the others. Nothing may assume a shape.

const HELM_DEPLOYMENT =
  "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: {{ include \"app.fullname\" . }}\n" +
  "spec:\n  template:\n    spec:\n      containers:\n        - name: app\n" +
  "          env:\n            {{- range .Values.environment }}\n" +
  "            - name: {{ .name }}\n              value: {{ .value | quote }}\n" +
  "            {{- end }}\n";

test("a Helm template does not crash the check", () => {
  const { failures, advisories } = run(
    { "helm/templates/deployment.yaml": HELM_DEPLOYMENT, "src/main.py": 'K = os.getenv("SUPPORT_API_KEY")\n' },
    manifestContractFailures
  );
  assert.ok(Array.isArray(failures) && Array.isArray(advisories));
});

test("a container whose env is a scalar is skipped, not iterated", () => {
  const yaml =
    "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: d\n" +
    "spec:\n  template:\n    spec:\n      containers:\n        - name: app\n          env: {{ .Values.env }}\n";
  const { failures } = run({ "k8s/d.yaml": yaml, "src/main.py": 'K = os.getenv("KEY_X")\n' }, manifestContractFailures);
  assert.ok(Array.isArray(failures));
});

test("a containers list that is not a list is skipped", () => {
  const yaml =
    "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: d\n" +
    "spec:\n  template:\n    spec:\n      containers: {{ toYaml .Values.containers }}\n";
  const { failures } = run({ "k8s/d.yaml": yaml, "src/main.py": 'K = os.getenv("KEY_X")\n' }, manifestContractFailures);
  assert.ok(Array.isArray(failures));
});

// A real manifest alongside a Helm chart must still be read correctly.
test("a real manifest is still parsed when a Helm chart sits beside it", () => {
  const real =
    "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: d\n" +
    "spec:\n  template:\n    spec:\n      containers:\n        - name: app\n" +
    "          env:\n            - name: KEY_X\n              value: v\n";
  const { failures } = run(
    { "helm/templates/deployment.yaml": HELM_DEPLOYMENT, "k8s/d.yaml": real, "src/main.py": 'K = os.getenv("KEY_X")\n' },
    manifestContractFailures
  );
  assert.deepEqual(failures, [], "KEY_X is supplied by the real manifest");
});

// A test that SETS an environment variable is not the application requiring it. Tests only began
// appearing once the task asked for them, and the first suite to do so wrote
// `os.environ["WEBHOOK_SECRET"] = ...`, which was reported as two variables the manifests failed to
// supply — a false positive created by the deliverable improving.
test("os.environ[X] = v is an assignment, not a requirement", () => {
  const { failures } = run(
    {
      "tests/test_main.py": 'import os\nos.environ["WEBHOOK_SECRET"] = "s"\ndef test_x():\n    assert 1\n',
      "k8s/deployment.yaml":
        "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: d\nspec:\n  template:\n    spec:\n" +
        "      containers:\n        - name: c\n          env:\n            - name: OTHER\n              value: v\n",
    },
    manifestContractFailures
  );
  assert.deepEqual(failures, []);
});

test("a genuine read is still required, and a comparison is a read", () => {
  for (const src of ['S = os.environ["WEBHOOK_SECRET"]\n', 'if os.environ["WEBHOOK_SECRET"] == "x":\n    pass\n']) {
    const { failures } = run(
      {
        "app/main.py": src,
        "k8s/deployment.yaml":
          "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: d\nspec:\n  template:\n    spec:\n" +
          "      containers:\n        - name: c\n          env:\n            - name: OTHER\n              value: v\n",
      },
      manifestContractFailures
    );
    assert.equal(failures.length, 1, src);
    assert.match(failures[0], /WEBHOOK_SECRET/);
  }
});

// A Helm template supplied some variables and not others, depending on what the parser salvaged
// from `{{ .Values.x }}`. A file not read can only have supplied more, so with nothing missing the
// answer stands, and with something missing the answer is unknown, not "missing".
test("a variable set only in a Helm template nothing read is unknown, not missing", () => {
  const code = 'import os\nKEY = os.getenv("SUPPORT_API_KEY")\n';
  const tmpl =
    "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: {{ .Release.Name }}\nspec:\n  template:\n    spec:\n      containers:\n" +
    "      - name: svc\n        image: svc\n        env:\n        - name: SUPPORT_API_KEY\n          value: {{ .Values.key }}\n";
  const alone = run({ "src/main.py": code, "chart/templates/deployment.yaml": tmpl }, checkManifestContract);
  assert.deepEqual(alone.missing, []);
  assert.match(alone.unknown, /no Kubernetes workload was found to supply them; 1 YAML file\(s\) were not read \(chart\/templates\/deployment\.yaml: a Helm or Go template/);
  const beside = run({ "src/main.py": code, "chart/templates/deployment.yaml": tmpl, "k8s/deployment.yaml": deployment(["S3_BUCKET"]) }, checkManifestContract);
  assert.deepEqual(beside.missing, []);
  assert.match(beside.unknown, /^1 variable\(s\) the code requires are set by no manifest that was read \(SUPPORT_API_KEY\), but 1 YAML file\(s\) were not read \(chart\/templates\/deployment\.yaml: a Helm or Go template/);
  const fine = run({ "src/main.py": code, "chart/templates/deployment.yaml": tmpl, "k8s/deployment.yaml": deployment(["SUPPORT_API_KEY"]) }, checkManifestContract);
  assert.deepEqual(fine, { ran: true, missing: [], unknown: null });
});

// Review of the first version, repro B. A plain Deployment, a server reading DATABASE_URL, and a
// workflow holding `echo "${{ github.sha }}"`. The variable is supplied by nothing and that blocks.
// The text test for `{{` called the workflow a Helm template, "a file not read can only have
// supplied more" then applied to a file that had been parsed in full, and the block became an
// advisory. A file that parsed and holds no workload supplies nothing, and "missing" stays missing.
test("a workflow with ${{ }} beside a manifest leaves a missing variable missing, and blocking", () => {
  const files = {
    "server.js": "const url = process.env.DATABASE_URL;\nconsole.log(url.length);\n",
    "k8s/deploy.yaml": deployment([]),
    ".github/workflows/ci.yml": 'name: ci\non: [push]\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo "${{ github.sha }}"\n',
  };
  const r = run(files, checkManifestContract);
  assert.equal(r.unknown, null);
  assert.deepEqual(r.missing.map((m) => m.name), ["DATABASE_URL"]);
  const { failures, advisories } = run(files, manifestContractFailures);
  assert.equal(failures.length, 1, failures.join("\n"));
  assert.match(failures[0], /^manifest contract: the application requires 1 environment variable\(s\) that no Kubernetes manifest supplies — DATABASE_URL \(read in server\.js\)/);
  assert.deepEqual(advisories, []);
});

// GitHub fills in `${{ }}` in a composite action as in a workflow, after reading the YAML: the action
// is read. The same text in a file GitHub does not read is a Jinja or Ansible value, which can close
// its quote and print a container's env, so the missing variable is not known.
test("${{ }} in a quoted flow value is text in a composite action, and a value anywhere GitHub does not read", () => {
  const action = 'name: setup\nruns:\n  using: composite\n  steps:\n    - uses: actions/cache@v4\n      with: { key: "${{ inputs.key }}", path: "${{ env.HOME }}" }\n';
  const base = { "server.js": "const url = process.env.DATABASE_URL;\nconsole.log(url.length);\n", "k8s/deploy.yaml": deployment([]) };
  for (const rel of [".github/actions/setup/action.yml", ".github/workflows/ci.yml"]) {
    const r = run({ ...base, [rel]: action }, checkManifestContract);
    assert.equal(r.unknown, null, rel);
    assert.deepEqual(r.missing.map((m) => m.name), ["DATABASE_URL"], rel);
  }
  const r = run({ ...base, "ansible/vars.yml": action }, checkManifestContract);
  assert.deepEqual(r.missing, []);
  assert.match(r.unknown, /^1 variable\(s\) the code requires are set by no manifest that was read \(DATABASE_URL\), but 1 YAML file\(s\) were not read \(ansible\/vars\.yml: a template with a value/);
});

// Files that parse and are not manifests, with braces as text in each: none of them makes the
// answer unknown. Only a file that was not read can.
test("only a file that was not read makes a missing variable unknown", () => {
  const code = 'import os\nKEY = os.getenv("SUPPORT_API_KEY")\n';
  const parsed = {
    "values.yaml": "image:\n  tag: \"{{ .Chart.AppVersion }}\"\n",
    "rules/alerts.yml": "groups:\n  - name: a\n    rules:\n      - alert: Down\n        annotations:\n          summary: '{{ $labels.instance }} down'\n",
    "k8s/note.yaml": "# {{ not a template }}\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: note\ndata:\n  motd: |\n    hello {{ .name }}\n",
  };
  const read = run({ "src/main.py": code, "k8s/deployment.yaml": deployment(["S3_BUCKET"]), ...parsed }, checkManifestContract);
  assert.equal(read.unknown, null);
  assert.deepEqual(read.missing.map((m) => m.name), ["SUPPORT_API_KEY"]);
  // A broken file that names only its kind, with no apiVersion, env or containers line, is read
  // for the keys that parsed before the error, and `kind` alone makes it a manifest.
  for (const text of ["apiVersion: apps/v1\nkind: Deployment\n bad: b\n", "kind: Deployment\n bad: b\n"]) {
    const broken = run({ "src/main.py": code, "k8s/deployment.yaml": deployment(["S3_BUCKET"]), ...parsed, "k8s/broken.yaml": text }, checkManifestContract);
    assert.deepEqual(broken.missing, [], text);
    assert.match(broken.unknown, /^1 variable\(s\) the code requires are set by no manifest that was read \(SUPPORT_API_KEY\), but 1 YAML file\(s\) were not read \(k8s\/broken\.yaml: did not parse as YAML/, text);
    assert.match(broken.unknown, /Render templates \(`helm template`, or `erb` for an ERB template\) and run the gate over the output$/, text);
  }
  // A file that holds no manifest could supply nothing: the missing variable stands.
  const config = run({ "src/main.py": code, "k8s/deployment.yaml": deployment(["S3_BUCKET"]), ...parsed, "config/database.yml": 'a:\n<% if true %>\n  b: 2\n<% end %>\n', "data/broken.yml": "a: \"x\n b: c\n" }, checkManifestContract);
  assert.equal(config.unknown, null);
  assert.deepEqual(config.missing.map((m) => m.name), ["SUPPORT_API_KEY"]);
  // A fragment that sets a container's env, with no kind (a Helm partial, a Kustomize patch), may
  // supply it: not known.
  for (const fragment of [
    "containers:\n- env:\n  - name: SUPPORT_API_KEY\n{{- range .Values.env }}\n  - name: {{ .name | quote }}\n{{- end }}\n",
    "{{- if .Values.a }}\nenv:\n- name: SUPPORT_API_KEY\n  value: {{ .Values.u | quote }}\n{{- end }}\n",
    "{{- if .Values.a }}\nenvFrom:\n- secretRef:\n    name: {{ .Values.s | quote }}\n{{- end }}\n",
    "containers:\n- env:\n<% if ENV['A'] %>\n  - name: SUPPORT_API_KEY\n<% end %>\n",
    "containers:\n- env:\n  - name: SUPPORT_API_KEY\n   bad: x\n",
  ]) {
    const r = run({ "src/main.py": code, "k8s/deployment.yaml": deployment(["S3_BUCKET"]), "chart/templates/_env.yaml": fragment }, checkManifestContract);
    assert.deepEqual(r.missing, [], fragment);
    assert.match(r.unknown, /^1 variable\(s\) the code requires are set by no manifest that was read \(SUPPORT_API_KEY\), but 1 YAML file\(s\) were not read \(chart\/templates\/_env\.yaml: /, fragment);
  }
});
