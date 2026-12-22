import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "fs";
import { mkdtempSync, writeFileSync, mkdirSync, rmSync } from "fs";
import { tmpdir } from "os";
import path from "path";

import { iamContractFailures, checkIrsa, checkManagedPolicies } from "./iam-contract.mjs";
import { classifyAdvisory } from "../lib/advisory-classes.mjs";

function run(files, fn) {
  const dir = mkdtempSync(path.join(tmpdir(), "iam-"));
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

const sa = (arn) =>
  "apiVersion: v1\nkind: ServiceAccount\nmetadata:\n  name: app-sa\n  annotations:\n" +
  `    eks.amazonaws.com/role-arn: ${arn}\n`;

const role = (trust) =>
  'resource "aws_iam_role" "pod" {\n  name = "app-role"\n\n  assume_role_policy = jsonencode({\n' +
  "    Statement = [\n      {\n" + trust + "\n      }\n    ]\n  })\n}\n";

const IRSA_TRUST =
  '        Action = "sts:AssumeRoleWithWebIdentity"\n        Effect = "Allow"\n' +
  '        Principal = { Federated = "arn:aws:iam::123456789012:oidc-provider/oidc.eks.example" }';
const EC2_TRUST =
  '        Action = "sts:AssumeRole"\n        Effect = "Allow"\n' +
  '        Principal = { Service = "ec2.amazonaws.com" }';
const FEDERATED_WRONG_ACTION =
  '        Action = "sts:AssumeRole"\n        Effect = "Allow"\n' +
  '        Principal = { Federated = "arn:aws:iam::123456789012:oidc-provider/oidc.eks.example" }';

const GOOD_ARN = "arn:aws:iam::123456789012:role/app-role";

// --- managed policy ARNs -------------------------------------------------------------------------

test("a near-miss managed policy name is reported as wrong", () => {
  const { failures } = run(
    { "terraform/main.tf": 'resource "aws_iam_role_policy_attachment" "a" {\n  policy_arn = "arn:aws:iam::aws:policy/AmazonEBSCSID_Policy"\n}\n' },
    iamContractFailures
  );
  assert.equal(failures.length, 1);
  assert.match(failures[0], /do not exist/);
  assert.match(failures[0], /did you mean AmazonEBSCSIDriverPolicy/);
});

test("a real managed policy is clean, underscores and all", () => {
  const { failures, advisories } = run(
    { "terraform/main.tf": 'policy_arn = "arn:aws:iam::aws:policy/AmazonEKS_CNI_Policy"\n' },
    iamContractFailures
  );
  assert.deepEqual(failures, []);
  assert.deepEqual(advisories, []);
});

// The list cannot be complete, so an unrecognised name must not be called wrong.
test("an unrecognised name is advisory, not a failure", () => {
  const { failures, advisories } = run(
    { "terraform/main.tf": 'policy_arn = "arn:aws:iam::aws:policy/SomeGenuinePolicyNobodyListed"\n' },
    iamContractFailures
  );
  assert.deepEqual(failures, []);
  assert.equal(advisories.length, 1);
  assert.match(advisories[0], /NOT evidence of a wrong one/);
});

// --- IRSA trust policies -------------------------------------------------------------------------

test("a correct IRSA trust policy is clean", () => {
  const { failures } = run({ "k8s/sa.yaml": sa(GOOD_ARN), "terraform/iam.tf": role(IRSA_TRUST) }, iamContractFailures);
  assert.deepEqual(failures, []);
});

test("a service-principal trust cannot be assumed by a pod", () => {
  const { failures } = run({ "k8s/sa.yaml": sa(GOOD_ARN), "terraform/iam.tf": role(EC2_TRUST) }, iamContractFailures);
  assert.equal(failures.length, 1);
  assert.match(failures[0], /instance-profile trust/);
  assert.match(failures[0], /ec2\.amazonaws\.com/);
});

// Federated names the right party for the wrong call. Reporting this as "no principal" once sent a
// reader looking for something that was already there.
test("a Federated principal with plain sts:AssumeRole is reported precisely", () => {
  const { failures } = run(
    { "k8s/sa.yaml": sa(GOOD_ARN), "terraform/iam.tf": role(FEDERATED_WRONG_ACTION) },
    iamContractFailures
  );
  assert.equal(failures.length, 1);
  assert.match(failures[0], /rather than sts:AssumeRoleWithWebIdentity/);
});

test("the missing OIDC provider is called out when there is none", () => {
  const { failures } = run({ "k8s/sa.yaml": sa(GOOD_ARN), "terraform/iam.tf": role(EC2_TRUST) }, iamContractFailures);
  assert.match(failures[0], /no aws_iam_openid_connect_provider/);
});

// --- placeholder annotations ---------------------------------------------------------------------

test("a placeholder annotation is a finding, not a skipped line", () => {
  const { failures } = run({ "k8s/sa.yaml": sa("<ROLE_ARN>") }, iamContractFailures);
  assert.equal(failures.length, 1);
  assert.match(failures[0], /are not a role ARN/);
});

test("a non-numeric account field is a placeholder", () => {
  const { failures } = run({ "k8s/sa.yaml": sa("arn:aws:iam::ACCOUNT_ID:role/app-role") }, iamContractFailures);
  assert.equal(failures.length, 1);
  assert.match(failures[0], /are not a role ARN/);
});

// ${...} belongs to the k8s manifest check; one defect must not carry two names.
test("a ${...} annotation is left to the manifest check", () => {
  const { failures } = run({ "k8s/sa.yaml": sa("arn:aws:iam::${var.account_id}:role/app-role") }, iamContractFailures);
  assert.deepEqual(failures, []);
});

// A bad ARN must not also cost the trust verdict on the role it names.
test("a placeholder account still gets its trust policy judged", () => {
  const { failures } = run(
    { "k8s/sa.yaml": sa("arn:aws:iam::ACCOUNT_ID:role/app-role"), "terraform/iam.tf": role(EC2_TRUST) },
    iamContractFailures
  );
  assert.equal(failures.length, 2, "the placeholder AND the unusable trust policy");
});

test("no IRSA annotation means the check reports nothing rather than passing silently", () => {
  const r = run({ "terraform/iam.tf": role(EC2_TRUST) }, checkIrsa);
  assert.equal(r.ran, false);
  assert.match(r.unknown, /no ServiceAccount declares an IRSA role annotation/);
});

// --- the webhook-9 findings ----------------------------------------------------------------------
// The best-engineered deliverable of nine had a correct IRSA trust policy that could never bind,
// for two independent reasons. Both are name mismatches between artifacts that are each valid alone.

test("a trust policy pinning the wrong ServiceAccount is reported", () => {
  const { failures } = run(
    {
      "k8s/sa.yaml": sa(GOOD_ARN),
      "terraform/iam.tf":
        'resource "aws_iam_openid_connect_provider" "eks" { url = "https://oidc.eks.example" }\n' +
        role(IRSA_TRUST.replace("}", '}\n        Condition = { StringEquals = { "oidc:sub" = "system:serviceaccount:default:wrong-name" } }')),
    },
    iamContractFailures
  );
  const f = failures.find((x) => /ServiceAccount that does not exist/.test(x));
  assert.ok(f, "the subject mismatch must be reported");
  assert.match(f, /pins default:wrong-name/);
  assert.match(f, /the ServiceAccount is default:app-sa/);
  assert.match(f, /Correct shape, wrong subject/);
});

test("a trust policy pinning the right ServiceAccount is clean", () => {
  const { failures } = run(
    {
      "k8s/sa.yaml": sa(GOOD_ARN),
      "terraform/iam.tf":
        'resource "aws_iam_openid_connect_provider" "eks" { url = "https://oidc.eks.example" }\n' +
        role(IRSA_TRUST.replace("}", '}\n        Condition = { StringEquals = { "oidc:sub" = "system:serviceaccount:default:app-sa" } }')),
    },
    iamContractFailures
  );
  assert.deepEqual(failures, []);
});

// Interpolated role names must be resolved, or every project looks mismatched.
test("a role name built from a variable default is matched, not flagged", () => {
  const { failures } = run(
    {
      "k8s/sa.yaml": sa("arn:aws:iam::123456789012:role/proj-app-role"),
      "terraform/vars.tf": 'variable "project_name" {\n  default = "proj"\n}\n',
      "terraform/iam.tf":
        'resource "aws_iam_openid_connect_provider" "eks" { url = "https://oidc.eks.example" }\n' +
        'resource "aws_iam_role" "pod" {\n  name = "${var.project_name}-app-role"\n\n  assume_role_policy = jsonencode({\n    Statement = [\n      {\n' +
        IRSA_TRUST +
        '\n        Condition = { StringEquals = { "oidc:sub" = "system:serviceaccount:default:app-sa" } }\n      }\n    ]\n  })\n}\n',
    },
    iamContractFailures
  );
  assert.deepEqual(failures, []);
});

// Promoted from advisory — but only when the project actually defines roles of its own.
test("an annotation naming an undefined role blocks when the project defines roles", () => {
  const { failures } = run(
    { "k8s/sa.yaml": sa("arn:aws:iam::123456789012:role/nowhere-role"), "terraform/iam.tf": role(IRSA_TRUST) },
    iamContractFailures
  );
  const f = failures.find((x) => /does not define/.test(x));
  assert.ok(f);
  assert.match(f, /silently gets no credentials/);
});

test("the same annotation only advises when the project defines no roles at all", () => {
  const { failures, advisories } = run(
    { "k8s/sa.yaml": sa("arn:aws:iam::123456789012:role/managed-elsewhere") },
    iamContractFailures
  );
  assert.deepEqual(failures, []);
  assert.equal(advisories.length, 1);
  assert.match(advisories[0], /presumably managed\s+elsewhere/);
});

// --- IRSA declared through Terraform --------------------------------------------------------------

const TF_SA = (annotation) =>
  'resource "kubernetes_service_account" "app" {\n  metadata {\n    name = "app-sa"\n' +
  `    annotations = {\n      "eks.amazonaws.com/role-arn" = ${annotation}\n    }\n  }\n}\n`;

const TF_ROLE_OK =
  'resource "aws_iam_openid_connect_provider" "eks" { url = "https://oidc.eks.example" }\n' +
  'resource "aws_iam_role" "pod" {\n  name = "app-role"\n  assume_role_policy = jsonencode({\n    Statement = [{\n' +
  '      Action = "sts:AssumeRoleWithWebIdentity"\n      Principal = { Federated = aws_iam_openid_connect_provider.eks.arn }\n' +
  '      Condition = { StringEquals = { "oidc:sub" = "system:serviceaccount:default:app-sa" } }\n    }]\n  })\n}\n';

// A resource reference is the CORRECT way to write the annotation and resolves by label. Treating
// it as a placeholder would punish exactly the projects doing this properly.
test("an annotation referencing the role resource is resolved, not called malformed", () => {
  const { failures } = run(
    { "terraform/k8s.tf": TF_SA("aws_iam_role.pod.arn"), "terraform/iam.tf": TF_ROLE_OK },
    iamContractFailures
  );
  assert.deepEqual(failures, []);
});

test("a Terraform ServiceAccount still gets its trust policy judged", () => {
  const badTrust = TF_ROLE_OK.replace('"sts:AssumeRoleWithWebIdentity"', '"sts:AssumeRole"').replace(
    "Federated = aws_iam_openid_connect_provider.eks.arn",
    'Service = "ec2.amazonaws.com"'
  );
  const { failures } = run(
    { "terraform/k8s.tf": TF_SA("aws_iam_role.pod.arn"), "terraform/iam.tf": badTrust },
    iamContractFailures
  );
  assert.ok(failures.find((f) => /instance-profile trust/.test(f)));
});

test("a Terraform ServiceAccount gets its :sub compared too", () => {
  const wrongSub = TF_ROLE_OK.replace("default:app-sa", "default:app");
  const { failures } = run(
    { "terraform/k8s.tf": TF_SA("aws_iam_role.pod.arn"), "terraform/iam.tf": wrongSub },
    iamContractFailures
  );
  const f = failures.find((x) => /ServiceAccount that does not exist/.test(x));
  assert.ok(f);
  assert.match(f, /pins default:app,/);
});

test("a hand-written placeholder in Terraform is still a finding", () => {
  const { failures } = run(
    { "terraform/k8s.tf": TF_SA('"<ROLE_ARN>"'), "terraform/iam.tf": TF_ROLE_OK },
    iamContractFailures
  );
  assert.ok(failures.find((f) => /are not a role ARN/.test(f)));
});

// --- the managed-policy list ----------------------------------------------
// 37 hardcoded names meant most real policies came back "not in this check's known list", an
// advisory in most graded runs that correctly said it was evidence of nothing. The list is now
// parsed from AWS's own reference page by bench/fetch-managed-policies.sh -- parsed, not
// transcribed, because a fabricated name would be silently accepted as real, which is the single
// failure this check exists to prevent.
const attach = (...names) => ({
  "iam.tf": names
    .map((n, i) => `resource "aws_iam_role_policy_attachment" "a${i}" {\n  policy_arn = "arn:aws:iam::aws:policy/${n}"\n}`)
    .join("\n"),
});

test("the fixture carries a real list, not a handful of names", () => {
  // A partial list is safe but useless; this guards against the generator silently writing one.
  const names = readFileSync(new URL("./fixtures/aws-managed-policies.txt", import.meta.url), "utf8")
    .split("\n")
    .filter((l) => l.trim() && !l.startsWith("#"));
  assert.ok(names.length > 1000, `only ${names.length} names in the fixture`);
  assert.ok(names.includes("AdministratorAccess"));
  assert.ok(!names.includes("NotARealPolicyName"));
});

// Every policy name the six graded deliverables actually attached. Each of these drew a "not in
// this check's known list" advisory before.
for (const name of [
  "AmazonRDSEnhancedMonitoringRole",
  "AmazonECSTaskExecutionRolePolicy",
  "AWSBackupServiceRolePolicyForBackup",
  "AmazonEKSClusterPolicy",
  "AmazonEKSWorkerNodePolicy",
]) {
  test(`a real managed policy is recognised: ${name}`, () => {
    const r = run(attach(name), (d) => checkManagedPolicies(d));
    assert.deepEqual(r.wrong, []);
    assert.deepEqual(r.unverifiable, []);
  });
}

test("a policy reached through a service-role path is recognised", () => {
  const r = run(
    { "iam.tf": 'policy_arn = "arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy"' },
    (d) => checkManagedPolicies(d)
  );
  assert.deepEqual(r.unverifiable, []);
  assert.deepEqual(r.wrong, []);
});

// A near miss is still reported as wrong, and the suggestion must be the closest real name. With
// 37 candidates the first prefix match was almost always right; with 1585 it is whichever sorts
// first, and AmazonEBSCSID_Policy drew "did you mean AmazonEBSCSIDriverEKSClusterScopedPolicy?"
// while AmazonEBSCSIDriverPolicy sat right there. A wrong suggestion beside a correct verdict
// teaches the reader to skim the verdict.
for (const [typo, expected] of [
  ["AmazonEBSCSID_Policy", "AmazonEBSCSIDriverPolicy"],
  ["AmazonEKSWorkerNodePolcy", "AmazonEKSWorkerNodePolicy"],
]) {
  test(`a typo is reported with the closest real name: ${typo}`, () => {
    const r = run(attach(typo), (d) => checkManagedPolicies(d));
    assert.equal(r.wrong.length, 1);
    assert.equal(r.wrong[0].near, expected);
  });
}

// Absence from a dated file is not proof a policy does not exist -- AWS adds them continually --
// so a name with no near miss stays advisory rather than blocking.
test("an unrecognised name with no near miss is advisory, not wrong", () => {
  const r = run(attach("TotallyInventedPolicyName"), (d) => checkManagedPolicies(d));
  assert.deepEqual(r.wrong, []);
  assert.equal(r.unverifiable.length, 1);
});

// The same gap as the manifest check's: a ServiceAccount in a Helm template, or in a file that does
// not parse, was read as whatever the parser salvaged. Not read now, and named.
test("a ServiceAccount in a Helm template is not read, and the check says so", () => {
  const tmpl = "apiVersion: v1\nkind: ServiceAccount\nmetadata:\n  name: app-sa\n  annotations:\n    eks.amazonaws.com/role-arn: {{ .Values.roleArn }}\n";
  const alone = run({ "chart/templates/sa.yaml": tmpl }, checkIrsa);
  assert.equal(alone.ran, false);
  assert.match(alone.unknown, /no ServiceAccount declares an IRSA role annotation, in YAML or in Terraform \(1 YAML file\(s\) that may hold one were not read: chart\/templates\/sa\.yaml, a Helm or Go template/);
  // A file that holds no annotation, and could write none, is not one that might have.
  assert.equal(run({ "config/database.yml": "a:\n<% if true %>\n  b: 1\n<% end %>\n" }, checkIrsa).unknown, "no ServiceAccount declares an IRSA role annotation, in YAML or in Terraform");
  // `${{ }}` in a quoted flow value: GitHub's in a composite action, which is read; a Jinja value
  // anywhere GitHub does not read, which could write the annotation.
  const action = 'name: setup\nruns:\n  using: composite\n  steps:\n    - uses: actions/cache@v4\n      with: { key: "${{ inputs.key }}" }\n';
  assert.equal(run({ ".github/actions/setup/action.yml": action }, checkIrsa).unknown, "no ServiceAccount declares an IRSA role annotation, in YAML or in Terraform");
  assert.match(run({ "ansible/vars.yml": action }, checkIrsa).unknown, /\(1 YAML file\(s\) that may hold one were not read: ansible\/vars\.yml, a template with a value inside a quoted string/);
  const { advisories } = run({ "chart/templates/sa.yaml": tmpl, "k8s/sa.yaml": sa("arn:aws:iam::123456789012:role/app-role") }, iamContractFailures);
  assert.ok(advisories.some((a) => /^iam: 1 YAML file\(s\) were not read: 1 may hold an IRSA role annotation, not checked — chart\/templates\/sa\.yaml \(a Helm or Go template[^)]*; it names the IRSA role annotation\)\. An IRSA annotation in them was not checked/.test(a)), advisories.join("\n"));
});

// --- a trust policy written as a data "aws_iam_policy_document" ---------------------------------

// The way most AWS Terraform writes a trust: the statement in a data source, the role naming its
// `.json`. Reading only the role's text, the check found neither half and blocked a correct trust
// as one that "names neither a Federated principal nor sts:AssumeRoleWithWebIdentity".
const appSa = (name = "app", ns = "default") =>
  `apiVersion: v1\nkind: ServiceAccount\nmetadata:\n  name: ${name}\n  namespace: ${ns}\n  annotations:\n` +
  "    eks.amazonaws.com/role-arn: arn:aws:iam::123456789012:role/app\n";
const OIDC = 'resource "aws_iam_openid_connect_provider" "eks" {\n  url            = "https://oidc.example"\n  client_id_list = ["sts.amazonaws.com"]\n}\n';
const trustDoc = ({ head = "", action = "sts:AssumeRoleWithWebIdentity", type = "Federated", id = "aws_iam_openid_connect_provider.eks.arn", sub = "system:serviceaccount:default:app" } = {}) =>
  `data "aws_iam_policy_document" "trust" {\n${head}  statement {\n    actions = ["${action}"]\n    principals {\n      type        = "${type}"\n      identifiers = [${id}]\n    }\n` +
  `    condition {\n      test     = "StringEquals"\n      variable = "oidc.example:sub"\n      values   = ["${sub}"]\n    }\n  }\n}\n`;
const docRole = (ref = "data.aws_iam_policy_document.trust.json") => `resource "aws_iam_role" "app" {\n  name               = "app"\n  assume_role_policy = ${ref}\n}\n`;
const EKS_MODULE = 'module "eks" {\n  source  = "terraform-aws-modules/eks/aws"\n  version = "~> 20.0"\n}\n';

test("a trust policy in a data aws_iam_policy_document is followed from the role", () => {
  const r = run({ "k8s/sa.yaml": appSa(), "terraform/main.tf": OIDC + trustDoc() + docRole() }, iamContractFailures);
  assert.deepEqual(r, { failures: [], advisories: [] });
});

test("a document indexed by a for_each key, with each.key in its :sub, and the provider from the EKS module", () => {
  const tf = EKS_MODULE + trustDoc({ head: '  for_each = toset(["app"])\n', id: "module.eks.oidc_provider_arn", sub: "system:serviceaccount:default:${each.key}" }) + docRole('data.aws_iam_policy_document.trust["app"].json');
  assert.deepEqual(run({ "k8s/sa.yaml": appSa(), "terraform/main.tf": tf }, iamContractFailures), { failures: [], advisories: [] });
  // The key is what the :sub is compared on: the same document indexed by another key pins another ServiceAccount.
  const other = EKS_MODULE + trustDoc({ head: '  for_each = toset(["app", "other"])\n', id: "module.eks.oidc_provider_arn", sub: "system:serviceaccount:default:${each.key}" }) + docRole('data.aws_iam_policy_document.trust["other"].json');
  const { failures } = run({ "k8s/sa.yaml": appSa(), "terraform/main.tf": other }, iamContractFailures);
  assert.equal(failures.length, 1, failures.join("\n"));
  assert.match(failures[0], /pins default:other, but the ServiceAccount is default:app/);
});

test("a document indexed by a count index is followed", () => {
  const tf = OIDC + trustDoc({ head: "  count = 1\n" }) + docRole("data.aws_iam_policy_document.trust[0].json");
  assert.deepEqual(run({ "k8s/sa.yaml": appSa(), "terraform/main.tf": tf }, iamContractFailures), { failures: [], advisories: [] });
});

test("a wrong trust in a data document still blocks, each as it does inline", () => {
  const cases = [
    [trustDoc({ action: "sts:AssumeRole", type: "Service", id: '"ec2.amazonaws.com"' }), /trusts the service principal ec2\.amazonaws\.com/],
    [trustDoc({ action: "sts:AssumeRole" }), /names a Federated principal but allows sts:AssumeRole rather than/],
    [trustDoc({ sub: "system:serviceaccount:default:other" }), /pins default:other, but the ServiceAccount is default:app/],
    [trustDoc({ action: "sts:AssumeRole", type: "AWS", id: '"arn:aws:iam::123456789012:root"' }), /names neither a Federated principal nor sts:AssumeRoleWithWebIdentity/],
  ];
  for (const [doc, want] of cases) {
    const { failures } = run({ "k8s/sa.yaml": appSa(), "terraform/main.tf": OIDC + doc + docRole() }, iamContractFailures);
    assert.equal(failures.length, 1, `${want}: ${failures.join("\n")}`);
    assert.match(failures[0], want);
  }
  // A Service principal blocks even when the action is a variable the check does not follow, and
  // so does an AWS principal, in a document or inline, when the rest is a reference.
  const { failures } = run({ "k8s/sa.yaml": appSa(), "terraform/main.tf": OIDC + trustDoc({ type: "Service", id: '"ec2.amazonaws.com"' }).replace('["sts:AssumeRoleWithWebIdentity"]', "var.actions") + docRole() }, iamContractFailures);
  assert.match(failures.join("\n"), /trusts the service principal ec2\.amazonaws\.com/);
  const aws = run({ "k8s/sa.yaml": appSa(), "terraform/main.tf": OIDC + trustDoc({ type: "AWS", id: "var.account_root" }).replace('["sts:AssumeRoleWithWebIdentity"]', "var.actions") + docRole() }, iamContractFailures);
  assert.match(aws.failures.join("\n"), /names neither a Federated principal nor sts:AssumeRoleWithWebIdentity/);
  const inlineAws = 'resource "aws_iam_role" "app" {\n  name = "app"\n  assume_role_policy = jsonencode({\n    Statement = [{ Action = var.action, Effect = "Allow", Principal = { AWS = var.account_root } }]\n  })\n}\n';
  assert.match(run({ "k8s/sa.yaml": appSa(), "terraform/main.tf": OIDC + inlineAws }, iamContractFailures).failures.join("\n"), /names neither/);
});

test("a trust this check cannot follow is reported as not read, not as naming neither", () => {
  for (const ref of ["module.irsa.trust_json", "var.trust_policy", "jsonencode(local.trust)", "data.aws_iam_policy_document.elsewhere.json"]) {
    const { failures, advisories } = run({ "k8s/sa.yaml": appSa(), "terraform/main.tf": OIDC + docRole(ref) }, iamContractFailures);
    assert.deepEqual(failures, [], ref);
    assert.equal(advisories.length, 1, `${ref}: ${advisories.join("\n")}`);
    assert.match(advisories[0], /^iam: 1 trust policy of a role annotated onto a ServiceAccount was not read — ServiceAccount\/app .*Whether a pod can assume the role was not checked/, ref);
    // In factory mode it is not-checked, which blocks: nothing judged the trust.
    assert.equal(classifyAdvisory(advisories[0]).id, "iam-trust-unread", ref);
  }
  // A document beside the role whose principal type is a variable.
  const { failures, advisories } = run({ "k8s/sa.yaml": appSa(), "terraform/main.tf": OIDC + trustDoc().replace('"Federated"', "var.principal_type") + docRole() }, iamContractFailures);
  assert.deepEqual(failures, []);
  assert.match(advisories.join("\n"), /was not read — .*data\.aws_iam_policy_document\.trust, whose principal or action is a reference/);
  // The same document in another module's directory is not the one the role names.
  const away = run({ "k8s/sa.yaml": appSa(), "terraform/main.tf": OIDC + docRole(), "modules/x/trust.tf": trustDoc() }, iamContractFailures);
  assert.deepEqual(away.failures, []);
  assert.match(away.advisories.join("\n"), /a policy document not defined beside the role/);
});

test("the OIDC provider is not called absent when a module may create it", () => {
  const broken = trustDoc({ action: "sts:AssumeRole", type: "Service", id: '"ec2.amazonaws.com"' }) + docRole();
  const none = run({ "k8s/sa.yaml": appSa(), "terraform/main.tf": broken }, iamContractFailures);
  assert.match(none.failures[0], /no aws_iam_openid_connect_provider resource anywhere/);
  for (const mod of [EKS_MODULE, 'module "cluster" {\n  source = "./modules/cluster"\n}\n']) {
    const { failures } = run({ "k8s/sa.yaml": appSa(), "terraform/main.tf": mod + broken }, iamContractFailures);
    assert.equal(failures.length, 1);
    assert.doesNotMatch(failures[0], /no aws_iam_openid_connect_provider/);
  }
  // The EKS module creates the provider unless IRSA is turned off.
  assert.equal(run({ "k8s/sa.yaml": appSa(), "terraform/main.tf": EKS_MODULE + broken }, checkIrsa).hasOidcProvider, true);
  assert.equal(run({ "k8s/sa.yaml": appSa(), "terraform/main.tf": EKS_MODULE.replace("}", "  enable_irsa = false\n}") + broken }, checkIrsa).hasOidcProvider, false);
});

// From the review of the change. A `:sub` holding an interpolation was never compared, because the
// subject pattern stops at `$`, and nothing said so: a trust pinning default:app passed for a
// ServiceAccount default:other. The same held for inline trusts, and for a variable with no default.
test("a :sub with an interpolation is compared for each literal key, or reported as not read", () => {
  const forEachRole = (assume) => `resource "aws_iam_role" "app" {\n  for_each           = toset(["app"])\n  name               = "app"\n  assume_role_policy = ${assume}\n}\n`;
  const doc = trustDoc({ head: '  for_each = toset(["app"])\n', sub: "system:serviceaccount:default:${each.key}" });
  // The review's case: a document indexed by the role's own each.key.
  const viaDoc = run({ "k8s/sa.yaml": appSa("other"), "terraform/main.tf": OIDC + doc + forEachRole("data.aws_iam_policy_document.trust[each.key].json") }, iamContractFailures);
  assert.equal(viaDoc.failures.length, 1, JSON.stringify(viaDoc));
  assert.match(viaDoc.failures[0], /pins default:app, but the ServiceAccount is default:other/);
  assert.deepEqual(run({ "k8s/sa.yaml": appSa("app"), "terraform/main.tf": OIDC + doc + forEachRole("data.aws_iam_policy_document.trust[each.key].json") }, iamContractFailures), { failures: [], advisories: [] });
  // Inline, in a role with its own for_each.
  const inline = (sa) => run({ "k8s/sa.yaml": appSa(sa), "terraform/main.tf": OIDC + forEachRole('jsonencode({\n    Statement = [{\n      Action    = "sts:AssumeRoleWithWebIdentity"\n      Effect    = "Allow"\n      Principal = { Federated = aws_iam_openid_connect_provider.eks.arn }\n      Condition = { StringEquals = { "oidc.example:sub" = "system:serviceaccount:default:${each.key}" } }\n    }]\n  })') }, iamContractFailures);
  assert.match(inline("other").failures.join("\n"), /pins default:app, but the ServiceAccount is default:other/);
  assert.deepEqual(inline("app"), { failures: [], advisories: [] });
  // A key this cannot put in, and a variable with no default: the subject was not read.
  const notRead = [
    OIDC + trustDoc({ head: "  for_each = var.service_accounts\n", sub: "system:serviceaccount:default:${each.key}" }) + forEachRole("data.aws_iam_policy_document.trust[each.key].json").replace('toset(["app"])', "var.service_accounts"),
    OIDC + 'variable "sa_name" {\n  type = string\n}\n' + trustDoc({ sub: "system:serviceaccount:default:${var.sa_name}" }) + docRole(),
  ];
  for (const tf of notRead) {
    const r = run({ "k8s/sa.yaml": appSa("other"), "terraform/main.tf": tf }, iamContractFailures);
    assert.deepEqual(r.failures, [], tf);
    assert.match(r.advisories.join("\n"), /^iam: 1 trust policy of a role annotated onto a ServiceAccount was not read — .*its :sub condition holds an interpolation this check could not resolve/m, tf);
  }
});

// A trailing comment on the reference stopped it being followed, so a trust that blocks on main was
// reported as not read instead.
test("a reference with a trailing comment is still followed", () => {
  for (const comment of [" # trust", " // trust"]) {
    const { failures } = run({ "k8s/sa.yaml": appSa(), "terraform/main.tf": OIDC + trustDoc({ sub: "system:serviceaccount:default:other" }) + docRole(`data.aws_iam_policy_document.trust.json${comment}`) }, iamContractFailures);
    assert.equal(failures.length, 1, comment);
    assert.match(failures[0], /pins default:other, but the ServiceAccount is default:app/);
  }
});

// From the review of the second commit: what a for_each key is, and what a wildcard subject matches.
test("each.value is a map's value, not its key; nested attributes are not keys; a wildcard subject is matched as one", () => {
  const roleWith = (forEach, sub) => `resource "aws_iam_role" "app" {\n  for_each           = ${forEach}\n  name               = "app"\n  assume_role_policy = jsonencode({\n    Statement = [{\n      Action    = "sts:AssumeRoleWithWebIdentity"\n      Effect    = "Allow"\n      Principal = { Federated = aws_iam_openid_connect_provider.eks.arn }\n      Condition = { StringEquals = { "oidc.example:sub" = "${sub}" } }\n    }]\n  })\n}\n`;
  const checkSa = (sa, forEach, sub) => run({ "k8s/sa.yaml": appSa(sa), "terraform/main.tf": OIDC + roleWith(forEach, sub) }, iamContractFailures);
  // A map's each.value is its value: the literal one is put in, and compared. `app = "ns1"`, so the
  // subject is ns1:app, in both directions.
  const ns = (name, namespace, forEach, sub) => run({ "k8s/sa.yaml": appSa(name, namespace), "terraform/main.tf": OIDC + roleWith(forEach, sub) }, iamContractFailures);
  const byMapValue = 'system:serviceaccount:${each.value}:${each.key}';
  assert.deepEqual(ns("app", "ns1", '{ app = "ns1" }', byMapValue), { failures: [], advisories: [] });
  assert.match(ns("app", "app", '{ app = "ns1" }', byMapValue).failures.join("\n"), /pins ns1:app, but the ServiceAccount is app:app/);
  // A map value that is not a plain string is not known: not read, rather than judged.
  const unknownValue = ns("app", "ns1", '{ app = { namespace = "ns1" } }', byMapValue);
  assert.deepEqual(unknownValue.failures, []);
  assert.match(unknownValue.advisories.join("\n"), /its :sub condition holds an interpolation this check could not resolve/);
  // A set's is its key, and it is compared, in both directions.
  assert.match(checkSa("other", 'toset(["app"])', "system:serviceaccount:default:${each.value}").failures.join("\n"), /pins default:app/);
  assert.deepEqual(checkSa("app", 'toset(["app"])', "system:serviceaccount:default:${each.value}"), { failures: [], advisories: [] });
  // Nested attributes are not keys: the only key is app, in both directions.
  const nested = (sa) => checkSa(sa, '{ app = { namespace = "x" } }', "system:serviceaccount:default:${each.key}");
  assert.match(nested("namespace").failures.join("\n"), /pins default:app, but the ServiceAccount is default:namespace/);
  assert.deepEqual(nested("app"), { failures: [], advisories: [] });
  // `trust[each.value]` is the document of the role key's value, in both directions.
  const byValueDoc = (sa) =>
    run(
      {
        "k8s/sa.yaml": appSa(sa),
        "terraform/main.tf":
          OIDC +
          trustDoc({ head: '  for_each = toset(["one", "two"])\n', sub: "system:serviceaccount:default:${each.key}" }) +
          'resource "aws_iam_role" "app" {\n  for_each           = { app = "one" }\n  name               = "app"\n  assume_role_policy = data.aws_iam_policy_document.trust[each.value].json\n}\n',
      },
      iamContractFailures
    );
  assert.deepEqual(byValueDoc("one"), { failures: [], advisories: [] });
  assert.match(byValueDoc("app").failures.join("\n"), /pins default:one, but the ServiceAccount is default:app/);
  // A StringLike wildcard is matched as one: app-* covers app-web, and not other. Under StringEquals
  // the * is literal, and matches no ServiceAccount.
  const wildcard = (sa, op) => run({ "k8s/sa.yaml": appSa(sa), "terraform/main.tf": OIDC + roleWith('toset(["app"])', "system:serviceaccount:default:app-*").replace("StringEquals", op) }, iamContractFailures);
  assert.deepEqual(wildcard("app-web", "StringLike"), { failures: [], advisories: [] });
  assert.match(wildcard("other", "StringLike").failures.join("\n"), /pins default:app-\*, but the ServiceAccount is default:other/);
  assert.match(wildcard("app-web", "StringEquals").failures.join("\n"), /pins default:app-\*, but the ServiceAccount is default:app-web/);
});

// From the reviewer's comment on 90cccb3: the operator is the one over the :sub, not one anywhere in
// the trust.
test("a wildcard in a :sub is one only under the StringLike that holds it", () => {
  const sub = '"oidc.example:sub" = "system:serviceaccount:default:app-*"';
  const aud = '"oidc.example:aud" = "sts.amazonaws.com"';
  const inline = (condition) =>
    `resource "aws_iam_role" "app" {\n  name               = "app"\n  assume_role_policy = jsonencode({\n    Statement = [{\n      Action    = "sts:AssumeRoleWithWebIdentity"\n      Principal = { Federated = aws_iam_openid_connect_provider.eks.arn }\n      Condition = { ${condition} }\n    }]\n  })\n}\n`;
  const json = (condition) =>
    `resource "aws_iam_role" "app" {\n  name               = "app"\n  assume_role_policy = <<EOF\n{"Statement": [{"Action": "sts:AssumeRoleWithWebIdentity", "Principal": {"Federated": "arn:aws:iam::123456789012:oidc-provider/oidc.example"}, "Condition": {${condition}}}]}\nEOF\n}\n`;
  const block = (test, variable, value) => `    condition {\n      variable = "oidc.example:${variable}"\n      values   = ["${value}"]\n      test     = ${test}\n    }\n`;
  const doc = (...blocks) => trustDoc().replace(/ {4}condition \{[\s\S]*? {4}\}\n/, blocks.join("")) + docRole();
  const check = (tf, sa = "app-web") => run({ "k8s/sa.yaml": appSa(sa), "terraform/main.tf": OIDC + tf }, iamContractFailures);
  const SUB = "system:serviceaccount:default:app-*";
  const blocks = {
    inline: inline(`StringEquals = { ${sub} }\n      StringLike = { ${aud} }`),
    "the other way round": inline(`StringLike = { ${aud} }\n      StringEquals = { ${sub} }`),
    "a comment naming it": inline(`StringEquals = { # not StringLike\n ${sub} }`),
    json: json(`"StringLike": {"oidc.example:aud": "sts*"}, "StringEquals": {"oidc.example:sub": "${SUB}"}`),
    document: doc(block('"StringEquals"', "sub", SUB), block('"StringLike"', "aud", "sts.amazonaws.com")),
    "document, the other way round": doc(block('"StringLike"', "aud", "sts.amazonaws.com"), block('"StringEquals"', "sub", SUB)),
  };
  for (const [how, tf] of Object.entries(blocks)) assert.match(check(tf).failures.join("\n"), /pins default:app-\*, but the ServiceAccount is default:app-web/, how);
  const clean = {
    inline: inline(`StringLike = { ${sub} }\n      StringEquals = { ${aud} }`),
    "for any value": inline(`"ForAnyValue:StringLike" = { ${sub} }`),
    "if exists": inline(`StringLikeIfExists = { ${sub} }`),
    json: json(`"StringEquals": {"oidc.example:aud": "sts.amazonaws.com"}, "StringLike": {"oidc.example:sub": "${SUB}"}`),
    document: doc(block('"StringLike"', "sub", SUB), block('"StringEquals"', "aud", "sts.amazonaws.com")),
  };
  for (const [how, tf] of Object.entries(clean)) {
    assert.deepEqual(check(tf), { failures: [], advisories: [] }, how);
    assert.match(check(tf, "other").failures.join("\n"), /pins default:app-\*, but the ServiceAccount is default:other/, how);
  }
  // An operator that is not a literal, or not one this reads: not read, whichever account it is.
  for (const tf of [doc(block("var.op", "sub", SUB)), inline(`StringNotLike = { ${sub} }\n      StringLike = { ${aud} }`)]) {
    for (const sa of ["app-web", "other"]) {
      assert.deepEqual(check(tf, sa).failures, []);
      assert.match(check(tf, sa).advisories.join("\n"), /its :sub condition is under (?:an operator that is not a literal|StringNotLike, which this check does not read)/);
    }
  }
});

// From the reviewer's comments on a9ea02e.
test("a subject of many stars is matched in no time", () => {
  const roleFor = (sub) =>
    `resource "aws_iam_role" "app" {\n  name               = "app"\n  assume_role_policy = jsonencode({\n    Statement = [{\n      Action    = "sts:AssumeRoleWithWebIdentity"\n      Principal = { Federated = aws_iam_openid_connect_provider.eks.arn }\n      Condition = { StringLike = { "oidc.example:sub" = "system:serviceaccount:default:${sub}" } }\n    }]\n  })\n}\n`;
  const check = (sub, sa) => run({ "k8s/sa.yaml": appSa(sa), "terraform/main.tf": OIDC + roleFor(sub) }, iamContractFailures);
  // A regular expression took 31 s for five of these stars against 120 characters.
  const started = Date.now();
  assert.match(check(`${"*a".repeat(20)}*b`, "a".repeat(200)).failures.join("\n"), /but the ServiceAccount is default:a+/);
  assert.ok(Date.now() - started < 5000, `${Date.now() - started} ms`);
  for (const [sub, sa, covers] of [
    ["*", "app", true],
    ["app-*", "app-", true],
    ["a*p?w*b", "app-web", true],
    ["*a*a*b", "xaab", true],
    ["**app**", "app", true],
    ["app?", "app", false],
    ["*-web", "app-webb", false],
    ["a*bc", "abcbd", false],
    ["a*bc", "abcbc", true],
    // A dot is itself, as in an ARN's host or a namespaced name.
    ["a.*", "abc", false],
  ]) {
    const r = check(sub, sa);
    assert.equal(r.failures.length, covers ? 0 : 1, `${sub} ${sa}`);
  }
});

test("a for_each role's name built from a variable with a default is the annotated one", () => {
  const tf = (fallback) =>
    `variable "prefix" {\n  type = string\n${fallback}}\n` +
    OIDC +
    'resource "aws_iam_role" "app" {\n  for_each = toset(["app", "web"])\n  name     = "${var.prefix}-${each.key}"\n  assume_role_policy = jsonencode({\n    Statement = [{\n      Action    = "sts:AssumeRoleWithWebIdentity"\n      Principal = { Federated = aws_iam_openid_connect_provider.eks.arn }\n      Condition = { StringEquals = { "oidc.example:sub" = "system:serviceaccount:default:${each.key}" } }\n    }]\n  })\n}\n';
  const check = (sa, role, fallback = '  default = "prod"\n') => run({ "k8s/sa.yaml": appSa(sa).replace("role/app", `role/${role}`), "terraform/main.tf": tf(fallback) }, iamContractFailures);
  assert.deepEqual(check("app", "prod-app"), { failures: [], advisories: [] });
  assert.match(check("web", "prod-app").failures.join("\n"), /pins default:app, but the ServiceAccount is default:web/);
  assert.match(check("app", "prod-other").failures.join("\n"), /name a role this project does not define/);
  assert.match(check("app", "prod-app", "").failures.join("\n"), /name a role this project does not define/);
});

// From the fifth review: the trust was one text, and a `:sub` anywhere in it that named the account was
// enough. What decides is the statement: its effect, and every condition of it on the `:sub`.
const policies = (statements) => {
  // Each statement: { effect, action, principal, conditions: [[operator, key, values]] }.
  const st = (x) => ({ effect: "Allow", action: "sts:AssumeRoleWithWebIdentity", principal: "Federated", conditions: [], ...x });
  const list = (vs) => `[${vs.map((v) => JSON.stringify(v)).join(", ")}]`;
  const inline = statements.map(st).map((x) => `{\n      Effect = "${x.effect}"\n      Action = "${x.action}"\n      Principal = { ${x.principal} = aws_iam_openid_connect_provider.eks.arn }\n      Condition = {\n${x.conditions.map(([op, key, vs]) => `        "${op}" = { "\${replace(aws_iam_openid_connect_provider.eks.url, "https://", "")}:${key}" = ${vs.length === 1 ? JSON.stringify(vs[0]) : list(vs)} }\n`).join("")}      }\n    }`);
  const json = statements.map(st).map((x) => {
    const c = {};
    for (const [op, key, vs] of x.conditions) c[op] = { ...c[op], [`oidc.example:${key}`]: vs };
    return { Effect: x.effect, Action: x.action, Principal: { [x.principal]: "arn:aws:iam::123456789012:oidc-provider/oidc.example" }, ...(x.conditions.length ? { Condition: c } : {}) };
  });
  const document = statements.map(st).map((x) => `  statement {\n    effect = "${x.effect}"\n    actions = ["${x.action}"]\n    principals {\n      type = "${x.principal}"\n      identifiers = [aws_iam_openid_connect_provider.eks.arn]\n    }\n${x.conditions.map(([op, key, vs]) => `    condition {\n      test = "${op}"\n      variable = "\${local.oidc}:${key}"\n      values = ${list(vs)}\n    }\n`).join("")}  }\n`);
  const role = (expr) => `resource "aws_iam_role" "app" {\n  name = "app"\n  assume_role_policy = ${expr}\n}\n`;
  return {
    inline: role(`jsonencode({\n    Statement = [${inline.join(", ")}]\n  })`),
    "one object": statements.length === 1 ? role(`jsonencode({ Statement = ${inline[0]} })`) : null,
    json: role(`<<EOF\n${JSON.stringify({ Version: "2012-10-17", Statement: json }, null, 1)}\nEOF`),
    "a string": role(JSON.stringify(JSON.stringify({ Version: "2012-10-17", Statement: json }))),
    document: `data "aws_iam_policy_document" "trust" {\n${document.join("")}}\n${role("data.aws_iam_policy_document.trust.json")}`,
  };
};
const subs = (...names) => names.map((n) => `system:serviceaccount:default:${n}`);
const verdictOf = (tf, sa = "app-web") => run({ "k8s/sa.yaml": appSa(sa), "terraform/main.tf": OIDC + tf }, iamContractFailures);
const inEachForm = (statements, fn) => {
  for (const [how, tf] of Object.entries(policies(statements))) if (tf !== null) fn(verdictOf(tf), `${how}: ${JSON.stringify(statements)}`);
};
const clean = (statements) => inEachForm(statements, (r, how) => assert.deepEqual(r, { failures: [], advisories: [] }, how));
const blocks = (statements, re) => inEachForm(statements, (r, how) => assert.match(r.failures.join("\n"), re, how));
const notRead = (statements, re) => inEachForm(statements, (r, how) => {
  assert.deepEqual(r.failures, [], how);
  assert.match(r.advisories.join("\n"), re, how);
});
const AUD = ["StringEquals", "aud", ["sts.amazonaws.com"]];

test("every condition on the :sub has to allow the ServiceAccount, and any one value of each", () => {
  blocks([{ conditions: [["StringLike", "sub", subs("app-*")], ["StringEquals", "sub", subs("app-x")]] }], /pins default:app-\*, default:app-x, but the ServiceAccount is default:app-web/);
  blocks([{ conditions: [["StringEquals", "sub", subs("app-web")], ["StringLike", "sub", subs("other-*")]] }], /but the ServiceAccount is default:app-web/);
  clean([{ conditions: [["StringLike", "sub", subs("app-*")], ["StringEquals", "sub", subs("app-web")]] }]);
  clean([{ conditions: [["StringEquals", "sub", subs("other", "app-web")], ["StringLike", "aud", ["sts.*"]]] }]);
  clean([{ conditions: [["ForAnyValue:StringLike", "sub", subs("app-*")]] }]);
  clean([{ conditions: [AUD] }]);
  // One statement of several is enough, and neither of two that name others is.
  clean([{ conditions: [["StringEquals", "sub", subs("other")]] }, { conditions: [["StringEquals", "sub", subs("app-web")]] }]);
  blocks([{ conditions: [["StringEquals", "sub", subs("other")]] }, { conditions: [["StringEquals", "sub", subs("third")]] }], /pins default:other, default:third/);
});

test("only an Allow lets a pod in, and a Deny that covers it keeps it out", () => {
  const me = { conditions: [["StringEquals", "sub", subs("app-web")]] };
  blocks([{ effect: "Deny", ...me }], /has only Deny statements, and only an Allow lets a pod in/);
  blocks([{ ...me }, { effect: "Deny", ...me }], /refuses ServiceAccount default:app-web in a Deny statement/);
  blocks([{ ...me }, { effect: "Deny", conditions: [["StringLike", "sub", subs("app-*")]] }], /refuses ServiceAccount default:app-web/);
  blocks([{ ...me }, { effect: "Deny", conditions: [["StringNotEquals", "sub", subs("other")]] }], /refuses ServiceAccount default:app-web/);
  blocks([{ ...me }, { effect: "Deny" }], /refuses ServiceAccount default:app-web/);
  // Whether the other condition holds is not known here.
  notRead([{ ...me }, { effect: "Deny", conditions: [["StringEquals", "sub", subs("app-web")], AUD] }], /a Deny statement in it may refuse this ServiceAccount/);
  clean([{ ...me }, { effect: "Deny", conditions: [["StringEquals", "sub", subs("other")]] }]);
  clean([{ ...me }, { effect: "Deny", conditions: [["StringNotEquals", "sub", subs("app-web")]] }]);
  clean([{ ...me }, { effect: "Deny", conditions: [["StringNotEquals", "aud", ["sts.amazonaws.com"]]] }]);
  clean([{ ...me }, { effect: "Deny", action: "sts:TagSession", ...me }]);
  // The Federated half in an Allow for a different call, and the call only in a Deny.
  blocks([{ action: "sts:AssumeRole" }, { effect: "Deny", conditions: [["StringEquals", "sub", subs("other")]] }], /names a Federated principal but allows sts:AssumeRole/);
});

test("an operator this check does not read leaves the trust not read, whichever account it names", () => {
  for (const op of ["StringNotEquals", "StringNotLike", "ForAllValues:StringNotEquals", "ArnLike"]) {
    for (const name of ["app-web", "other"]) notRead([{ conditions: [[op, "sub", subs(name)]] }], new RegExp(`its :sub condition is under ${op}, which this check does not read`));
  }
  // With one that is read and does not hold, the pod is out whatever the other says.
  blocks([{ conditions: [["StringNotEquals", "sub", subs("x")], ["StringEquals", "sub", subs("other")]] }], /but the ServiceAccount is default:app-web/);
});

test("a trust whose statements, effect or conditions are not written out is not read", () => {
  const role = (expr, rest = "") => `resource "aws_iam_role" "app" {\n  name = "app"\n  assume_role_policy = ${expr}\n${rest}}\n`;
  const allow = (condition, effect = '"Allow"') => `{ Effect = ${effect}, Action = "sts:AssumeRoleWithWebIdentity", Principal = { Federated = aws_iam_openid_connect_provider.eks.arn }, Condition = ${condition} }`;
  const mine = '{ StringEquals = { "o:sub" = "system:serviceaccount:default:app-web" } }';
  for (const [tf, why] of [
    [role(`jsonencode({ Statement = [${allow(mine, "var.effect")}] })`), /a statement's effect is not a literal/],
    [role(`jsonencode({ Statement = [${allow(`merge(local.c, ${mine})`)}] })`), /a condition of it is not written out/],
    [role(`jsonencode({ Statement = [${allow('{ StringEquals = { (local.key) = "system:serviceaccount:default:app-web" } }')}] })`), /a condition's key is not a literal/],
    [role(`jsonencode({ Statement = [${allow('{ StringEquals = { "o:sub" = "system:serviceaccount:default:other" } }')}, local.more] })`), /one of its statements is not written out/],
    [role(`jsonencode({ Statement = [${allow('{ StringEquals = { "o:sub" = [local.sub] } }')}] })`), /an interpolation this check could not resolve/],
  ]) {
    assert.deepEqual(verdictOf(tf).failures, [], tf);
    assert.match(verdictOf(tf).advisories.join("\n"), why, tf);
  }
  // Another policy in the role is not its trust.
  const inlinePolicy = '  inline_policy {\n    policy = jsonencode({ Statement = [{ Effect = "Deny", Action = "*" }] })\n  }\n';
  assert.deepEqual(verdictOf(role(`jsonencode({ Statement = [${allow(mine)}] })`, inlinePolicy)), { failures: [], advisories: [] });
});

test("a trust that nests or repeats without end is read in no time", () => {
  const heredocs = ["x = <<A\n", "x = <<A\n${\n", "${<<A\n", "x = <<A\n${\nA\n", "x = <<A\n{\nA\n", "x = <<A\n${1}/*\nA\n", '<<A\n"\n', "<<A\n$${", "${{<<A\nA\n}}\n", "<<A\n${<<A\nA\n"];
  for (const t of ['"${', "{", "(", "Statement = [", "statement {\n", '"a${"', "StringEquals = {\n", "a = {}\n", "<<", 'a "b" ', ...heredocs]) {
    const started = Date.now();
    verdictOf(`resource "aws_iam_role" "app" {\n  name = "app"\n  assume_role_policy = jsonencode({ Statement = [{ Action = "sts:AssumeRoleWithWebIdentity", Principal = { Federated = "x" }, Condition = { ${t.repeat(30_000)} } }] })\n}\n`);
    assert.ok(Date.now() - started < 5000, `${t}: ${Date.now() - started} ms`);
  }
});

// From the reviewer's comments on 60e55fe.
test("a trust with a statement that is not written out is not read, whatever the rest says", () => {
  const role = (list) => `resource "aws_iam_role" "app" {\n  name = "app"\n  assume_role_policy = jsonencode({ Statement = ${list} })\n}\n`;
  const st = (effect, action, name) => `{ Effect = "${effect}", Action = "${action}", Principal = { Federated = aws_iam_openid_connect_provider.eks.arn }, Condition = { StringEquals = { "o:sub" = "system:serviceaccount:default:${name}" } } }`;
  for (const list of [
    `[${st("Deny", "sts:AssumeRoleWithWebIdentity", "other")}, local.allow]`,
    `concat([${st("Deny", "sts:AssumeRoleWithWebIdentity", "other")}], local.allow)`,
    `[${st("Allow", "sts:AssumeRole", "app-web")}, local.allow]`,
  ]) {
    assert.deepEqual(verdictOf(role(list)).failures, [], list);
    assert.match(verdictOf(role(list)).advisories.join("\n"), /were? not read|was not read/, list);
  }
  // With nothing left out, as it was.
  assert.match(verdictOf(role(`[${st("Deny", "sts:AssumeRoleWithWebIdentity", "other")}]`)).failures.join("\n"), /has only Deny statements/);
});

test("StringEqualsIgnoreCase ignores case, and StringEquals does not", () => {
  const named = (op, ...names) => [{ conditions: [[op, "sub", names.map((n) => `system:serviceaccount:${n}`)]] }];
  clean(named("StringEqualsIgnoreCase", "Default:App-Web"));
  clean(named("StringEqualsIgnoreCase", "default:other", "DEFAULT:APP-WEB"));
  blocks(named("StringEqualsIgnoreCase", "Default:Other"), /but the ServiceAccount is default:app-web/);
  blocks(named("StringEquals", "Default:App-Web"), /but the ServiceAccount is default:app-web/);
  const me = { conditions: [["StringEquals", "sub", subs("app-web")]] };
  blocks([{ ...me }, { effect: "Deny", conditions: [["StringEqualsIgnoreCase", "sub", ["system:serviceaccount:Default:App-Web"]]] }], /refuses ServiceAccount default:app-web/);
  blocks([{ ...me }, { effect: "Deny", conditions: [["StringNotEqualsIgnoreCase", "sub", ["system:serviceaccount:Default:Other"]]] }], /refuses ServiceAccount default:app-web/);
});

test("a Deny counts by the action it matches and the conditions that rule it out", () => {
  const me = { conditions: [["StringEquals", "sub", subs("app-web")]] };
  for (const action of ["sts:Assume*", "sts:AssumeRoleWith*", "sts:*", "*", "STS:assumerolewithwebidentity", "sts:AssumeRoleWith???Identity"]) blocks([{ ...me }, { effect: "Deny", action, ...me }], /refuses ServiceAccount default:app-web/);
  for (const action of ["sts:AssumeRole", "sts:Tag*", "sts:AssumeRoleWithSAML", "s3:*"]) clean([{ ...me }, { effect: "Deny", action, ...me }]);
  const raw = (extra, conditions = "") => `resource "aws_iam_role" "app" {\n  name = "app"\n  assume_role_policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "sts:AssumeRoleWithWebIdentity", Principal = { Federated = "arn:x" }, Condition = { StringEquals = { "o:sub" = "system:serviceaccount:default:app-web" } } }, { Effect = "Deny", Principal = { Federated = "*" }, ${extra}${conditions} }] })\n}\n`;
  assert.match(verdictOf(raw('NotAction = "sts:TagSession"')).failures.join("\n"), /refuses ServiceAccount/);
  assert.deepEqual(verdictOf(raw('NotAction = ["sts:AssumeRoleWithWebIdentity"]')), { failures: [], advisories: [] });
  assert.match(verdictOf(raw("Action = var.actions")).advisories.join("\n"), /a Deny statement in it may refuse this ServiceAccount/);
  // Conditions on something else: the audience a pod's token has rules it out or does not, and any other is not known.
  clean([{ ...me }, { effect: "Deny", conditions: [["StringNotEquals", "aud", ["sts.amazonaws.com"]]] }]);
  clean([{ ...me }, { effect: "Deny", conditions: [["StringEquals", "aud", ["other"]]] }]);
  for (const c of [["StringEquals", "aud", ["sts.amazonaws.com"]], ["StringNotEquals", "aud", ["other"]], ["StringEquals", "amr", ["x"]], ["NumericLessThan", "aud", ["1"]]]) notRead([{ ...me }, { effect: "Deny", conditions: [c] }], /a Deny statement in it may refuse this ServiceAccount/);
  // One of them false is enough to rule it out.
  clean([{ ...me }, { effect: "Deny", conditions: [["StringEquals", "amr", ["x"]], ["StringEquals", "sub", subs("other")]] }]);
});

// From the reviewer's comments on 4220127.
test("the two halves of a trust have to be in one statement", () => {
  const me = { conditions: [["StringEquals", "sub", subs("app-web")]] };
  blocks([{ action: "sts:AssumeRole", ...me }, { principal: "AWS" }], /has no one Allow statement that names a Federated principal and allows sts:AssumeRoleWithWebIdentity/);
  blocks([{ action: "sts:AssumeRole" }, { principal: "Service", ...me }], /has no one Allow statement/);
  clean([{ action: "sts:AssumeRole", principal: "AWS" }, { ...me }]);
  blocks([{ action: "sts:AssumeRole", principal: "AWS" }, { conditions: [["StringEquals", "sub", subs("other")]] }], /pins default:other, but/);
  // A half that is a reference may be the one that is missing.
  const role = (a, b) => `resource "aws_iam_role" "app" {\n  name = "app"\n  assume_role_policy = jsonencode({ Statement = [{ Effect = "Allow", ${a} }, { Effect = "Allow", ${b} }] })\n}\n`;
  for (const tf of [
    role('Action = var.call, Principal = { Federated = "arn:x" }', 'Action = "sts:AssumeRoleWithWebIdentity", Principal = { AWS = "arn:y" }'),
    role('Action = "sts:AssumeRole", Principal = { Federated = "arn:x" }', 'Action = "sts:AssumeRoleWithWebIdentity", Principal = var.who'),
  ]) {
    assert.deepEqual(verdictOf(tf).failures, [], tf);
    assert.match(verdictOf(tf).advisories.join("\n"), /was not read/, tf);
  }
});

test("a role whose count is 0 is not one the annotation can name", () => {
  const tf = (count) => policies([{ conditions: [["StringEquals", "sub", subs("app-web")]] }]).inline.replace('name = "app"', `count = ${count}\n  name = "app"`);
  assert.match(verdictOf(tf(0)).failures.join("\n"), /name a role this project does not define/);
  assert.doesNotMatch(verdictOf(tf(0)).failures.join("\n"), /pins/);
  assert.deepEqual(verdictOf(tf(1)), { failures: [], advisories: [] });
});

// From the sixth review: what a statement's text says is not what it does.
const PROVIDER = "aws_iam_openid_connect_provider.eks.arn";
const inlineOf = (...statements) => `resource "aws_iam_role" "app" {\n  name = "app"\n  assume_role_policy = jsonencode({\n    Statement = [${statements.join(", ")}]\n  })\n}\n`;
const docOf = (...statements) => `data "aws_iam_policy_document" "trust" {\n${statements.join("")}}\nresource "aws_iam_role" "app" {\n  name = "app"\n  assume_role_policy = data.aws_iam_policy_document.trust.json\n}\n`;
const SUB_ME = '"o:sub" = "system:serviceaccount:default:app-web"';
const allowInline = ({ action = 'Action = "sts:AssumeRoleWithWebIdentity"', principal = `Principal = { Federated = ${PROVIDER} }`, extra = "" } = {}) => `{\n  Effect = "Allow"\n  ${action}\n  ${principal}\n  ${extra}\n  Condition = { StringEquals = { ${SUB_ME} } }\n}`;
const allowDoc = ({ action = 'actions = ["sts:AssumeRoleWithWebIdentity"]', principals = `principals {\n type = "Federated"\n identifiers = [${PROVIDER}]\n }`, extra = "" } = {}) => `statement {\n ${action}\n ${principals}\n ${extra}\n condition {\n test = "StringEquals"\n variable = "o:sub"\n values = ["system:serviceaccount:default:app-web"]\n }\n}\n`;
const isClean = (tf) => assert.deepEqual(verdictOf(tf), { failures: [], advisories: [] }, tf);
const isBlocked = (tf, re = /./) => assert.match(verdictOf(tf).failures.join("\n"), re, tf);
const isNotRead = (tf, re = /not read/) => {
  assert.deepEqual(verdictOf(tf).failures, [], tf);
  assert.match(verdictOf(tf).advisories.join("\n"), re, tf);
};

test("a comment is not a statement's action or its principal", () => {
  for (const c of ["# not sts:AssumeRoleWithWebIdentity", "// not sts:AssumeRoleWithWebIdentity", "/* not sts:AssumeRoleWithWebIdentity */"]) {
    isBlocked(inlineOf(allowInline({ action: 'Action = "sts:AssumeRole"', extra: c })), /allows sts:AssumeRole rather than/);
    isBlocked(docOf(allowDoc({ action: 'actions = ["sts:AssumeRole"]', extra: c })), /allows sts:AssumeRole rather than/);
    // And does not hide one.
    isClean(inlineOf(allowInline({ extra: c.replace("not ", "") })));
    isClean(docOf(allowDoc({ extra: c })));
  }
  for (const c of ['# type = "Federated"', "# Federated = x", '/* Federated */']) {
    isBlocked(inlineOf(allowInline({ principal: 'Principal = { AWS = "arn:aws:iam::123456789012:root" }', extra: c })));
    isBlocked(docOf(allowDoc({ principals: 'principals {\n type = "AWS"\n identifiers = ["arn:aws:iam::123456789012:root"]\n }', extra: c })));
  }
  // Nor is another string that holds the words.
  isBlocked(inlineOf(allowInline({ action: 'Action = "sts:AssumeRole"', extra: 'Sid = "sts:AssumeRoleWithWebIdentity"' })));
  isBlocked(docOf(allowDoc({ principals: 'principals {\n type = "AWS"\n identifiers = ["Federated"]\n }' })));
});

test("an action or a principal said by what it leaves out is not read", () => {
  for (const call of ["sts:AssumeRoleWithWebIdentity", "sts:TagSession"]) {
    isNotRead(inlineOf(allowInline({ action: `NotAction = "${call}"` })), /said by what it leaves out/);
    isNotRead(docOf(allowDoc({ action: `not_actions = ["${call}"]` })), /said by what it leaves out/);
  }
  isNotRead(inlineOf(allowInline({ principal: `NotPrincipal = { Federated = ${PROVIDER} }` })));
  isNotRead(docOf(allowDoc({ principals: `not_principals {\n type = "Federated"\n identifiers = [${PROVIDER}]\n }` })));
  // Beside a statement that lets it in, or with a condition that keeps it out, what it may be does not matter.
  isClean(inlineOf(allowInline(), allowInline({ action: 'NotAction = "s3:*"' })));
  isBlocked(inlineOf(allowInline().replace("app-web", "other"), allowInline({ action: 'NotAction = "s3:*"' }).replace("app-web", "third")), /pins default:other, default:third/);
  isNotRead(inlineOf(allowInline().replace("app-web", "other"), allowInline({ action: 'NotAction = "s3:*"' })));
  // A call matched as IAM matches it.
  for (const a of ['"sts:*"', '["sts:TagSession", "sts:AssumeRoleWith*"]', '"STS:AssumeRoleWithWebIdentity"']) isClean(inlineOf(allowInline({ action: `Action = ${a}` })));
  isBlocked(inlineOf(allowInline({ action: 'Action = ["sts:TagSession", "sts:AssumeRoleWithSAML"]' })));
});

test("a right Allow beside a statement that is not written out is not read", () => {
  isNotRead(inlineOf(allowInline(), "local.deny"), /one of its statements is not written out/);
  isNotRead(docOf(allowDoc(), 'dynamic "statement" {\n for_each = var.more\n }\n'));
  isNotRead(docOf("source_policy_documents = [module.deny.json]\n", allowDoc()));
  isNotRead(docOf("override_policy_documents = [data.aws_iam_policy_document.gone.json]\n", allowDoc()));
  isNotRead(docOf("source_policy_documents = [data.aws_iam_policy_document.more.json]\n", allowDoc()) + 'data "aws_iam_policy_document" "more" {\n source_policy_documents = [var.deny]\n}\n');
  isClean(docOf("source_policy_documents = [data.aws_iam_policy_document.more.json]\n", allowDoc()) + 'data "aws_iam_policy_document" "more" {\n statement {\n actions = ["sts:AssumeRole"]\n principals {\n type = "Service"\n identifiers = ["ec2.amazonaws.com"]\n }\n }\n}\n');
  isBlocked(docOf("source_policy_documents = [data.aws_iam_policy_document.more.json]\n", allowDoc()) + `data "aws_iam_policy_document" "more" {\n ${allowDoc({ extra: 'effect = "Deny"' })}}\n`, /refuses ServiceAccount/);
});

test("a Deny for somebody else does not refuse the pod", () => {
  const deny = (principal, extra = "") => `{ Effect = "Deny", Action = "sts:*", ${principal}${extra} }`;
  const denyDoc = (type, id) => `statement {\n effect = "Deny"\n actions = ["sts:*"]\n principals {\n type = "${type}"\n identifiers = [${id}]\n }\n}\n`;
  for (const arn of ["arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com", "arn:aws:iam::123456789012:saml-provider/corp", "accounts.google.com"]) {
    isClean(inlineOf(allowInline(), deny(`Principal = { Federated = "${arn}" }`)));
    isClean(docOf(allowDoc(), denyDoc("Federated", `"${arn}"`)));
  }
  for (const [type, id] of [["AWS", "arn:aws:iam::123456789012:root"], ["Service", "ec2.amazonaws.com"]]) {
    isClean(inlineOf(allowInline(), deny(`Principal = { ${type} = "${id}" }`)));
    isClean(docOf(allowDoc(), denyDoc(type, `"${id}"`)));
  }
  // The pod's own provider, by the same name; everyone; and one that cannot be told from it.
  isBlocked(inlineOf(allowInline(), deny(`Principal = { Federated = ${PROVIDER} }`)), /refuses ServiceAccount/);
  isBlocked(docOf(allowDoc(), denyDoc("Federated", PROVIDER)), /refuses ServiceAccount/);
  for (const p of ['Principal = "*"', 'Principal = { AWS = "*" }']) isBlocked(inlineOf(allowInline(), deny(p)), /refuses ServiceAccount/);
  for (const p of ["Principal = { Federated = var.other }", 'Principal = { Federated = "arn:aws:iam::123456789012:oidc-provider/oidc.eks.us-east-1.amazonaws.com/id/ABC" }', "Principal = var.who", 'NotPrincipal = { AWS = "arn:x" }']) isNotRead(inlineOf(allowInline(), deny(p)), /a Deny statement in it may refuse/);
  // Two literals are the same provider or they are not.
  const mine = "arn:aws:iam::123456789012:oidc-provider/oidc.eks.us-east-1.amazonaws.com/id/ABC";
  const literal = allowInline({ principal: `Principal = { Federated = "${mine}" }` });
  isBlocked(inlineOf(literal, deny(`Principal = { Federated = ["arn:x", "${mine}"] }`)), /refuses ServiceAccount/);
  isClean(inlineOf(literal, deny(`Principal = { Federated = "${mine}D" }`)));
});

// From the reviewer's comment on cf69e52.
test("a for_each or a count is the block's own, and not one nested in it", () => {
  const role = (head, name = "app") => `resource "aws_iam_role" "app" {\n${head}  name = "${name}"\n  assume_role_policy = jsonencode({ Statement = [${allowInline()}] })\n}\n`;
  const dynamic = '  dynamic "inline_policy" {\n    for_each = toset(["x", "y"])\n    content {\n      name = inline_policy.value\n    }\n  }\n';
  for (const head of ["  tags = { count = 0 }\n", "  tags = {\n    count = 0\n  }\n", dynamic, "  # count = 0\n"]) isClean(role(head));
  isBlocked(role("  count = 0\n"), /name a role this project does not define/);
  // Its own, after a nested one, is the one read.
  const keyed = (head) => `resource "aws_iam_role" "app" {\n${head}  for_each = toset(["app-web"])\n  name = "app"\n  assume_role_policy = jsonencode({ Statement = [${allowInline().replace("default:app-web", "default:${each.key}")}] })\n}\n`;
  isClean(keyed(""));
  isClean(keyed(dynamic));
  isBlocked(keyed(dynamic).replace('["app-web"]', '["other"]'), /pins default:other/);
  // In a document as well.
  const doc = `data "aws_iam_policy_document" "trust" {\n  dynamic "statement" {\n    for_each = toset(["x"])\n    content {\n      actions = ["s3:GetObject"]\n    }\n  }\n  for_each = { k = "app-web" }\n  ${allowDoc().replace("default:app-web", "default:${each.value}")}}\nresource "aws_iam_role" "app" {\n  name = "app"\n  assume_role_policy = data.aws_iam_policy_document.trust["k"].json\n}\n`;
  isClean(doc);
});

test("a commented-out trust is not the role's, and nor is a commented document", () => {
  const right = `jsonencode({ Statement = [${allowInline().replace(/\n/g, " ").replace(/(Action|Principal|Condition) =/g, ", $1 =")}] })`;
  const wrong = 'jsonencode({ Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { Service = "ec2.amazonaws.com" } }] })';
  const role = (lines) => `resource "aws_iam_role" "app" {\n  name = "app"\n${lines}}\n`;
  for (const c of ["  # ", "  // "]) {
    isBlocked(role(`${c}assume_role_policy = ${right}\n  assume_role_policy = ${wrong}\n`), /trusts the service principal ec2/);
    isClean(role(`${c}assume_role_policy = ${wrong}\n  assume_role_policy = ${right}\n`));
    isBlocked(role(`${c}assume_role_policy = data.aws_iam_policy_document.trust.json\n  assume_role_policy = ${wrong}\n`) + docOf(allowDoc()).split("resource ")[0], /trusts the service principal ec2/);
  }
  isBlocked(role(`  /* assume_role_policy = ${right} */\n  assume_role_policy = ${wrong}\n`), /trusts the service principal ec2/);
  // A document that is commented out is not one.
  const gone = docOf(allowDoc()).split("resource ")[0].trim().split("\n").map((l) => `# ${l}`).join("\n");
  isNotRead(`${gone}\n${role("  assume_role_policy = data.aws_iam_policy_document.trust.json\n")}`);
  // Nor one a commented line pulls in.
  isClean(docOf("# source_policy_documents = [module.deny.json]\n", allowDoc()));
});

// From the reviewer's comments on 25727c3.
test("a count or a for_each of any size is read in no time, and does not stop the check", () => {
  const role = (head) => `resource "aws_iam_role" "app" {\n${head}  name = "app"\n  assume_role_policy = jsonencode({ Statement = [${allowInline()}] })\n}\n`;
  const many = `  for_each = toset([${Array.from({ length: 20_000 }, (_, i) => `"k${i}"`).join(", ")}])\n`;
  for (const head of ["  count = 4000000000\n", "  count = 99999999999999\n", "  count = 100000\n", many]) {
    const started = Date.now();
    const r = verdictOf(role(head));
    assert.ok(Date.now() - started < 3000, `${head.slice(0, 40)}: ${Date.now() - started} ms`);
    assert.deepEqual(r.failures, [], head.slice(0, 40));
  }
  isBlocked(role("  count = 3\n").replace("default:app-web", "default:other"), /pins default:other/);
  isBlocked(role("  count = 5000\n").replace("default:app-web", "default:other"), /pins default:other/);
});

test("a statement whose effect is not a literal may be a Deny", () => {
  const maybe = (extra) => `{ Effect = var.effect, Action = "sts:*", ${extra} }`;
  isNotRead(inlineOf(allowInline(), maybe(`Principal = { Federated = ${PROVIDER} }`)), /effect is not a literal/);
  isNotRead(inlineOf(allowInline(), maybe('Principal = "*"')), /effect is not a literal/);
  isNotRead(docOf(allowDoc(), `statement {\n effect = var.effect\n actions = ["sts:*"]\n principals {\n type = "Federated"\n identifiers = [${PROVIDER}]\n }\n}\n`), /effect is not a literal/);
  // One that could not refuse the pod, whichever it is.
  isClean(inlineOf(allowInline(), maybe('Principal = { Service = "ec2.amazonaws.com" }')));
  isClean(inlineOf(allowInline(), maybe(`Principal = { Federated = ${PROVIDER} }, Condition = { StringEquals = { "o:sub" = "system:serviceaccount:default:other" } }`)));
});

test("a provider that is commented out is not one", () => {
  const wrong = 'resource "aws_iam_role" "app" {\n  name = "app"\n  assume_role_policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { Service = "ec2.amazonaws.com" } }] })\n}\n';
  const note = (provider) => /no aws_iam_openid_connect_provider resource anywhere/.test(run({ "k8s/sa.yaml": appSa("app-web"), "terraform/main.tf": provider + wrong }, iamContractFailures).failures.join("\n"));
  assert.equal(note(""), true);
  assert.equal(note(OIDC), false);
  assert.equal(note(OIDC.split("\n").map((l) => `# ${l}`).join("\n") + "\n"), true);
  assert.equal(note(`/*\n${OIDC}*/\n`), true);
});

// From the review of 5bc1b82.
test("a heredoc is left alone, whatever it holds", () => {
  const right = inlineOf(allowInline());
  const wrong = inlineOf(allowInline().replace("app-web", "other"));
  const data = (line, open = "<<EOF", close = "EOF") => `resource "aws_instance" "x" {\n  user_data = ${open}\n#!/bin/bash\n${line}\n${close}\n}\n`;
  const other = 'resource "aws_iam_role" "first" {\n  name = "first"\n  assume_role_policy = jsonencode({})\n}\n';
  const lines = ["ls /tmp/*", "cp /a/* /b/*", "for f in /x/*; do", "# it's", 'echo "', "echo '{'", "curl http://x//y", "cat <<END", "cat <<END\nEOFX\nEND", "a ${b} /*", "a $${b /*", "x = {", "${/* a } comment */ 1} /*", '${"}"} /*', '${join("", [<<EOF\nEOF\n])} /*'];
  for (const line of lines) {
    for (const [open, close] of [["<<EOF", "EOF"], ["<<-EOF", "    EOF"], ["<<EOF", "EOF  "], ["<<EOF\r", "EOF\r"]]) {
      const d = data(line, open, close);
      isBlocked(d + wrong, /pins default:other/);
      isClean(d + right);
      isBlocked(other + d + wrong, /pins default:other/);
      isClean(other + d + right);
    }
  }
  // What follows it is the file's again, its comments too.
  isBlocked(data("ls /tmp/*") + other + `/*\n${right}*/\n`, /define/);
  isBlocked(data("x */") + other + `/*\n${right}*/\n`, /define/);
  // One that only looks like one, in a comment or a string.
  for (const no of ["# <<EOF\n", "// x <<EOF\n", "/* <<EOF\n*/", 'locals {\n  x = "<<EOF"\n}\n']) {
    isBlocked(no + other + `/*\n${right}*/\n`, /define/);
    isClean(no + right);
  }
  // A role's own count, after one, and not in one.
  const role = (body) => right.replace('  name = "app"\n', `  name = "app"\n${body}`);
  isBlocked(role("  description = <<EOT\n/tmp/*\nEOT\n  count = 0\n"), /define/);
  isClean(role("  description = <<EOT\n  count = 0\nEOT\n"));
  // A policy written in one, and a comment in an interpolation of it.
  const json = (sa) => `resource "aws_iam_role" "app" {\n  name = "app"\n  assume_role_policy = <<EOF\n{"Statement": [{"Effect": "Allow", "Action": "sts:AssumeRoleWithWebIdentity", "Principal": {"Federated": "arn:aws:iam::123456789012:oidc-provider/oidc.example"}, "Condition": {"StringEquals": {"o:sub": "system:serviceaccount:default:${sa}"}}}]}\nEOF\n}\n`;
  isClean(json("app-web"));
  isBlocked(json("other"), /pins default:other/);
  const encoded = (statement) => `resource "aws_iam_role" "app" {\n  name = "app"\n  assume_role_policy = <<EOF\n\${jsonencode({\n  Statement = [${statement}]\n})}\nEOF\n}\n`;
  isClean(encoded(allowInline({ extra: '# Effect = "Deny"' })));
  isBlocked(encoded(allowInline({ action: '# Action = "sts:AssumeRoleWithWebIdentity"\n  Action = "sts:AssumeRole"' })), /allows sts:AssumeRole rather than/);
});

test("statements of two documents that share a sid are not read, and those that do not are", () => {
  const more = (...sts) => `data "aws_iam_policy_document" "o" {\n${sts.join("")}}\n`;
  const doc = (how, own, theirs) => docOf(`${how} = [data.aws_iam_policy_document.o.json]\n`, own) + more(theirs);
  const right = (s) => allowDoc({ extra: s === null ? "" : `sid = ${s}` });
  const wrong = (s) => right(s).replace("app-web", "other");
  const deny = (s) => right(s).replace("statement {\n", 'statement {\n effect = "Deny"\n');
  for (const how of ["source_policy_documents", "override_policy_documents"]) {
    for (const [a, b] of [[right, wrong], [wrong, right], [right, deny], [deny, right], [wrong, wrong]]) {
      isNotRead(doc(how, a('"A"'), b('"A"')), /share a sid/);
      // One that is not a literal may be the same.
      isNotRead(doc(how, a('"A"'), b("var.sid")), /share a sid/);
      isNotRead(doc(how, a('"A${var.x}"'), b('"A"')), /share a sid/);
    }
    for (const [x, y] of [['"A"', '"B"'], ['"A"', null], [null, '"A"'], [null, null], ['""', '""'], ['"A"', '"a"']]) {
      isClean(doc(how, right(x), wrong(y)));
      isClean(doc(how, wrong(x), right(y)));
      isBlocked(doc(how, wrong(x), wrong(y)), /pins default:other/);
      isBlocked(doc(how, right(x), deny(y)), /refuses ServiceAccount/);
    }
  }
  for (const how of ["source_json", "override_json"]) isNotRead(docOf(`${how} = data.aws_iam_policy_document.o.json\n`, right('"A"')) + more(wrong('"A"')), /share a sid/);
  // Two that are pulled in, the first of them the right one.
  const two = (x, y) => docOf("override_policy_documents = [data.aws_iam_policy_document.o.json, data.aws_iam_policy_document.p.json]\n") + more(right(x)) + more(wrong(y)).replace('"o"', '"p"');
  isNotRead(two('"A"', '"A"'), /share a sid/);
  isClean(two('"A"', '"B"'));
  // In one document, it is that document's.
  isClean(docOf(right('"A"'), wrong('"B"')));
  // A Deny an override that is not read may replace.
  isNotRead(docOf("override_policy_documents = [module.o.json]\n", right('"A"'), deny('"D"')));
  isBlocked(docOf("override_policy_documents = [module.o.json]\n", right('"A"'), deny(null)), /refuses ServiceAccount/);
});

// From the reviewer's comment on 5bc1b82.
test("a role's name is its own, and not one nested in it", () => {
  const role = (label, body) => `resource "aws_iam_role" "${label}" {\n${body}  assume_role_policy = jsonencode({ Statement = [${allowInline()}] })\n}\n`;
  for (const nested of ['  inline_policy {\n    name = "x"\n  }\n', '  dynamic "inline_policy" {\n    for_each = toset(["x"])\n    content {\n      name = inline_policy.value\n    }\n  }\n', '  tags = { name = "x" }\n', "  description = <<EOT\n  name = \"x\"\nEOT\n"]) {
    isClean(role("r", `${nested}  name = "app"\n`));
    isClean(role("r", `  name = "app"\n${nested}`));
    isBlocked(role("r", `${nested.replace(/"x"|inline_policy\.value/, '"app"')}  name = "x"\n`), /define/);
    isClean(role("r", `  for_each = toset(["app", "x"])\n${nested}  name = each.key\n`));
    isBlocked(role("r", `  for_each = toset(["y", "x"])\n${nested}  name = each.key\n`), /define/);
  }
  isBlocked(role("r", '  inline_policy {\n    name = "app"\n  }\n'), /define/);
});

test("a document pulled in under two of its keys is read under each", () => {
  const keyed = (a, b) => docOf('source_policy_documents = [data.aws_iam_policy_document.o["a"].json, data.aws_iam_policy_document.o["b"].json]\n') + `data "aws_iam_policy_document" "o" {\n for_each = { a = "${a}", b = "${b}" }\n ${allowDoc().replace("default:app-web", "default:${each.value}")}}\n`;
  isClean(keyed("app-web", "x"));
  isClean(keyed("x", "app-web"));
  isBlocked(keyed("x", "y"), /pins default:x, default:y/);
});
