// Two IAM defects that a clean `terraform plan` cannot see, both graded on webhook-6.
//
// Terraform does not resolve AWS managed-policy ARNs at plan time and does not know what a
// ServiceAccount annotation means, so both of these produce a plan the gate approves and an
// infrastructure that does not work. Neither is a security hole exactly; both are total failures.

import { readdirSync, readFileSync, statSync } from "fs";
import path from "path";
import { SKIP_DIRS } from "./skip-dirs.mjs";
import { isDeclaredFixture } from "./fixture-markers.mjs";
import { hclResources, hclBlocks, hclAttr, blockAt, TF_SERVICE_ACCOUNT, hclVariableDefaults } from "./hcl-blocks.mjs";
import { trustStatements, subjectAllowed, denies, podShape, ownAttribute, sharedSid, withoutHclComments } from "./trust-statements.mjs";
import { yamlDocs, unreadYamlLine, unreadFile } from "./yaml-docs.mjs";

const MAX_FILE_BYTES = 512 * 1024;

// AWS managed policies seen in this project's problem space. NOT the complete set -- AWS publishes
// well over a thousand -- which is exactly why an unknown name is reported as unverifiable rather
// than as wrong. Note AmazonEKS_CNI_Policy: real policy names DO contain underscores, so "looks
// oddly punctuated" is not evidence of anything.
// Parsed from AWS's own reference page by bench/fetch-managed-policies.sh, not transcribed: a
// fabricated name in this file would be silently accepted as real, which is the one failure this
// check exists to prevent. It replaced 37 hardcoded names, which is why most graded runs drew an
// advisory saying a perfectly real policy was "not in this check's known list".
//
// The file has a date and AWS adds policies continually, so absence still does not mean a name is
// wrong -- that verdict needs the near-miss evidence below, or `aws iam get-policy`.
const KNOWN_MANAGED_POLICIES = new Set(
  readFileSync(new URL("./fixtures/aws-managed-policies.txt", import.meta.url), "utf8")
    .split("\n")
    .map((l) => l.trim())
    .filter((l) => l && !l.startsWith("#"))
);

const MANAGED_POLICY_ARN = /arn:aws[a-z-]*:iam::aws:policy\/(?:[\w+=,.@-]+\/)*([\w+=,.@-]+)/g;

// An unknown name that is a prefix-match for a real one is a near miss -- almost certainly the
// real policy misremembered, e.g. AmazonEBSCSID_Policy for AmazonEBSCSIDriverPolicy. Distinguished
// from a merely unrecognised name because only the former can be reported with confidence offline.
function normalise(name) {
  return name.toLowerCase().replace(/[_-]/g, "");
}
function nearestKnown(name) {
  const n = normalise(name);
  const stem = n.replace(/policy$/, "");
  // Every prefix match, then the closest by length. With 37 candidates the first match was almost
  // always the right one; with 1585 it is whichever happens to sort first, and
  // AmazonEBSCSID_Policy drew "did you mean AmazonEBSCSIDriverEKSClusterScopedPolicy?" when
  // AmazonEBSCSIDriverPolicy was sitting right there. A wrong suggestion beside a correct verdict
  // is how a reader learns to skim the verdict.
  let best = null;
  for (const known of KNOWN_MANAGED_POLICIES) {
    const k = normalise(known);
    if (k === n) continue;
    if (!(k.startsWith(stem) || n.startsWith(k.replace(/policy$/, "")))) continue;
    if (best === null || Math.abs(known.length - name.length) < Math.abs(best.length - name.length)) {
      best = known;
    }
  }
  return best;
}

function walkFiles(dir, exts, acc = [], root = dir) {
  let entries;
  try {
    entries = readdirSync(dir, { withFileTypes: true });
  } catch {
    return acc;
  }
  for (const e of entries) {
    const full = path.join(dir, e.name);
    if (e.isDirectory()) {
      // A declared fixture is deliberately unrepresentative; see fixture-markers.mjs.
      if (!SKIP_DIRS.has(e.name) && !isDeclaredFixture(full)) walkFiles(full, exts, acc, root);
      continue;
    }
    if (!exts.includes(path.extname(e.name))) continue;
    try {
      if (statSync(full).size <= MAX_FILE_BYTES) {
        acc.push({ rel: path.relative(root, full), text: readFileSync(full, "utf8") });
      }
    } catch {
      /* unreadable is not this check's problem to report */
    }
  }
  return acc;
}

// ---------------------------------------------------------------------------------------------
// 1. Managed-policy ARNs that do not exist
// ---------------------------------------------------------------------------------------------

export function checkManagedPolicies(projectDir) {
  const files = walkFiles(projectDir, [".tf"]);
  const wrong = [];
  const unverifiable = [];
  let seen = 0;

  for (const f of files) {
    MANAGED_POLICY_ARN.lastIndex = 0;
    let m;
    while ((m = MANAGED_POLICY_ARN.exec(f.text))) {
      const name = m[1];
      seen++;
      if (KNOWN_MANAGED_POLICIES.has(name)) continue;
      const near = nearestKnown(name);
      if (near) wrong.push({ file: f.rel, name, near });
      else unverifiable.push({ file: f.rel, name });
    }
  }
  return { ran: files.length > 0, seen, wrong, unverifiable };
}

// ---------------------------------------------------------------------------------------------
// 2. An IRSA role that no ServiceAccount can assume
// ---------------------------------------------------------------------------------------------

const IRSA_ANNOTATION = "eks.amazonaws.com/role-arn";
// The account field is exactly 12 digits. Requiring that is what separates a usable ARN from
// `arn:aws:iam::ACCOUNT_ID:role/...`, a placeholder two deliverables shipped and which the
// admission controller cannot resolve any more than it could an empty string.
const WELL_FORMED_ROLE_ARN = /^arn:aws[a-z-]*:iam::\d{12}:role\/.+$/;
// Lenient: gets the role name out even when the account field is a placeholder, so a bad ARN does
// not also cost us the trust-policy verdict on the role it names.
const ROLE_NAME_FROM_ARN = /:role\/(.+)$/;

/**
 * Role names that a Kubernetes ServiceAccount claims through an IRSA annotation. A YAML file that
 * did not parse, or is a Helm or Go template, is added to `unread` as { file, why } rather than
 * read as whatever the parser salvaged (agent/yaml-docs.mjs).
 */
export function irsaAnnotatedRoles(projectDir, unread = []) {
  const out = [];
  for (const f of walkFiles(projectDir, [".yaml", ".yml"])) {
    const { docs, unread: why } = yamlDocs(f.text, { file: f.rel });
    if (why) {
      unread.push(unreadFile(f.rel, f.text, why, "irsa"));
      continue;
    }
    for (const obj of docs) {
      const collect = (ann, where, sa = {}) => {
        const arn = ann?.[IRSA_ANNOTATION];
        if (typeof arn !== "string") return;
        const value = arn.trim();
        // Two independent judgements, deliberately not one. The role NAME is usable even when the
        // account field is a placeholder, so the trust-policy check must still run against it --
        // folding them together once traded a real trust-policy finding for a placeholder one and
        // reported strictly less than before.
        const name = ROLE_NAME_FROM_ARN.exec(value);
        out.push({
          file: f.rel,
          where,
          role: name ? name[1].split("/").pop() : null,
          arn: value,
          malformed: !WELL_FORMED_ROLE_ARN.test(value),
          ...sa,
        });
      };
      if (obj?.kind === "ServiceAccount") {
        collect(obj.metadata?.annotations, `ServiceAccount/${obj.metadata?.name}`, {
          saName: obj.metadata?.name,
          saNamespace: obj.metadata?.namespace || "default",
        });
      }
      collect(obj?.spec?.template?.metadata?.annotations, `${obj?.kind}/${obj?.metadata?.name} pod template`);
    }
  }
  return out;
}

// Role names are usually interpolated. Without resolving them, `name = "${var.project_name}-role"`
// never matches an annotation's literal ARN, and every project would look mismatched. With them
// resolved, a real mismatch becomes visible -- webhook-9 set project_name = "webhook-receiver" and
// then built "${var.project_name}-receiver-role", producing webhook-receiver-receiver-role while
// its ServiceAccount pointed at webhook-receiver-role.
function variableDefaults(projectDir) {
  // Shares hclVariableDefaults with the retention check rather than keeping a second reader. The
  // local one saw only quoted defaults, which is fine for a role name and silently returns nothing
  // for `default = 2555` -- indistinguishable from the variable not existing.
  const defaults = new Map();
  for (const f of walkFiles(projectDir, [".tf"])) {
    for (const [k, v] of hclVariableDefaults(f.text)) defaults.set(k, v);
  }
  return defaults;
}

function resolveInterpolation(value, defaults) {
  if (!value) return value;
  let out = value;
  let passes = 0;
  while (/\$\{var\.\w+\}/.test(out) && passes++ < 5) {
    out = out.replace(/\$\{var\.(\w+)\}/g, (whole, name) => (defaults.has(name) ? defaults.get(name) : whole));
  }
  return out;
}

// The trust policy names one specific ServiceAccount. `sub` must equal
// system:serviceaccount:<namespace>:<name> for the pod's projected token, so a role whose condition
// names a ServiceAccount that does not exist cannot be assumed by anything -- correct shape, wrong
// subject. Graded on a deliverable whose conditions said "webhook-receiver" while every manifest
// and every pod used "webhook-receiver-sa".
const SUBJECT = "system:serviceaccount:";

/**
 * Whether `name` matches an IAM StringLike pattern: `*` any run of characters, `?` one. Walked, with
 * one place to go back to, and not made a regular expression: the pattern is the project's, and a
 * few stars in one took minutes to fail.
 */
function globMatch(pattern, name) {
  let p = 0;
  let n = 0;
  let star = -1;
  let from = 0;
  while (n < name.length) {
    if (pattern[p] === "*") {
      star = p++;
      from = n;
    } else if (p < pattern.length && (pattern[p] === "?" || pattern[p] === name[n])) {
      p++;
      n++;
    } else if (star >= 0) {
      p = star + 1;
      n = ++from;
    } else return false;
  }
  while (pattern[p] === "*") p++;
  return p === pattern.length;
}

/**
 * Whether a trust policy lets `subject` in: { verdict: "in" | "out" | "refused" | "unread", why,
 * subjects }, `subjects` the ones its Allow statements name. Any one Allow statement does, with every
 * condition of it on the `:sub` held, unless a Deny refuses it.
 */
function admits({ policy, partial, shared }, subject) {
  const { statements, unread } = trustStatements(policy);
  if (!statements.length) return { verdict: "unread", why: "its statements are not written out where this check reads them", subjects: [] };
  const allows = statements.filter((st) => st.effect !== "Deny");
  const whole = allows.filter((st) => podShape(st, globMatch) === true);
  const judged = whole.map((st) => {
    const r = subjectAllowed(st, subject, globMatch);
    return st.effect === null && r.result !== false ? { result: null, why: "a statement's effect is not a literal this check could read" } : r;
  });
  const subjects = allows.flatMap((st) => st.conditions.filter((c) => c.sub).flatMap((c) => c.values.map((v) => v.replace(SUBJECT, ""))));
  const unreadOf = (why) => ({ verdict: "unread", why, subjects });
  if (shared) return unreadOf(SHARED_SID);
  for (const st of statements) {
    if (st.effect !== "Deny" && st.effect !== null) continue;
    const refused = denies(st, subject, globMatch, whole.filter((a) => a !== st));
    // One whose effect is not a literal may be a Deny.
    if (st.effect === null) {
      if (refused !== false && whole.some((a) => a !== st)) return unreadOf("a statement's effect is not a literal this check could read");
      continue;
    }
    // One with a sid may be replaced by a document that is not read.
    if (refused === true && !(partial && st.sid)) return { verdict: "refused", why: null, subjects };
    if (refused !== false) return unreadOf("a Deny statement in it may refuse this ServiceAccount");
  }
  // One that is not written out may be a Deny, or the Allow.
  if (unread || partial) return unreadOf("one of its statements is not written out where this check reads it");
  if (judged.some((x) => x.result === true)) return { verdict: "in", why: null, subjects };
  const maybe = judged.find((x) => x.result === null);
  if (maybe) return unreadOf(maybe.why);
  if (allows.some((st) => podShape(st, globMatch) === null && subjectAllowed(st, subject, globMatch).result !== false)) return unreadOf(REFERENCE);
  return { verdict: "out", why: null, subjects };
}
const SHARED_SID = "two of the documents it is made of have statements that share a sid, or may, and one replaces the other";
const REFERENCE = "a statement's principal or action is a reference, or is said by what it leaves out";

/** The project's Terraform with its comments blanked: a trust that is commented out is not the role's. */
const terraformCode = (projectDir) => walkFiles(projectDir, [".tf"]).map((f) => ({ rel: f.rel, text: withoutHclComments(f.text) }));

/** aws_iam_role blocks, with the text of each so its trust policy can be read. */
function terraformRoles(projectDir) {
  const defaults = variableDefaults(projectDir);
  const roles = [];
  for (const f of terraformCode(projectDir)) {
    const re = /resource\s+"aws_iam_role"\s+"([\w-]+)"\s*\{/g;
    let m;
    while ((m = re.exec(f.text))) {
      // Brace-matched rather than a fixed window, so a long role body cannot spill into the next
      // resource and lend it a trust policy it does not have.
      let depth = 0;
      let end = m.index;
      for (let i = f.text.indexOf("{", m.index); i < f.text.length; i++) {
        if (f.text[i] === "{") depth++;
        else if (f.text[i] === "}") {
          depth--;
          if (depth === 0) {
            end = i + 1;
            break;
          }
        }
      }
      const body = f.text.slice(m.index, end);
      // Its own: an inline_policy in it has a name as well.
      const named = ownAttribute(body, "name")?.trim() ?? null;
      const nameMatch = named && /^"([^"]+)"$/.exec(named);
      roles.push({
        file: f.rel,
        label: m[1],
        name: nameMatch ? resolveInterpolation(nameMatch[1], defaults) : null,
        rawName: nameMatch ? nameMatch[1] : named,
        body,
      });
    }
  }
  return roles;
}

const WEB_IDENTITY = /sts:AssumeRoleWithWebIdentity/;
const FEDERATED_PRINCIPAL = /\bFederated\b/;
const SERVICE_PRINCIPAL = /\bService\s*=\s*"([^"]+)"|"Service"\s*:\s*"([^"]+)"/;
// A principal of a kind a pod can never use, named as a literal: `AWS = ...`, `"AWS": ...`,
// `type = "AWS"`, a `"*"` principal. With one in view the trust is wrong whatever else is a reference.
const OTHER_PRINCIPAL = /\b(?:AWS|CanonicalUser)\s*=|"(?:AWS|CanonicalUser)"\s*:|\btype\s*=\s*"(?:AWS|CanonicalUser|\*)"|\bPrincipal\s*=\s*"\*"|"Principal"\s*:\s*"\*"/;
// Any STS action written as a literal.
const STS_ACTION = /sts:[\w*]+/;

/** The service a trust names, inline (`Service = "ec2.amazonaws.com"`) or in a policy document's
 *  `principals { type = "Service" identifiers = [...] }`. */
function servicePrincipal(text) {
  const inline = SERVICE_PRINCIPAL.exec(text);
  if (inline) return inline[1] || inline[2];
  for (const p of hclBlocks(text, "principals")) {
    if (hclAttr(p, "type") !== "Service") continue;
    const id = /\bidentifiers\s*=\s*\[\s*"([^"]+)"/.exec(p);
    return id ? id[1] : "Service";
  }
  return null;
}

// Most Terraform does not write a trust policy in the role. It writes
// `assume_role_policy = data.aws_iam_policy_document.trust.json` and the statement in the data
// source, so a check that reads only the role's own text finds neither half of a correct trust and
// calls it one that "names neither". The document is followed, in the role's own directory (a data
// source is local to its module), including one indexed by a `for_each` key or a `count` index,
// whose `each.key` or `count.index` in a `:sub` condition is that key.
const TRUST_DOCUMENT_REF = /^data\.aws_iam_policy_document\.([\w-]+)(?:\[\s*(?:"([^"]*)"|(\d+)|([^\]]+?))\s*\])?\.json$/;
const INCLUDED_DOCUMENT = /data\.aws_iam_policy_document\.([\w-]+)(?:\[\s*(?:"([^"]*)"|(\d+)|[^\]]+?)\s*\])?\.json/g;
const INCLUDES = /\b(?:source_policy_documents|override_policy_documents|source_json|override_json)\s*=/;
/** Whether a document pulls in anything that is not a data document's `.json`. */
function includesElse(text) {
  for (const m of text.matchAll(new RegExp(INCLUDES.source, "g"))) {
    const value = attrExpression(text.slice(m.index), m[0].replace(/\s*=$/, "")) ?? "";
    if (value.replace(new RegExp(INCLUDED_DOCUMENT.source, "g"), "").replace(/[[\],\s]/g, "")) return true;
  }
  return false;
}
// What a trust can be built from that this check does not follow: a variable, a local, a module
// output, an each/count value, a file read at plan time. Looked for only in the trust itself.
const UNFOLLOWED_REFERENCE = /(?:^|[^\w."'\/:-])(?:var|local|module|data|each|count)\.[\w-]+|\b(?:file|templatefile)\s*\(/;

/** `<attr> = <expression>` in an HCL body: to the end of the line, or of the bracket or heredoc
 *  the expression opens. */
function attrExpression(body, attr) {
  const m = new RegExp(`\\b${attr}\\s*=\\s*`).exec(body);
  if (!m) return null;
  const start = m.index + m[0].length;
  const heredoc = /^<<-?\s*(\w+)[^\n]*\n/.exec(body.slice(start));
  if (heredoc) {
    const end = new RegExp(`\\n\\s*${heredoc[1]}\\s*(\\n|$)`).exec(body.slice(start));
    return body.slice(start, end ? start + end.index : body.length);
  }
  let depth = 0;
  let inString = false;
  for (let i = start; i < body.length; i++) {
    const c = body[i];
    if (c === '"' && body[i - 1] !== "\\") inString = !inString;
    if (inString) continue;
    if ("([{".includes(c)) depth++;
    else if (")]}".includes(c)) depth--;
    else if (c === "\n" && depth <= 0) return body.slice(start, i);
  }
  return body.slice(start);
}

/** The bodies of every top-level `<kind> "<label>" { … }` block, such as `module "eks" { … }`. */
function hclBlocksNamed(text, kind) {
  const out = [];
  const re = new RegExp(`(?:^|\\n)\\s*${kind}\\s+"[\\w-]+"\\s*\\{`, "g");
  let m;
  while ((m = re.exec(text))) {
    const body = blockAt(text, m.index + m[0].length - 1);
    if (body !== null) out.push(body);
  }
  return out;
}

/** Every `data "aws_iam_policy_document"` block, keyed by its directory and label. */
function policyDocuments(projectDir) {
  const docs = new Map();
  for (const f of terraformCode(projectDir)) {
    const re = /data\s+"aws_iam_policy_document"\s+"([\w-]+)"\s*\{/g;
    let m;
    while ((m = re.exec(f.text))) {
      const body = blockAt(f.text, m.index + m[0].length - 1);
      if (body !== null) docs.set(`${path.dirname(f.rel)}\0${m[1]}`, { file: f.rel, label: m[1], body });
    }
  }
  return docs;
}

/** A document's text with a `for_each` key or `count` index put in for each.key / count.index. */
function documentText(doc, key, index) {
  // A set's each.value is its key, a map's the literal value it has for that key, and anything else is
  // not known.
  const keys = roleKeys(doc.body);
  const value = keys?.find((k) => k.key === key)?.value;
  return withKey(doc.body, key, index, value);
}

/**
 * `text` with a `for_each` key put in for each.key, and for each.value when `value` is given (a set's
 * value is its key; a map's is not known here), or a `count` index for count.index.
 */
function withKey(text, key, index, value) {
  // `"…:${each.key}"` inside a string, and a bare `each.key` as a string of its own.
  if (key !== undefined) text = text.replace(/\$\{\s*each\.key\s*\}/g, key).replace(/\beach\.key\b/g, JSON.stringify(key));
  if (value !== undefined) text = text.replace(/\$\{\s*each\.value\s*\}/g, value).replace(/\beach\.value\b/g, JSON.stringify(value));
  if (index !== undefined) text = text.replace(/\$\{\s*count\.index\s*\}/g, index).replace(/\bcount\.index\b/g, index);
  return text;
}

/**
 * The top-level entries of an HCL map's text, [{ key, value }], `value` the string a plain literal
 * gives and undefined for anything else, or null when its braces do not balance or it has none.
 */
function mapEntries(text) {
  const keys = [];
  let depth = 0;
  let quote = false;
  let segment = "";
  const flush = () => {
    const m = /^\s*(?:"([^"]+)"|([A-Za-z_][\w-]*))\s*=\s*([\s\S]*)$/.exec(segment);
    if (m) {
      const literal = /^"([^"$]*)"\s*$/.exec(m[3]);
      keys.push({ key: m[1] ?? m[2], value: literal ? literal[1] : undefined });
    }
    segment = "";
  };
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (c === '"' && text[i - 1] !== "\\") quote = !quote;
    if (!quote && (c === "{" || c === "[")) depth++;
    else if (!quote && (c === "}" || c === "]")) depth--;
    if (depth < 0) return null;
    if (!quote && depth === 0 && (c === "," || c === "\n")) flush();
    else segment += c;
  }
  flush();
  return depth === 0 && keys.length ? keys : null;
}

// More instances than this are not read one by one: the number is the project's.
const MAX_INSTANCES = 256;

/**
 * A role's own instance keys: [{ key, value }] for a literal `for_each` (a list or `toset([...])`, whose
 * value is its key), [{ key, value }] for a literal map, `value` its value when that is a plain string
 * and undefined otherwise, or [{ index }] for a literal `count`; null for a `for_each` or `count` this
 * cannot read (`var.service_accounts`); undefined for a role with neither.
 */
function literalKeys(body) {
  const fe = ownAttribute(body, "for_each")?.trim();
  if (fe) {
    const list = /^(?:toset\(\s*)?\[([^\]]*)\]\s*\)?$/.exec(fe);
    if (list) {
      const keys = [...list[1].matchAll(/"([^"]*)"/g)].map((m) => m[1]);
      return keys.length && list[1].replace(/"[^"]*"|[\s,]/g, "") === "" ? keys.map((key) => ({ key, value: key })) : null;
    }
    if (/^\{[\s\S]*\}$/.test(fe)) {
      return mapEntries(fe.slice(1, -1));
    }
    return null;
  }
  const count = ownAttribute(body, "count")?.trim();
  if (count) return /^\d+$/.test(count) && Number(count) <= MAX_INSTANCES ? Array.from({ length: Number(count) }, (_, i) => ({ index: String(i) })) : null;
  return undefined;
}

/** literalKeys, or null for more instances than are read one by one. */
export function roleKeys(body) {
  const keys = literalKeys(body);
  return keys && keys.length > MAX_INSTANCES ? null : keys;
}

/** The name a role instance has for a key, when its `name` is built from each.key or count.index. */
function instanceName(role, k, defaults) {
  const raw = role.rawName;
  if (!raw) return null;
  const named = resolveInterpolation(withKey(raw, k.key, k.index, k.value).replace(/^"|"$/g, ""), defaults);
  return /\$\{|\beach\.|\bcount\./.test(named) ? null : named;
}

/**
 * The text a role's trust is judged on, and whether it could be read. Inline (`jsonencode({...})`,
 * a heredoc), it is the role's own text, as it always was. A reference to a policy document beside
 * the role is followed, with the documents it pulls in through `source_policy_documents` or
 * `override_policy_documents`. `followed` names the document when one was.
 */
function trustOf(role, docs, defaults, k = {}) {
  // A comment after a one-line reference is not part of it: `….json # trust` was not followed.
  let expr = attrExpression(role.body, "assume_role_policy")?.trim() ?? null;
  if (expr && !expr.includes("\n")) expr = expr.replace(/\s+(?:#|\/\/).*$/, "").trim();
  const ref = expr ? TRUST_DOCUMENT_REF.exec(expr) : null;
  if (!ref) return { text: resolveInterpolation(withKey(role.body, k.key, k.index, k.value), defaults), policy: resolveInterpolation(withKey(attrExpression(role.body, "assume_role_policy") ?? "", k.key, k.index, k.value), defaults), expr, followed: null };
  const dir = path.dirname(role.file);
  const doc = docs.get(`${dir}\0${ref[1]}`);
  if (!doc) return { text: "", policy: "", expr, followed: null, missing: true };
  // A literal index names the key; `[each.key]` or `[count.index]` names the role instance's own.
  // `[each.value]` names the value of the role's own key, which is the key only for a set.
  const key = ref[2] ?? (ref[4] && /^each\.key$/.test(ref[4].trim()) ? k.key : ref[4] && /^each\.value$/.test(ref[4].trim()) ? k.value : undefined);
  const index = ref[3] ?? (ref[4] && /^count\.index$/.test(ref[4].trim()) ? k.index : undefined);
  let text = documentText(doc, key, index);
  // What a document pulls in that is not a document beside the role, or is one's own, is not read.
  let partial = includesElse(text);
  const documents = [text];
  const seen = new Set();
  for (const inc of [...text.matchAll(INCLUDED_DOCUMENT)]) {
    if (inc[1] === ref[1] || seen.has(inc[0])) continue;
    seen.add(inc[0]);
    const other = docs.get(`${dir}\0${inc[1]}`);
    if (!other) partial = true;
    else {
      const theirs = documentText(other, inc[2], inc[3]);
      if (INCLUDES.test(theirs)) partial = true;
      documents.push(theirs);
    }
  }
  const read = documents.map((t) => resolveInterpolation(t, defaults));
  text = read.join("\n");
  return { partial, shared: read.length > 1 && sharedSid(read), text, policy: text, expr, followed: doc };
}

// ServiceAccounts declared through Terraform rather than as YAML. A project managing its cluster
// from Terraform had no IRSA annotation this check could see, so neither the trust-policy verdict
// nor the :sub comparison ran at all.
//
// The annotation value there is usually a reference — `aws_iam_role.app.arn` — not a literal ARN.
// That is the CORRECT way to write it, and it resolves by resource label, so it must not be treated
// as the placeholder a literal `<ROLE_ARN>` is. Getting that backwards would punish the projects
// doing it properly.
const TF_ROLE_REFERENCE = /aws_iam_role\.([\w-]+)\.arn/;
const TF_IRSA_ANNOTATION = /["']eks\.amazonaws\.com\/role-arn["']\s*=\s*("([^"]*)"|[^\n,}]+)/;

function terraformIrsaAnnotations(projectDir) {
  const out = [];
  for (const f of walkFiles(projectDir, [".tf"])) {
    for (const r of hclResources(f.text, TF_SERVICE_ACCOUNT)) {
      const meta = hclBlocks(r.body, "metadata")[0] ?? r.body;
      const m = TF_IRSA_ANNOTATION.exec(meta);
      if (!m) continue;
      const raw = (m[2] ?? m[1]).trim();
      const ref = TF_ROLE_REFERENCE.exec(raw);
      const literal = ROLE_NAME_FROM_ARN.exec(raw);
      out.push({
        file: f.rel,
        where: `kubernetes_service_account.${r.label}`,
        saName: hclAttr(meta, "name") ?? r.label,
        saNamespace: hclAttr(meta, "namespace") ?? "default",
        arn: raw,
        // A resource reference names the role by label and is resolvable; only a hand-written
        // string can be malformed.
        role: ref ? ref[1] : literal ? literal[1].split("/").pop() : null,
        malformed: ref ? false : !WELL_FORMED_ROLE_ARN.test(raw),
      });
    }
  }
  return out;
}

export function checkIrsa(projectDir) {
  const unread = [];
  const annotated = [...irsaAnnotatedRoles(projectDir, unread), ...terraformIrsaAnnotations(projectDir)];
  if (annotated.length === 0)
    return {
      ran: false,
      unknown:
        "no ServiceAccount declares an IRSA role annotation, in YAML or in Terraform" +
        (unread.some((u) => u.lost) ? ` (${unread.filter((u) => u.lost).length} YAML file(s) that may hold one were not read: ${unread.filter((u) => u.lost).slice(0, 5).map((u) => `${u.file}, ${u.why}`).join("; ")})` : ""),
      broken: [],
      unmatched: [],
      mismatchedSubject: [],
      malformed: [],
      unreadTrust: [],
      unread,
    };

  const roles = terraformRoles(projectDir);
  const docs = policyDocuments(projectDir);
  const defaults = variableDefaults(projectDir);
  const tf = terraformCode(projectDir);
  // terraform-aws-modules/eks creates the cluster's OIDC provider itself while `enable_irsa` is on,
  // which is its default, so a project using it has a provider and no resource for it.
  const eksModuleProvider = tf.some((f) =>
    hclBlocksNamed(f.text, "module").some((b) => /\bsource\s*=\s*"[^"]*terraform-aws-modules\/(?:eks\/aws|terraform-aws-eks)\b/.test(b) && !/\benable_irsa\s*=\s*false\b/.test(b))
  );
  const hasOidcProvider = eksModuleProvider || tf.some((f) => /resource\s+"aws_iam_openid_connect_provider"/.test(f.text));
  // Another module may create one as well; this check does not read modules, so it does not say a
  // configuration that uses one has no provider.
  const usesModules = tf.some((f) => /^\s*module\s+"[\w-]+"\s*\{/m.test(f.text));

  const broken = [];
  const unmatched = [];
  const mismatchedSubject = [];
  const unreadTrust = [];

  // A ${...} value is already reported by the k8s manifest check, which owns unexpanded
  // interpolation wherever it appears. Reporting it here too would give one defect two names and
  // two different remediations.
  const malformed = annotated.filter((a) => a.malformed && !/\$\{/.test(a.arn || ""));
  for (const a of annotated.filter((x) => x.role)) {
    const role =
      roles.find((r) => r.name === a.role || r.label === a.role) ??
      roles.find((r) => (roleKeys(r.body) || []).some((k) => instanceName(r, k, defaults) === a.role));
    // One whose count is 0 is not created.
    if (!role || roleKeys(role.body)?.length === 0) {
      unmatched.push(a);
      continue;
    }
    const trust = trustOf(role, docs, defaults);
    if (trust.missing) {
      unreadTrust.push({ ...a, roleFile: role.file, expr: trust.expr, why: "a policy document not defined beside the role" });
      continue;
    }
    // What lets a pod in is an Allow statement, so the two halves are looked for in those. A policy
    // whose statements are not found here (a module output, a local) is judged on its text, as it was.
    const { statements, unread } = trustStatements(trust.policy);
    const statementUnread = unread || trust.partial || trust.shared;
    const allows = statements.filter((st) => st.effect !== "Deny");
    const shapes = allows.map((st) => podShape(st, globMatch));
    // One that is not written out may be the Allow, or the half that is missing.
    if (statementUnread && !shapes.includes(true)) {
      unreadTrust.push({ ...a, roleFile: role.file, expr: trust.expr, why: trust.shared ? SHARED_SID : "one of its statements is not written out where this check reads it" });
      continue;
    }
    if (statements.length && !allows.length) {
      broken.push({ ...a, roleFile: role.file, reason: "has only Deny statements, and only an Allow lets a pod in", hasOidcProvider });
      continue;
    }
    const allowText = statements.length ? allows.map((st) => st.text).join("\n") : trust.text;
    const federated = FEDERATED_PRINCIPAL.test(allowText);
    const webIdentity = WEB_IDENTITY.test(allowText);
    if (statements.length && !shapes.includes(true)) {
      if (shapes.includes(null)) {
        unreadTrust.push({ ...a, roleFile: role.file, expr: trust.expr, why: trust.followed ? `data.aws_iam_policy_document.${trust.followed.label}, whose principal or action is a reference, or is said by what it leaves out` : REFERENCE });
        continue;
      }
      // Both halves in view, and in different statements: neither lets a pod in.
      if (federated && webIdentity) {
        broken.push({ ...a, roleFile: role.file, reason: "has no one Allow statement that names a Federated principal and allows sts:AssumeRoleWithWebIdentity", hasOidcProvider });
        continue;
      }
    }
    if (statements.length ? shapes.includes(true) : webIdentity && federated) {
      // Right shape, wrong subject. The conditions pin the ServiceAccount by name; if that is not
      // the ServiceAccount carrying the annotation, the projected token's `sub` never matches and
      // the role cannot be assumed. Only checked when this annotation came from a ServiceAccount
      // object, since a pod-template annotation does not tell us the account's own name.
      if (a.saName) {
        // Each instance the annotation can name, its own key put in: a role with a literal
        // for_each or count is compared key by key, and only the keys whose instance carries the
        // annotated name when the name is built from the key.
        const keys = roleKeys(role.body);
        const named = (keys || []).filter((k) => instanceName(role, k, defaults) === a.role);
        const trusts = keys ? (named.length ? named : keys).map((k) => trustOf(role, docs, defaults, k)) : [trust];
        const expected = `${a.saNamespace}:${a.saName}`;
        const verdicts = trusts.map((t) => admits(t, `${SUBJECT}${expected}`));
        const not = (v) => verdicts.find((x) => x.verdict === v);
        if (not("in")) {
          /* the ServiceAccount can assume it */
        } else if (not("unread")) {
          unreadTrust.push({ ...a, roleFile: role.file, expr: trust.expr, why: not("unread").why });
        } else if (not("refused")) {
          broken.push({ ...a, roleFile: role.file, reason: `refuses ServiceAccount ${expected} in a Deny statement`, hasOidcProvider });
        } else {
          mismatchedSubject.push({ ...a, roleFile: role.file, expected, found: [...new Set(verdicts.flatMap((v) => v.subjects))] });
        }
      }
      continue;
    }

    // Say which half is wrong. Both halves are required and they fail for different reasons: a
    // Service principal is an instance-profile trust a pod can never use, while a Federated
    // principal paired with plain sts:AssumeRole names the right party for the wrong call --
    // graded on a real deliverable, where reporting it as "no recognisable principal" would have
    // sent someone looking for a missing principal that was already there.
    const svc = servicePrincipal(allowText);
    // A half that is missing from the text may be behind something this check does not follow: a
    // variable, a local, a module output. Then the trust was not read, which is not the same as
    // naming neither, and it is reported as not read. Only two cases are: no principal of any kind
    // in view, or a Federated principal whose actions are not in view. A Service, AWS or "*"
    // principal is wrong for a pod whatever the action, and a Federated one with a literal STS
    // action other than sts:AssumeRoleWithWebIdentity is wrong as written, so neither is taken for
    // unread.
    const principalUnseen = !federated && !svc && !OTHER_PRINCIPAL.test(allowText);
    const actionUnseen = federated && !STS_ACTION.test(allowText);
    if ((principalUnseen || actionUnseen) && UNFOLLOWED_REFERENCE.test(trust.followed ? trust.text : trust.expr ?? "")) {
      unreadTrust.push({ ...a, roleFile: role.file, expr: trust.expr, why: trust.followed ? `data.aws_iam_policy_document.${trust.followed.label}, whose principal or action is a reference` : "a reference this check does not follow" });
      continue;
    }
    const reason = federated
      ? "names a Federated principal but allows sts:AssumeRole rather than sts:AssumeRoleWithWebIdentity"
      : svc
        ? `trusts the service principal ${svc}, which is an EC2 instance-profile trust`
        : "names neither a Federated principal nor sts:AssumeRoleWithWebIdentity";
    broken.push({ ...a, roleFile: role.file, reason, hasOidcProvider });
  }
  const definesRoles = roles.length > 0;
  return { ran: true, unknown: null, broken, unmatched, mismatchedSubject, malformed, unreadTrust, definesRoles, hasOidcProvider, usesModules, unread };
}

// ---------------------------------------------------------------------------------------------

export function iamContractFailures(projectDir) {
  const failures = [];
  const advisories = [];

  const mp = checkManagedPolicies(projectDir);
  if (mp.wrong.length > 0) {
    const list = mp.wrong.map((w) => `${w.file}: ${w.name} (did you mean ${w.near}?)`).join("; ");
    failures.push(
      `iam: ${mp.wrong.length} attached AWS managed policy ARN(s) do not exist — ${list}.\n` +
        `Terraform does not resolve managed-policy ARNs at plan time, so a scan of the plan cannot ` +
        `see this: the plan is clean and \`terraform apply\` then fails with NoSuchEntity, after ` +
        `some resources have already been created. Each of these closely matches a real policy name, ` +
        `which is why it is reported as wrong rather than merely unrecognised.`
    );
  }
  if (mp.unverifiable.length > 0) {
    const list = mp.unverifiable.map((u) => `${u.file}: ${u.name}`).join("; ");
    advisories.push(
      `iam: ${mp.unverifiable.length} attached AWS managed policy ARN(s) are not in this check's ` +
        `known list — ${list}. AWS publishes well over a thousand managed policies and this check ` +
        `carries only the common ones, so an unrecognised name is NOT evidence of a wrong one. ` +
        `Confirm each exists (\`aws iam get-policy --policy-arn ...\`): a name that does not exist ` +
        `plans clean and fails at apply.`
    );
  }

  const irsa = checkIrsa(projectDir);
  if (irsa.ran && irsa.unread.length > 0) {
    advisories.push(unreadYamlLine("iam", irsa.unread, "irsa", "An IRSA annotation in them was not checked against its role."));
  }
  if (irsa.ran && irsa.broken.length > 0) {
    const list = irsa.broken
      .map((b) => `${b.where} (${b.file}) -> role "${b.role}" in ${b.roleFile}, which ${b.reason}`)
      .join("; ");
    const oidcNote = irsa.hasOidcProvider || irsa.usesModules
      ? ""
      : ` There is also no aws_iam_openid_connect_provider resource anywhere in the configuration, so ` +
        `the cluster has no OIDC provider for such a trust policy to name.`;
    failures.push(
      `iam: ${irsa.broken.length} role(s) annotated onto a ServiceAccount cannot be assumed by it — ${list}.\n` +
        `IRSA works by the pod exchanging a projected service-account token via ` +
        `sts:AssumeRoleWithWebIdentity, so the role's trust policy must name the cluster's OIDC ` +
        `provider as a Federated principal. A Service principal is the trust an EC2 instance profile ` +
        `uses and cannot be assumed by a pod. Both artifacts look right on their own -- the ` +
        `annotation names a real role, the role exists -- and the defect is only in the gap, so ` +
        `nothing else here reports it. The pod gets no credentials and every AWS call fails.${oidcNote}`
    );
  }
  if (irsa.ran && irsa.unreadTrust.length > 0) {
    const list = irsa.unreadTrust.map((u) => `${u.where} (${u.file}) -> role "${u.role}" in ${u.roleFile}, assume_role_policy = ${(u.expr || "").split("\n")[0].slice(0, 120)} (${u.why})`).join("; ");
    advisories.push(
      `iam: ${irsa.unreadTrust.length} trust ${irsa.unreadTrust.length === 1 ? "policy" : "policies"} of a role annotated onto a ServiceAccount ${irsa.unreadTrust.length === 1 ? "was" : "were"} not read — ${list}. ` +
        `Whether a pod can assume the role was not checked. Write the trust inline, or in a data ` +
        `"aws_iam_policy_document" beside the role whose principal type and actions are literals, ` +
        `for the check to read it.`
    );
  }
  if (irsa.ran && irsa.malformed.length > 0) {
    const list = irsa.malformed.map((m) => `${m.where} (${m.file}) = ${m.arn || "(empty)"}`).join("; ");
    failures.push(
      `iam: ${irsa.malformed.length} IRSA annotation(s) are not a role ARN — ${list}.\n` +
        `eks.amazonaws.com/role-arn must carry a complete arn:aws:iam::<account>:role/<name>. A ` +
        `placeholder left in place is applied exactly as written: the webhook admission controller ` +
        `finds no usable ARN, injects no credentials, and every AWS call from the pod fails with no ` +
        `indication that the annotation was the cause. Substitute the real ARN before applying, or ` +
        `emit the manifest from Terraform so the value comes from the role resource itself.`
    );
  }

  if (irsa.ran && irsa.mismatchedSubject.length > 0) {
    const list = irsa.mismatchedSubject
      .map((x) => `${x.where} -> role "${x.role}" (${x.roleFile}) pins ${x.found.join(", ")}, but the ServiceAccount is ${x.expected}`)
      .join("; ");
    failures.push(
      `iam: ${irsa.mismatchedSubject.length} IRSA trust ${irsa.mismatchedSubject.length === 1 ? "policy names" : "policies name"} ` +
        `a ServiceAccount that does not exist — ${list}.\n` +
        `The trust policy has the right shape, which is what makes this one hard to see: it allows ` +
        `sts:AssumeRoleWithWebIdentity from the cluster's OIDC provider, and then pins the wrong ` +
        `subject. The projected token carries sub=system:serviceaccount:<namespace>:<name> for the ` +
        `ServiceAccount the pod actually runs as, STS compares it literally, and no pod can ever ` +
        `satisfy a condition naming an account that does not exist. Correct shape, wrong subject.`
    );
  }

  // Promoted from advisory. "The role is managed elsewhere" is a real case, so it still only
  // advises when the project defines no IAM roles at all. When it defines roles but not this one,
  // the annotation points at nothing and that is never correct -- and on this project's own
  // repeated measurement, a finding that only advises does not get acted on.
  if (irsa.ran && irsa.unmatched.length > 0) {
    const list = irsa.unmatched.map((u) => `${u.where} -> ${u.role}`).join("; ");
    if (irsa.definesRoles) {
      failures.push(
        `iam: ${irsa.unmatched.length} IRSA annotation(s) name a role this project does not define — ` +
          `${list}.\n` +
          `This configuration does define IAM roles, so the annotation is not deferring to one ` +
          `managed elsewhere — the names simply do not line up, usually because the role's name is ` +
          `built from a variable and the annotation was written by hand. Nothing fails at apply: ` +
          `the manifest is valid, the roles are created, and the pod silently gets no credentials.`
      );
    } else {
      advisories.push(
        `iam: ${irsa.unmatched.length} IRSA annotation(s) name a role this project does not define — ` +
          `${list}. This configuration defines no IAM roles at all, so the role is presumably managed ` +
          `elsewhere; confirm it exists and that its trust policy names these ServiceAccounts.`
      );
    }
  }

  return { failures, advisories };
}
