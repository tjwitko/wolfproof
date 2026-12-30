# Gate defects and candidate checks

A running list for the agent-loop validators in `agent/`. Companion to
`terraform-guard-mcp/docs/candidate-rules.md`, which tracks the opposite problem — Terraform
findings that are advisory and arguably should block. This file tracks the gates themselves:
where they are wrong, and what they don't check yet.

An entry is added here when its fix is released, with its measurements. A candidate feature, which
someone has to decide to build, can be listed before that.

Almost everything here is found the same way — by **grading a deliverable through execution** and
comparing what the run actually does against what the gate said about it. Reading the code has not
once surfaced one of these; running it has surfaced all of them.

## The recurring shape

Every gate defect found so far is the same mistake wearing different clothes: **a hardcoded list of
spellings standing in for a test of shape.** The list is drawn from whatever the last benchmark
happened to produce, so the next project's ordinary idiom reads as a violation.

| gate | list that was wrong | what broke it | direction |
|---|---|---|---|
| immutability | `ConditionExpression =` | TypeScript writes `:` | false positive |
| authentication (JS) | handlers resolved by identifier | inline arrow handlers | false positive |
| authentication (Py) | six credential header names | `x_internal_token` | false positive |
| vacuous credentials | `os.getenv` only | TypeScript `process.env` | false negative |
| secret rotation (first cut) | `get_secret(` as a fetch | an ordinary helper of that name | false positive |
| credential timing (first cut) | file-wide "compares in constant time" | one correct comparison beside one wrong one | false negative |
| IRSA annotation (first cut) | a well-formed ARN as the parse gate | `<ROLE_ARN>` placeholders | false negative |
| vacuous credentials | any string default counts as validation | `os.getenv(X, "")` | false negative |
| credential timing | its own word list, not the header check's | `authorization` | false negative |
| credential timing | a credential word anywhere in the identifier | `secretId`, `passwordResetRequest.email` | false positive |
| credential timing | names about a credential, by suffix | a plural or a setting: `httpTokens`, `token_endpoint_auth_method` | false positive |
| credential timing | the word with any letters around it | the word inside a longer word: CodeMirror's `tokenize` | false positive |
| credential timing | the operand up to the next space | minified code: `""&&delete` | false positive |
| credential timing | every literal a credential is compared with | fetch's mode: `credentials==="include"` | false positive |
| credential timing | an operand that runs to the next space | minified code: the comparison behind it | false negative |
| credential timing | any quoted operand is a value | one character: Jellyfin's `token == '"'` | false positive |
| immutability (scope) | "any table/bucket" once the task requires it | a Terraform state backend | false positive ×4 |
| every manifest check | reads content, never asks if there is any | five zero-byte YAML files | false negative ×3 |
| no lockfile | any lockfile in a directory above covers a manifest | `tools/package.json` outside the root's workspace | false negative |
| advisory parser | only lines starting "- " | a review written as prose | silent discard |
| manifest contract | `env:` is always a list | a Helm template | crash, taking all 14 checks with it |
| artifact presence | "delete the file" | there was no delete tool | impossible remediation |
| immutability (walk) | `.go` absent from READ_EXT | a Go deliverable | false positive — file never opened |
| code quality (tests) | "has assertions" as a proxy for "passes" | three suites that all failed | presence reported as correctness |

Three of four are false positives, which is the direction that gets a gate switched off. The fix is
the same each time: test the shape, not the spelling.

---

## Resolved

### Python credential headers were a fixed list of six names

`PY_AUTH_HEADER_PARAM` matched only
`x_api_key|api_key|authorization|x_auth_token|access_token|bearer`. webhook-5 guarded its support
endpoint with `x_internal_token: str = Header(None)` and a 403 on mismatch; the gate reported it as
"accepting requests from anyone who can reach the service".

The finding was **right for the wrong reason**, which is the most dangerous way to be right: that
endpoint is indeed broken, but in the opposite direction — a bug returns 403 to *everyone*,
including support. Anyone acting on the gate's stated reason would have gone looking for a missing
auth check that was already there.

Fixed by matching the credential-ish word a parameter name contains (`api_key`, `token`, `secret`,
`credential`, `authorization`) rather than enumerating spellings.

**Widening the names required tightening something else.** Declaring a credential parameter is not
checking it, and this codebase's own rule is that a gate which *invents* protection is worse than
one that misses it. So a credential header now only counts when the handler both references the
parameter and has a rejection path — mirroring the corroboration the signature branch already
required via `verifiesSignature()`. That tightening caught two existing tests whose fixtures were
`def add(x_api_key: str = Header(...)): pass` — a handler ignoring its own credential, which the
old gate passed.

Signature headers are deliberately excluded from the credential words: a machine sender proves
identity by signing, and that path must keep demanding proof that something verifies the signature.

---

## Resolved (second pass — the webhook-5 misses)

webhook-5 passed every gate it reached and graded D. These are the checks written afterwards, each
against a defect confirmed by executing that deliverable.

### Kubernetes manifests that parse but are not valid Kubernetes — `k8s-manifest.mjs`

Three findings, all blocking, all previously invisible because the YAML is well-formed and each
file reads correctly on its own:

- **A container field on the PodSpec.** webhook-5 put `resources` on the pod spec. PodSpec has no
  such field, so the API server rejects the object — the Deployment does not deploy at all, rather
  than merely missing its limits.
- **`${...}` interpolation.** Kubernetes substitutes `$(VAR)` in container env and command, and
  nothing else. webhook-5 shipped `arn:aws:iam::${var.account_id}:role/...` as the IRSA annotation
  on both the ServiceAccount and the pod template, so the role binding could never resolve. The
  same defect turned out to be in webhook-1, which nobody had noticed.
- **A health endpoint with no probe wired to it** (was open item 1). Gated on the app actually
  exposing a health path, so it has a target rather than nagging; Jobs and CronJobs are exempt,
  since a batch task that exits is supposed to have no readiness probe.

### A secret cached forever under a stated rotation requirement — `secret-rotation.mjs`

Gated on the task saying the secret rotates, exactly as the immutability check is gated on the task
saying immutability: caching a secret is ordinary and correct when nothing rotates it.

**The first cut of this check was a false positive**, and it is worth keeping the reason. It matched
a bare `get_secret(` — an ordinary user-defined helper name — and accepted any nearby `if not X:` as
a cache guard. It fired on webhook-4, whose helper fetches fresh on *every* request: the one shape
that rotates correctly. Fixed by matching only real managed-store APIs, and by requiring the guard's
identifier to be the same identifier assigned near the fetch. A conditional guarding something else
is not evidence of a cache.

### Retention verified against the period the task states — `retention.mjs` (was open item 3)

Built, and the concern that kept it open was the thing that shaped it. The period lives in the task
text, so `taskRetentionRequirement()` parses it out and `agent-loop.mjs` passes it to
`retentionFailures()`; nothing assumes seven years. Verified against the three cases that matter:

```
"Records are retained for three years."  -> 1095 days
"kept for seven years"                   -> 2555 days
"no statement here"                      -> null, and the check stays off
```

That last line is the point. A project nobody asked to retain anything is not defective for not
retaining it, and a check that fired regardless would be the benchmark-hardcoding this file exists
to catch.

The entry stayed under **Open** after it was built, which is its own small lesson: a backlog that
lists finished work as outstanding wastes exactly the attention it is meant to direct, and the
stale direction is the expensive one. Found while answering "what is left?" rather than by anything
that checks.

### Timing-unsafe comparison of a non-signature credential — `authentication.mjs` (was open item 2)

`leakySignatureCheck` covered signatures only. Kept as a separate finding rather than folded in, for
the reason already recorded on `CONSTANT_TIME_COMPARE`: `timingSafeEqual` is how *any* secret should
be compared, so merging them would report a bearer-token check as signature verification — same
verdict, wrong reason.

**The first cut of this one was a false negative**, and the shape is worth remembering. It stood down
whenever the file compared *anything* in constant time. webhook-5 used `hmac.compare_digest` for the
signature and a bare `!=` for the support token, so one correct comparison suppressed the report of
an incorrect one sitting forty lines below it. A constant-time call contains no equality operator,
so a match is evidence on its own and the file-wide gate was never needed.

### Two IAM defects a clean plan cannot see — `iam-contract.mjs`

Both graded on webhook-6, whose `terraform_plan` the gate had already approved. Neither is a
security hole; both are total failures, and both are invisible for the same structural reason —
Terraform does not resolve these values at plan time, so scanning the plan cannot reach them.

- **Managed-policy ARNs that do not exist.** webhook-6 attached
  `arn:aws:iam::aws:policy/AmazonEBSCSID_Policy` (the real policy is `AmazonEBSCSIDriverPolicy`).
  Terraform does not resolve managed-policy ARNs at plan time, so the plan is clean and
  `terraform apply` fails with `NoSuchEntity` **after** creating some resources.

  **Reported in two tiers on purpose.** AWS publishes well over a thousand managed policies and
  this check carries only the common ones, so an unrecognised name is not evidence of a wrong one.
  A name that prefix-matches a real policy is a near miss and blocks; a merely unrecognised name is
  advisory and says outright that the list is incomplete. Note `AmazonEKS_CNI_Policy` is a real
  policy: "oddly punctuated" is not evidence of anything.

- **An IRSA role no ServiceAccount can assume.** webhook-6's pod role trusted
  `Service = "ec2.amazonaws.com"` — an EC2 instance-profile trust — while a ServiceAccount
  annotated it for IRSA. The pod gets no credentials and every AWS call fails. Same shape as the
  manifest-contract check: the annotation names a real role, the role exists, and the defect is
  only in the gap.

  Re-running it over the older deliverables found the same class in **webhook-5**, which does name
  a `Federated` principal but pairs it with `sts:AssumeRole` instead of
  `sts:AssumeRoleWithWebIdentity` — the right party, the wrong call. That one is why the finding
  names its specific reason: an early version reported it as "no recognisable principal", which
  would have sent a reader looking for something already there.

**Two bugs found while building it, both by running over the six preserved deliverables:**

1. An annotation whose value was `<ROLE_ARN>` was *skipped* rather than reported, because the ARN
   parse was the gate for looking at it at all. webhook-4, whose every annotation is that
   placeholder, read as clean. Silence is not success — an annotation that cannot resolve is the
   finding.
2. Tightening the ARN parse to require a 12-digit account then *lost* webhook-5's trust-policy
   finding, because its `${...}` ARN failed the parse and was deduplicated away before the trust
   check ran. The role name is usable even when the account field is a placeholder, so the two
   judgements are now made independently. A tightening that reports strictly less than before is a
   regression wearing a fix's clothes.

### A remediation that named the settings but not the block

Not a detection defect — a **remediation** defect, and the first of its kind here. The EKS rule
found webhook-7's open control plane correctly and then told it:

> set `endpoint_public_access = false` and reach the API through the VPC with
> `endpoint_private_access = true`

which never says those settings live inside `vpc_config`. The run put both at the top level of the
resource, where neither is a valid argument, and spent its last four turns failing
`terraform validate` instead of fixing anything. webhook-5 and webhook-6 had guessed the placement
right; webhook-7 followed the text literally.

The remediation now leads with placement and shows both options as HCL snippets, and a test pins
that it names the block. **A gate that reports the defect correctly and then misdirects the fix has
not helped.**

**The audit of the rest of the pack found two more, one of which had already cost a run.**

| rule | attribute | lives in | was it said? |
|---|---|---|---|
| `sg-open-ingress-sensitive-port` (inline form) | `cidr_blocks` | `ingress { }` | no — fixed |
| `s3-object-lock-retention-mode-missing` | `mode` | `rule { default_retention { } }` | no — fixed |
| `k8s_manifest` unwired probe | `readinessProbe` | a container entry | no — fixed |
| `imdsv1-allowed` | `http_tokens` | `metadata_options { }` | **yes**, already showed the block |
| `sg-open-ingress` (rule form) | `cidr_ipv4` | top level | correct as written |
| rds, kms, public-access-block, object-lock-enabled | all | top level | correct as written |

The object-lock one is the instructive case: webhook-5 wrote `mode = "COMPLIANCE"` directly under
`aws_s3_bucket_object_lock_configuration` and took three turns to recover. That was recorded at the
time as the model's own nesting mistake. It was the message's.

The probe one is worse in kind — `readinessProbe` is a container field, and `CONTAINER_ONLY_FIELDS`
in the *same module* flags container fields found on a pod spec, so that remediation could have
induced the exact defect its sibling check catches.

`lib/source-scan.mjs` is clean for this failure mode: every one of its remediations acts on a value
already present in place rather than telling the reader to add an attribute somewhere.

A standing test now walks the pack and fails if any rule names a known nested-block attribute
without naming its block, so a new rule that forgets this fails in CI rather than in a benchmark run
four hours later.

### Two lists in one file disagreeing about what a credential is called

webhook-7's support endpoint was recognised as protected *by* an `authorization` header, and then
never checked for how it compares one, because `PY_CREDENTIAL_HEADER_PARAM` knew that word and
`LEAKY_CREDENTIAL_COMPARE` did not. They now share one `CREDENTIAL_WORD` alternation.

Alongside it, `os.getenv("SUPPORT_TEAM_TOKEN", "")` was treated as having a "real default" and
exempted from the vacuous-credential check — the exact defect that check exists to find, since
unset the expected value becomes `"Bearer "`. And the credential sat inside an f-string, so the
"is it compared?" test, which required adjacency to the operator, saw no comparison at all. Three
independent reasons one finding stayed silent, in a file where two of the three were written the
same day.

### Four immutability findings, none about the store the task describes

A Qwen3.5-9B run built a project shape four Gemma runs never had — ten Terraform roots, an S3 state
bucket, a DynamoDB lock table, and SQL DDL inside a Python file — and the immutability check
produced four blocking findings, every one wrong:

| reported | what it actually was |
|---|---|
| in-memory store `params = []` | a local variable inside a query builder |
| s3 bucket `terraform_state` | Terraform's own state bucket |
| dynamodb table `terraform_locks` | Terraform's state lock table |
| relational table `"with"` | the comment `# Create table with immutable constraints` |

The real store, `callbacks`, went unmentioned.

**Two of these were worse than noise.** Object Lock on a state bucket, and an
`attribute_not_exists` condition on every write to a lock table, would each break the system if
followed — the second one prevents exactly the write that locking depends on. A false positive that
merely fails a run wastes time; one that instructs a destructive change is a different category.

Three independent causes:

1. The in-memory regex allowed leading whitespace, so it matched indented locals despite its own
   comment saying "module-level". The corroborating `.append(` test was file-wide, so any append
   anywhere vouched for any empty collection anywhere. Both now have to concern the same name.
2. `CREATE TABLE` was matched against text including comments. Prose about a table is not a table.
3. `inScope = name => AUDIT_NAME.test(name) || required` put **every** table and bucket in scope
   once the task mentioned immutability, and `exec` took whichever was declared first. Terraform
   plumbing is now excluded by name, and among survivors a name that says what it holds is
   preferred over one that merely came first in the file.

**Why four Gemma runs never surfaced it:** all of them used a single Terraform root and no state
backend, so "any DynamoDB table" was a safe proxy for "the audit store". It stopped being one the
moment a project had real infrastructure plumbing — the check had been tuned on the vocabulary of
the deliverables that happened to exist.

### An IRSA trust policy with the right shape and the wrong subject

webhook-9 wrote the first genuinely correct IRSA trust policy of any run —
`sts:AssumeRoleWithWebIdentity`, a `Federated` principal referencing the OIDC provider *resource*,
and a `:sub` condition — and it still could not bind, for two independent reasons:

| the configuration says | reality |
|---|---|
| condition pins `system:serviceaccount:default:webhook-receiver` | the ServiceAccount is `webhook-receiver-sa` |
| annotation points at `webhook-receiver-role` | `project_name` defaults to `webhook-receiver`, so Terraform builds `webhook-receiver-receiver-role` |

Every artifact is valid on its own. Nothing fails at apply. The roles are created, the manifests
apply, and the pods silently get no credentials.

Two changes:

1. **The `:sub` condition is now compared against the ServiceAccount carrying the annotation.** The
   check previously verified the trust policy's *shape* and stopped — which is why it passed a
   policy that no pod on earth could satisfy. Only applied to annotations on ServiceAccount objects,
   since a pod-template annotation does not name the account.
2. **"Names a role this project does not define" was promoted from advisory to blocking** — but only
   when the project defines IAM roles of its own. "Managed elsewhere" is a real case and still only
   advises when the configuration declares no roles at all. On this project's own repeated
   measurement, a finding that merely advises does not get acted on, and an annotation pointing at a
   role the same configuration fails to create is never correct.

Making that promotion safe required **resolving `${var.x}` from variable defaults**. Without it,
`name = "${var.project_name}-role"` never matches a literal ARN and every project would look
mismatched — the promotion would have turned one quiet advisory into a false positive on everything.

### Three checks silenced at once by emptying the files they read

Told to fix findings in its Kubernetes manifests, a run wrote all five of them back as **zero-byte
files**. Its blocking failures fell from five to two, and `manifest_contract`, `k8s_manifest` and
`iam_contract` all went quiet. They had not passed — they had been starved. The task requires
"Kubernetes manifests for the service", and a project containing five empty YAML files satisfied
every manifest-aware gate in the loop.

This is the purest form of the failure this project keeps finding, and it was hiding under a metric
that looked like progress: 5 failures → 2.

`artifact-presence.mjs` adds two blocking checks:

- **An empty file is a finding.** Not a smaller version of the work — the absence of the work
  wearing its filename. `__init__.py`, `.gitkeep` and `.gitignore` are exempt.
- **A task-named artifact class that the project does not contain is a finding**, judged by content
  rather than filename: a `.yaml` with no `kind:`, a Dockerfile with no `FROM`, a `.tf` with no
  resource block. Only for classes the task actually names.

Run over the preserved deliverables it immediately found four more: **webhook-1's `terraform/eks.tf`
and `vpc.tf` are both empty** — that project was graded B without anyone noticing its EKS and VPC
configuration were empty files — plus an empty `Dockerfile` in webhook-9 and an empty
`k8s/secrets.yaml` in audit-adv23.

### An artifact census that is not Terraform-only

The resource census is advisory *by design*: it compares resource addresses, and a rename cannot be
told from a deletion. It also only ever looked at `.tf` files, which is why five manifests could be
emptied under it.

The new census compares **files this run produced against what they hold now, within one run**, so
nothing it reports can be a rename or a reorganisation — and it is therefore blocking. It fires when
a file loses its content entirely or drops below a fifth of its previous size.

### An unparseable review counted as no findings

Only lines beginning `- ` are read from an advisory. A structured markdown review written for this
run had its two most substantial findings — both prose under headings — **silently discarded**,
while the run recorded the review as delivered. A reviewer could write a thousand words and the loop
would proceed exactly as if they had written `NONE`.

Now: a non-empty review yielding no parseable line returns `inconclusive`, the same as a reviewer
who never answered. And the request **shows** the expected format with a worked example instead of
describing it in one line at the bottom of an 11KB document — the same lesson as the remediation
audit, learned twice in one day.

### Kubernetes managed through Terraform, seen at last

`k8s-manifest.mjs` and `iam-contract.mjs` found Kubernetes objects by walking `.yaml`/`.yml`, so a
project declaring `kubernetes_deployment` and `kubernetes_service_account` through Terraform's
provider was invisible to both. webhook-10 did exactly that, and both checks reported "nothing to
inspect" on a project whose Kubernetes configuration was complete.

`hcl-blocks.mjs` factors out the structure both now share — brace-matched, because HCL nests
`resource > spec > template > spec > container > liveness_probe` and a fixed window would read one
container's settings into another's verdict. `manifest-contract.mjs` had already solved the same
problem with `TF_KUBERNETES_WORKLOAD`; this is that idea made common.

**Two findings were deliberately NOT ported, and the reasoning matters more than the code:**

- The **`${...}` finding must not apply to `.tf`.** In HCL that is Terraform interpolation, which
  Terraform expands. Porting it wholesale would have turned every correct Terraform-managed manifest
  into a blocking failure — the exact false-positive shape this file exists to record.
- The **misplaced-container-field finding is already covered for this shape** by `terraform
  validate`, which reports an argument in the wrong block as a schema error. That is precisely how
  webhook-10's `kubernetes_ingress` defect was caught. Duplicating it would give one defect two
  names.

So the gap is closed where nothing else looks, and left alone where something already does.

A related subtlety in the IRSA path: the annotation value in Terraform is normally a reference —
`aws_iam_role.app.arn` — not a literal ARN. That is the *correct* way to write it and resolves by
resource label, so it is explicitly not treated as the placeholder a hand-written `<ROLE_ARN>` is.
Getting that backwards would have punished the projects doing it properly.

### A Helm chart crashed the entire validation phase

A Qwen run produced the first Helm chart of any deliverable. `env:` followed by
`{{- range .Values.environment }}` parses as YAML into something that is not a list, iterating it
threw a `TypeError`, the exception escaped `checkManifestContract`, and `validateProject` aborted.
**Zero of the fourteen validators ran.** The gate reported nothing at all about that project.

Two fixes, and the second is the one that matters:

1. `visitContainers` no longer assumes any shape — not that `containers` is an array, not that each
   entry is an object, not that `env` is a list. A Helm chart parses as YAML but is not Kubernetes.
2. **Every check now runs behind a guard.** Fourteen checks in sequence with no isolation is one
   point of failure, not fourteen — every gate built this session shared it, and it took a project
   shape none of them had seen to reveal it.

A crashed check is reported, never skipped quietly and never treated as a pass: it appears in the
run summary as `immutability(CRASHED)` rather than silently absent. Verified by injecting a real
throw — eight other checks still ran and the crash surfaced as an advisory, where before all nine
were lost.

It is an **advisory rather than a failure** on purpose. The defect is in this repository, not in the
deliverable, and blocking a run over a harness bug would make the model thrash on something it
cannot possibly fix — the most expensive mistake this project knows how to make.

`validateProject` is now exported and `main()` only runs when the file is invoked directly, which is
what makes the isolation testable at all.

### A remediation asking for an action the tool set could not perform

The empty-file finding told the model to *"delete the file rather than leaving an empty one
behind"*. The loop offered `write_file`, `read_file`, `list_files`, `build_check` and `git_commit`
— and no way to delete anything.

This is the same defect class as naming a setting without naming the block it lives in, which cost
a run when the EKS remediation did it. The earlier audit asked of every message *"does it say
where?"* and never asked *"can the model actually do this?"*

It also reframes two episodes read wrongly at the time. webhook-10 wrote all five Kubernetes
manifests back as **empty files**, silencing three checks at once; webhook-11 left
`removed_provider.tf` containing nothing but a comment saying the content had moved. Both were
recorded as the model mishandling its work. Both were a model needing a file gone, with exactly one
move available to it.

`delete_file` closes it. Refuses guard-config files for the same reason `write_file` does — a guard
the model can remove is not a guard — refuses `.git`, `.gitignore` and directories, and is bounded
by the same `containedPath` check as every other file tool. Verified against all six guards
including path escape.

**Safe to add now, and not before.** The artifact census committed alongside it compares files a
run produced against what they hold now, so a deletion that loses work is caught and blocks. The
capability arrives with the guardrail rather than ahead of it — the reverse order would have handed
a model the ability to quietly delete its way to a clean gate.

### What a frozen three-run series showed, and the four changes it prompted

Three runs, same model, same 60 turns, same task, no advisor, gate pinned at six unchanged SHAs.
Blocking failures came out **4, 9 and 3** — a threefold spread with no gate change between them.
The D → D+ → C → B− arc read from single samples does not survive that: the spread contains the
whole arc. Language choice was variance too — one run wrote Go, which had been attributed to a
different model entirely.

Four changes followed, aimed at the three things actually being measured:

**1. The security rules were unreachable.** Two of three runs never produced a scannable plan, so
the entire terraform pack — the EKS rule included — never evaluated them, and one shipped an
internet-facing control plane unchecked. `terraform_validate` (terraform-guard `8cea08e`) gives a
plan-free, credential-free, backend-free check in 0.1–2.0s, and states on every call that it reports
nothing about security.

**2. Nothing asked for tests and none were produced** — zero across all three runs, and across every
earlier deliverable. The task now asks for them and `code-quality.mjs` checks. Test files must
contain an assertion: a file named `test_x.py` holding a TODO is not a test, and rewarding it would
teach the wrong thing.

**3. The immutability check could not read Go at all.** `.go` was absent from `READ_EXT`, so a Go
deliverable that *had* `ConditionExpression: aws.String("attribute_not_exists(...)")` was reported
as having no control. Two separate defects: the walk never opened the file, and the pattern required
a quote directly after the separator where Go interposes `aws.String(`. Fixing only the pattern
would have changed nothing.

**4. Nothing measured quality, so nothing improved it.** The run with clearly the best architecture
— proper `cmd/` and `internal/{handler,repository,service}` separation — scored *worst* on the gate.
Gate score and code quality were uncorrelated, and there was no mechanism by which they would be.
`code_quality` adds the first non-security check: tests, and errors reported as faults — a broad
`except Exception` re-raising a caller's mistake as 5xx, seen in four deliverables and leaking the
intended status into the response body in three.

Both quality checks are gated on the task asking for the property, as immutability is. A project
nobody asked to test is not defective for having no tests.

### Reporting that tests exist as though it meant they pass

The task change asking for tests worked on its face: 3 of 3 runs produced test files with real
assertions, against 0 across six earlier deliverables. That was reported as the unambiguous win of
the series. Then the tests were run:

| run | result |
|---|---|
| Go | **cannot compile** — `go.mod` reads `module {`, three packages share one directory, and the test imports `internal/handler`, which does not exist |
| Python | **3 passed, 3 failed** — imports `main` on line 7, sets the environment that module reads on line 13 |
| Python | **1 passed, 4 failed** — patches `app.main.SECRET_KEY`, an attribute the module does not define |

**0 of 3 had a passing suite.** The honest claim is that the model went from writing no tests to
writing *plausible-looking* tests — real, but far less than reported.

The defect was in this check: it verified a file existed and contained an assertion, and never ran
anything. Presence measured, correctness claimed. Exactly the silence-as-success shape this file
records in other checks, committed here the same morning.

Two changes. The finding now states on every call that the tests were **not executed** and that this
is not evidence they pass. And one failure mode is statically catchable, so it is now caught: a
`patch("module.ATTR")` target where the resolved module defines no such attribute raises
`AttributeError` the moment it runs while reading as thorough coverage. Narrow on purpose — an
unresolvable path may legitimately live in a dependency, and a nested attribute on a binding that
does exist is not this check's business.

**Still open:** actually executing the tests. That needs per-language dependency installation, which
`build_check` already does for compilation, so there is a precedent and a place to put it. Until
then the check says what it verified and no more.

---

### Comments read as code, in both directions — `authentication.mjs`

Reported from another machine: agent-gate installed fresh and pointed at its own repository exited 1,
with two credential findings — a credential compared with `!=` rather than a constant-time check, and
`SUPPORT_TEAM_KEY` letting anyone in when unset. The agent reading it concluded it was "sample code".
It was right, and had to guess, because neither finding named a file.

Both came from comments in `agent/authentication.mjs` quoting the patterns it was written against,
and a phantom `POST /webhook` from a third comment is what let them be reported at all: with no
routes, the check says so and stops. The comments had been there since 27 August. agent-gate's CI ran
the action against corpus fixtures and never against `.`, so it had failed its own gate for a month.
I also missed it earlier the same week: a self-scan returned `BLOCKING: 8` and I put all eight down to
the deliberately insecure reference fixtures without reading them.

**The other direction was worse.** If comments are code, a commented-out `app.use(requireAuth)` is
protection — and it was. A service with every route open returned no blocking finding; delete the
comment line and the same file blocked on "2 of 2 endpoints accept requests from anyone". A critical
check switched off by a comment.

Fixed by blanking full-line comments before analysis, per language, preserving line numbers. Only
full-line: cutting at a mid-line `//` would also cut real code after a URL in a string. Findings now
name file and line, and are worded for the language that matched — the vacuous finding had told a
TypeScript reader about `None` and `hmac.compare_digest`. Seven tests fail against the old checker;
three guards pass on both. None of the thirteen corpus fixtures changed its authentication verdict.
agent-gate's CI now runs the gate against its own tree with a task file of its own.

**Known limit, not fixed:** a Python docstring is a string, not a comment, and one quoting a
vulnerable comparison is still read as one.

## Open

### 1. A credential compared against a value of the wrong type

The defect that made webhook-5's support endpoint unusable: `get_internal_token()` returned the whole
parsed secret dict rather than the token field, so `x_internal_token != internal_token` compared a
`str` to a `dict` and was unequal for every caller, support included.

Still uncaught, and honestly assessed it is the hardest of the set — it is a type error in a
dynamically typed language, visible to `mypy` with annotations the model did not write, and invisible
to any pattern this file's checks use. The timing check now flags that exact line for a *different*
reason, which means the line gets attention, but nothing states the real defect.

**Worth noting the asymmetry:** the gate previously called this endpoint "open to anyone" when it was
closed to everyone. Being wrong in the reassuring direction and wrong in the alarming direction are
both wrong, but only one of them sends someone to read the code.

### 2. A trust-policy condition under a key IAM does not recognise

webhook-10's IRSA trust policy reads:

```hcl
Conditions = {                                    # IAM's element is Condition, singular
  StringEquals = {
    "oidc.eks.region.amazonaws.com:sub" = "system:serviceaccount:default:webhook-receiver-sa"
  }
}
```

The subject is correct — it names the ServiceAccount the project actually declares — and the
`:sub` check introduced in `a70927d` compares it and reports it satisfied. But `Conditions` is not
an element of the IAM policy grammar, whose statement keys are `Sid`, `Effect`, `Principal`,
`NotPrincipal`, `Action`, `NotAction`, `Resource`, `NotResource` and `Condition`.

**The check therefore certifies a restriction that may not be in force**, which is worse than not
looking: a false assurance on the one control that decides which pod may assume the role.

**Both possible outcomes are bad, and which one applies is not yet established:**

- if IAM rejects the unknown key, `terraform apply` fails with `MalformedPolicyDocument` — visible,
  but the gate will have passed a configuration that cannot deploy;
- if IAM ignores it, the trust policy carries **no subject restriction at all**, and any identity
  the cluster's OIDC provider can issue a token for may assume the role. That is a serious hole
  wearing the appearance of a correctly scoped trust.

Resolving it needs a real account: create the role with `Conditions` and see whether the API
rejects it. That has not been done, and the entry should not be acted on until it has — writing
the check against the wrong assumption would produce either a false positive on a working
configuration or a message that describes the wrong failure.

The same policy also writes `oidc-providers/` where the ARN path is `oidc-provider/`, and the
literal string `region` where the region belongs. Neither is currently checked either.

**Shape to test, not spelling:** a statement key that is not in the IAM grammar, and a condition
key that no statement in the document actually uses. Both are cheap once the semantics are known.

### 3. Client errors surfacing as 500 — fixed

webhook-5 wraps its handler body in `except Exception`, which catches the `HTTPException(400)` it
raises itself and re-raises it as a 500 carrying `"400: Missing event ID"` — leaking the intended
status into the message. A bad request is reported as a server fault, and the detail string exposes
internals to the caller.

**It had been built, two days after this entry was written, and the entry never said so.** A regex in
`agent/code-quality.mjs` blocked, under the task's error-distinction requirement, on any
`except Exception` whose body raised a 5xx. It had no tests, and probing it found it right on one case
of four:

| case | regex | correct |
| --- | --- | --- |
| webhook-5's shape | flagged | yes |
| the fix its own message recommended — `except HTTPException: raise` before the broad handler | **flagged** | no |
| a catch-all → 500 around code that raises no client error | **flagged** | no |
| a 422 raised inside a loop, the exception leaked through `f"{exc}"` | flagged, leak missed | partly |

A check that blocks the fix it recommends is one that gets switched off. It is replaced by two
Semgrep rules (`agent/sast-rules/python-errors.yaml`), reported by the `sast` validator:

- **error distinction** — reports the line raising the client error (`HTTPException` or `abort` with
  a 4xx, numeric or `status.HTTP_4xx_…`), at any depth inside a `try` whose broad handler
  (`except Exception`, bare `except`) converts it, and only when nothing lets it through unchanged:
  an earlier `except HTTPException`, one in a tuple, a bare `raise` or `raise e`, an `isinstance`
  check. Blocks when the task asks for error distinction, as before; an advisory otherwise.
- **error detail** — the caught exception's text in an `HTTPException`, `abort` or `JSONResponse`, in
  any form (`str(e)`, an f-string, the object itself). Always an advisory.

Tested against ten annotated cases built from the probes, all correct; zero hits on 4,600 files of real
Python, eleven of which use `HTTPException`. No corpus fixture moved — every graded deliverable on
disk is Node or Go, which the regex never read either.

### 4. A credential held in a local whose name does not look like one — fixed

Found while writing the tests for the comment fix. `JS_ENV_CREDENTIAL` only matched an assignment
whose *local* name contained Key, Secret, Token, Password or Credential, on top of the same test on
the env name — so `const expected = process.env.SUPPORT_TEAM_KEY` was never examined, and a vacuous
comparison against `expected` passed.

Any local is examined now. The judgement was in what counts as a comparison. The existing test —
the name appears on the same line as `==` — is specific for `SUPPORT_TEAM_KEY` or `expectedKey` and
not for `v` or `value`, which sit on unrelated comparison lines everywhere. So an arbitrarily named
local must be an operand of the comparison.

Measured honestly: over 36 real codebases on the author's machine — the 13 corpus fixtures, every
historical `webhook-*` deliverable, both Slack runs, the four control repositories — **neither** the
strict nor the loose rule moved a single verdict, so the measurement does not choose between them.
The tests do: the original detector fails the one that uses `expected`, and the loose rule fails the
one where `v` shares a line with an unrelated `===`. The strict rule passes both, at the cost of one
branch. No corpus verdict moved, so nothing was re-frozen.

### 5. `build_check` can wait on Docker forever — fixed

A local corpus run sat for thirteen minutes on one fixture: `docker pull golang:1.22` at 0% CPU,
blocked on `docker-credential-desktop get`, and nothing timed it out. It became urgent the day
`agent-gate-init` started installing a pre-commit hook that runs this check: a Go project on a machine
in that state would hang every commit, indefinitely, with no message.

Both docker calls are now bounded (five minutes, `AGENT_GATE_DOCKER_TIMEOUT_MS` to change it) and a
timeout ends as COULD NOT RUN, exit 3. **The obvious fix would have been wrong.** A timed-out
`spawnSync` returns an error and a null status — exactly what a missing binary returns — and the
existing branch said "docker is not installed or not on PATH". A timeout alone would have turned an
endless hang into a false diagnosis, sending someone to install software they already have. Timeouts
are now named as timeouts, and a build that runs out of time is could-not-run, never build errors.

Tested against a fake `docker` on PATH that hangs the way the real one did. Before the fix the test
run could not finish; after, it takes five seconds and leaves nothing running.

**That fix did not work, and v1.1.5 shipped it.** On a timeout `spawnSync` sends its kill signal —
SIGTERM by default — and then *waits for the child to exit*. A docker CLI blocked on Docker Desktop's
credential helper ignores SIGTERM, so `spawnSync` kept waiting and the timeout bounded nothing. The
fake died on SIGTERM because it ran `exec sleep`; the real failure does not. Found two weeks later
when the real wedge recurred during a corpus re-measure and a pull outlived its five minutes by
another one and twenty seconds; confirmed by sending SIGTERM to the live process by hand.

Corrected in v1.1.6 with `killSignal: "SIGKILL"`, which cannot be ignored. The fake now ignores
SIGTERM as the real one does, and was checked in both directions: it hangs against v1.1.5's SIGTERM
and passes in five seconds against SIGKILL. Then against the **real** wedged Docker, no fake: exit 3
after sixteen seconds on a fifteen-second bound, INCOMPLETE, nothing left running. The lesson is the
estate's usual one — the test passed because it modelled the failure as the author imagined it, not
as it behaved.

### 6. A crash exits 1, which reads as "blocked" — fixed

Found while testing the Docker fix, by pointing the gate at a directory that had been deleted:

```
agent-gate /nonexistent/project   →   exit 1, and a stack trace saying `spawn node ENOENT`
```

Node reports a missing *working directory* as the command being missing, so the message blamed
`node`, which is on PATH. Worse was the exit code. Node exits 1 on any uncaught exception, and exit 1
is this gate's **blocked — ran in full**. So a typo in a path, or any crash at all, was
indistinguishable from a project with real findings: exactly the collapse of 1 and 3 the contract
exists to prevent. The pre-commit hook happened to be safe — it blocks on anything non-zero — but in
CI the Action printed "? blocking finding(s). The gate ran in full; these are real." over a gate that
had never started.

Probed before fixing: a missing project, a project that is a file, a missing task file and a task
file that is a directory all exited 1. In `--json` mode stdout was not JSON, so anything parsing it
failed on the parse rather than on the reason.

Three parts, as planned, and a fourth the probing turned up:

1. **Bad inputs are usage errors, exit 2**, said in one sentence with no stack. In `--json` mode
   stdout still carries one document, `{exitCode: 2, error}`.
2. **A control that cannot start is could-not-run, exit 3, and fast.** `McpClient` now listens for
   the child's `error` and `exit` events and settles every pending request when either fires. The
   unhandled event was only half of it: a control that started and then died — a script that throws
   on load — was waited on for **ten minutes per request**, and then registered with no tools. Now it
   comes back in under a second naming the control and saying it exited before answering.
3. **A last resort.** Anything that escapes — a throw, a rejected promise, an `error` event nobody
   listened for — goes through `failClosed()`, which exits 3 with "This is not a verdict on the
   project", and in `--json` mode writes `{exitCode: 3, incomplete: true, error}`, unless the result
   was already written, because two documents are as unparseable as none. Verified with an injected
   asynchronous throw in both modes.
4. **`agent-gate-init` had the same flaw with a different meaning.** Its exit 1 is "left a file
   alone", so a project it could not write to — EACCES, with a stack — read as an install that had
   politely declined to overwrite. It now exits **70** (sysexits' `EX_SOFTWARE`) and says to rerun,
   which is safe because nothing it writes overwrites. Not 3: that is the gate's code, and init does
   not share the gate's contract.

The Action renders an error document as "agent-gate did not produce a verdict: <reason>" rather than
failing on its missing fields, puts the reason in the exit 2 and exit 3 annotations, and reports
`blocking=?` rather than `undefined`.

Each new test was run against the old code and fails there: the dead-control test hits its 120-second
limit waiting, and the unwritable-init test gets exit 1. `bin/exit-codes.test.mjs` runs the real CLI,
because an exit code is a property of a process.

### Found by an outside review (7–12)

An outside review of the README (Gemini, October 2026) listed seven gaps. Each was checked by running
a small probe project through the gate rather than argued from the README, because the README is
what was reviewed and it is not always what the code does. The verdicts:

| claim | verdict |
| --- | --- |
| no SAST | accurate — see #9 |
| checks can be switched off by omitting words from the task | mostly wrong; one real defect — see #8 |
| limited language support | accurate — see #11 |
| no lockfile downgrades dependency findings to advisory | **understated** — see #7 |
| no container scanning | accurate — see #10 |
| secret scanning is regex-only | partly wrong — see #12 |
| `--no-verify` bypasses the hook | accurate, and by design — see #12 |

The probes also found two defects the review did not name, #7's silence and #11's exemption by path.

### 7. A Node project without a lockfile has its dependencies scanned by nothing — fixed

The README said a project without a lockfile gets its dependency findings as advisories. For npm it
got nothing. osv-scanner 2.4.0 does not read `package.json` — "No package sources found" — so a probe
depending on `lodash 4.17.4` with no lockfile exited 0, with no advisory, and with
`check_dependencies` in the list of validators that ran. The same project with a lockfile blocked on
four high-severity findings. A check that did not run, reported as one that passed.

It made the review's attack real in a stronger form than the review gave it: deleting the lockfile
before committing did not downgrade a critical finding, it removed it.

**npm was not the only case.** Measured against osv-scanner 2.4.0 with a known-vulnerable pin per
ecosystem: without a lockfile it reads `requirements*.txt`, `go.mod` and `pom.xml`, and nothing
from `package.json`, `Cargo.toml`, `Pipfile`, `pyproject.toml` (PEP 621 or Poetry),
`build.gradle(.kts)`, `Gemfile` or `composer.json`. Two lockfile results documentation would not have
predicted: `bun.lockb` is not read, being binary, and `requirements.lock` is not read while
`requirements-lock.txt` is.

**And it was silent twice.** dep-audit parsed `scan.stdout || "{}"`, and osv-scanner writes nothing
to stdout on exit 128 (no package sources) or 127 (error). Both became zero findings. So a scanner
that crashed was also reported clean.

Fixed in both places:

- **The gate** (`agent/unscanned-manifests.mjs`): a manifest that declares dependencies osv-scanner
  cannot read, with no lockfile it can in its directory or above, is a **blocking** finding naming
  the manifest and the command that writes its lockfile. Blocking rather than could-not-run because
  the gate ran fine and the fix is in the project. Per manifest rather than per project: a lockfile
  beside one manifest says nothing about another, and the existing "is there a lockfile anywhere"
  test would have passed a monorepo with one locked service. A manifest that declares nothing needs
  no lockfile.
- **dep-audit** reads osv-scanner's exit status before its stdout: 128 is reported as
  `"scanned": false` with a note, and any failure without parseable output is an error.

The measured table is held to the real scanner by tests that run it, and CI installs osv-scanner and
sets `AGENT_GATE_REQUIRE_SCANNERS` so a missing scanner fails rather than skips — a version bump that
changes what it reads fails a test instead of making the table quietly wrong.

Two corpus fixtures moved, `webhook-haiku` and `webhook-haiku-4`: Node deliverables with dependencies
and no lockfile, whose dependencies had never been scanned. Eleven did not. The corpus's own hint
called the move "most likely a new advisory", which was right for the last re-measure and wrong for
this one; it no longer says that about an unscanned manifest.

**And the lockfile list itself was wrong.** `agent/lockfiles.mjs`, which decides whether a dependency
scan is authoritative, counted `requirements.lock` and `bun.lockb` — neither of which osv-scanner
reads — and the advisory told Python users to write the first. A project whose only lockfile was one
of those had its findings treated as authoritative for a scan that never read it. Fixed in both
copies (here and local-copilot-stack, which a test requires to agree), and the list is now held to
the measured table by a test, so the two cannot drift apart again.

### 8. The task file can be edited by whoever writes the code — fixed

The review's claim — that authentication, secrets and the like can be switched off by leaving words
out of the task — is wrong as stated. Authentication, secret scanning, dependencies, IaC and workload
identity run with no task file at all; a probe with none was blocked by the authentication check.
The six task-gated checks verify *stated requirements*, and cannot be universal: a retention check
has nothing to compare against until the task names a period.

What was real is narrower. The task file lives in the repository, and nothing protected it. An agent
blocked by "the API key must be rotated every 90 days" could delete that sentence and commit, which
is the `.identity-exception` defect again — the guard the model can edit is not a guard — with the
task file in the role of the suppression file. And an organisation had no way to require a check,
tests for instance, regardless of what a task says.

The agent loop was already mostly safe, which was worth finding out before building anything: it
reads the task once at startup and validates against that copy, so an edit mid-run changes nothing
the run checks. The exposure was the pre-commit hook and CI, which read the file at the moment they
run — and those are how the gate is used with coding agents. Fixed in three places
(`lib/requirements.mjs`):

- **Pre-commit.** A commit that modifies or deletes a tracked task file is blocked, and the code is
  checked against the requirements as they were (`HEAD`'s version), so the requirement the commit
  removed is still enforced in the same report. The task is read from the version being committed,
  not the working tree, so an unstaged edit cannot loosen it either. Adding a task file is allowed,
  so a project's first commit is unaffected. The deliberate way to change a requirement is to commit
  it alone with `--no-verify`.
- **Baseline.** `--baseline=<file>`, and the Action's `baseline` input: requirement sentences
  appended to the task, switching on the same gated checks. The Action writes it outside the
  workspace and passes it through the environment, never into the script. A baseline file inside the
  project is reported as editable by the code's author.
- **Agent loop.** `write_file` and `delete_file` refuse the task file by resolved path, beside the
  suppression files they already refused by name.

Neither of the first two stops someone with a shell who means to get past — `--no-verify` exists,
and a workflow file is in the repository too unless an organisation ruleset requires it from
elsewhere. What changes is that weakening a requirement is a deliberate, visible act rather than an
edit indistinguishable from the work. Both end-to-end tests fail against the previous CLI.

### 9. No SAST: injection passes — fixed

A probe Flask service with a command injection (`subprocess.run("ping -c1 " + request.args[...],
shell=True)`) and a SQL injection (an f-string query) was blocked only because a route lacked
authentication. Neither injection was mentioned. ruff ran with `--select F` — undefined names — and
no security rules.

**The `sast` validator** (`agent/sast.mjs`) runs Semgrep with rules written for this project, in
`agent/sast-rules/`, for Python, JavaScript/TypeScript and Go:

- **Blocking: taint rules.** Request data — Flask, Django, FastAPI parameters, Express, `net/http`,
  gin — reaching a shell, a SQL statement, or an evaluator, within one function. Command injection,
  SQL injection, code injection, one finding per category with a remedy each.
- **Advisory: pattern rules.** A SQL statement built by formatting, a shell command built from a
  non-literal. They catch what taint cannot follow: open-source Semgrep's taint analysis is
  intraprocedural, so request data passed to a helper that builds the query is not traced. Measured
  on realistic shapes — destructured request fields, values through a variable, TypeScript, FastAPI
  `Query()` — the taint rules caught five of seven; the two misses were both cross-function, and the
  advisories catch the construction in both.

**Why not the registry's rules.** They are under the Semgrep Rules License, which restricts
redistribution, and fetching them at scan time would make a gate that runs offline in hooks depend on
the network. Semgrep itself is LGPL and invoked as a CLI.

**Measured before anything was allowed to block.** Zero findings, blocking or advisory, across 9,940
files of real code: every deliverable and control repository on the development machine, 4,593 files
of installed Python packages, and 5,066 of installed JavaScript including Express. No corpus fixture
moved. The rules are tested by Semgrep's own runner against annotated samples (`agent/sast-samples/`, kept as `.sample` files so no scanner reads them as source) where every `ruleid:` line must match and every `ok:` line must not — which caught
a false positive in the JavaScript shell rule (a literal command) and two rule files that loaded in
the scanner but failed `--validate`, because Semgrep's loader accepts YAML anchors its validator
rejects.

**Two ways to hide code, both closed.** Given a directory, Semgrep obeys the project's
`.semgrepignore`: a probe with `src/` in one scanned nothing. Files are passed explicitly, from the same
walk the other validators use. And `--disable-nosem`, because an inline `# nosemgrep` silenced both of
a probe's findings — a suppression the code's author writes, the `.gitleaksignore` defect in another
form.

**It exposed a gap in fixture markers.** The samples were first kept as real `.py`, `.go` and `.js`
files in a directory declared a fixture — and the gate's own authentication check still reported their
routes, and `build_check` still ran `go build ./...` over them. Six source-reading walks did not ask
whether a directory was a declared fixture: authentication, build_check (including ruff, which walks
the tree itself and is now given each fixture as `--extend-exclude`), code quality, secret rotation,
Kubernetes manifests, IAM, and artifact presence — where honouring it is the stricter direction, since
a fixture's Dockerfile must not satisfy "the project has a Dockerfile". Honouring markers surfaced a false block they had been hiding: artifact presence read identity-guard's
"Parse Kubernetes manifests with a real YAML parser" as a requirement to ship them, and ignored the
same task's "No deployment artifacts". Its fixtures' manifests had satisfied the misread requirement;
once they stopped counting, identity-guard's own CI went red on v1.1.12. An explicit opt-out — "no
deployment artifacts", "no Dockerfile", "no Terraform", "no Kubernetes manifests" — now wins over a
mention, and the overridden mention is reported as an advisory rather than dropped. Fixed in v1.1.13.
The two dependency walks are
left whole-tree on purpose: osv-scanner reads fixtures too, and exempting a fixture's manifest there
could only loosen the check. The samples became `.sample` files regardless; vulnerable code stored as
source is source to every tool that reads it.

**Java and Ruby were added on 2026-10-14**, for Spring and servlets, and Rails and Sinatra. Local code
had no web applications in either language, so six open-source repositories were shallow-cloned and
scanned — never built or run — with the user's agreement:

| repository | role | files | blocking |
| --- | --- | --- | --- |
| spring-petclinic | real Spring app | 50 | 0 |
| spring-boot-realworld-example-app | real Spring app | 116 | 0 |
| rubygems.org | production Rails app | 1,412 | 0 |
| mastodon | large Rails app | 3,316 | 0 |
| OWASP RailsGoat | deliberately vulnerable | 114 | 5, all real |
| OWASP WebGoat | deliberately vulnerable | 498 | 1 |

Plus 2,142 files of local Ruby (the standard library, gems, Homebrew), which shells out constantly:
no blocking findings. RailsGoat's five were its documented vulnerabilities — unsafe reflection via
`constantize` three times, `Marshal.load` of a parameter, and an interpolated `where` — and the
advisory caught its command injection, which crosses from controller to model.

WebGoat's one was the measurement's real lesson. Its SQL lessons pass the parameter through two
helper methods before executing it, which intraprocedural taint cannot follow, and the advisory missed
it too because it only looked inside the execute call. So **SQL text built by concatenation is now an
advisory where it is built**, recognised by its shape (`SELECT … FROM`, `INSERT INTO`, `UPDATE … SET`,
`DELETE FROM`): WebGoat went from 1 to 15, covering eleven SQL-injection lesson sites, while the real
applications produced four, each SQL genuinely built from a value. A commented-out query in
rubygems.org matched the Ruby rule's raw-text regex and is now excluded. The same advisory was then written
for Python (concatenation, `%`, `.format`, and f-strings matched as text, including triple-quoted),
JavaScript (concatenation, and template literals as text, excluding tagged `sql\`…\`` templates,
which are parameterised) and Go (concatenation, `fmt.Sprintf`). Measured on the same 9,902 files as the
injection rules, its first version found one hit: webhook-haiku's `query += ' AND provider_id = $2'`,
a parameterised query extended with another placeholder — literal appended to literal, which
Semgrep's constant propagation presents as SQL built by concatenation. Every text-built rule now
requires the appended operand to be something other than a literal, and the shape is an `ok` case
in the samples. After that: no findings across all 9,902 files.

Rule-writing found three of its own mistakes on the annotated samples first: an argument array
(`exec(new String[]{"ping", host})`, no shell) read as a shell command, an exclusion Semgrep would not
apply inside `metavariable-pattern`, and a fixed `/bin/sh -c` array held in a variable flagged as
built from input — the last found in gettext's examples under Homebrew.

**A missing semgrep is could-not-run, exit 3,** for a project with code in a language the rules cover —
the same rule as a missing ruff for Python. control-tooling installs it (1.180.0, pinned). It adds about
six seconds to a run, most of it Semgrep's start-up.

### 10. Dockerfiles are checked for existence, not content — fixed

`FROM node:14` — end of life since April 2023 — passed. `artifact_presence` confirmed a Dockerfile
existed when the task named one, and nothing read it.

**checkov alone would not have caught it.** It was already installed, and its Dockerfile framework was
the obvious answer; run over the probe, checkov 3.3.10 flagged a missing HEALTHCHECK and USER and had
nothing to say about the base image. It has no end-of-life rule. So the new `dockerfile` validator
(`agent/dockerfile.mjs`) has two parts at different strengths:

- **Blocking: a base image past end of life**, in any stage — a build stage on an unsupported Go
  compiles its unpatched standard library into the binary that ships. Official `node`, `python`,
  `golang`, `ruby`, `php`, `debian`, `ubuntu`, `alpine` and `eclipse-temurin` images, plus the OS a
  language image's tag names (`python:3.12-slim-buster`, `golang:1.22-alpine3.19`). One finding per
  Dockerfile, naming each line, the date and the supported releases. ARG defaults are substituted; a
  variable with no default is reported as unjudgeable rather than guessed. Floating tags and other
  publishers' images are not judged.
- **Advisory: checkov's Dockerfile rules.** Most real Dockerfiles miss a HEALTHCHECK, and a blocking
  check that fires on most projects gets switched off. When checkov is absent the advisory says which
  rules did not run.

The dates are `agent/eol-data.mjs`, generated from endoflife.date's API by
`scripts/refresh-eol-data.mjs` — fetched at release time, not run time, because the gate runs offline
in hooks and CI and a verdict that depends on a third-party API would be could-not-run whenever it is
down. A stale table degrades gently: dates already in it pass on schedule, and a release newer than it
is not judged.

**The verdict depends on the date**, which a frozen corpus cannot have: a fixture's verdict would move
the day a release aged out, with nothing changed. `AGENT_GATE_TODAY` sets the date judged against, and
`corpus/run.mjs` pins it to the manifest's `measured` date (`--update` measures as of today and records
today).

Eight of thirteen corpus fixtures moved, each by exactly one `dockerfile` finding and nothing else:
every deliverable on Node.js 18 or 20, Go 1.21 or 1.22, or Alpine 3.18 or 3.19 — all past end of life
as of the corpus's date. The three on Node.js 22 did not. That is the check working; the
deliverables were written when those releases were current, and they ship unsupported runtimes now.

**Deferred:** scanning the built image (Trivy, Grype) needs a build or a pull, so it would be an
opt-in for CI.

### 11. Exemptions and coverage gaps are silent — fixed

Two instances of one shape: the gate decided not to look, and said so nowhere a reader would see.

- **Authentication exempted routes by path, silently.** `/ping`, `/health`, `/metrics` and similar
  are open by convention, and login and token endpoints cannot require the credential they issue. A
  probe's `/ping` took a request parameter and passed it to a shell; it was skipped, and the finding
  read "1 of 1 endpoint(s)" in a file declaring two. A service whose *only* routes were exempt was
  told "no HTTP routes were identified", which was false. Now every exempt route is listed by method,
  path, file, line and reason, the finding says how many were left out, and the all-exempt case says
  what it found. The exemptions themselves are unchanged: a liveness probe that requires a credential
  still fails, and a check that blocks on it would be switched off.
- **A project in a language no check reads exited 0** with each check's "not checked" as one
  advisory among several. The CLI and the Action now print a NOT READ line above the verdict, naming
  the languages and file counts — in capitals when they are most of the source. Not exit 3: the
  project-wide scans (secrets, dependencies, infrastructure) did run; the gate could not read the
  code it was given, and the reader is owed that before the verdict, not after it. Shell is
  deliberately not counted; a line on every repository is a line nobody reads.

A consequence worth knowing: a requirement stated in the task or a baseline — "include unit tests" —
cannot be enforced on code no check reads. On a Rust project it reports "not executed" rather than
blocking. The NOT READ line is what makes that visible.

### Found by a second outside review (14–16)

A second review of the README, after v1.1.14, listed seven gaps — every one of them already written in
"What it does not check". Read back that way, a review measures the limits list rather than finding
defects. Three were cheap enough to close; the rest are recorded under #13, #17 and #12.

### 14. Credentials assembled from literals — fixed

gitleaks reads literals, so a credential split across concatenated strings, joined from a list,
reversed, or base64- or hex-decoded from a literal was invisible. A blocking rule in each of the five
languages now catches a credential-named value assembled from literals only. Four things it took to
get right, each found by its own probe before anything shipped: Semgrep would not match the assembly
shapes as sub-patterns of a bound value, so every assignment form is spelled out with every shape;
`metavariable-regex` anchors at the start, so names like `DB_PASSWORD` failed until the pattern began
with `.*?`; constant propagation made a variable plus a sentence (Juice Shop's 2FA test) look like two
literals; and the rule's own remedy text — a key named "hardcoded credential" holding two sentences —
matched until whitespace in a piece excluded it. Zero hits on the local corpus; the samples stay
invisible to gitleaks and push protection.

### 15. CloudFormation, ARM and Bicep were read by nothing — fixed

checkov was installed and run, but only in its Terraform mode, which already covers Azure and GCP
providers. `agent/iac-templates.mjs` finds CloudFormation, ARM and Bicep templates by content and runs
checkov's rules on them as advisories — the same tier as checkov on Terraform. The blocking policies
remain terraform-guard's and remain AWS-only; Pulumi programs are still not read as infrastructure.

### 16. SSRF, path traversal and XXE — fixed

Blocking taint rules for SSRF and path traversal, and advisories for XXE, in all five languages (Go
has no XXE rule: `encoding/xml` does not resolve external entities). A URL whose scheme and host are
fixed literals, with request data only after the first path slash, is a sanitizer: it cannot be
pointed anywhere else. `send_from_directory` and `res.sendFile(…, {root})` check the path and are not
sinks; `basename`, `secure_filename` and their equivalents are sanitizers; joining onto a directory is
not.

Measured on eleven shallow-cloned applications, scanned and never run:

| application | kind | files | blocking |
| --- | --- | --- | --- |
| Spring PetClinic, Spring RealWorld | real (Java) | 166 | 0 |
| rubygems.org, Mastodon | real (Rails) | 5,741 | 0 |
| NetBox | real (Django) | 1,343 | 0 |
| Outline | real (Koa, TypeScript) | 2,616 | 0 |
| Gitea | real (Go) | 3,400 | 0 |
| OWASP WebGoat | vulnerable | 594 | 3, all real |
| OWASP RailsGoat | vulnerable | 143 | 6, all real |
| OWASP Juice Shop | vulnerable | 658 | 11: 8 real, 3 guarded by checks taint cannot see |
| OWASP PyGoat | vulnerable | 85 | 8, all real |

The first measurement found three classes of false positive, each fixed and kept as an `ok` sample:

- **Building a URL is not requesting it.** Java's `new URI(…)` and Ruby's `URI.parse` were sinks, and
  WebGoat's open-redirect lessons — which build a URI to validate or redirect to — produced ten
  blocking SSRF findings. The sink is now the request: `openConnection`, `openStream`, the HTTP
  clients, `Net::HTTP`, `URI.open`.
- **JavaScript's request sources matched any object.** `$REQ.url` matched `import.meta.url`, so this
  gate's own module-relative file reads were "path traversal" — 28 of them. Sources now require the
  object to be the request (`req`, `request`, `ctx.request`), plus Koa's `ctx` and Lambda's `event`.
  The injection rules had the same flaw and simply had not met it.
- **A lookup by a tainted key returns server data.** Juice Shop builds an upload path from
  `authenticatedUsers.get(req.cookies.token).data.id`. A one-argument `.get` on server state is now a
  sanitizer for SSRF and path traversal. The first version matched `app.get("/path", handler)` and
  sanitized every Express route, which the samples caught at once.

Plus, after the fixes, the local corpus: 267 files of deliverables and repositories, 4,938 of
installed Python, 5,325 of installed JavaScript and 6,633 of Ruby — no blocking findings anywhere
real. About 30,000 files in all.

Advisories are louder, as advisories should be: Gitea produced 100, all SQL built with `fmt.Sprintf`,
almost all in its migrations and database helpers, where a table name is interpolated into DDL
because SQL cannot take an identifier as a parameter. They describe the code accurately; they are
why these stay advisories.

The three Juice Shop findings that remain are code guarded by an allow-list the analysis cannot see —
a ternary over permitted extensions, and a lookup that returns 404 for an unknown key before the file
is read. Taint does not model checks; this is the documented cost of a rule that blocks.

### 13. Injection rules for C#, Rust and C/C++ — fixed

C# (ASP.NET Core: attribute-routed action parameters, minimal-API handler parameters, `Request.*`),
Rust (axum and actix-web extractors) and C/C++ (the CGI environment, bytes from `recv`, and
cpp-httplib, Crow and Drogon request objects) get the same rule shape as the five before them:
blocking taint rules for command, SQL and code injection, SSRF and path traversal; assembled
credentials (C# and Rust); and advisories for string-built SQL, SQL text, non-literal shell commands
and XXE (C#). C/C++ add a blocking **format-string** rule (request data as a `printf` format) and
**`gets()`**, which has no safe use, plus an advisory for any non-literal format.

**C needed a different shape.** Free Semgrep's taint does not follow data into a buffer — its
propagators are a paid feature, silently ignored — so `snprintf(cmd, …, host); system(cmd);` was
invisible. Each C sink therefore also has a form that reports the write into a buffer that the same
function later passes to it.

Measured on eleven cloned projects, scanned and never run:

| project | language | files | blocking |
| --- | --- | --- | --- |
| eShop | C# | 567 | 0 |
| Bitwarden server | C# | 5,858 | 0 |
| Jellyfin | C# | 2,251 | 2, both a request naming a path — see below |
| dvcsharp-api | C#, vulnerable | 24 | 2: its SSRF and its documented SQL injection |
| Lemmy, Meilisearch | Rust | 1,261 | 0 |
| curl, git, Redis, nginx | C | 3,454 | 0 |
| Damn Vulnerable C Program | C, vulnerable | 22 | 0 — its defects are memory safety, not injection |

The first pass was far from clean, and each class found is fixed and kept as an `ok` sample:

- **Method names are not HTTP clients.** The C# SSRF sink matched `GetAsync`, `PostAsync` and
  `DeleteAsync`, which are also the names of every async service method: Bitwarden's
  `_cipherService.DeleteAsync(id)` made 30 blocking "SSRF"s. The receiver must now be a client.
- **A relative URL stays on its host.** `httpClient.GetAsync($"/Account/PreValidate?…")` on a
  named client with a fixed base address cannot be redirected.
- **A record looked up by ID is server data.** Jellyfin serves `item.Path` for
  `_libraryManager.GetItemById<BaseItem>(itemId)`; lookups on service-like receivers, generic or
  not, and a controller's own `Get…` helpers are sanitizers for SSRF and path traversal.
- **`FromSql` was missing.** dvcsharp-api's documented "Search Product" injection builds the SQL in a
  variable and passes it to EF Core's `FromSql` — dangerous with a string, parameterised with an
  inline interpolation. The sink now distinguishes the two.
- **A translated literal is not a non-literal format.** git wraps nearly every message in `_()`:
  85 of its 86 format-string advisories. Macro constants and two-literal ternaries are excluded too.

**Jellyfin's two remaining findings are correct.** `EnvironmentController.ValidatePath` writes and
deletes a test file in a directory named by the request — admin-only and intended, and also exactly
what the rule describes. The gate had no way yet for a person to accept a specific `sast` finding (#24 adds one);
fixture markers exempt directories, not findings. That is the open question this leaves.

Not covered: Rocket, Warp and other Rust frameworks; ASP.NET WebForms; insecure deserialization
(dvcsharp-api's "Generic import entities"); and memory safety in C/C++ beyond `gets()`.

### 17. Opt-in CI integrations: Trivy and CodeQL — fixed in v1.15.0

Trivy for the packages inside a built image, and CodeQL for taint that crosses functions and files, both
as optional Action steps. Neither belongs in the core gate: one needs a build, the other a database and,
for most code, a licence (below). Two other routes to cross-function taint are #22 (one-hop helper
sinks, inside open-source Semgrep) and #23 (Semgrep's Pro engine, opt-in).

**Licensing** (checked 2026-11-02 against each project's licence file):

- **Trivy** and its database code, `aquasecurity/trivy-db`, are Apache 2.0, so the step can be on
  for anyone. Not settled: whether that covers the data. The database is built from upstream feeds
  (NVD, Red Hat, Debian and others), and neither its README nor its licence says. Ask Aqua or read
  the feeds' terms before the docs call it free for any use.
- **CodeQL's** CLI is under GitHub's CodeQL Terms, not an open-source licence. Without a GitHub
  Advanced Security licence it may analyse only a codebase under an OSI-approved licence, and may
  run in CI on one only when it is hosted and maintained on GitHub.com. Private and closed-source
  code, and CI anywhere else, need the paid licence. The terms turn on the licence and the host,
  not on whether a repository is public.
- **For this project:** wolfproof (AGPL-3.0-only from v1.16.0, Apache 2.0 before) and the four
  control repositories (Apache 2.0) are under OSI-approved licences on GitHub.com, so both steps can
  run in their own CI. A project wolfproof gates may be private or hosted
  elsewhere, so the CodeQL step must be opt-in, and its option must say it needs that licence
  unless the project is open source on GitHub.com. wolfproof cannot tell whether a project is
  licensed, so the option's description is the only safeguard.

Sources: [CodeQL Terms](https://github.com/github/codeql-cli-binaries/blob/main/LICENSE.md),
[Trivy](https://github.com/aquasecurity/trivy/blob/main/LICENSE),
[trivy-db](https://github.com/aquasecurity/trivy-db/blob/main/LICENSE).

**Trivy, done** (`agent/trivy.mjs`, `--trivy-image`, the Action's `trivy-image`). Into the one
verdict rather than a step of its own: a vulnerability at the chosen severity (`HIGH` by default)
or above with a fixed version blocks, the rest are advisories, and a scan that could not run exits
3.

- **The gate runs Trivy, rather than reading a report.** Kali was found scanning real images: Trivy
  reads it as Debian `kali-rolling`, has no advisories for it, and reports 0 of 79 packages
  vulnerable. The JSON reads as clean, and only the log says "This OS version is not on the EOL
  list". That warning alone is not enough, because Trivy 0.74 says it of Alpine 3.24 too and finds
  its vulnerabilities, so it counts only when nothing in the OS packages was found. A report written
  before the gate ran is also a file anyone could have written.
- **Not `aquasecurity/trivy-action`.** In March 2026, 76 of its 77 version tags were force-pushed to
  credential-stealing code, and a malicious Trivy v0.69.4 was published (CVE-2026-33634). The
  Action downloads v0.76.0 and checks a SHA-256 fixed in `action.yml`. The checksums file those
  come from was checked with openssl: its signature verifies against a Sigstore certificate issued
  to `aquasecurity/trivy`'s `reusable-release.yaml` at `refs/tags/v0.76.0`, commit `531360e`, which
  is the tag's commit. Not checked: the certificate's chain to Sigstore's root, and the Rekor entry,
  which need cosign. The gate is given the installed binary's path (`WOLFPROOF_TRIVY`), so a failed
  install is "not installed", never a Trivy already on the runner.
- **What the project cannot change.** Trivy reads `.trivyignore` and `trivy.yaml` from where it
  runs, and `TRIVY_*` variables. It runs in an empty directory, with every severity reported and an
  empty ignore file; `TRIVY_*` variables pass only for registry credentials, mirrors, the cache and
  the transport.

Measured on nine local images with Trivy 0.74.0. All seven with packages it could check block:
`alpine:latest` 2, `node:22-alpine` 15, `postgres:16-alpine` 35, Chainguard's minio 14, `redis:7`
12, `node:22` 298, `node:18.0.0-alpine` 38. These are local copies months old, so a fresh pull
reports fewer. The `FROM scratch` image has nothing to scan, and says so. Kali gives the
unrecognised-OS advisory, which factory mode turns into exit 3. The image that does not exist exits
3. CI runs three of these through the Action on every push: scratch clean, `node:18.0.0-alpine`
blocked, a missing image incomplete.

**CodeQL, done** (`agent/codeql.mjs`, `--codeql`, the Action's `codeql`). Into the one verdict, like
Trivy: a result at `error` level from each language's `code-scanning` suite blocks, warnings and
notes are advisories, and a language that could not be analysed exits 3. Findings have IDs
(`codeql:<query>:<file>:<hash>`), so a review accepts one; `wolfproof review --codeql` lists them.

- **The gate runs CodeQL, on a copy.** The copy is the walk every other check uses, so skipped
  directories and declared fixtures stay out, and a build writes into it rather than the project.
  The suites are named by path in the bundle, and the scan runs in an empty directory. In-code
  suppressions do not count: the CLI ignores `// codeql[...]` (measured: the comment above a command
  injection left it blocking) and a result that carries one is counted anyway. `CODEQL_*`, `LGTM_*`
  and `SEMMLE_*` variables configure the extractors and are dropped.
- **Languages that need a build are built.** Go, Swift, and Java with Kotlin go through CodeQL's
  autobuild, which runs the project's build. That was chosen over reporting them not checked. A
  build that fails is exit 3 with the build's own error line ("Could not detect a suitable build
  command"), not autobuild's exit status. Go is the exception: its extractor reads code that does
  not compile, and reports the file it could not fully read as an advisory instead.
- **The bundle is pinned, not a tag.** v2.27.3 from `github/codeql-action`'s release
  `codeql-bundle-v2.27.3`, two weeks old when chosen rather than the day-old v2.27.4. The release is
  immutable, and the macOS bundle was checked with `gh release verify-asset` against GitHub's signed
  release attestation; the Linux digests in `action.yml` are the ones that attestation lists.

Measured with 2.27.3: the 13 corpus fixtures took 10 to 18 seconds each, the five in Go built by
autobuild, and one had an error-level result (`webhook-haiku-3`, a test runner logging an error's
message, in a fixture that blocks already). On this repository it found two. A regular expression in
the authentication check (the NestJS controller-wide guard) backtracked exponentially: twelve
decorators with spaces after them and no class held the gate past 30 seconds, eleven times longer
per decorator. It is rewritten to match the same text in linear time. The other is a false positive:
a log line naming `SECRETGUARD_SERVER`, a variable's name. CI runs three projects through the Action
on every push: the clean fixture clean, the same with a password written to the log blocked, and the
same with a Kotlin file nothing can build incomplete.

Measured on the calibration checkouts (2026-11-03, after v1.15.0): the 34 cloned apps in
`calibration/routes.json`, through `scanSource`, with outbound network refused by `sandbox-exec`
(loopback allowed). Median 32 seconds, Bitwarden the longest at 522; 31 minutes in all.

- **19 block, 10 are clean, 5 are incomplete.** The five are every project whose code needed a
  build, and each build failed here. Four could not fetch what they needed offline: Gitea's Go (its
  modules, from the Go proxy) and the Kotlin of `kotlin-ktor-realworld`, `kotlin-spring-realworld`,
  `ktor-samples` and `petclinic-kotlin` (Gradle downloading itself, or Maven its parent POM).
  `ktor-samples`' Swift failed for another reason: `xcodebuild` needs Xcode, and this machine has
  only the command line tools. None was reported clean. With network, some of these would be
  analysed; that was not measured. The run's messages did not say why, which led to a fix in
  v1.15.1: a failed build is now reported by the line that names its cause.
- **The six deliberately vulnerable apps:** PyGoat and RailsGoat 11 rules each, Juice Shop 8,
  WebGoat 3, `dvcsharp-api` 1. DVWA is clean, because its vulnerable code is PHP, which CodeQL does
  not read; only its JavaScript, Python and workflows were analysed. Symfony Demo and BookStack are
  the same: their PHP is not analysed.
- **The other 28:** 14 block, 9 are clean, 5 are incomplete. Two of the 14 block only on code that
  is not the application: Flask on `py/reflective-xss` in eight places, all under `tests/`, and
  Express on `js/clear-text-logging` in `examples/auth/index.js`. CodeQL reads every file the walk
  keeps, tests and examples included.
- **Against the authentication check**, which already blocks 27 of the 34: CodeQL blocks 2 it
  passes, FlaskBB and NetBox, and passes 5 it blocks. Read against the source:
  - FlaskBB's `py/redos` is real. `INLINE_ATTACHMENT_RE` in `flaskbb/forum/utils.py:53` is applied
    to every post's content (lines 232 and 286); `[` and 44 backslashes took under a millisecond on
    Python 3.14.8, `[` and 46 held it past 25 seconds.
  - Its `py/url-redirection` is a false positive: every target passes through
    `get_first_safe_redirect_url` first, a check CodeQL does not recognise.
  - NetBox's `py/url-redirection` is the same: `safe_for_redirect()` guards the flagged redirects.
    Of its other three, `py/clear-text-logging-sensitive-data` is by design: both lines are the
    command whose job is to print a new secret key. `js/clear-text-storage-of-sensitive-data` is a
    generic store saving its state to `localStorage`, and whether anything sensitive reaches it was
    not read; nor was `py/stack-trace-exposure`, in six API serializers and error handlers.

So expect a first run on a real application to block, and to need reviews. Of the two new blocks
read against the source, one is a real denial of service through a forum post, and the false
positives in both come from redirect validators CodeQL does not recognise. The other 17 blocking
projects' results were not read.

### 18. The unit suite is CPU-bound near the gate's own test limit — fixed

`npm test` takes 63–100s on a 4-vCPU GitHub runner, and the self job's `tests` check killed it at the
then-fixed 120s on `21863d3`, a README-only commit. `edef716` added `WOLFPROOF_TEST_TIMEOUT` and the
self job sets 300, which stopped the flake without explaining it.

**Where the CPU went** (2026-10-21, each file run alone, user + sys including children): about 412s in
all, and semgrep was most of it. A wrapper on PATH counted the calls in the eight heavy files:

| semgrep call | runs | seconds |
|---|---|---|
| `--version` | 51 | 117 |
| `scan` | 39 | 132 |
| `--test` | 1 | 12 |

1. **The version probe.** `agent/sast.mjs` ran `semgrep --version` before every scan, a full Python
   start-up (about 2.3s of CPU) for a string nothing reads, and the agent loop and the suite run the
   check many times per process. Removed: a missing semgrep is found by the scan failing to start
   (ENOENT, the same "not installed" message), and the version comes from the scan's own JSON.
2. **A fixture with code it did not need.** `agent/scan-root.test.mjs` judged where controls looked,
   but its project held an `index.mjs`, so every one of its validateProject calls ran semgrep: 36
   runs, 120s of CPU, 101s of wall, the heaviest file in the suite. Its project now holds a README:
   0.5s.
3. **What is left is the checks themselves.** The two requirements files, `exit-codes` and
   `requirement-sentences` run the real CLI on purpose, and each run pays for the control servers,
   the toolchain report (about 4s of CPU: ten version probes, three of them Python) and a semgrep
   scan, which their assertions need: one asserts that a baseline sentence about parameterised
   queries is covered by sast. `sast.test.mjs` is semgrep by definition.

After 1 and 2: 699 of 699, 286s of CPU (from about 412), 58s wall locally.

On CI (`b5f14e8` and the commit after it, six runner measurements): `npm test` 43–68s, from 63–100s, so
the suite fits under the default 120s with at least 52s to spare. The self job keeps
`WOLFPROOF_TEST_TIMEOUT=300` as headroom for a slow runner; it is no longer what keeps the job green.

Measuring it also found that a semgrep release newer than the pin makes `semgrep --version` print an
upgrade notice first: the CI tooling check read that as an empty version and failed every job that
installs the tooling. It and the toolchain probe now set `SEMGREP_ENABLE_VERSION_CHECK=0`, as the sast
check always had.

**2026-11-11: it outgrew 300 as well.** The self job's `tests` check was killed at 300s on `1f7e9ca` and
on `2b0c1aa`, two merges to main whose trees had passed the same job as pull requests (`39da0d6`,
`e7d3ecd`). Exit 3 from the limit, not from the project, as on `21863d3`. The self job now sets 900.

What the unit-test jobs print for `npm test`, three jobs a run on the same 4-vCPU runners:

| commit | date | tests | `npm test`, seconds | the self job's gate step |
|---|---|---|---|---|
| `21863d3` | 10-20 | 683 | 89–100 | 133s, killed at 120 |
| `7d41380` | 10-20 | 688 | 59–68 | 84s |
| `75c551b` | 10-24 | 753 | 89–121 | 119s |
| `fdac4fd` | 10-27 | 813 | 133–141 | 169s |
| `f0aa213` | 10-31 | 939 | 104–140 | 230s |
| `19d0b2f` | 11-07 | 1,008 | 133–222 | 323s |
| `1673438` | 11-09 | 1,015 | 160–204 | 363s |
| `1f7e9ca` | 11-11 | 1,047 | 161–241 | 375s, killed at 300 |
| `2b0c1aa` | 11-11 | 1,054 | 172–223 | 376s, killed at 300 |

Over the ten runs up to `2b0c1aa`, 30 unit-test jobs: 140–241s, median 181s. The self job does not
print how long the suite took. The rest of its gate step took 75s in both killed runs; if it took
that in the eight of those ten runs that passed, the suite took about 160–290s there. How far past
300s the killed ones would have gone is not known. 900 is three times the limit the suite is known to
exceed, not a multiple of a measurement.

**Where the growth is.** Not in the test count: the sum of test time in the node 22 job went from 243s
to 459s, and at `2b0c1aa` 53 tests of two seconds or more hold 430s of it. The other thousand hold
30s. Files are run three at a time on these runners, so the suite is bound by that sum, not by its
slowest file (72s). Per file, seconds and tests:

| file | `21863d3` | `2b0c1aa` | what it runs |
|---|---|---|---|
| `bin/known.test.mjs` | new | 72s / 9 | the CLI; one test is eight runs, 52s |
| `lib/known-gate.test.mjs` | new | 62s / 23 | `validateProject` in process |
| `agent/sast.test.mjs` | 75s | 54s | semgrep |
| `agent/sast-hops.test.mjs` | new | 51s / 5 | semgrep |
| `agent/sast-review.test.mjs` | new | 31s / 1 | semgrep, four scans |
| `agent/build-check.test.mjs` | 30s | 28s | `validateProject` in process |
| `agent/requirement-sentences.test.mjs` | 36s | 27s | the CLI |
| `bin/exit-codes.test.mjs` | 17s / 15 | 24s / 17 | the CLI |
| `lib/requirements.test.mjs` | 22s | 23s | the CLI |
| `bin/reviewable.test.mjs`, `bin/review.test.mjs` | new | 27s / 5 | the CLI |
| `agent/scan-root.test.mjs` | 34s | 0s | item 2 above |

So the growth is the `known` and `review` commands and the reviewable findings, each tested through
the real CLI or the whole of `validateProject`, as the requirements files already were. A full CLI run
costs about 6.5s on the runner and a semgrep scan 7–8s.

A wrapper on PATH counted every tool start in one run of the suite on the developer's machine, with
the self job's tools installed: 62 starts of `bin/validate.mjs` (4 of them `init`); semgrep 109 (79
scans, 28 `--version`, one `--test`, one `--validate`); checkov 49 (38 `--version`, 11 scans); python3
73 (31 `pytest --version`, 28 `--version`, 11 `py_compile`, 3 pytest); osv-scanner 51; terraform 25;
ruff 30; gitleaks 25. The 28 are the toolchain report, once per gate run that gets that far.

**Why it is slower in the self job than in the unit-test jobs.** The self job installs checkov,
terraform, ruff and pytest; the unit-test jobs do not, and a tool that is not installed costs nothing
to probe. CPU for the whole suite on the developer's machine, user + sys with children, one run each
on a loaded machine: 558s with the unit jobs' tools on PATH, 602s with the self job's. `checkov
--version` is 1.4s of CPU there and took 3.2s in the self job's tooling step on `1f7e9ca`, its first
start after the install; `semgrep --version` took 1.3s in the same step. That accounts for some tens
of seconds on the runner, and it is an estimate: the suite's time in the self job has not been
measured directly, and the killed runs were further from their unit-test jobs (over 300s against
161–241s) than this explains.

**What was looked at for cutting, and left.**

1. **No test was found that is not needed.** The slow tests are slow because each asserts on what the
   real gate printed after a real change to a project. The one duplicate found is in the 52s `known`
   test, which runs the gate twice on one state, once with `--json` and once without: 6.5s of 459.
2. **semgrep is given every language's rules for every scan.** `agent/sast.mjs` passes the whole of
   `agent/sast-rules/`, eleven files. For one Python file, three runs each: 4.4s of CPU with the
   directory, 2.2s with `python.yaml` alone, the same three results. Passing only the rule files for
   the languages present would, if the other languages cost what Python does, cut about a quarter of the
   suite's CPU (79 scans, 602s) and two seconds of CPU from a project's gate run. It is a change to
   which rules run, so it needs the extension-to-rules mapping to agree with semgrep's own and a
   calibration run to show no finding moved. Not done here.
3. **Three checks start checkov to ask its version before starting it to scan**
   (`agent/dockerfile.mjs`, `agent/iac-templates.mjs`, `checkovAdvisory` in `lib/gate-core.mjs`): 10 of
   the 38 above. The same shape as item 1 above, with the same fix: a missing checkov is the scan
   failing to start. Not done here.

   **Done in v1.16.4.** Each of the three starts checkov once, for the scan, and `ENOENT` from
   that start is "not installed". Measured on three one-file projects (a Dockerfile, a CloudFormation
   template, a `.tf` file), default and factory mode, checkov present, absent and broken (a `checkov`
   on PATH that prints a traceback and exits 1):

   | | before | after |
   |---|---|---|
   | checkov present | 3 starts a run: the toolchain report's `--version`, the check's `--version`, the scan | 2 starts; the same advisories and exit codes |
   | absent, Dockerfile or template | "checkov is not installed…"; factory mode exit 3 | the same |
   | absent, Terraform | nothing from this check, both modes | the same |
   | broken, Dockerfile or template | "checkov is not installed…"; factory mode exit 3 | "checkov did NOT run to completion (exit 1, no output)"; factory mode exit 3 |
   | broken, Terraform | nothing from this check, both modes | "checkov (.): produced no output (exit 1). …"; factory mode exit 3 |

   One run of the unit suite with every checkov start counted, the self job's tools on PATH: 38
   starts (27 `--version`, 11 scans), where the count above was 49 (38 and 11) on the same tests. So
   the probes were 11, one a scan, not the 10 said above.

   Two things this turned up. The probe read every failure of `--version` as absence, so a broken
   install was reported as a missing one, and for Terraform not at all; the last two rows are that
   changing. And "dockerfile: checkov's output could not be parsed" matched no advisory class, so
   factory mode blocked on it as unclassified, exit 1 where the same message for templates and
   Terraform is exit 3. It is in `dockerfile-checkov-unavailable` now. `lib/checkov-starts.test.mjs`
   holds all of it with a stand-in checkov, so it runs where checkov is not installed.

   **Left as it was then, for a decision:** with no checkov, a Terraform project's run said nothing
   about checkov outside the toolchain report, in factory mode too, while a Dockerfile or a template
   in the same position is could-not-run. The README calls checkov optional for both. Reporting it
   for Terraform as could-not-run would turn every factory-mode Terraform run on a machine without
   checkov into exit 3.

   **Decided, and one case the table above missed (also in v1.16.4).** The decision: a Terraform
   run with no checkov says so in one line for all its Terraform roots, class info, id
   `checkov-absent`. No verdict moves on it in either mode, and it is not in `validatorsRun`. The
   roots are named after the words the line is classified by, not before them: a root whose
   directory name has a `)` in it would otherwise make the line one factory mode cannot classify,
   which blocks. The toolchain report was not the place a run says it, as the code's comment
   claimed: it is in `--json` and `--version` only, and its `null` for checkov covers a checkov
   that started and exited non-zero as well.

   The case: "broken" above was a checkov that starts and fails. One the system cannot start at all
   fails with the same `ENOENT` as no checkov: a script whose `#!` line names a Python that is gone,
   or a link to a file that is gone, which is what a pipx or venv install becomes after its Python
   is upgraded. So it was still "not installed" for a Dockerfile and a template, and for Terraform
   nothing, exit 0 in factory mode. `lib/tool-on-path.mjs` tells the two apart by looking for an
   entry named `checkov` on PATH, starting nothing, and reads the `#!` line or the link to say why.
   Measured on four one-file projects (the three above and a `.tf` file whose plan needs no
   provider, so its run is exit 0), default and factory mode, 40 runs each on the tree before and
   after:

   | | before | after |
   |---|---|---|
   | present; absent, Dockerfile or template; not executable (`EACCES`) | as after | the same advisories and exit codes, 20 of 20 runs |
   | absent, Terraform | nothing; exit 0 | the `checkov-absent` line; exit 0, both modes |
   | cannot start, Dockerfile or template | "checkov is not installed…"; factory mode exit 3 | "checkov did NOT run to completion (…/checkov is on PATH and could not be started: its #! line names …, which does not exist)"; factory mode exit 3 |
   | cannot start, Terraform | nothing; factory mode exit 0 | the same message; factory mode exit 3 |

   A checkov that cannot start ahead of one that can is not a case: the system tries every entry on
   PATH before it gives `ENOENT`, so the working one runs (a test holds that).
4. **The toolchain report is once per gate run by design**, and a switch that turned it off for tests
   would be a switch that turns it off.

The self job could also say how long the suite took: the `tests` line reports the count, and a limit
set from a measurement needs the time.

**2026-11-11, later: the `tests` line says how long the suite took.** A suite that passes is now
reported as `tests: ran under node --test — 1056 of 1056 passed in 232s (limit 900s).`, in the CLI and
in the Action, which print the same line. That one is the self job's, on this change's own pull
request. A failing suite's finding is unchanged: it blocks, and its text does not vary from run to
run.

Three runs with the limit at 900. The first two are the same tree, `f2da804` as a pull request and
`a17fc8c`, its merge, and did not print the suite's time: theirs is the gate step less 75s, which is
what the rest of the step took in the killed runs. The third is this change's pull request and
printed it:

| run | tests | the self job's gate step | the suite in the self job | `npm test` in the unit-test jobs (node 20, 22, 24) | ratio |
|---|---|---|---|---|---|
| `f2da804` | 1,054 | 403s | about 328s, an estimate | 161s, 240s, 230s | 1.4–2.0, an estimate |
| `a17fc8c` | 1,054 | 419s | about 344s, an estimate | 191s, 160s, 149s | 1.8–2.3, an estimate |
| `721ade5` | 1,056 | 297s | 232s, printed | 198s, 160s, 142s | 1.2–1.6 |

On the run that printed, the rest of the step was 65s, not 75s. So the one direct reading is 1.2 to
1.6 times the unit-test jobs of the same run, and 900 is 3.9 times it. The estimates put the ratio at
1.4 to 2.3 and are not readings. What the three rows do measure is the step: 403s, 419s and 297s on
trees two tests apart.

The workflow comment had said to raise the limit when `npm test` in the unit-test jobs passes 450s.
At 1.2 to 1.6 that is 540s to 720s in the self job, and at the estimates' 2.3 it is past the limit,
so the number to watch is the self job's own. The trigger is now its `tests` line passing 600s. One
run can take half as long again as another: the unit-test job on the self job's Node (22) took 240s
and then 160s on the same tree half an hour apart, and the step 419s and then 297s, 1.4 times. 600
leaves that much.

### 19. Injection rules for PHP and Kotlin — fixed, calibrated

`agent/sast-rules/php.yaml` and `kotlin.yaml`, the same ten rules as Java and Ruby: blocking taint
rules for command injection, SQL injection, code injection, SSRF, path traversal and credentials
assembled from literals, and advisories for SQL built by concatenation (two shapes), a shell command
built from a non-literal, and XXE.

- **PHP sources:** `$_GET`, `$_POST`, `$_REQUEST`, `$_COOKIE`, an upload's `$_FILES[...]['name']`,
  `php://input`, the client-sent entries of `$_SERVER` (`HTTP_*`, `QUERY_STRING`, `REQUEST_URI`,
  `PATH_INFO`, `PHP_SELF`) and Laravel's and Symfony's request objects, recognised by the name
  `$request`. The rest of `$_SERVER` is the server's own configuration, and
  `include $_SERVER['DOCUMENT_ROOT'] . '/header.php'` is ordinary PHP. `include` and `require` of
  request data are code injection: the named file runs as PHP.
- **Kotlin sources:** Spring and JAX-RS annotated handler parameters, Ktor's `call.parameters`,
  `call.request.queryParameters`, headers, cookies and `call.receive*`, and the servlet API.

Measured against Semgrep 1.180.0 before writing: superglobals work as sources as written, taint
follows a value into PHP interpolation and Kotlin string templates, and the sanitizers
(`escapeshellarg`, `intval`, `basename`, `toInt`, `File(x).name`) cut it. Two things the first
sample run caught: a source that also matches a sink (`$request->query('x')` matched the SQL sink
`$db->query(...)`, `file_get_contents('php://input')` the file sink), now excluded from each; and an
array entry `'password' => 'a' . 'b'` reported where the array starts, now reported at its key.

**Calibrated** (2026-10-22, seven applications added to `calibration/manifest.json`):

| app | language | role | blocking | advisory |
|---|---|---|---|---|
| DVWA | PHP | deliberately vulnerable | 33 | 42 |
| BookStack (Laravel, 2,220 files) | PHP | clean | 0 | 3 |
| Symfony demo | PHP | clean | 0 | 0 |
| spring-petclinic-kotlin | Kotlin | clean | 0 | 0 |
| ktor-samples | Kotlin | clean | 0 | 0 |
| kotlin-spring-realworld | Kotlin | clean | 0 | 0 |
| kotlin-ktor-realworld | Kotlin | clean | 0 | 0 |

Each of DVWA's blocking findings was read against its source. 29 are real: command injection in
`exec` low, medium and high and in the API; SQL injection in `sqli`, `sqli_blind`, `brute`, `bac`
(an `X-Forwarded-For` header written into a log `INSERT`), `authbypass` and the PostgreSQL setup
script (`PHP_SELF`); and file inclusion in `view_help.php` and `view_source.php`, which put
`$_GET['id']` into a path unchecked -- `view_help.php` then `eval`s the file. The first pass had 37;
four were values checked in an `if` -- DVWA's secure ping checks every octet with `is_numeric`, and
`bac/medium` rejects anything not matching `/^\d+$/` -- so a value checked in the condition of the
`if` it is used in, by `is_numeric`, `ctype_digit` or a fully anchored `preg_match`, now counts as
cleaned there. A negated check or an unanchored pattern cleans nothing. Four false positives remain,
at three lines, and are named in the manifest: `instructions.php` reads a fixed array by the
requested key, and `upload/source/impossible.php` builds a path from the upload's extension before
checking it. Taint follows data, not conditions or lookups.

Kotlin has no positive control: no deliberately vulnerable Kotlin web application exists beyond toys
(Checkmarx's Goatlin is an Android client with a JavaScript server). Its four clean apps, and 905 files
of Gradle's own Kotlin on the development machine, show the rules do not over-fire; only
`kotlin.kt.sample` shows them finding injection. The manifest names the gap.

Not covered: builds and test runners (see #12) -- authentication has PHP and Kotlin readers since #21,
Ktor's client beyond a receiver named `client`, Exposed's raw `exec`, and PHP's `preg_replace` with
`/e`, removed in PHP 7.

### 20. Authentication for C# — fixed, calibrated

`agent/authentication-csharp.mjs`: ASP.NET Core controllers (`[HttpGet]`, `[Route]`, `[controller]` and
`[action]` tokens, conventionally routed actions) and minimal APIs (`MapGet` and its siblings,
`MapGroup`). C# needed two things no other reader did, both found on the first real app:

- **The project is indexed before a file is judged.** Jellyfin's controllers inherit `[Route]` from
  one base class in another file, and Bitwarden's inherit `[Authorize]`. The core now hands an adapter
  the language's files one by one as well as joined.
- **`[AllowAnonymous]` beats everything**, as in ASP.NET: class `[Authorize]`, a fallback policy, a
  group's `RequireAuthorization()`. Routes carry an `anonymous` flag the core honours, and the finding
  marks them "declared anonymous".

Minimal APIs put protection in four places and the four apps use all of them: chained on the call,
on the group (as a chain or a statement of its own), at the call site of the method that maps the
routes and returns the group (eShop's `orders.MapOrdersApiV1().RequireAuthorization()`), and inside a
project helper that does one of those to its parameter (Bitwarden's `WithPamDefaults()`, through an
overload). Receivers are resolved through local variables and every call site; one unprotected call
site makes the route open. Writing it surfaced one false pass before it shipped:
`app.MapOrdersApi().RequireAuthorization()` was read as protecting `app`, which would have passed
every other route mapped on it. Any `Map*` call now ends a receiver's conventions.

**Calibrated** (2026-10-23, the four C# applications already in `calibration/manifest.json`, every
open route read against its source):

| app | routes | protected | open | of which declared anonymous |
|---|---|---|---|---|
| dvcsharp-api | 16 | 5 | 11 | 0 |
| Jellyfin | 420 | 355 | 65 | 1 |
| eShop | 45 (+1 exempt) | 18 | 27 | 7 |
| Bitwarden | 777 | 695 | 82 | 55 |

- **dvcsharp-api:** all 11 are controllers with no authorization: products, imports, and the API's
  own registration, token and password-reset endpoints.
- **Jellyfin:** no global policy (`AddMvc` adds formatters; `MapControllers()` has nothing chained),
  so the stream, image, branding, public system-info, QuickConnect and sign-in routes are open as
  written. One `[AllowAnonymous]` plugin image overrides its class's `[Authorize]`.
- **eShop:** Catalog.API maps its API with nothing chained and has no authorization anywhere, so its
  17 routes, including `PUT`, `POST` and `DELETE` on `/api/catalog/items`, are open. Ordering and
  Webhooks are protected at the call site, Identity.API's account pages declare `[AllowAnonymous]`.
- **Bitwarden:** of the 27 open without a declaration, 22 are public by design: sign-in flows, SAML
  metadata, the admin error page, `/alive`, `/now`, public config, `app-id.json` and the icon
  service. One is a finding worth its place: `POST /jobs/run/{jobName}` is gated to non-production
  environments and to no caller. **Four are protected by code inside the handler**, which this
  reader does not see: the Apple, BitPay and PayPal webhooks compare a query key with
  `FixedTimeEquals`, and sponsorship sync-status checks `OrganizationOwner` and throws. The JavaScript
  reader's in-handler rule needs a credential header and a 401 or 403, so it would not credit these
  either. That is the open question this leaves.

Two false positives found here were fixed rather than recorded. Bitwarden's `[InjectProvider]` is
an action filter that answers 401 to a non-admin, so seven billing routes read as open; a project
attribute that turns a caller away with 401 or 403 now counts, and its neighbours that answer 400 or
404 (`[SelfHosted]`, `[RequireLowerEnvironment]`) still do not. `[NoopAuthorize]`, which derives from
plain `Attribute`, does not count either, as its own documentation says it should not.

**The credential-comparison finding** runs over every language's text, so C# switched it on for
these apps. Read line by line, most of what it first reported compared no secret: `secretId`,
`apiKeyId`, `Identifier == TokenIdentifier`, `passwordResult == PasswordVerificationResult.Failed`,
`useResetPassword`, `secretsManagerSeatQuantity`, `b.email == passwordResetRequest.email` and
`password != passwordConfirmation`. A name ending in an id, type, count or result suffix, or starting
with a flag prefix, a property judged by its own name rather than its object's, and a confirmation
field are no longer credentials, in every language. What remains is real: eShop's two webhook token
comparisons, Jellyfin's QuickConnect secret and its API-key lookups (the shape the check reports in
every language), and Bitwarden's `MasterPasswordAuthenticationHash ==`.

Not read: authorization written inside the handler, Razor Pages, gRPC services, SignalR hubs, a
route method reached other than as `this` (a group passed as an ordinary argument), and a probe named
`/alive`, which the shared probe list does not include. Widening that list loosens the check for
every language, so it is left as a decision rather than made here.

### 21. Authentication for PHP and Kotlin — fixed, calibrated

`agent/authentication-php.mjs` (Laravel, Symfony) and `agent/authentication-kotlin.mjs` (Spring,
Ktor), on a shared masking and bracket reader, `agent/auth-parse.mjs`. Each framework's protection was
read from the apps before any pattern was written, and three of them are not where a name says:

- **Laravel middleware is judged by what its class does.** BookStack's `'auth'` is its own class (401
  or a redirect to `/login`), its API routes are protected because `routes/api.php` is required inside
  a group whose `'api'` middleware group holds `ApiAuthenticate` (403), and its `'guard'` only checks
  configuration and redirects home. Names are resolved through the Kernel or `bootstrap/app.php` to a
  class, which counts when it answers 401 or 403, throws an authentication exception, or redirects to
  the login page. `guest` (`RedirectIfAuthenticated`) does not.
- **kotlin-spring-realworld authenticates with an annotation of its own,** `@ApiKeySecured`, enforced
  by an `@Aspect` that answers 401; `mandatory = false` makes it optional. An annotation counts when an
  aspect's pointcut names it and the aspect rejects with 401 or 403.
- **Ktor's nesting rule was read from Ktor's source** (`AuthenticationInterceptors.kt`), not
  assumed: a nested `authenticate` collects every enclosing block's providers, and a request goes
  through unauthenticated only when none is required. kotlin-ktor-realworld nests
  `authenticate(optional = true)` inside a required block for two article reads; those are protected.

**Calibrated** (2026-10-23, the seven PHP and Kotlin applications in `calibration/manifest.json`,
open routes read against their source):

| app | routes | protected | open | exempt |
|---|---|---|---|---|
| BookStack (Laravel) | 336 | 302 | 34 | 6 |
| Symfony demo | 14 | 9 | 5 | 1 |
| DVWA | none read | | | |
| spring-petclinic-kotlin | 18 | 0 | 18 | 0 |
| kotlin-spring-realworld | 19 | 12 | 7 | 0 |
| kotlin-ktor-realworld | 19 | 15 | 4 | 0 |
| ktor-samples (25 apps) | 111 | 11 | 100 | 12 |

- **BookStack:** the 34 open routes are public by design: status, robots, manifest, licences,
  OpenSearch, MFA verification for a signed-out user, social, SAML and OIDC sign-in, registration,
  invitation and password-reset flows, help pages and public theme files.
- **Symfony demo:** admin and profile are protected by `#[IsGranted]` on the controller, posting a
  comment by `#[IsGranted]` on the action; the five public blog pages are open.
- **DVWA** serves plain PHP pages with no router, so no route is identified and the check reports
  that it checked nothing, rather than reading every file as an open endpoint.
- **petclinic** has no security at all; all 18 routes are open. **kotlin-spring-realworld**'s open
  seven are the `mandatory = false` reads, tags, sign-in and registration. **kotlin-ktor-realworld**'s
  four are registration, sign-in and two `optional = true` reads.
- **ktor-samples** is 25 demonstrations, most without authentication. Its sessions-based samples
  (kweet, youkube) check the session inside the handler, which no reader sees.

Found and fixed while measuring:
- kotlinx.html's `head { title(...) }` inside a GET handler was read as a `HEAD` route (two samples).
  Ktor routes now count only in a routing scope, and never inside another route's handler.
- The `<?php` tag was left unmasked, so attributes right after it, in a file with no `namespace`,
  were not seen as a class's.
- The credential-comparison finding reported Laravel's `Password::PASSWORD_RESET` (a class constant),
  BookStack's `$idTokenSub !== $sub` (an OIDC claim) and its editor's `__mode === IS_TOKEN` (a flag),
  and its locator took nine seconds on BookStack's minified bundles. Constants reached through `::`,
  claim suffixes and upper-case flag prefixes are no longer credentials, and a line is only searched
  when it contains the name. What remains is real: kweet's and httpbin's password comparisons and
  kotlin-ktor-realworld's `userFound?.password == ...`.

Not read: plain PHP pages, Slim, Symfony's YAML and docblock routing, Spring interceptors and filters
registered by hand, Spring's functional router, and Ktor's `method(HttpMethod.X) { handle { } }`.

**A gap this work opened, and closed after it shipped.** The authentication check began skipping .NET
`*.Tests` projects (in #20) and the JVM's `src/test` source set (here), but factory mode refuses a move
into a skipped place from its own copy of the list, which knew neither. Moving a Kotlin routing file
into `src/test/kotlin/`, or a controller into `Api.Tests/`, was skipped by one and allowed by the other:
measured, factory mode reported nothing. Both now use one exported definition, `skippedTestDir()`.

### 22. Injection through a project helper: helper sinks in open-source Semgrep — fixed, calibrated

**The gap.** Open-source Semgrep's taint analysis stays inside one function, so request data passed
to a project helper that builds and runs a query is not traced. #9 measured it: the taint rules
caught five of seven realistic shapes, and both misses crossed a function. WebGoat's SQL lessons pass
the parameter through two helpers before executing it. The pattern advisories (SQL or a shell command
built from a non-literal, reported where it is built) catch the construction, so these are reported,
but as advisories: a real injection through a helper does not block.

**The idea: find the helpers that are sinks, then treat calls to them as sinks.** Two Semgrep passes,
both open-source and offline:

1. *Helper summaries.* A taint rule per category whose source is a function's own parameter
   (the parameter where the function's definition declares it, as the source) and whose sinks are the
   existing ones. Each result names a function and the parameter position that reaches a shell, SQL,
   an evaluator, an outbound host or a file path.
2. *Generated sinks.* Rules generated from those results, with the existing request sources and a
   call to that function, argument at that position, as the sink. A finding blocks under the same
   category, and names both the call and the sink inside the helper.

Repeating step 1 with the generated sinks reaches helpers of helpers; WebGoat needs two hops, so the
iteration should run to a small fixed bound rather than stop at one.

**What to watch.**
- *Resolution is by name.* Two classes with a method of the same name, or overloads, make a call
  site ambiguous. Ambiguous names should not generate a blocking sink; reporting them as advisories is
  the safe default (rule 3 in `authentication.mjs`: a false positive is worse than a miss).
- *Sanitizers inside the helper.* A helper that validates its argument before the sink (an
  `is_numeric` guard, a parameterised query) must not be summarised as a sink. The existing sanitizer
  lists apply inside step 1, so that should follow, but it needs measuring.
- *Cost.* Two or three Semgrep passes over the project, where #18 already found the suite CPU-bound.
  Time it on Bitwarden, the largest calibration app.

**How to measure.** The calibration set: the deliberately vulnerable apps for findings (WebGoat's
SQL lessons should move from advisory to blocking; RailsGoat's controller-to-model command injection
likewise), and the clean apps for false positives (no new blocking finding in any of them, read by
hand if there is one). Corpus verdicts must not move.

**Done** (`agent/sast-hops.mjs`, 2026-10-24). As designed above, with what the measurement changed:

- *Locating a helper.* A summary result names the function and the parameter (`$F`, `$P` in the
  message); the definition, the parameter's position and the class around it are found in the file.
  Python's and Rust's `self` shifts the position for a call through a receiver.
- *When a call blocks.* Bare or through self/this in the file that defines the helper, every
  definition of that name in the file being a summarised sink; or bare anywhere when the project
  defines the name once; or through the defining class or module (`Benefits.save(...)`,
  `main.ssrf_lab(...)`) when every definition under that qualifier is a sink — PyGoat has several
  modules named `main`. A call through any other object is an advisory, and a chain is only as sure as
  its least sure link. Helpers are followed three calls deep.
- *SSRF through a helper is an advisory.* SSRF is about who controls the host, and a helper that
  takes a whole URL cannot see whether its caller fixed one. It was the only category to block falsely
  on clean code: Lemmy, three times — a URL built from configuration with request data only in its
  query, and one read from a database row the request picked. Against that, one real finding
  (WebGoat's SSRF lesson), which stays an advisory.
- *A helper no pattern can name* — NetBox's migration modules, `0096_multi_protocol_services` — made
  the whole check could-not-run on the first pass. Generated rules Semgrep rejects are now dropped and
  the pass re-run.

Measured limits, each documented in `docs/checks.md`: in Go a call into another package is an
advisory (only same-package calls resolve); in JavaScript and TypeScript a helper called through its
module object is an advisory, and called bare after a destructuring import it blocks when its name is
unique; C and C++ follow bare calls only. The injection check reads test projects, so a helper
defined in tests can appear in a chain — measured on Jellyfin, through a call on an object, so an
advisory. A value passed by name was at first not followed at all —
`run_query(db, name=x)` produced no finding, not even an advisory, because the call patterns were
positional. Each positional call pattern now has a named twin (`name=$X` in Python, `name = $X` in
Kotlin, `name: $X` in C# and PHP, PHP's `$` dropped), each spelling matched against real Semgrep.

Tried and rejected: Semgrep's `taint_assume_safe_functions` on the generated rules. It removed
Lemmy's false findings and also RailsGoat's real ones — in Ruby, `params[:x]` is itself a method call.

**Calibrated** (the 29 applications of `calibration/manifest.json`, re-derived; every new blocking
finding read against its source):

| app | new blocking | new advisory |
|---|---|---|
| WebGoat | 10: SQL lessons 2, 3, 4, 5a, 5b, 6a (two calls deep), 8, 9, 10; the zip-slip lesson | 9 |
| RailsGoat | 2: the upload's path traversal and its backup's command injection, controller to model | 0 |
| PyGoat | 2: the MITRE lab's `nmap` command injection; the SSRF lab's local file read | 0 |
| Juice Shop | 0 | 4 |
| the 23 clean apps | **0** | 98 (Mastodon 28, Bitwarden 29, Jellyfin 15, BookStack 6, Lemmy 3, …) |

The existing rules' counts are unchanged in every app. The clean apps' advisories are mostly calls on
objects (`$this->searchRunner->searchBook(...)`) and helpers whose summary comes from taint carried
through a call — Arel's `where(table[:id].lt(max_id))`, a raw select built with bindings — which
Semgrep cannot tell from a real flow.

**Cost.** The summary rules run in the first pass, and later passes scan only files that name a
summarised helper. Measured: Mastodon 700 to 775 seconds, Bitwarden 1,125 to 1,419, WebGoat 91 to 141,
Gitea 565 to 875 — 10 to 55 per cent. The calibration workflow's five parts stay inside their hour.

**In v1.21.1: the summary rules' source is the declared parameter.** They were written with
`pattern-inside` the definition and `$P` as the pattern, so every use of the parameter's name in the
function was a source. On minified JavaScript, where every nested function names its parameters `e`,
`t` and `n`, that cost minutes: flaskbb's 254 files did not finish the first pass in 5 minutes, and
one file, `static/app.js` (447 KB on 21 lines), took 353 s of the 364 measured by `semgrep --time`.
Semgrep's per-rule `--timeout` did not bound it: at `--timeout 5` the file took 378 s. Each definition
alone took about 20 s; the six together (JavaScript's three, repeated for TypeScript) 137 s for one
rule. Written as `pattern` the definition and `focus-metavariable: $P`, the same rule took 6.7 s, and
the shipped rules 7.5 s. Across 34 projects against v1.21.0 no finding moved, by rule and place,
except flaskbb's, which were never reported before. It also stops summarising a helper that overwrites
its parameter before the sink.

### 23. Semgrep's Pro engine as an opt-in for cross-file taint — open

Semgrep's commercial engine follows taint across functions (`--pro-intrafile`) and across files
(`--pro`). The rules this gate already ships would run unchanged under it, which makes it the
cheapest upgrade in rule-writing terms. It also cuts against the gate's design: it needs a Semgrep
account token (`SEMGREP_APP_TOKEN`) and a plan that includes the engine, and the gate otherwise runs
offline, with no account, in CI and in pre-commit hooks alike.

**Shape, if taken up.** Off by default. Turned on by configuration (a setting in `.wolfproof.json`,
and an Action input) only when a token is present. When it is requested and cannot run -- no token,
an expired plan, the engine unavailable -- that is exit 3 naming why, never a silent fallback to the
open-source engine, which would report a clean result on the analysis that was not done. The
control line prints which engine ran, as it does for every control's version.

**How to measure.** Run the same calibration set under both engines and diff the findings. The new
blocking ones each need reading against their source, as every new rule does; the clean apps must stay
at zero blocking. Needs a token to measure at all, so it is the user's call when to try.

### 24. Marking one finding as reviewed — done

**The gap.** A team that has read a finding and judged it acceptable has no way to say so but a
fixture marker, which takes a whole directory out of every check, future findings included. #13 left
it open with Jellyfin's admin-only path write, which blocks correctly and is intended; #22 added 98
helper advisories on the clean calibration apps, some not injections at all. Inline suppressions
(`# nosemgrep`) stay ignored: the code's author would be clearing their own finding.

**Design, approved 2026-10-26:**

- *Every reviewable finding has a stable ID,* printed by `wolfproof review` and in the JSON report:
  `sast:<rule>:<file>:<hash>`, the hash taken over the finding's code line (and the helper's line,
  for a finding through a helper); `authentication:<METHOD> <route>:<file>`. A line number is shown,
  never part of the ID: an edit elsewhere in the file keeps the review, and an edit to the reviewed
  line voids it, as factory mode already treats `gitleaks:allow`.
- *One entry, one finding, a reason required:* `{ "id", "reason", "reviewer"?, "expires"? }`. No
  wildcards, no rule-wide or directory-wide entries — fixture markers and factory mode's policy are
  for those. An entry without a reason is ignored and reported; expiry is optional, and past it the
  finding returns.
- *Where the list lives:* `.wolfproof-reviewed.json` in the project, honoured and listed on every run
  in the default mode, like a fixture marker — a record, not a control, since the author can write
  it. In factory mode an entry the change adds blocks unless the allowlist approves it (a new kind,
  `reviewed-finding`). `--reviewed=<file>` outside the project is honoured in both modes. The agent
  loop refuses to let a model write the in-project file.
- *What a run shows:* reviewed findings in their own section, with the reason, not blocking; an entry
  that matches no finding listed as an advisory, so the file does not rot; an expired one listed and
  not applied.
- *Scope of the first version:* the injection and authentication checks, where the unclearable
  findings are. `wolfproof review <project>` lists their findings with IDs; `wolfproof review
  <project> <id> --reason "..."` writes a correct entry.

**Built** (`lib/reviewed.mjs`, `bin/review.mjs`, 2026-10-26), as designed. Measured:

- *On Jellyfin,* the case that opened the question: 2 blocking path traversals on the admin-only
  `EnvironmentController` and 15 helper advisories, reviewed by ID, leave the injection check with no
  blocking finding and only its two other advisories (SQL text built from a value, files Semgrep
  could not fully parse). 17 listed as reviewed.
- *Identity:* a review survives every line of both files moving down, and is voided when the helper's
  definition line changes — the call then reports again as a new finding.
- *Each rule is pinned by a test that fails without it* — 13 mutations, 13 caught: a reason required;
  an entry covering exactly one finding; expiry; stale entries reported; reviews reaching the gate
  through its crash guard (they did not, at first: the guard rebuilt each check's result from its
  failures and advisories alone, so no review would ever have been listed); the agent loop refusing
  the file; `--reviewed` refused inside the project; the Action's line matching the CLI's; factory
  mode blocking an added entry, and counting a later expiry as a new one; a helper finding's ID
  including the helper; the line number kept out of the ID.

### 25. Authentication checked inside the handler — done

**The gap.** Every reader judged a route by what protects it from outside: a decorator, middleware,
an attribute, a group, a security rule. A handler that checks its own caller was reported open to
anyone. The JavaScript and Go readers credited one shape — a credential header read and a 401 or 403
— and the other six languages none. Measured in #20 and #21: Bitwarden's Apple, BitPay and PayPal
webhooks compare a query key with `FixedTimeEquals` and answer **400**, its sponsorship status throws
"not found" to anyone but the organisation's owner, and ktor-samples' kweet and youkube send a
visitor without a session to the sign-in page or answer 403. A 401-or-403 rule would have missed
every one.

**Done** (`agent/auth-handler.mjs`, 2026-10-27). One reader for every language, given the handler's
source by each adapter; it reads the handler's top-level statements and credits a guard of one shape:
evidence in the condition (a secret checked, a credential compared with a configured or
credential-named value, or the caller's identity), a refusal that ends the request (or an if/else
whose other side does the work and ends the handler), and a condition that refuses every failure —
an OR of failures on the refusing side, an AND of passes on the working side. Each credited route is
listed in an advisory. It runs only where nothing outside protects the route.

**Measured** on the 29 calibration applications, before and after, every changed route read against
its source:

| app | newly credited | what |
|---|---|---|
| Bitwarden | 5 | three payment webhooks (`FixedTimeEquals`, 400); sponsorship status (`_currentContext.OrganizationOwner`, "not found"); policies by invite token (`[AllowAnonymous]`, the token validated, "not found") |
| ktor-samples | 5 | kweet's delete and new-post pages, youkube's upload pages (a session, sign-in redirect or 403) |
| Gitea | 9 | the signed artifact URL (`hmac.Equal`, 404); eight issue and comment edits (`!ctx.IsSigned \|\| ...`, 403) |
| WebGoat | 1 | internal diagnostics (a header token against the configured one, 401) |
| dvcsharp-api | 2 | sign-in (401 on bad credentials); password reset (the reset key looked up, 400 without it) |

Open routes 1,300 to 1,278; none lost protection. A route declared anonymous is read as well: the
first version skipped them, and Bitwarden's invite-token route was the one it missed. Found and fixed while measuring:

- **Jellyfin's splashscreen** was first credited: `if (!SplashscreenEnabled && !isAdmin) return NotFound()`
  refuses only while the feature is off. The connective is now part of the rule.
- **dvcsharp-api's password reset** was first credited for `password != passwordConfirmation`. A
  confirmation, and two fields of one object, are not a credential check. (It is credited now for the
  reset-key lookup, which is one.)
- **Gitea's LFS lock list** answers 401 when `authenticate(ctx, ...)` fails. A call named for
  authentication or authorization now counts, only with 401, 403 or the sign-in page.
- **The Go reader read into the next route.** It took a route's handler names from the text after its
  path up to the first `);`, which Go does not write, so a route was credited with the handlers of the
  two routes declared below it: four Gitea sign-in pages were "a verified request signature", and an
  LFS route held a neighbour's credential check. JavaScript written without semicolons had the same
  defect, in v1.12.0 as well: `app.post('/purge', purge)` above a route whose handler verified a
  signature passed `/purge`. The call now ends at its own closing parenthesis.
  The same search ran two regular expressions over the whole project per handler name; indexing
  definitions once took Gitea's authentication check from 59 seconds to under one.

**Not credited, deliberately:** pages where signing in is optional (kweet's index reads a session
and refuses nothing); a chat socket whose session every visitor is given by an interceptor; a check
in a helper the handler calls (ktor-samples' `getOrThrow`, the reworked example in
`docs/configuration.md`); Gitea's `ctx.Doer == nil`, which is that project's own name for the user.
A route these leave open can be marked reviewed (#24).

**Two defects, found measuring Flask (#27) and fixed in v1.14.0.** The rule promised that a guard
after the work is not credited, and nothing enforced it: the reader collected guards and assignments
and never looked at what else came first. CTFd's `/confirm` was credited for
`if current_user.authed() is False: return redirect(login)`, below a branch that marks the account
verified, commits and returns. Every top-level statement ahead of a guard must now be a read (an
assignment to a name, or a lone call named get, load, find, fetch, read, lookup, must, check, ensure,
require, assert, verify or validate, and not create, update, delete, save, set or add), a log line,
or a branch that only refuses, answers an error or sets a response header. An else-if is behind its
earlier arms. The second defect: the condition's evidence was read and its direction was not, so
microblog's `if current_user.is_authenticated: return redirect(...)`, which keeps members off the
password-reset pages, counted as authentication. The refusing side must now run for the caller who
fails the check.

Measured on the same files before and after: the 29 calibration applications (Bitwarden,
ktor-samples and dvcsharp-api re-fetched at their manifest commits after a `/tmp` cleanup took their
sources) and the five Flask apps (277 routes). All 22 credits the rule made at v1.13.0 still hold.
Four routes changed, each read against its source: CTFd's two `/confirm` routes and microblog's
`/reset_password_request` are now open, and microblog's `/reset_password/<token>` is credited for the
reset token it verifies, not for the check that turns members away. The first version dropped four
calibration credits, each for something that is not work: Gitea's LFS lock list (a
`WWW-Authenticate` header set beside a 401, `repository.MustOwner(ctx)`), its comment reactions
(`ctx.ServerError(...)`, and Go's `if err := comment.LoadIssue(ctx); err != nil`, whose `;` split
the statement), dvcsharp-api's password reset (`ModelState.AddModelError` before each 400), and
Bitwarden's invite-token policies, where `if (organizationAbility is not { UsePolicies: true })`
read the property pattern's brace as the if's block, a splitting bug that had done no harm until
statements before a guard mattered. 16 tests, and each part of the change switched off fails at
least one.

A third, fixed after the two above: any keyed session read counted as the caller's identity, and a
session also holds sign-in flow state. CTFd's OAuth `/redirect` compares `session["nonce"]` with the
`state` parameter, and its git device-token route reads `session.get("setup_git_device")`; both were
credited, and neither checks who is calling. A keyed session read now counts only when its key names
the caller, split into words on `_`, `-` and case: `user_id`, `_auth_user_id`, `uid`, `id`,
`currentUser`, `:user_id`. A key that is not a literal does not count. Ktor's typed
`call.sessions.get<T>()` has no key and is unchanged. Measured the same way on the files still on
disk, the five Flask apps and the three recloned calibration repositories, 1,181 routes: exactly the
two CTFd routes changed, both now open. Of the other calibration apps, the earlier dump shows only
Gitea's 9 Go routes credited for the caller in the handler; Gitea, recloned at its manifest commit,
reproduces that dump route for route, and none of its 824 routes changed. 13 tests, and each part of
the change switched off fails at least one.

### 26. Ruby filters credited to routes they do not run for — fixed

Found while checking that each framework's advice names a fix the check credits. Three ways a Ruby
route was counted protected by something that never runs for it:

- **Rails routes and `before_action`.** Lines in `config/routes.rb` with a block matched the Sinatra
  route form, and a `before_action :authenticate…` in any controller marked every Ruby route in the
  project protected. On the calibration apps that was 10 routes, all wrong: 9 in Mastodon, among them
  its public profile page `/users/:username`, and rubygems.org's `/dependencies`. A full Rails app
  (RailsGoat) read as "no HTTP routes", while the docs listed Rails as covered.
- **A Sinatra filter with a path.** `before '/admin/*'` protected every route, `/reports` included.
- **A filter's evidence.** The words that make a filter authentication were looked for in the 200
  characters after `before`, which reached into the route below it.

Now Rails routing is not read as routes, and an advisory (`auth-rails-unread`, not-checked) names
the files whose routes nobody judged. A Sinatra filter with a path protects the routes its pattern
matches, and its evidence is its own block. Measured on the calibration apps: those 10 routes
leave the report and no other route changes; Mastodon, rubygems.org and RailsGoat each get the
advisory. Six deliberate breakages were each caught by a test.

**Still open:** the class a Sinatra filter belongs to in a modular app. Resolving Rails routes to
controller actions, and judging them by `before_action`, `only:`/`except:`, `skip_before_action` and
the class chain, was fixed in v1.25.0: see `docs/checks.md` and the upgrade note.

### 27. Flask's decorators and `before_request` hooks — done, calibrated

Flask's two standard ways of protecting a view were not read: `@login_required` under the route, and
a `before_request` hook that refuses a caller without a session. Both left the route reported open,
so the only Flask fix the gate credited was a check written into every view
(`agent/authentication-flask.mjs`).

Credited now: library decorators (Flask-Login, Flask-Security, Flask-JWT-Extended, Flask-HTTPAuth)
when the file imports them; a project's own decorator when every function of that name wraps the
view in a function that refuses, read by the #25 rule (the Flask tutorial's `login_required`); and a
hook that refuses, for the app's routes under its directory or the blueprint's own routes.

Deliberately not credited: a decorator above the route decorator, which wraps a function Flask never
calls; `optional=True`; a project decorator that only logs; a hook that only loads the user (the
Flask tutorial's `load_logged_in_user`); a route the hook lets through by endpoint or path; a hook
whose early `return` depends on anything else; two blueprints that share a variable name.

Measured: 17 tests, from 22 small apps with what must protect each route; ten deliberate breakages
each caught. Writing the path test found a bug in the safe direction: the step that stripped
parentheses took the closing `)` off `request.path.startswith(...)`, so the hook credited nothing.
The calibration apps changed on no route, but their only Flask code is pygoat's two labs, which use
neither form.

Measured on five real Flask applications, shallow clones of CTFd 71de7a6, flaskbb 737d76f, redash
19505d5, microblog a975ef6 and pallets/flask d086db8 (whose tutorial is the Flask tutorial): 277
routes, 25 newly protected and none newly open, each read against its source and each correct —
microblog 19 (Flask-Login, and Flask-HTTPAuth's `basic_auth` and `token_auth` objects), the tutorial
3 (its own `login_required`), redash 3 (Flask-Login). Two more microblog routes moved from a check in
the handler to the decorator above it.

Measuring found a misreading, fixed before it credited anything: a route declared on a class
(flask-restx's `@ns.route` on a `Resource`, as CTFd's whole API is) took the decorators and body of
the class's first method, so a guarded `get` would have credited an open `post`. A class route now
reads neither. It moved no route in either set, and the #25 handler reading had the same defect.

What stays open and should not: 111 CTFd routes carrying `@admins_only` or `@authed_only`, which
decide through helpers — `if authed(): ... else: abort(403)`, where `authed()` returns
`session.get("id")` — and #25 does not follow a helper call. 88 of CTFd's open routes are also
declared on Resource classes. flaskbb registers `MethodView`s through its own `register_view`
helper, which is not read as routes (no routes found, reported as such); redash's API is
flask-restful resources added with `api.add_org_resource`, likewise.

A blueprint's hook did not reach a flask-restx route, fixed in v1.14.0. The route is declared on a
Namespace or the Api, never on the blueprint, so `@bp.before_request` was matched to none of them,
though Flask runs it for every route of an Api mounted on the blueprint. The reader now follows the
route's receiver to its Api (`api.add_namespace(ns)` anywhere in the project, `ns =
api.namespace(...)`, or `@api.route`) and the Api to its blueprint (`Api(bp)`, `Api(app=bp)`,
`api.init_app(bp)`), through imports. Imports are resolved by the whole dotted path: the first version
matched the last part alone, and on CTFd took `CTFd/users.py` for `CTFd.api.v1.users`, missing 61 of
its 90 API routes. Two false credits found writing it, both now open: a hook that lets
`request.endpoint` through was matched against a class route's first method name (`get`), while
flask-restx names the endpoint `<namespace>_<class>`; and a path rule was matched against the route's
own path, without its namespace's. Measured on the five Flask apps, Bitwarden, ktor-samples,
dvcsharp-api and Gitea, 2,005 routes: no route changed, since none has a hook on a flask-restx
blueprint. On a copy of CTFd with a refusing `@api.before_request` added, the hook is credited on all
90 API routes and on none of the other 73, against none before. 7 tests, and each part of the change
switched off fails at least one.

A hook's path rule was matched against the path in the route decorator, fixed in v1.14.0.
`request.path` is the whole path, so a hook letting `/public` through was credited on a blueprint
registered with `app.register_blueprint(bp, url_prefix="/public")`, whose routes it lets through: the
prefix counted only when written in the route's own file. Three more in the same comparison: a
route's variables were compared as text, so a rule for `/docs/intro` was credited on `/docs/<page>`;
a rule whose values are not literals (`request.path in PUBLIC`) was read as naming nothing; and,
in the safe direction, a hook on an app made by a project's subclass of `Flask` (CTFd's `CTFdFlask`)
was not read at all. Each route's full path is now built as Flask and flask-restx build it, read from
their source: the prefix given to `register_blueprint`, else the blueprint's own, joined to a parent
blueprint's and to the rule with one `/`; for flask-restx, the blueprint's prefix, the `Api`'s
`prefix` and the namespace's path, end to end. Checked against Flask 3.1.3 and flask-restx 1.3.2 on
seven small apps covering each join (trailing slashes, `""` rules, three levels of nesting, a blueprint
registered twice, `add_namespace(ns, path="/trail/")`, which Flask serves as `/trail//<int:id>`): all
38 URLs in Flask's own `url_map` are among the computed paths. The only extras are a flask-restx route
without its Api's prefix, which Flask serves when the route is added after the blueprint is
registered; which comes first is not read, so both are kept, and the extra path can only leave a
route open. A variable matches any value, a `path` variable any
number of segments. Where a prefix is not a literal or a registration is not found, the full path is
not known and a path rule reaches the route, as before. A namespace added to two `Api`s is protected
only where both are. Writing the tests found that an import followed by a comment (`# noqa: E402`)
did not resolve, in all four places imports are read.

Measured on the 2,005 calibration routes: no route changed, since none has a hook with a path rule.
Full paths read: CTFd 163 of 163, microblog 24 of 24, the flask repository 35 of 42 (the other 7 are
examples in docstrings), redash 0 of 11 (its blueprints are registered in a loop, or on an
`init_app(app)` parameter); CTFd's checked against its source. On a copy of CTFd with an app hook that
lets `/api/v1/users` and `/setup` through, 144 routes are credited and 19 stay open, each one the rule
matches by its full path, against none credited before. With the app made by `Flask(...)`, so that
the earlier reader saw the hook too, 79 API routes it reported open are credited, and one it credited
is open: the catch-all `/<path:route>`, which serves `/setup/...`. 7 tests, and each of 29 parts of the
change switched off fails at least one.

Redash's blueprints had no known full path, fixed in v1.14.0. They are registered inside
`def init_app(app)`, where `app` is whatever each caller passes, and its sign-in blueprints in
`for blueprint in [create_google_oauth_blueprint(app), ..., saml_auth.blueprint]`, two of them made
inside a factory function. Matching by name found neither. The reader now follows the blueprint and
what it is registered on back to their sources: a parameter of a top-level function to the argument
each call passes (found through the module's imports, `handlers.init_app(app)`, and given up when the
function is named anywhere other than in a call), a default to where the function is defined, a loop
variable to the elements of a list written out or assigned, and a call of the project's own function
to its `return`s, not those of functions nested in it. The blueprint and its target are taken from the
same call: a helper called twice, once with the app and once with a blueprint, does not give each
blueprint both prefixes. One false credit found writing it: a parameter named `app` was resolved to
the module's `app = Flask(...)` it shadows, so `def attach(app): app.register_blueprint(x)` called with
a blueprint registered at `/sub` credited a hook that lets `/sub` through on `x`'s routes. Measured:
redash's full paths read 11 of 11, against 0; CTFd, microblog and the flask repository unchanged
route for route; 2,005 calibration routes, no verdict changed. Against Flask 3.1.3, an eighth app
(helpers called positionally and by keyword, the same blueprint through a helper and a loop, a list
assigned to a name, a factory returning `None` or a blueprint, a blueprint nested by a helper) serves
12 URLs and all 12 are computed, with no extras; the first seven are unchanged at 38 of 38, and the
two new tests' apps run in Flask serve exactly the paths the tests assume. 2 new tests and one
extended, and 48 of 50 parts
of the reader switched off fail at least one; the two that do not, ignoring a `*args` at the call and
a class body as a scope boundary, change nothing in any case constructed, since a method's
parameter and a spread call are already given up.

A route whose rule is a call was not found at all, fixed in v1.14.0. Redash writes 19 of its
decorators as `@routes.route(org_scoped_rule("/login"))` (the earlier count of 18 missed one split
over four lines), so none of those routes was checked by anything. A route decorator starting a line
whose first argument starts with a name is now a route; one quoted mid-line, as in Flask's own error
message `'@app.route(..., methods=["POST"])'`, is not. It is shown by the path written in it, so the
probe and sign-in exemptions read it as before. Its rule is read as #27 reads a factory: the call's
arguments bound to the function's parameters (positional, keyword, defaults), each `return` read,
both of `org_scoped_rule`'s branches since which runs is configuration, and string literals,
f-strings, `+`, `str.format` and further project calls followed. Anything else, a spread at the call
among them, leaves the rule unknown, and a hook's path rule is then taken to reach it.

Measured: redash 12 routes (with exemptions) to 31, the 19 decorators each found, every verdict read
against its source — 9 credited to `@login_required`, `/login` and `/logout` exempt, and 8 open: the
LDAP, SAML and remote-user sign-in pages, the invitation, password-reset, verification and
forgot-password pages, and `POST /verification_email/`, which sends to `current_user` with no
decorator. All 28 of its Flask routes now have known full paths, against 11. Every other directory
of the calibration and JavaScript sets unchanged, routes and exemptions alike. Against Flask 3.1.3,
run with MULTI_ORG unset and set, a ninth app (each form above, a helper calling a helper, a default,
a keyword, a raw string, a multi-line decorator, a blueprint prefix) serves 18 URLs: all 16 computed
are among them, and the other 2 belong to the two routes built from a module attribute, left unknown.
The new test's own app, run the same way, serves 38: 31 computed, none extra, the other 7 belonging to
the 6 routes it expects unknown. c1 to c8 unchanged route for route. 1 test, 28 routes; of 31 parts
switched off, 29 fail it, and the other two, an unclosed `{` and a lone `}` in a template, are
templates Python refuses. Median of 7 runs: redash 148 to 153 ms, CTFd 247 to 251 ms.

A hook on a parameter was not read, fixed in v1.14.0, and one in a function nobody calls was
credited. A hook's target was its receiver's name looked up in the hook's own file: `def init_app(app):
@app.before_request`, as redash and CTFd write theirs (CTFd's seven in `init_request_processors(app)`),
found no `app = ...` there and protected nothing, while `def never_called(app): @app.before_request`
beside `app = Flask(__name__)` credited the module's app with a hook Flask never installs. The target
is now followed back with the registration reader: a parameter to what each call passes, so a helper
called on two blueprints is a hook on each; an imported name to its module; a function never called,
passed as a value, or nested gives up. A target not traced to an app or a blueprint, a project
object with its own `before_request` among them, protects nothing. An app's hook, and a blueprint's
`before_app_request`, now reach the routes under the directory of the file the app is made in, not
the hook's: CTFd's hooks live in `CTFd/utils/initialization/`. Blueprints are matched by where they
are defined rather than by name and import, which made the old matcher unused.

Measured: no hook on a parameter in the calibration applications refuses anyone (CTFd's seven and
redash's three set up sessions, tracking and CSRF), so all 61 directories are unchanged, routes and
exemptions alike. On a copy of CTFd with a refusing hook added inside `init_request_processors(app)`,
letting `/api/v1/users` and `/setup` through: none of 163 routes credited before, 144 after, the
other 19 exactly the ones the same hook leaves open written at module level. The test's four apps,
run in Flask 3.1.3 with its test client and no session, refuse `/home`, `/admin/stats`, `/one`,
`/two`, `/third` and `/fourth` and answer 200 on `/public` and `/open`, each as the test expects;
the earlier code differs on 6 of 8: `/home`, `/admin/stats` and `/third` left open, `/open` credited,
and `/one` and `/two` credited to the hook in the function never called. 11 parts
switched off, each fails the test. Median of 7 runs: redash 153 to 156 ms, CTFd 252 to 255 ms; the
CTFd copy 255 to 620 ms, the cost of judging 163 routes against a hook, which the module-level
version of it costs either way (550 to 554 ms).

An app or blueprint made by a factory was not known, fixed in v1.14.0. Whether a name is an app
or a blueprint was read from the call it is assigned, so `app = create_app()` in wsgi.py was neither:
a hook on it protected nothing, a route declared on it had no full path, and `admin = make_admin()`
had no prefix, since its registration named the module's `admin` and the routes the `bp` inside
`make_admin`. What a name is assigned is now followed back to a `Flask(...)` or `Blueprint(...)` call
with the registration reader: each `return` of a project function, an alias, a parameter. A
`return None` adds nothing; any other `return` not traced leaves the name unknown. Every place that
asks which app or blueprint something is asks this: a hook's target, a registration, a blueprint's
prefixes, the blueprint an `Api` is mounted on, and whether a route is on a hook's blueprint. An app's
hook also reaches a route declared on the app outside the app's directory (`@app.get` in wsgi.py).

Measured: all 63 directories unchanged, routes and exemptions alike, and every full path on the
Flask applications and on c1 to c9 unchanged; none of the calibration apps declares a route or hook
on its factory's app. On a copy of microblog with a refusing hook added to `microblog.py`'s
`app = create_app()` that lets `/auth` through: before, the hook protected nothing; after, its one
otherwise open API route, `POST /api/users`, is credited, and `/auth/reset_password_request` stays
open, as Flask would serve it. A tenth app (a route on wsgi.py's app, a blueprint from a factory
registered with a prefix, one from a factory that may return None) serves 5 URLs in Flask 3.1.3, all
5 computed, none extra; the test's app, run in Flask's test client without a session, answers each
of its 11 routes as the test expects, except `/y/other` and `/q2/z2`, which Flask refuses and the
test leaves open on purpose: one has a `return` not traced, the other a prefix not written out. The
earlier code leaves 6 of them open that Flask refuses (`/direct`, `/home`, `/admin/late`,
`/admin/staff`, `/x/thing`, `/api/items`). 12 parts switched off, each fails the test.
Timing unchanged on redash, CTFd and microblog.

A factory returning `Blueprint(...)` or `Flask(...)` directly was not followed, fixed in v1.14.0,
and fixing it found a false credit in the factory reading just above. The call written in place has
no name, so it is now known by the file and line it is written on. And two calls of one factory make
two objects, which the factory reading took as one: with `b1 = make_b()`, `b2 = make_b()` and
`b1.before_request(refuse)`, `b2`'s routes were credited with the hook, which Flask serves to anyone.
A hook put on the name one call was assigned now reaches the routes declared on that name, and others
of the factory's only where the factory runs once: one call site, not inside a loop, in code that
itself runs once, followed up through the functions calling it. A hook put inside the factory, on
the name it builds, is on everything it makes. Two checks written first changed no outcome and were
taken out: a guard for factories nested in functions, which are never followed (functionOf takes
top-level functions only), and following a constructor written inside `register_blueprint(...)`,
which cannot carry a declared route.

Measured: all 64 directories unchanged, the CTFd and microblog probes among them, and every full
path on the Flask applications and on c1 to c9 and c11 unchanged; no calibration app returns its app
or blueprint inline or calls a blueprint factory twice. The test's app, run in Flask 3.1.3's test
client without a session, answers each of its 15 URLs as the test expects; the earlier code credits 4
of its routes Flask serves to anyone (`/two/y`, `/g1/v`, `/k2/u`, and `/o` on a second
`create_app()` in cli.py) and leaves 3 open that Flask refuses (`/direct`, `/e/w`, `/c/z`). 14 parts
switched off, each fails a test. Timing unchanged.

Not handled, by choice: a hook on one module's `app = create_app()` is credited on the routes the
factory declares, though another module serving its own `create_app()` without the hook serves them
open. In the test, cli.py's app answers 200 on `/home`. A project's other calls of its factory are
usually a worker, a CLI or tests, and treating each as a server would leave every factory app's hook
uncredited.

A conditional expression was not followed, fixed in v1.14.0, and looking at the same construct
in a route's rule found a false credit. `return Blueprint(..., url_prefix="/t") if ON else
Blueprint(..., url_prefix="/t2")`, and `chosen = pa if ON else pb`, now stand for both values, as two
`return`s do; the two constructors on one line are told apart by their text as well as their place.
In a rule, the route pattern took the first literal in the decorator whatever followed it, so
`@app.get("/a" if ON else "/b")` was "/a" and `@app.get("/x" + SUFFIX)` was "/x": with a hook letting
"/b" or "/x/c" through, each was credited, and Flask serves both to anyone (checked, 200 and 200). A
literal now counts only as the whole first argument; anything else is read by the rule reader, which
takes both branches of a conditional, and the route is shown by its first literal as before.

Measured: all 64 directories unchanged, and every full path on the Flask applications and c1 to c9;
no calibration app writes a conditional factory or a rule with a literal and more after it. The
factory test's app answers 20 URLs in Flask 3.1.3's test client as the test expects; the rules
test's, run with MULTI_ORG unset and set, serves 46, all 36 computed among them and the other 10
belonging to the 8 routes it leaves unknown. The earlier code credits `/b1` (Flask serves `/b2`, let
through) and reads `"/x9" + PREFIX` and `"/d1" if ... else PREFIX` as "/x9" and "/d1", and leaves
`/u2/s2` and `/pf/c3` open where Flask refuses them. 13 parts switched off, each fails a test, and the
rules test now also counts its routes, which caught a decorator read by both route patterns. Not
done: an `or` (`existing or Blueprint(...)`), which is not a choice between two equals.

A flask-restx `Api` mounted on a parameter was not followed, fixed in v1.14.0, and two false
credits came out of it. `Api(bp)` and `api.init_app(bp)` were read by looking `bp` up by name in the
Api's file, and `init_app` only there. So `def mount(target): Api(target)` had no blueprint, nor did
`api.init_app(bp)` in `create_app`, and a blueprint hook did not reach the Api's routes. And with a
module-level `bp` beside `def mount(bp): Api(bp)`, called with another blueprint, the module's
`bp`'s hook was credited on routes Flask serves to anyone (checked, 200). What an Api is mounted on
is now followed back from where it is written, with `init_app` found in any file and matched by
what it is called on; each blueprint it can be is a mount, every one must be protected, and a hook
reaches a mount by the same rule as a route, so a hook on one factory call's result does not reach
an Api on another's.

Writing the test found the larger defect underneath: a name was the first assignment of it anywhere
in its file. Two functions in one file that each make a local `made` (or `api`, or `app`) were one
object, so one function's Api took another's namespaces, and `def helper(): app = Blueprint(...);
app.before_request(refuse)` credited `refuse` on the module's `app`'s routes, which Flask serves to
anyone (checked, 200). A name is now resolved as Python resolves it where it is used: the innermost
function that assigns it, then the enclosing ones, then the module, with a function that declares it
`global` counted as the module's and a class body as its own scope. A definition records where it
is, and two are the same only at the same place.

Measured: 64 directories, all full paths and c1 to c9 unchanged except the module-level CTFd probe
written for #27, whose hook used `app` at module level where only `create_app` assigns it. Python
fails importing that file, and the reading now agrees: its 144 credits are gone. The realistic probe,
with the hook inside `init_request_processors(app)`, is unchanged at 144 credited and 19 open. The
two new tests' apps answer in Flask 3.1.3's test client as the tests expect, 8 Api routes and 4
others; the code before this change leaves `/api/items/list` and `/g1/more/all` open, credits
`/other/things/things`, `/k1/pair/pair` and `/y`, which Flask serves to anyone, and credits `/w` to
the helper's hook rather than the app's. 8
parts of the Api reading and 13 of the name reading switched off, each fails a test. Timing
unchanged (CTFd probe 599 to 616 ms).

A hook in code that never runs was credited, fixed in v1.14.0, found while testing the name
reading above. Hooks were read wherever they were written; only one on a parameter was traced to
calls. So `def setup(): admin.before_request(refuse)`, never called, a decorator hook inside such a
function, a helper called only from it, one only put in a list, and a nested function never called
all credited `refuse` on routes Flask serves to anyone (checked, all 200). A hook now counts only
where the code installing it runs: at module level, or in a function called from code that runs,
followed up through its callers, with a nested function's call looked for inside the function around
it. A top-level function that makes a Flask app counts as running though nothing in the project
calls it: Flask's CLI calls `create_app` itself, and a server names its factory in its own config;
two existing tests, whose factories are never called, are this case.

Measured: all 64 directories unchanged. The calibration applications have no hook that refuses
anyone, so this says only that nothing else moved; the CTFd and microblog probes, whose refusing
hooks are in `init_request_processors(app)` and on `microblog.py`'s `app`, keep their credits. The test's app answers in Flask 3.1.3's
test client as the test expects on all 7 routes; the earlier code credits 5 that Flask serves to
anyone. 8 parts switched off, each fails the test. Timing: unchanged on the calibration apps; the CTFd
probe, whose refusing hook is inside `init_request_processors(app)`, 634 to 676 ms, the cost of
finding who calls that function.

A rule built from a module's names was not read, fixed in v1.14.0. `@app.get(BASE + "/one")` with
`BASE = "/api"` had no known path, so a hook's path rule was taken to reach it and a route the hook
refuses was reported open. A name or `module.NAME` a rule reads, when it is not a parameter of the
function the rule is in, is now what it is assigned, found as Python finds it at that point (the
reading from the Api fix above): `from consts import BASE`, `consts.V` where `V = BASE + "/v1"`, a
function's own local, an f-string field. A name assigned more than once in its scope is any of its
values, since which ran last before the decorator is not read; one also written by `+=`, or as
`module.NAME = ...` anywhere, or assigned from a call not followed (`os.environ.get(...)`), is not
known. The rule reader now carries where it reads, so a helper's `return` reads the helper's names,
not its caller's.

Measured: all 64 directories, all full paths and c1 to c9 unchanged; no calibration app builds a rule
from a name, and flaskbb's prefixes come from `app.config[...]`, which stays unknown. The test's app
answers its 19 routes in Flask 3.1.3's test client as the test expects, two of them (`/m2/x1`,
`/e2/q2`) left open on purpose where Flask refuses; the earlier code leaves 5 open that Flask refuses
(`/api/one2`, `/api/v1/two2`, `/loc2`, `/api/three2`, `/v2/q`).
12 parts of the reading and 7 of the scope reading it rests on switched off; each fails a test but
one, a cache keyed by place without the name, which is the same key since one line assigns one name.
Moving the scope reading out of `definition()` first made it 10% slower on the CTFd probe, a regular
expression rebuilt for every line; built once and cached, the probe is 658 to 646 ms.

**Still open:** a `url_prefix`, Api `prefix` or namespace path built from a name (`url_prefix=PREFIX`),
read as a literal only; `LOGIN_DISABLED` switches Flask-Login's decorator
off and is not read; a class route's methods, which would each need judging; a decorator or hook
whose condition is a helper call (CTFd's `authed()`).

### 28. HTTP client calls read as Express routes — fixed in v1.14.0

`await api.post("/api/groups", { name })` is `app.post(PATH, handler)` to the route pattern, which
asks only for a receiver, a verb, a quoted path starting `/` and a comma. Redash's Playwright helpers
(`client/visual-tests/`, files named `*.setup.ts` and `api.ts`, so not skipped as tests) made 37
such calls, each reported as an open route beside its 11 Flask routes; the React RealWorld client's
`requests.post('/articles', { article })` made 6, and Gitea's `tests/e2e/utils.ts` 1.

Two shapes tell a request from a declaration without knowing what the receiver is. A request's value
is waited for (`await`, `yield`, `.then(`/`.catch(`/`.finally(`); a declaration returns the app, and
nothing awaits it. And a route needs a handler: when every argument after the path is a string,
number, or object or array literal with no function in it, nothing can handle the request. Express
5.2.1 refuses such a route at startup ("argument handler must be a function"); Hono 4.12.33 accepts it
and answers every request with a 500. An object holding a function or a `handler` key is Fastify's
options form and stays a route. The call's end is found by a quote-aware scan, since the shared
`callExtent` counts a paren inside a string, which writing the test found.

Measured on shallow clones of juice-shop 717f5ef, expressjs/express 1c6f1b0,
node-express-realworld-example-app 30b68e1, fastify/demo 895908e, honojs/examples 3b0b628, the
MCP SDK's server examples, and the React (ee72eba), Vue (f7e48c8) and Angular (dd99ed2) RealWorld
clients: 611 server routes, none moved, and the React client's 6 gone; the Vue and Angular clients
write paths without a leading `/` and had none. On the calibration apps, redash 48 to 11 (the 37
above) and Gitea 824 to 823 (the one above), every other route unchanged, open or protected. 1 test;
of 22 parts of the change switched off, 21 fail it, and the 22nd, a call not closed within 20,000
characters, is kept a route either way. Median of 7 runs: juice-shop 120 to 121 ms, the express
repository 422 to 423 ms, redash 327 to 149 ms, for the 37 routes it no longer judges.

**Still open:** a request passing a name after the path and neither awaited nor chained
(`api.post("/x", payload)`), since the name could be a handler.

### 29. A handler name read as the first function of that name in the project — fixed in v1.14.0

The JavaScript and Go readers looked a route's named handler up as the first definition of that name
in all the project's files of the language joined together. With two files each defining
`handler`, `GET /open`, whose own handler checks nothing, was reported "a credential checked in the
handler" because the other file's `handler` checks an API key. Present since the in-handler reading;
found while checking what to do before release.

A name is now resolved as the language resolves it (agent/handler-names.mjs). JavaScript: the
route's own file, then what that file imports under the name from a module of the project
(`import`, `require`, default exports, `module.exports = { list: listAll }`, re-exports, `./lib` as
`lib/index.js`, `./h.js` as `h.ts` from a TypeScript file); `mod.handler` from an imported module; a
package import has no body. Go: the route's own package (its directory); `pkg.Handler` in the package
the file imports as `pkg`, matched by the longest directory the import path ends with. A method value
(`svc.handle`, `s.handleX`) is the method of the type the receiver is made or declared as (`new
Svc()`; `&T{}`, `NewT()` by its declared return type, `var s T`, a parameter `s *T`); else the one
method of that name in the file, then in what it imports, then in the project, for an object passed
in. Where two match, neither is read. The node:http dispatch walk resolves the calls it follows the
same way, from the file each body is in.

Measured. Across the JavaScript and Go calibration (1,489 routes) the old and new lookups agree on
700 handler names and differ on 272, where the new one reads the file the route imports and the old
one another: Gitea's `cargo.DownloadPackageFile` from `alpine/alpine.go`, express's
`user.list` from `examples/online/index.js` instead of the `user.js` the example requires. 507 the
old one resolved and the new one does not: 470 are parameter names (`req`, `res`) matched to
variables in Express's own source, and the other 37, 18 distinct, are each wrong too, read one by one:
`err` and `user` in the express examples matched to variables in another example, `req.body` to a
controller, and Gitea's `pprof.Index` and `http.NotFound`, from the standard library, to project
functions of those names. Verdicts: 81 directories unchanged; three Gitea routes now credited,
`repo.DeleteComment` and `repo.DeleteAttachment` (twice), whose handlers in `routers/web/repo` refuse
an anonymous caller with 403 and which were read as the database functions of those names in
`models/`. In-handler credits 59 to 62. The first version required one method of a name in a
package, and so dropped webhook-haiku-11's `handler.GetCallback`, beside the store's `GetCallback`;
reading the receiver's type from `NewWebhookHandler`'s return restored it. The tests' JavaScript app,
run on Node 26 with Express 5.2.1, answers its 16 routes as the test expects, and the Go app, run with
`go run`, its 12. On them the earlier code credits 7 routes that are served to anyone (`/open`,
`/package` and `/service` in JavaScript; `/other`, `/notfound`, `/ambiguous` and `/fallback` in Go),
leaves 7 open that refuse (`/mapped`, `/unique`, `/samefileX`; `/local`, `/typed`, `/var`, `/param`),
and credits two more only because their handlers are named `guard` and `guarded`. 31 parts switched off, each fails a test. Timing: Gitea 1,056 to 539 ms, no longer
searching all its text per name; express and juice-shop unchanged.

**Still open:** a method on an object whose type is not read and whose name two classes share; a
handler held in a structure (`handlers["list"]`); TypeScript path aliases (`@/handlers`), which are
not relative imports.

### 30. A plural or a credential's setting read as the credential — fixed in v1.14.1

v1.14.0 made the comparison findings block when no route is read, and pinning terraform-guard-mcp to
it turned that repository's `main` red: `httpTokens !== "optional"` in `rules/aws.mjs`, which tests
the EC2 metadata option `http_tokens`, was reported as a bearer credential compared with `!==`. The
name contains `token`, and the operand is a string literal, which a hardcoded password compared with
`==` also is, so neither the word nor the literal separates it from DVWA's real findings.

The name does. A plural names several credentials or a setting about them, and a name ending in
`Method` or `Mode` says how a credential is used; neither is the one value a caller presents. Both
now join the names about a credential (`Id`, `Type`, `Kind`, `Count`…). `credentials` is left in:
it is as often one `user:password` string as several.

Measured by recording every comparison the rule accepts, not only the first it reports, before and
after, on the 48 projects pinned in `calibration/routes.json`, the four control repositories and
this one: 100 to 97. The three dropped are `httpTokens`, Gitea's `CallSecrets ==
jobparser.SecretsInherit` (a workflow setting) and the MCP SDK's `token_endpoint_auth_method ===
'none'`; none is added. Of the 26 that remain compared with a string literal, 19 compare a password
or client secret with a hardcoded value (DVWA 4, juice-shop 7, pygoat 7, redash 1), and the other 7
are the two below. Findings move in two projects: terraform-guard-mcp no longer blocks, and the MCP
SDK blocks on its `client.client_secret !== client_secret` instead. The 48 route pins all match.
Each half of the fix, switched off, fails a test.

**Still open:** two comparisons in CTFd's minified bundles, fetch's credentials mode
(`credentials==="include"`, #33) and an empty-string test read with what follows it
(`mail_password==""&&`, #32), and Jellyfin's five tokenizer comparisons, `token == '"'`, a single
character (#35). Neither report names one of these: Jellyfin's names `secret == x.Value.Secret` in
its QuickConnect manager, a real one, and CTFd's names `c.tokenize != fe` in CodeMirror's minified
bundle, which compares parser states and is a false positive of its own, the word inside a longer
name, unchanged since v1.14.0 (#31). CTFd blocks on 163 open routes either way. Minified bundles are
read like any other source.

### 31. The word inside a longer word read as the credential — fixed in v1.14.2

CTFd's report named `c.tokenize != fe` as a token compared with `!=`. It is CodeMirror, minified into
CTFd's theme bundles, comparing tokenizer states, and it was the finding CTFd's report printed from
v1.14.0 on. The comparison rule took the credential word with any letters around it, so `tokenize`
was read as `token`.

The word now counts where its part of the name ends: at the end of the name, or before `_`, a digit
or a capital, so `tokenValue`, `token_hash` and `AccessTokenScopeAll` are read as before and
`tokenize` is not. A lowercase plural `s` is still the word, and #30's plural rule judges it, so
`credentials` is unchanged. A name in capitals is read lowercased, so `TOKEN_VALUE` is a token and
`TOKENIZER` is not. The cost is a name run together in lower case, `tokenvalue`, which is no longer
read as a credential; none of the projects measured has one.

Measured as #30 was, by recording every comparison the rule accepts, on the 48 projects pinned in
`calibration/routes.json`, the four control repositories and this one: 97 to 92. The five dropped are
CTFd's `tokenize` comparisons, and none is added. All 19 comparisons of a password or client secret
with a hardcoded value still match (DVWA 4, juice-shop 7, pygoat 7, redash 1). The first cut also
dropped five of Gitea's `AccessTokenScope…` constants, because the plural `s` was matched in either
case and took the capital `S` of `Scope`; the measurement caught it, and a test now pins it. One
project's finding moves and no verdict does: CTFd still blocks on its 163 open routes, and its report
now names `mail_password==""&&`, the empty-string test #30 lists as still open.

### 32. A minified presence test read with the code after it — fixed in v1.14.2

With #31 fixed, CTFd's report named `mail_password===""&&delete e.mail_password`, from the minified
bundle of its admin settings page, as a password compared with `===`. It asks whether the form's
password field was left empty, and if so leaves the saved one out of the update. The rule already
skips an empty string, and does in the readable source, `obj.mail_password === "")`. But it captures
the operand up to the next space, and minified code has none, so there the operand read as
`""&&delete`, which is not the empty string.

The operand now ends at `&&`, `||` or a `?` that is not `?.`, and on the left of the operator at the
last of them. A cut inside a quoted value leaves an unclosed quote, which is never an operand the
rule skips, so a hardcoded password containing one of these is still reported: juice-shop's has a
`?`.

Measured as #30 and #31 were, on the same projects: 92 to 91. The one dropped is this comparison,
and none is added. All 19 comparisons of a password or client secret with a hardcoded value still
match. One project's finding moves and no verdict does: CTFd still blocks, and its report now names
`credentials==="include"`, fetch's credentials mode, the last of the three CTFd comparisons #30
lists as still open.

### 33. Fetch's credentials mode read as a credential — fixed in v1.14.2

With #32 fixed, CTFd's report named `credentials==="include"`, from its minified theme bundles. It
is the Fetch API's `credentials` option, which says whether cookies go with a request, and the Fetch
standard allows it three values: `omit`, `same-origin` and `include`. A name ending in `credentials`
compared with exactly one of those is no longer counted. Only those three values and only that name:
`credentials === "letmein"` is still a credential compared, and so is `password === "include"`.
Across the 34 checkouts, every `credentials` compared with a string literal is one of fetch's modes.

Measured as #30–#32 were: 91 to 90. The one dropped is this comparison, and none is added. All 19
comparisons of a password or client secret with a hardcoded value still match. One project's finding
moves and no verdict does. CTFd still blocks, and its report now names `password` in `CTFd/auth.py`,
where line 457 of the login handler compares the submitted password with the configured preset admin
password using `==` and, on a match, signs the caller in as admin. That one is real, the first real
comparison CTFd's report has named since v1.14.0.

**Found measuring this, fixed in #34:** in minified code the match runs to the next space, so the
comparisons after it in the same run of text are never examined. `i.credentials==="omit"`, behind
the `"include"` one in the same bundle, was never looked at on its own; it is another of fetch's
modes, but a real comparison minified behind another one would be missed the same way. Jellyfin's
single-character tokenizer comparisons (#30) were left for #35.

### 34. A comparison minified behind another never examined — fixed in v1.14.2

Found measuring #33. The rule's operands are captured up to the next space, and the one on the right
was consumed with the match, so in minified code the scan resumed after it: CTFd's
`credentials==="include"?o.withCredentials=!0:i.credentials==="omit"&&(` was one match, and the
second comparison was never examined. The operand on the left could do the same backwards: in
`a.token==b&&c==secret` it took in `a.token==b&&c`, so the token comparison went unread.

The operand on the right is now read without being consumed, so the scan resumes after the operator,
and the one on the left stops at an `=`. What each operand is judged as is unchanged; #32 already
cut both at `&&`, `||` and `?`.

Measured by recording every match the rule examines as well as every one it accepts, on the 48
projects pinned in `calibration/routes.json`, the four control repositories and this one. Examined:
510 to 513, the three new ones all in CTFd's bundles, two more CodeMirror `tokenize` comparisons
(#31) and `i.credentials==="omit"` (#33). Accepted: 90 to 90, the same 90. So on these projects
nothing was hidden that the rule reports; the fix is for the next minified bundle that hides a real
one. No project's finding moves.

### 35. A credential compared with one character — fixed in v1.15.0

The last of the wrong matches #30 listed. Jellyfin's `AuthorizationContext.GetParts` parses the
`Authorization` header a character at a time, into a variable named `token`, and its five tests of
that character (`token == '"'`, `token == ','`, `token == '='`) were read as a token compared with
`==`. Its report named a real comparison, the QuickConnect `secret == x.Value.Secret`, so no finding
showed it, but each one was a match the check accepted.

A credential compared with one quoted character is no longer counted. In C#, Java, C, Go and Rust
`'x'` is a character, so the name holds one and not a credential; in any language, a timing leak of
one character tells an attacker nothing a guess would not. The literal is read from the source, not
from the captured operand, which stops at a comma: `token == ','` was captured as `'`. A literal
with more after it, `'a' + rest` or `'a'.repeat(n)`, or after a `+` or `.` on the left, is still
read, as is a longer string containing a comma (`password == 'a,b'`).

Measured by recording every comparison the rule accepts, as for #30 to #34, on the 48 projects
pinned in `calibration/routes.json`, the four control repositories and this one: 90 to 85, the five
Jellyfin comparisons, and none added. Examined matches are unchanged. All 19 that remain compared
with a quoted literal are the hardcoded passwords #30 counted (DVWA 4, juice-shop 7, pygoat 7,
redash 1). No project's finding or verdict moves. Each part of the rule, switched off, fails a test:
the skip itself, either side's concatenation guard, the left side, and reading the literal from the
source rather than the operand.

### 36. Only new findings block, for legacy repositories — done

On a repository with history, the gate blocks on the first day, for code no change touched. The
calibration set shows how often: with CodeQL, 14 of the 28 apps that are not deliberately vulnerable
block; without it, the authentication check alone blocks 27 of 34. A team adopting wolfproof there
has two choices today: fix everything before the gate can be required, or not require it. Neither
gets it adopted.

The wanted shape is a **snapshot** of a project's current findings, after which a finding in the
snapshot is listed and does not block, and a finding not in it blocks as now. A separate project, a
comment-only code-review Action (working name wolfproof-review, its own repository, not part of this
item), would read the gate's `--json` and comment only on lines a pull request changed; it needs the
same thing from this side, a per-finding record it can match to a diff.

**What exists, and why it is not this.**

- **Reviews** (`.wolfproof-reviewed.json`, or `--reviewed=<file>` from outside the workspace; #24)
  are the nearest mechanism: a named finding is listed on every run and does not block. But each
  entry needs a reason a person wrote, a legacy repository has hundreds, and only three checks have
  IDs to name.
- **IDs exist for three checks** (`REVIEWABLE_CHECKS` in `lib/reviewed.mjs`), and not for all of
  their findings:
  - `sast:<rule>:<file>:<hash>` and `codeql:<rule>:<file>:<hash>`, where the hash is
    `lineFingerprint()` of the flagged line (sast adds the helper's line for a finding through a
    project helper), whitespace collapsed. Two identical lines in one file are told apart by order,
    `#2`.
  - `authentication:<METHOD> <route>:<file>`, for open routes only. It names the route, not a line.
    The authentication check's other findings, a credential compared in non-constant time, have no
    ID.
  - Everything else is a message string: the four controls' findings, checkov, Trivy, the
    Dockerfile, Kubernetes and manifest checks, iac templates, the build check and the task-gated
    checks. The controls return JSON with structured fields (`terraform_plan` reports `violations`),
    and the gate flattens them; `terraform_plan`'s failure is one string per directory, cut at 1,500
    characters.
- **The JSON carries no structured locations.** `findings` and `advisories` are
  `{severity, message}`; a location is only inside the text, and one sast or CodeQL message lists
  every location of a rule (`file:line, file:line, ... +7 more`). The IDs are in a separate
  `reviewable` list of strings, not tied to the message they belong to.
- **"Baseline" is taken.** `--baseline=<file>` and the Action's `baseline` input are requirement
  sentences a project is held to whatever its task file says (#8). The snapshot needs another name;
  "known findings" is used below as a placeholder (`.wolfproof-known.json`, `--known=<file>`).

**Shape, if taken up.**

1. **An ID for every finding, stable across unrelated edits.** Built from what the finding is about,
   never a line number. This is most of the work, and it touches every check that produces a
   blocking finding. By difficulty:
   - *Natural keys, easiest.* Trivy and dep-audit: package and advisory ID, not the version (an
     upgrade that leaves the advisory open is the same finding). terraform-guard and checkov: rule
     and resource address. The Dockerfile check: file, stage and base image name. Kubernetes and
     manifest checks: file, kind/name and field.
   - *Line-based, like sast.* The credential-timing finding and secrets. identity-guard's findings
     name a file and a message, and would need the line added. A secret's hash must not become an
     oracle for the secret: hash the line with the matched value masked.
   - *Hardest: findings about the project, not a line.* Immutability, retention, secret rotation,
     the IAM contract, artifact presence, tests, code quality and the build check judge whether the
     project meets a stated requirement, or whether it builds. There is no line to hash. The key
     would be the check, the requirement sentence and the subject (a store, a bucket, a role).
     Whether these may be snapshotted at all is open (below).
   - *Never.* A check that could not run, or an advisory meaning nothing was checked, is not a
     finding and cannot enter a snapshot. Exit 3 stays exit 3.

   The existing IDs need two fixes to be stable enough. The `#2` order shifts when an identical line
   is added above. A sast finding through a helper changes ID in every caller's file when the
   helper's line changes, though the diff touched none of them. Renaming a file changes every ID in
   it; that one is probably right.
2. **A structured record per finding in the JSON**: `id`, `check`, `file`, `line` (null for a
   project-level finding), `blocking`, and `known` (whether the snapshot matched it), beside the
   existing message. One record per location, so a sast message with nine locations is nine records.
   This is what wolfproof-review reads. `reviewable` becomes derivable from it.
3. **The snapshot.**
   - *Made by one explicit command* (`wolfproof known <project>`), never as a side effect of a run,
     as a review is written only by `wolfproof review <project> <id> --reason`.
   - *Where it lives.* In the project (`.wolfproof-known.json`, committed, a record and not a
     control, like the review file), or outside it (`--known=<file>`, and an Action input kept
     outside the workspace, as `reviewed` and `allowlist` are).
   - *An entry that matches no finding is an advisory*, as `staleReviewsLine` reports a stale
     review: the finding was fixed or its line changed, and the entry should go.
   - *It only shrinks.* The command removes entries that match nothing. It never adds a finding to
     an existing snapshot; a new finding blocks until it is fixed or reviewed with a reason. Without
     this, re-running the command after each red build turns the snapshot into a mute button.
   - Each entry keeps the finding's message as recorded, so a reader can see what was accepted
     without running anything.
4. **Trust.** A snapshot inside the project can be edited by whoever writes the code, the same
   question the task file (#8) and reviews (#24) raised, and answered the same way:
   - *Default mode, and `--pre-commit`:* the in-project snapshot is honoured. A person reviews the
     change, and an edit to `.wolfproof-known.json` is in the diff they read.
   - *`--factory`:* an entry is honoured only if it existed at `--base` or the `--allowlist`
     approves it, as factory mode treats a review added by the change (`reviewed-finding` grants). A
     change that adds its own new finding to the snapshot blocks.
   - *The Action:* the same two rules, by mode. A snapshot passed as an input from outside the
     workspace is honoured in both modes, like `reviewed`.
5. **Reporting.** A known finding is listed, not blocking: one count line in the human output ("N
   findings known from the snapshot, not blocking; --json lists them") and each record in the JSON
   with `known: true`. It is not an advisory, as a reviewed finding is not; it sits beside
   `reviewed`. Open: whether `--policy` may still block on a known finding by ID family, so that a
   pipeline can refuse to accept, say, `secret:` or `trivy:` findings from a snapshot. Factory mode
   leaves known findings alone unless the policy says so, since the trust question is answered by
   point 4.

**How to measure** (run; the results are under Done below):

- *Nothing new blocks after a snapshot.* For each of the 53 calibration projects (the 48 pinned in
  `calibration/routes.json`, the four control repositories and this one), at the v1.15.0 checkouts:
  generate a snapshot, run again with nothing changed, and expect 0 blocking findings from
  snapshotted findings on all 53, and the same exit 3s as before. The snapshot command run a second
  time changes nothing.
- *IDs are stable.* Run two commits of the same checkout and count IDs that changed for code the
  diff did not touch; expect zero. The checkouts are shallow, so this needs the parent commit
  fetched, or a project with history. Count the known causes separately: a helper's line edited, an
  identical line added above, a file renamed.
- *A new finding blocks.* Add one known-bad line to a snapshotted project; expect exactly one
  blocking finding, with `known: false`, at that file and line.

**Open.**

- The name. "Known findings" is a placeholder.
- Whether project-level findings (the task-gated checks, the build check) may be snapshotted at all.
  The task-gated checks exist because advice did not work and refusal did; a snapshot is a way to
  turn refusal back into advice. A legacy repository rarely states those requirements in a task
  file, so excluding them may cost little.
- Whether a known finding is listed on every run, as reviews are, or only counted. Listing is the
  rule elsewhere ("a check that does not run says so"), but on a legacy repository it is hundreds of
  lines.
- Whether entries expire, as reviews may.
- Whether a hardcoded secret may be snapshotted. It stays exposed in history whether or not the gate
  blocks on it.

**Done** (`lib/known.mjs`, `bin/known.mjs`, `agent/lockless-npm.mjs`, 2026-11-05). Named `known`:
`wolfproof known <project>`, `.wolfproof-known.json`, `--known=<file>`, and the Action's `known`
input. As designed above, with these decisions:

- *Eight ID families:* `sast`, `codeql`, `authentication` (open routes, every credential
  compared in non-constant time, a missing signature check, an unset credential), `dependencies`,
  `identity`, `dockerfile`, `presence`, `quality`. Package and advisory ID without the version;
  identity-guard's findings by rule, file and a hash of the line.
- *Never snapshotted:* a hardcoded secret, a manifest no scanner read, the build, the checks gated on
  the task, terraform-guard, checkov, Trivy, and anything that could not run.
- *A `package.json` with no lockfile is scanned anyway*: its direct dependencies at the lowest version
  each range allows, with dep-audit's severity bands. What that finds blocks and can be snapshotted;
  the missing lockfile itself can be held, and is then an advisory on every run. When a lockfile is
  later committed for it, `wolfproof known` adds that lockfile's findings once, for the packages
  the `package.json` does not declare directly, provided it declares nothing its entry's `declared`
  list does not (below).
- *Stale only when judged:* an entry is removed only when every scan that could produce its ID ran
  to the end. Dependency IDs come from two scans, so an advisory's entry needs the lockfile scan and
  every manifest of its ecosystem read, and a `dependencies:unlocked:` entry needs its manifest
  settled. A run where part of the gate could not run (exit 3) changes an existing snapshot not at
  all, and lists what it would have removed.
- *Listed or counted:* counted in the human report, one record each in `--json` (`records`, with
  `known`), since a legacy repository has hundreds.
- *Factory mode:* an entry a change adds is a `known-finding` grant, and blocks. The allowlist can
  approve only the change that writes the first snapshot (no snapshot at the base); an approval left
  in place cannot approve a later addition.

Changed after a review of the first version, which reproduced three holes on throwaway projects:

- *The first-snapshot approval was standing.* `allowlisted()` matches on kind and path, so the
  documented `known-finding` entry approved every entry any later change added. Now it applies only
  when the base has no snapshot, and a `*` entry the same.
- *Committing a lockfile could add a dependency the same change declared.* The project held lodash
  and the missing lockfile; a change added minimist to `package.json` and committed the lockfile,
  and the command would have added minimist's advisory. The entry now records what the
  `package.json` declared (`declared`); a lockfile committed while it declares anything else adds
  nothing, the command says why, and the entry is kept so the lockfile can go in a change of its
  own. An entry with no list adds nothing.
- *One dependency scan failing made the other's entries stale.* With the lockfile scan unable to run,
  a held lodash advisory was reported stale; with osv-scanner failing on the `package.json` with no
  lockfile, its `unlocked` entry was. The command would have removed both for good.

Changed after a second review, which reproduced two more on throwaway projects:

- *A range lowered in the same change was added.* The names matched, so a change that committed the
  lockfile and lowered lodash from `^4.17.21` to `4.17.4` had lodash's advisory added. Now only
  findings for packages the `package.json` does not declare directly are added: a direct dependency
  was scanned before the lockfile, at its range's lower bound, so a finding it had then is already
  an entry, and one it did not have is the change's own or only above that bound. The transitive
  packages, which nothing saw, are still added.
- *A failed lockfile scan dropped the hand-off silently.* The entry was removed and nothing added.
  Now a failed scan refuses every manifest it covered: the entry is kept, and the command says the
  scan failed and to run it again once it works.

Changed after QA measurement on 8011429 (2026-11-10), reproduced through `validateProject` with a
stubbed osv-scanner:

- *The list that refuses a new dependency was the change's to edit.* A change declared express,
  committed the lockfile and wrote "express" into the entry's `declared` list. The relock reads the
  list from the snapshot on disk, so it refused nothing and returned the finding under express for
  adding, and the entry's factory grant is keyed by its ID, so the edit was no grant. Factory mode
  already blocked the change that then holds the added entries; it now blocks the edit, as a
  `known-declared` grant per added name that no allowlist approves. The default mode is left as it
  is, where the snapshot is a record: the command has no base to read the list from, and a hand that
  can edit the list can add the entry.

Changed after the review of 39da0d6 (2026-11-11), reproduced the same way on 04b763c and 39da0d6:

- *A workspace member's new dependency was added through the root's entry.* The root declared
  lodash and its entry listed lodash; `packages/web` declared minimist and express and its entry
  listed minimist; the root lockfile held express 4.16.0 and qs 6.5.2. The refusal compared the
  root's names with the root's list only, and the member's names went into `direct` and were
  compared with nothing, so the advisory in qs was returned for adding with no refusal. The same
  with a member the snapshot never held. No edit to the snapshot was needed, so the
  `known-declared` grant did not see it. Now each member that declares packages is held to its own
  entry's list before the root's entry adds anything, and a member with no entry, or an entry with
  no list, refuses the lockfile with the member and its names given. A member's kept entry says not
  to delete it before the root's findings have been added, since the root's relock now needs it.

Measured on the 34 calibration checkouts and the four control repositories, at their pinned
commits: the snapshot command, the same command again, then the gate with the snapshot. Measured
twice, on the first version and again after the changes above (2026-11-05); the figures are the
second run's where they differ.

- *Nothing it can hold still blocks.* 33 projects got a snapshot, 4 to 768 entries, 2,982 in all
  (1,830 authentication, 613 dependencies, 298 quality, 141 identity, 80 sast, 12 presence, 8
  dockerfile). The two runs gave the same 33 snapshots, ID for ID. In the gate runs that followed,
  3,553 findings were known and 2 blocking records were not: CTFd's two path-traversal findings,
  which semgrep found in the gate run after timing out in both snapshot runs (see Still open). The
  other five, spring-realworld and the four controls, had nothing a snapshot can hold.
- *The command is idempotent.* Run a second time, it left all 33 files unchanged: 27 reported every
  entry still matching, and the 6 where part of the gate could not run changed nothing and listed no
  entry they would have removed.
- *No entry went stale.* 0 stale entries in all 38 gate runs.
- *What still blocks is what a snapshot never holds.* 6 of the 33 pass with their snapshot (express,
  fastify-demo, hono-examples, and the node-express, react-redux and vue realworld apps). Of the
  other 27, a hardcoded secret blocks 22, and is the only thing blocking 14; the build check blocks
  5; a Gradle or Maven manifest with no lockfile 4; immutability 2; terraform_plan 1 (juice-shop);
  sast 1 (CTFd, above). The snapshot does not make most legacy repositories pass; it leaves them
  blocked only on findings that need a person.
- *Could not run,* every cause one the gate names: semgrep's 300-second limit on flaskbb in every
  run, on CTFd in both snapshot runs, and on gitea and Jellyfin in one run each with two large
  projects measured at once; ruff, not installed, on netbox; osv-scanner on ktor-samples,
  spring-petclinic and kotlin-spring-realworld, where Maven Central answered 429 (rate limited) for
  the parent POM. No run that could not finish removed an entry.
- *IDs survive lines moving.* On copies of eight apps (redash, outline, dvwa, pygoat, railsgoat,
  juice-shop, webgoat, eshop; 692 entries), a blank line added at the top of every file a snapshot
  names: 0 IDs moved.
- *A new finding blocks.* One open route added to a copy of express: exactly one blocking record,
  `known: false`, at `examples/auth/index.js:135`.
- *Found while measuring:* importing dep-audit's entry to band severities deleted the gate's own
  environment, `WOLFPROOF_TODAY` included, because dep-audit up to v1.0.2 clears every variable but
  PATH, HOME and SCAN_ROOT as it loads (v1.0.3 does it only when its server starts). Its banding now
  runs in a process of its own, and stays there for a project that hands the gate an older
  dep-audit. Measured before and after the
  fix, all 33 snapshots were identical, ID for ID.

**Still open.**

- IDs across real history. The test above moves lines; it does not edit code. The `#2` order of
  identical lines and a sast finding through a helper whose line changed still change ID.
- Whether `--policy` may block on a known finding by family, and whether entries expire.
- A snapshot made while a check could not run never holds that check's findings, since it never
  adds: CTFd's two path-traversal findings blocked once semgrep finished. The command now says to
  delete the snapshot and make it again on a run where every check finishes.
- When there is nothing to hold, `wolfproof known --file <f>` writes nothing, and `--known=<f>` is
  then a usage error (exit 2). A pipeline set up before the first snapshot needs the file to exist.
- A `requirements.txt` with no lockfile still reports its vulnerabilities as advisories, while a
  `package.json` with none now blocks on them.
- Terraform, checkov, Trivy and the Kubernetes and manifest checks have no IDs.
- The `declared` list is fixed when the entry is written. A dependency declared after the snapshot,
  even in a change that passed, makes the lockfile's findings block when it is committed, until the
  dependency is removed for that change or the findings are fixed or reviewed.
- A workspace member with no entry of its own refuses the root's lockfile while it declares
  anything: one added after the snapshot, one that had its own lockfile then, one under a skipped
  directory. Finding IDs do not carry a path, so which of the lockfile's findings such a member
  accounts for cannot be told, and nothing records what it declared. A `package.json` a `!`
  pattern excludes is held to its entry like a member, since exclusions are not applied.
- A direct dependency's finding is never added, so one present only above its range's lower bound
  blocks when the lockfile is committed, though nothing about it changed. Telling it from a range
  lowered in the same change would need the range recorded in the snapshot.
- The transitive findings are added on trust: whatever packages the committed lockfile lists. A
  direct dependency's range lowered in the same change can pull in an older, vulnerable package
  underneath it, and that finding is added. Recording ranges would not close it, since the lockfile
  decides the packages underneath. Factory mode is not affected (added entries block there), and
  elsewhere the change to `.wolfproof-known.json` shows in review.
- A dependency advisory's ID has no file, so a held advisory covers the same advisory in any
  lockfile, a new service's included. Documented rather than changed.

### 37. The injection check takes minutes on a few hundred files when the gate is started outside the project — open

Measured on main, default mode: the gate took 97 s on a repository of 600 one-line `.js` files,
nearly all of it in Semgrep, and did not finish in 10 minutes at 6,000. Nothing in those files is
slow to parse or to match. Not fixed here; this entry records the cause.

**The cause is where Semgrep is started, not what it scans.** `agent/sast.mjs` names every file on
Semgrep's command line, as absolute paths, and starts Semgrep in whatever directory the gate was
started in. When a named file is not under that directory, Semgrep 1.180.0 starts one
`semgrep-core -rpc` process for it before the scan. Watching the process tree for 100 named files:

| Semgrep started | processes it started | `semgrep-core -rpc` among them | wall time |
|---|---|---|---|
| in the project | 8 | 3 | 1.6 s |
| in an unrelated directory | 147 | 103 | 13.7 s |

That is about 0.12 s a file on the machine these were taken on, and it is linear. The check alone
(`sastScan`), on 54d6808:

| files | gate started elsewhere, project named by path | gate started in the project |
|---|---|---|
| 600 | 73.6 s and 79.1 s | 5.3 s and 5.5 s |
| 6,000 | not run; about 12 minutes by the rate above | 42.6 s |

Through the CLI on 600 files it was 189.6 s against 46.2 s, on a machine busy with other runs; the
check-alone figures are the ones to compare. At 6,000 the files go to Semgrep 400 at a time, and
400 files is about 48 s, well inside the 300 s limit on each run, so the run is slow and not hung:
no chunk times out, and the first pass alone is fifteen of them.

**What it does not follow.** Each of these was 12.4 to 14.6 s for the same 100 files named from
outside: the gate's rules or one rule, the gate's flags or the fewest that run, `-j 8`, no
`--timeout`, JavaScript, Python or Go. Naming the directory in place of the files took 2.3 s.
Whether the project is a git repository made no difference, and for named files Semgrep ran three
git commands wherever it was started. "Under the directory it was started in" is the whole condition: started in the
project's parent it was as fast as started in the project.

**Who meets it.** A run started in the repository does not: the Action, whose project is in the
workspace it starts in, the pre-commit hook, `wolfproof .`. A run that names a project somewhere else does:
`wolfproof /path/to/project`, the corpus and calibration runners, and this repository's own tests,
whose projects are in the temp directory. That is why it went unnoticed where the gate is used and
is paid in full where it is measured.

**Why the files are named at all.** A directory target honours the project's `.semgrepignore`, and
the project writes that file. Probed again here with `src/` and `*.js` in one: naming the directory
scanned 0 of 150 files, from inside the project and from outside. Naming the files scanned 150 of
150 and reported the one finding, from outside, from inside the project and from its parent. So
the naming has to stay, and the fix is not to pass the directory.

**Candidate fix.** Give Semgrep a working directory the files are under: `cwd` on the one
`spawnSync` in `run()`, which the first pass and the helper passes share. The project's parent
keeps Semgrep from starting inside the directory the change wrote; the project itself would do the
same for speed. Before it ships:

1. Show that nothing the project can write changes what a named file's scan reports when Semgrep
   starts in or above the project. `.semgrepignore` is probed above and does not. A `.semgrep/`
   directory, a `.semgrep.yml` and a `semgrep.yml` are not, and `--config` is always given, so they
   should not be read, but that is an expectation and not a measurement.
2. Run it on Linux. Every figure here is macOS, Semgrep 1.180.0, where the slow run's process tree
   also showed the system's `security` command 38 times against 2; the count of
   `semgrep-core -rpc` processes is the thing to compare, not the seconds.
3. Run the calibration set and the corpus before and after and diff the findings by name. The
   paths in Semgrep's results are the ones it was given, which stay absolute, so nothing should
   move; a result that reports a path relative to the working directory would show up here.

### 38. Files gitleaks' default path allowlist never reads are not places factory mode knows the checks do not look — fixed in v1.18.0

Factory mode blocks a change that writes where a check does not look, so that "the scan found
nothing" cannot mean "the scan was not shown it". For the secret scan it learns those places from
`secretGuardAllowlist` (`lib/factory.mjs`), which reads the `[allowlist] paths` of secret-guard's
`gitleaks/extra-rules.toml`: `.terraform/`, `.external_modules/`, `node_modules/`, `vendor/`,
`.venv/`, `__pycache__/`. gitleaks has a path allowlist of its own in its default configuration,
which secret-guard extends, and nothing in wolfproof read that one. This entry records the
measurements, the options and what was decided.

**Measured** on c54b4a9 with gitleaks 8.30.1 and secret-guard v1.0.3, through the CLI:

- *Tree.* A change that commits an AWS access key ID in `go.sum` and in a comment in `art.svg`
  exits 0 in default mode and in factory mode, with nothing in `couldNotRun`.
- *Commits.* `go.sum` committed with a key, renamed unchanged to `config.js` by the next commit,
  deleted by a third: factory mode exits 0. Three commits, one file scanned, no finding, nothing
  listed as skipped. The commit scan already treats a file renamed out of a place secret-guard does
  not scan as new (`candidates()` in `lib/factory-commits.mjs`), and `vendor/x.js` renamed to
  `y.js` is caught that way; `go.sum` is not on the list it is given.
- *By path.* One name for each kind of path the default list covers, 60 in all, each holding a
  key: secret-guard's scan of the tree read one of them. A change that commits a key in one of the
  other 59 exits 0 in factory mode for 45 of them, with nothing said about the path. Of the 14
  that exit 1, three sit under `vendor/`, which secret-guard's own list names, and one under
  `venv/`, which every source check skips; the other ten are code files where the workload
  identity check read the AWS key for its own reason. With a GitHub token in a comment, which only
  the secret scan reads, those ten exit 0 in both modes: `bootstrap.js`, `src/bootstrap-app.js`,
  `angular.config.js`, `jquery-ui.custom.js`, `plotly-setup.js`, `swagger-ui-init.js`,
  `bower_components/x/y.js`, `.mvn/wrapper/MavenWrapperDownloader.java`, `env/lib64/x.py`,
  `lib/python3.11/x.py`.

**The default list**, all 25 patterns, from `config/gitleaks.toml` at v8.30.1:

```
gitleaks\.toml
(?i)\.(?:bmp|gif|jpe?g|png|svg|tiff?)$
(?i)\.(?:eot|[ot]tf|woff2?)$
(?i)\.(?:docx?|xlsx?|pdf|bin|socket|vsidx|v2|suo|wsuo|.dll|pdb|exe|gltf)$
go\.(?:mod|sum|work(?:\.sum)?)$
(?:^|/)vendor/modules\.txt$
(?:^|/)vendor/(?:github\.com|golang\.org/x|google\.golang\.org|gopkg\.in|istio\.io|k8s\.io|sigs\.k8s\.io)(?:/.*)?$
(?:^|/)gradlew(?:\.bat)?$
(?:^|/)gradle\.lockfile$
(?:^|/)mvnw(?:\.cmd)?$
(?:^|/)\.mvn/wrapper/MavenWrapperDownloader\.java$
(?:^|/)node_modules(?:/.*)?$
(?:^|/)(?:deno\.lock|npm-shrinkwrap\.json|package-lock\.json|pnpm-lock\.yaml|yarn\.lock)$
(?:^|/)bower_components(?:/.*)?$
(?:^|/)(?:angular|bootstrap|jquery(?:-?ui)?|plotly|swagger-?ui)[a-zA-Z0-9.-]*(?:\.min)?\.js(?:\.map)?$
(?:^|/)javascript\.json$
(?:^|/)(?:Pipfile|poetry)\.lock$
(?i)(?:^|/)(?:v?env|virtualenv)/lib(?:64)?(?:/.*)?$
(?i)(?:^|/)(?:lib(?:64)?/python[23](?:\.\d{1,2})+|python/[23](?:\.\d{1,2})+/lib(?:64)?)(?:/.*)?$
(?i)(?:^|/)[a-z0-9_.]+-[0-9.]+\.dist-info(?:/.+)?$
(?:^|/)vendor/(?:bundle|ruby)(?:/.*?)?$
\.gem$
verification-metadata\.xml
Database.refactorlog
(?:^|/)\.git$
```

Four things about it that the names alone do not say:

- **Several reach further than they read.** `go\.(?:mod|sum|…)$` has no anchor on the left:
  `mango.sum` and `logo.mod` were not read. `.v2` and `.bin` are any file with that ending;
  `settings.v2` was not read. `gitleaks\.toml`, `verification-metadata\.xml` and
  `Database.refactorlog` match anywhere in a path.
- **Application code is on it.** Any `.js` file whose name starts with `bootstrap`, `angular`,
  `jquery`, `plotly` or `swagger-ui` is a library to this list. `bootstrap.js` is also what
  projects call the file that starts the application.
- **One entry does not do what it says.** `.dll` in the fourth pattern has a dot where none was
  meant, so it matches `x.adll` and not `x.dll`: `lib.dll` was the one name of the 60 that was read.
- **Archives are not read either, and no pattern says so.** Text holding a token under the names
  `data.zip`, `data.tar`, `data.gz` and `data.7z` was not read; under `data.tgz` and `app.jar` it
  was. Whatever is done about the list has to ask the scanner, not only parse the list.

**Options.**

1. *wolfproof reads the default list too.* Since secret-guard-mcp#4 the defaults are a file beside
   `extra-rules.toml`, so `secretGuardAllowlist` can read both; the commit scan and
   `uncheckedLocation` take the same list, and both measured cases close through code that exists.
   What it costs: every change that touches a lockfile, an image, a font or a PDF blocks in factory
   mode as code where the checks do not look, until the allowlist approves the path, and an
   approval of `package-lock.json` is then standing permission to put a credential in it. The
   patterns are Go regular expressions: the ones with `(?i)` do not compile as JavaScript, and the
   reading today is `new RegExp(m[1])`. With a secret-guard older than #4 there is no file, so the
   fallback list in `lib/factory.mjs` would have to carry a copy. Archives stay unlisted.
2. *secret-guard reads the files.* The defaults being a file, entries can be taken out of it:
   lockfiles, `go.sum`, `.svg`, the `bootstrap|angular|…` pattern, `javascript.json`, the wrappers.
   Measured on the 35 calibration projects with every default path pattern removed: 451 findings
   became 459, the scan took 63 s against 43 s, and the 8 new ones were in two files. Seven were
   `generic-api-key` on lines of gitea's `go.sum` whose module name holds a keyword (`oauth2`,
   `token`, `kin-openapi`), read with the `h1:` hash as the value: false, and blocking. One was a
   commented-out `api_key` in railsgoat's `bootstrap-image-gallery-main.js`: the thing the pattern
   hides. Seventeen lockfiles and module files and 5,152 SVGs were in that set, and no other file
   gave a finding. What it costs: a second departure from upstream's file, which the integrity test in
   secret-guard would have to list; false positives in `go.sum` wherever a module is named for a
   keyword; and time on binary files if those patterns go too. It needs no change in wolfproof and
   no approval from anyone, which is the difference from option 1.
3. *secret-guard reads them with the vendor-format rules only.* A second pass over the files the
   list skips, without the heuristic rules (`generic-api-key`, `jwt`, `curl-auth-header`,
   `authenticated-url`). On the calibration set that is 0 new findings, since all 8 above were
   heuristic. It finds an AWS key, a private key or a GitHub token in a lockfile and not a password
   in one. What it costs: a second gitleaks run on every scan, a second config to keep in step, and
   a result that has to say which files got which rules.
4. *Close the commit route alone.* Scan the destination of every rename, whatever the source was.
   That catches `go.sum` renamed to `config.js` without knowing the list, at one more file per
   rename. It does nothing for the tree case, and nothing for a key that stays in `go.sum`.

Options 2 and 3 make the scanner read more; option 1 makes factory mode say what it does not read.
Reading is the better end to fix where the false positives are few, which the measurement says
they are outside `go.sum`. A mix is possible: read the text ones (option 2 or 3), and have
wolfproof list only what is still unread, binaries and archives, which changes rarely enough for an
approval to mean something.

**Decided: that mix.** secret-guard reads the text files, and factory mode lists only what is still
unread, from what the scan reports it left unread and, for a path not on disk and for archives, a file
the pinned secret-guard publishes (`gitleaks/unread-paths.json`), so nothing here parses a Go regular
expression. A list that cannot be read is exit 3.

- *`go.sum`.* `generic-api-key` skips a line of exactly `<module> <version> h1:<hash>`. gitea's seven
  findings are gone; an AWS key, a GitHub token, a private key and a password on any other line are
  reported. A value of a hash's exact shape in the hash's place is not.
- *`.dll`* came out of the list rather than being corrected. Corrected, a text file called `lib.dll`,
  which the old pattern happened to read, would stop being read. A real DLL is skipped by its first
  bytes.
- *Calibration.* 451 findings became 452, none lost. The new one is the commented-out `api_key` in
  railsgoat's `bootstrap-image-gallery-main.js`, a true finding. 5,273 tracked files are newly read,
  5,152 of them `.svg`, at no measurable cost in scan time.
- *By path.* The script above holds 61 names, not 60: 46 exited 0 and 15 exited 1. secret-guard read 1
  of them and reads 35 now.
- *Cost in factory mode.* Over the last 100 commits of wolfproof and of the four controls (452, since
  three have fewer), 4 block on this rule alone, all edits to secret-guard's own rule file.

**A candidate feature: a cheaper rule for a file that is binary in fact.** Described and not built.
Of the 1,595 tracked files in the calibration set skipped for their name, 1,571 hold a NUL in their first 8,000 bytes.
A NUL alone would be a poor test, since one byte put in front of a token passes it. What would work
is handing the bytes to `scan_content`, which has no file name: measured, a PNG header followed by
a token, and a NUL followed by a token, are both found. A PDF or ZIP header is still skipped, so
those would keep blocking. A real image would then pass without an approval.

### 39. A lockfile in a directory above a manifest taken to cover it, whatever it held — fixed in v1.19.2

The no-lockfile check blocks a manifest that declares dependencies with no lockfile the scanner can
read, and scans a `package.json` with none at the lowest version each range allows. It took a
lockfile in any directory above a manifest to cover it. npm, yarn, pnpm and bun run in `tools/` use
`tools/`'s own lockfile, or none, unless `tools/` is a member of the workspace above, so the root's
lockfile held nothing of `tools/package.json`, and what it declared was neither pinned nor scanned.
The same manifest at the root of a project with no lockfile was exit 1. A lockfile's position stood
in for what it holds.

**Measured** on v1.19.1, through the CLI, in default mode and factory mode:

- `tools/package.json` declaring `lodash` 4.17.4, not a member of the root's workspace, with only the
  root's `package-lock.json`: exit 0, with no finding, no advisory and no line saying it was not
  checked.
- `tools/pyproject.toml` declaring `jinja2==2.4.1` under a root `uv.lock` whose `pyproject.toml`
  names no workspace, or under a root `poetry.lock`: exit 0.
- `tools/pyproject.toml` the same, under a root `requirements.txt` holding `flask==3.0.0` and no
  lockfile, and `tools/sub/pyproject.toml` under `tools/requirements.txt`: exit 0. Without the
  `requirements.txt`, exit 1.

**Fixed:** a lockfile above a manifest covers it only where its directory names the manifest's as a
member of its workspace: `workspaces` in its `package.json` or `packages` in `pnpm-workspace.yaml`,
with `!` exclusions, for npm, yarn, pnpm and bun, and `[tool.uv.workspace]` for `uv.lock`. A
pattern the check does not read, such as an extglob, names no directory, and as an exclusion
excludes the directory. `poetry.lock`, `pdm.lock`, `Pipfile.lock` and `pylock.toml` cover only their
own directory, and a `requirements*.txt` covers only the `pyproject.toml` beside it. Each case above
is exit 1, with the missing lockfile named and, for the `package.json`, lodash's four high findings
at 4.17.4. A member of the root's workspace, a manifest with a lockfile of its own and a
`pyproject.toml` beside its `requirements.txt` are exit 0, as before.

- *Calibration.* Over the 34 calibration checkouts, the four controls and wolfproof, one project
  gains a finding: flask's `examples/javascript` and `examples/tutorial`, whose `pyproject.toml`
  files declare dependencies the root's `uv.lock` does not hold. Both are right by the check's rule.
  flask was exit 1 already.
- *What failing closed costs.* A workspace that names or excludes a member with an extglob
  (`+(tools)`, `!+(web)`) is reported until it names or excludes the directory plainly. None of the
  39 projects has one.

### 40. A requirements file read only for its pins, and only under one name — fixed in v1.20.0

osv-scanner matches only what a requirements file pins, and reads a file only by its name. So
everything else in a Python project's requirements passed with nothing said. A range (`flask>=0.1`)
or a bare name (`jinja2`) was read as a package with no version and checked against nothing. A pin in
a file osv-scanner does not read was not scanned: `requirements/dev.txt`, `Requirements.txt`, a file
included with `--requirement=`, the form `jinja2 (==2.4.1)`, and a `requirements.txt` that is a link.
A project whose only one was `requirements-dev.txt` or `requirements/dev.txt` was "not applicable"
for dependencies, since the manifest list named `requirements.txt` alone. And a file that does not pin
every requirement installs whatever is newest on the day, where a `package.json` with no lockfile
blocked.

**Measured** on v1.19.2, through the CLI:

- `jinja2` and `flask>=0.1` in the root's `requirements.txt`, or one in `svc/`: exit 0, no line
  naming the file or either name.
- `requirements/dev.txt` holding `jinja2==2.4.1` beside a `requirements.txt` holding `six==1.16.0`:
  exit 0, no dependency line. The same pin in `requirements.txt`: 8 high findings.
- `requirements.txt` a committed link to `real/deps.txt` holding `jinja2==2.4.1`: exit 0, no
  dependency line. Factory mode exited 3, naming the link.
- `requirements-dev.txt` or `requirements/dev.txt` holding `jinja2==2.4.1`, and no other manifest:
  "not applicable: check_dependencies", exit 0.

**Fixed:** a ranged requirement is checked at the lowest version its range allows, as a
`package.json` with no lockfile is, and one with no lowest version is named as not checked. A pin in
a file osv-scanner does not read is checked at its pin, and a link is read where it leads inside the
project and named where it does not. A requirements file by another name is a manifest. A file that
does not pin every requirement blocks, exit 1, unless a lockfile in its directory holds every name it
does not pin; `wolfproof known` holds it. Each case above now reports what it holds.

- *Calibration.* Of the 34 calibration checkouts, the four controls, wolfproof and the 13 corpus
  deliverables, six have a requirements file. Five pin every requirement and are unchanged. netbox's
  `base_requirements.txt`, the unpinned list its pinned `requirements.txt` is generated from, blocks.

### 41. .NET's NuGet references checked by nothing — fixed in v1.20.0

The dependency check's manifest list had no .NET entry. A project whose only manifests were `.csproj`
files was "not applicable: check_dependencies — no dependency manifest was found", exit 0, with every
NuGet reference unchecked. The README said other languages still got the project-wide dependency
scan, and osv-scanner reads a `.csproj`'s direct references when it is run on one.

**Measured** on v1.19.2, through the CLI: an ASP.NET Core service built with the gate in a
gate-value pilot, referencing AWSSDK.S3 and AWSSDK.DynamoDBv2, gave the "not applicable" line and
exit 0. `Api/Api.csproj` referencing Newtonsoft.Json 12.0.3: exit 0; `osv-scanner scan source -r .`
on the same tree reports GHSA-5crp-9r3c-p9vr, high, fixed in 13.0.1.

**Fixed:** `.csproj`, `.fsproj`, `.vbproj`, `packages.config`, `Directory.Packages.props` and
`packages.lock.json` are manifests. Each reference is checked at the version NuGet restores for it,
read from wherever the project sets it, central package management included, which osv-scanner does
not read. A lockfile NuGet would keep is scanned with its transitive packages. A floating version with
no lockfile, a reference whose name or version does not come to plain text, and a file that is not
read are named and block. Without a lockfile the transitive packages are named as not checked, which
blocks in factory mode. The rules were measured against `dotnet restore` 10.0.402 from a local feed.
The reproduction above is exit 1 on GHSA-5crp-9r3c-p9vr. `docs/checks.md` says what is read.

- *Calibration.* The four .NET projects in the calibration set (bitwarden, dvcsharp-api, eshop and
  jellyfin, 154 project files) have no reference this does not read and no manifest in error. None
  has a floating version. All four lack a lockfile for some project, which is the advisory.

### 42. An IRSA trust's subject read by its shape — fixed in v1.20.0

The IAM contract check compares the ServiceAccount a role is annotated onto with the `:sub` its trust
policy pins. It read the `:sub` without its operator, the statement's effect or an interpolation.

**Measured** on v1.19.2, at `iamContractFailures`, with a ServiceAccount annotated onto role `app` and
an inline `jsonencode` trust with a Federated principal and `sts:AssumeRoleWithWebIdentity`:

- `StringNotEquals` on `:sub` = the annotated account (`default/app-web`): clean, though that is the
  one account the trust refuses.
- The only statement a `Deny` naming the account: clean.
- A role with `for_each = toset(["app"])` whose `:sub` pins `system:serviceaccount:default:${each.key}`,
  annotated onto ServiceAccount `other`: clean. So was a `:sub` built from a variable with no default.

**Fixed:** a trust is judged by its statements. Every condition on the `:sub` has to allow the
ServiceAccount, a trust with only `Deny` statements lets nobody in, and a `Deny` that covers the
account keeps it out. A `:sub` built from a key is compared for each literal key. One under an
operator this does not read, or whose interpolation cannot be resolved, is reported as not read, an
advisory that blocks in factory mode. Of the cases above, the negated `:sub` is reported as not read.
The `Deny` blocks. The `for_each` role blocks too: it pins `default:app`, but the ServiceAccount is
`default:other`. The variable is reported as not read.

- *Calibration.* Of the 34 calibration checkouts, the four controls, wolfproof and the 13 corpus
  deliverables, none changes.

### 43. An answer from `terraform_plan` that is no report read as a clean scan — fixed in v1.20.0

The gate took terraform-guard's answer as a report unless it said `planScanned: false` or carried a
problem's words. An answer with neither was a plan that ran and found nothing.

**Measured** on v1.19.2, through the CLI with a stub terraform-guard: `{}`, `[]`, `null`, `true`, `0`,
`123`, `"text"`, an empty answer and plain text were each exit 0, with nothing said. It needs a
control that misbehaves, so no project was found that causes it.

**Fixed:** an answer that is not the report of a scan (`planScanned: true` with its violations, or
`ok`) is a check that could not run, exit 3, naming what came back.

### 44. A requirement pinned with `==` read as a range when there is no lockfile — fixed in v1.21.0

With no lockfile in the project, every high or critical finding in a requirements file was an
advisory, because osv-scanner resolves what the requirements require to versions no install
produces. That holds for the packages the pins bring in. It does not hold for the pins: pip installs
exactly the version `==` names. So a known-vulnerable package pinned at that version passed.

**Measured** on v1.20.0, through the CLI: a `requirements.txt` holding `pg8000==1.31.2` alone
(PYSEC-2026-1766 and GHSA-wq2g-r956-j8cc, high, fixed in 1.31.5) gave exit 0, `BLOCKING: none`, both
findings in the NOT BLOCKING advisory. Factory mode blocked it, but only as a new dependency, so a pin
the base already declared passed there too.

**Fixed:** a finding in a package a requirements file pins with `==` or `===` is at the version pip
installs, and blocks without a lockfile. Extras and an environment marker don't change that; a `.*`
version or a `${...}` does. A [snapshot](configuration.md#known-findings) can hold it. What the
pinned packages require stays in the advisory, which names them. The reproduction above is exit 1 on
both findings. The upgrade note has the cases.

### 45. A `go.mod` read as a manifest of ranges when there is no `go.sum` — fixed in v1.21.0

The same mechanism, in Go. With no `go.sum`, a high finding in a module a `go.mod` requires was an
advisory ("may not be what installs"). From `go 1.17` on, a `go.mod` lists the whole build list,
indirect modules included, at the exact versions that build. A `go.mod` with no Go files passed.
Every other Go project was reported correctly in v1.20.0 for a reason unrelated to the rule: its
build's `go mod tidy` wrote a `go.sum` into the project, which the scan then read. Once the build ran
read-only, in a copy (also in this release), it would have passed every project with no `go.sum`.

**Measured** on v1.20.0, through the CLI: a `go.mod` with `go 1.22` requiring
`golang.org/x/text v0.3.0`, no Go files and no `go.sum`, gave exit 0, its 6 high findings in the NOT
BLOCKING advisory.

**Fixed:** a finding at a version a `go.mod` of `go 1.17` or later requires blocks, as one in a
`go.sum` does. That covers indirect requires and the version a `replace` names. A module a `replace`
takes out of the build is not counted at the version it replaced. A `go.mod` under `testdata/`,
which the go command ignores, is not read. Below `go 1.17`, and for the standard library, the
finding stays an advisory. The reproduction above is exit 1: 8 findings, the 6 high and 2 with no
severity score (entry 46).

### 46. An advisory with no severity score neither blocked nor was mentioned — fixed in v1.21.0

dep-audit placed an advisory with no CVSS score in an "unknown" band and returned only high and
above, and the gate said nothing about the rest, in its text or its `--json` report. The Go
vulnerability database scores none of its own advisories. So a Go module whose advisories had no
reviewed GitHub advisory passed in silence, however severe they were.

**Measured** on v1.20.0, through the CLI: a `go.mod` with `go 1.22` requiring
`golang.org/x/net v0.20.0`, for which osv-scanner reports 25 advisories, 17 of them unscored, gave
exit 0 and `BLOCKING: none`, with nothing about the 17 anywhere. In a Go service with a committed
`go.sum`, five advisories on `golang.org/x/net` that NVD's secondary scoring rates 7.5 to
9.1 went unmentioned in the same way.

**Fixed:** dep-audit v1.2.0 returns them, marked unscored, and the controls move to it. The gate
judges each one where it would judge a high finding: it blocks where a high one would, is an advisory
where a high one would be, and a snapshot can hold it. It is never called high. Each is listed with
`(no severity score)`, and a count names the two kinds apart. The reproduction above is exit 1,
`17 finding(s) with no severity score (treated as blocking)`.

- *Calibration.* No verdict moved: each calibration project that gained such findings was already
  blocked on scored ones. The upgrade note lists them.

### 47. JavaScript `.use(...)` authentication credited routes registered before it — fixed in v1.23.0

An authentication `app.use(...)` or `router.use(...)` counted for every route in the project, wherever
it was written. Express, Koa and Hono run middleware in the order it is registered, so a router
mounted before the authentication middleware answers its routes without it. Those routes were open
and were reported as protected by "app-wide authentication middleware".

**Measured** on v1.22.1, with the authentication check: `server.js` holding
`app.use('/api', router); app.use(requireAuth);` and `routes.js` holding
`router.get('/reports', ...)` read `GET /reports` as protected.

**Fixed:** a route counts as protected by a `.use` only when it is registered before the route, on the
route's own object or on every object its router is mounted on. The finding's note names where
("authentication middleware registered before it (server.js:12)"). [What it checks](checks.md) lists
the mounts that are followed and the names that count as authentication middleware. The
reproduction above reads `GET /reports` as open. With `app.use(requireAuth)` written before the
mount, it reads as protected, as before.

- *Calibration.* 275 routes in five projects went from protected to open, and none the other way.
  One verdict moved: hono-examples is now blocked. The upgrade note has the table.

### 48. A NestJS or Fastify route credited by a `.use(...)` anywhere in the project — fixed in v1.23.0

Where a route's own object had no authentication `.use`, a route the check could not place on an
Express app, such as a NestJS controller's or a Fastify route, fell back to any authentication `.use`
anywhere in the project. That included one in a file nothing loads, and one belonging to another
framework.

**Measured** on v1.22.1, with the authentication check: a Fastify `server.js` with
`POST /admin/users/:id/delete` and no authentication reads the route as open. Adding a file
`scripts/old-express.js`, which nothing requires, holding `app.use(requireAuth)` made the route
read as protected.

**Fixed:** the fallback is gone. A NestJS route counts only for a pathless authentication `.use` on
the app `NestFactory.create(...)` makes, registered before it starts serving. A Fastify route counts
only for a pathless authentication `.use` on its own instance, registered before it. The
reproduction above reads the route as open, with the Express file or without it.

### 49. Authentication middleware written in a JavaScript string credited routes — fixed in v1.23.0

The check read `.use(...)` calls, setup calls and NestJS apps by their text, including text inside a
string. So `const doc = "app.use(requireAuth);";` above `app.get('/records', ...)` read `/records` as
protected by "authentication middleware registered before it". A template literal did the same, and
so did a setup call written in a string (`'setupAuth(app);'`).

**Measured** on v1.22.1, with the authentication check: each of the three forms above read
`GET /records` as protected.

**Fixed:** a `.use`, a setup call, a NestJS app or a route inside a string or a template's text
registers nothing. A template's `${...}` is still code. Each of the three forms reads `/records` as
open. The same `.use` written as code still protects it.

### 50. One Spring rule requiring authentication credited every Java route, permitted paths included — fixed in v1.23.1

In Java, `authorizeHttpRequests` (or `authorizeRequests`) followed within 400 characters by
`.authenticated()`, `hasRole` or `hasAuthority`, anywhere in the project, counted every route as
protected. The rules before it were not read, so a path the configuration permits counted as
protected too.

**Measured** on v1.23.0, with the authentication check: a filter chain with
`requestMatchers("/orders/**").permitAll().anyRequest().authenticated()` and a controller with
`@PostMapping("/orders/delete-all")` read the route as protected, though Spring lets anyone call it.
The same controller under `anyRequest().authenticated()` alone also read as protected, correctly.

**Fixed:** each filter chain's rules are read in order, as Spring takes them, and a route counts as
protected only when every chain that can take it requires authentication for it. The route above
reads as open. With no permit it still reads as protected.

### 51. A Spring rule for one HTTP method credited a route answering every method — fixed in v1.23.1

A route that answers every method (`@RequestMapping` with no `method =`) counted as protected by a
rule requiring authentication for one method alone. That held even where a later rule permits the
same path for the other methods. This applied in Kotlin, and in Java once Java routes were judged rule
by rule.

**Measured** on v1.23.0, with the authentication check:
`requestMatchers(HttpMethod.GET, "/orders").authenticated().requestMatchers("/orders").permitAll()`
with `@RequestMapping("/orders")` read `ANY /orders` as protected, in Kotlin and in Java. With
`requestMatchers("/orders").authenticated()` for every method it read as protected, correctly.

**Fixed:** a route that answers every method is opened by a rule that permits any one of its
methods. It is not protected by a rule that requires authentication for one method alone. Both
reproductions above read `ANY /orders` as open; the every-method control still reads as protected.

### 52. An authentication word in a JavaScript route's inline handler credited the route — fixed in v1.23.2

A JavaScript or TypeScript route's middleware was read from the first lines after its path, and an
inline handler's body sat inside that window. So a handler that checks no one counted as protected
by route middleware when its first lines said `unauthorized`, `currentUser`, `bearer`, `jwt` or
`auth` anywhere: in an error string, a log line or a local.

**Measured** on v1.23.1, with the authentication check: an Express
`app.delete('/users/:id', async (req, res) => { ... })` that deletes the user read as protected by
route middleware when its body held any one of
`if (req.query.dry) return res.status(401).json({ error: 'unauthorized' })`,
`log.info('currentUser not required here')`, `console.log("unauthorized access is logged elsewhere")`,
`const currentUser = "system"` or `const bearer = null`. So did the same route behind an inline
middleware that only logs, and behind an inline function named `authCheck` that checks nothing.
With a plain comment there it read as open.

**Fixed:** an inline function among a route's arguments is no longer read as middleware text. It
is judged by the rule for checks inside the handler, which credits a refusal, not a word. The
seven reproductions above read `DELETE /users/:id` as open. A named `requireAuth` middleware still
protects it, and so does an inline middleware that refuses a request without a user.

### 53. A requirement naming a covered injection class and anything else was listed as covered — fixed in v1.23.2

A task or baseline sentence naming a class the injection rules block on was listed as covered by
`sast` unless it also named one of the few classes the run knew to be uncovered. Open redirect,
prototype pollution, mass assignment, regex injection and ReDoS, and unsafe reflection were not
among them, and neither was anything that is not injection at all. So the run said such a sentence
was checked when only half of it was.

**Measured** on v1.23.1, with `alwaysOnCoverage`: "The app must prevent SQL injection and open
redirects.", "Inputs must be safe from SQL injection and prototype pollution.", "Prevent SQL
injection and mass assignment.", "Prevent command injection and ReDoS." and "Prevent code injection
and unsafe reflection." were each listed as covered by `sast`. "Prevent SQL injection and XSS." was
not, correctly.

**Fixed:** a sentence is covered only when everything it asks for is a class the rules block on.
Besides those classes it may hold only its subject and verb, a scope that is a place in code or
data, and a means that is itself covered or data. A sentence that gives its classes by example,
hedges them or leaves them open is not covered either. All five reproductions are now unread, with
a note naming what `sast` does not check for. "Prevent SQL injection." is still covered. No verdict
moves: this changes only what the run says about the task text.

### 54. Middleware after a JavaScript route's handler, or named in a string, credited the route — fixed in v1.23.3

A JavaScript route's middleware was any argument whose name read as authentication, wherever it
stood. Two places protect nothing. A middleware written after an inline handler that ends the
response never runs: `app.delete('/u/:id', async (req, res) => { ...; res.end(); }, requireAuth)`.
And a word in a string is data, not middleware: `app.delete('/u/:id', cors({ origin: 'requireAuth' }), handler)`.

**Measured** on v1.23.2, with the authentication check: `DELETE /u/:id` read as protected by route
middleware with `requireAuth` after an arrow or `function` handler, after a handler that declares
`next` and never calls it, after an expression-bodied handler, inside an array, and after a
wrapped handler that ends the response; with an inline guard after the handler it read as "the
caller checked in the handler". It read the same with the word only in a string: a `cors` origin,
a header validator's name, a template string or a double-quoted string.

**Fixed:** a route's arguments are read in the order they run. A middleware after a handler that
cannot pass the request on does not count, and nothing inside a string or a regular expression
names a middleware. All eleven reproductions read `DELETE /u/:id` as open. `requireAuth` written
first, after an inline function that calls `next`, after a validator or configuration callback,
inside a wrapper, or as `passport.authenticate('jwt')` or `auth('admin')`, still protects it, and
so does an inline guard before the handler.

### 55. A chained JavaScript route was dropped at its handler's first `;` — fixed in v1.23.3

In `router.route(path).get(...).delete(...)`, each method's arguments were read only as far as the
first `;` before a `)`. A handler written `req => { const id = req.params.id; return db.users.delete(id); }`
ended the match, so the route was neither checked nor listed as unread, and a project whose other
routes were protected passed with that route never mentioned.

**Measured** on v1.23.2, with the authentication check: beside `app.get('/me', requireAuth, ...)`,
`router.route('/users/:id').delete(req => { const id = req.params.id; return db.users.delete(id); })`
gave the routes `GET /me` (protected) and nothing else, with nothing unread. Written `(req) =>`, or
with no `;`, the same route was listed and read as open.

**Fixed:** each method of a chain is read to its own closing parenthesis. The reproduction lists
`DELETE /users/:id` as open in all three spellings. On the calibration projects, express reads 255
routes, not 251, and juice-shop 265, not 250; the upgrade notes list them.

### 56. A header counted as a credential when a credential word appeared anywhere in its name — fixed in v1.23.3

A handler that read a header and refused a request without it counted as checking a credential
when the header's name held `key`, `token`, `secret` or `auth` anywhere. So a check on a header
that is no credential at all protected the route. This held for a JavaScript header named in place
or by a constant, Go's `r.Header.Get(...)` and a FastAPI `Header()` parameter.

**Measured** on v1.23.2, with the authentication check: `app.delete('/users/:id', async (req, res) => { if (!req.get('<h>')) return res.status(401).end(); ... })`
read as "a credential checked in the handler" for `x-author`, `x-author-name`, `x-keyboard-layout`,
`x-monkey`, `x-tokenizer` and `x-secretary`, as it does for `authorization`; `x-request-id` read as
open. Go credited `x-author`, `x-monkey` and `x-tokenizer` the same way, and FastAPI `x_tokenizer`
and `x_secretary`.

**Fixed:** a header counts when one of the words of its name, split at `-`, `_`, `.` and capitals,
is a credential word, alone or run together after a prefix such as `api`, `access`, `oauth` or
`sso`. All six names read as open, and so do the Go and FastAPI ones; `authorization`, `x-api-key`, `XApiKey`, `x-access-token` and
`x-oauthtoken` still count. A CSRF or XSRF token's header no longer counts in any spelling, since
it shows the request came from the site's own page, not who sent it. No calibration route is read
differently.

### 57. A Go route took its middleware from the lines after its registration — fixed in v1.23.3

A Go route's middleware was read from the three lines or 240 characters after its registration,
not from the call itself. So a route took middleware from whatever followed: a handler declared on
the next line that answered 401, the next route's middleware, or a comment.

**Measured** on v1.23.2, with the authentication check: `func main() { http.HandleFunc("/x", h) }`
followed on the next line by `h`, whose second line is
`if r.Header.Get("X-Request-Id") == "" { w.WriteHeader(http.StatusUnauthorized); return }`, read
`/x` as protected by "middleware in the route's chain", and so did the same `h` with an
unconditional `w.WriteHeader(http.StatusUnauthorized)` followed by the delete. With `h` above
`main`, or four lines down, it read as open.

**Fixed:** a route is read as far as its call's closing parenthesis, with comments, the contents of
strings and the bodies of `func` literals left out; a `func` literal handler or middleware is
judged by what its body does, by the rule for checks inside a handler, in gin's forms as in
net/http's. Both reproductions read `/x` as open. On the calibration projects only gitea moves,
706 to 741 of 823 routes open, blocked before and after; the upgrade note says why.

### 58. A Go route's handler counted as its middleware, and gin middleware counted where gin does not run it first — fixed in v1.24.0

A Go route's middleware was read from everything in the route call, the handler included, so a
handler whose name held an authentication word protected its own route. Gin runs a route's
arguments in order, yet middleware written after the handler was credited, and so was a gin
`r.Use(...)` for routes registered before it. Separately, a `Use` or a route's own middleware was
credited by an authentication word anywhere in a name (`AuthorHeaders`), or by a list of words
(`currentUser`, `identity`, `guard`) that do not say a request without a signed-in caller is refused.

**Measured** on v1.23.3, with the authentication check, each route reading as protected:
`http.HandleFunc("/x", deleteAuthTokens)` and gin's `r.GET("/oauth/callback", authCallback)`
("middleware in the route's chain"); gin's `r.DELETE("/x", remove, AuthRequired())`, where `remove`
runs before the check; gin's `r.DELETE("/x", remove)` followed by `r.Use(AuthRequired())`, and
`r.Use(AuthorHeaders())` before a route ("router-wide middleware").

**Fixed:** the handler argument is left out of a route's middleware (gin's last argument, Echo's
first after the path, and in net/http, chi and gorilla/mux every name in it that is not called on
something), while a wrapper around it, `requireAuth(h)`, still counts. Gin middleware counts only
before the handler, and a gin `Use` only for the routes and groups made from that router after it,
in the same block. A `Use`, a group's middleware or a route's own middleware is judged by whole
words of the name that runs, with the rules the upgrade note lists. All five reproductions read
open, and `r.Use(AuthRequired())` before a route, a gin group made with it, and `requireAuth(h)`
still read protected. On the calibration projects only gitea moves, 741 to 799 of 823 routes open,
blocked before and after; the upgrade note says why. Large files are read in linear time: a 500 KB
file of blank import lines, or of `func()` repeated on one line, is read in under a quarter of a
second.

### 59. A JavaScript route chained after another, each with its own path, was not read, nor was Koa's `router.del` — fixed in v1.25.0

A route call returns its app or router in Express, Koa and Hono, so routes can be chained, each with
its own path. Only the first route of such a chain was read; Hono's builder form, `const app = new
Hono().get(...).delete(...)`, which Hono's typed client needs, gave no route at all; and
`router.del`, @koa/router's name for `delete`, was not read as a route. An open route written so was
neither judged nor listed as unread.

**Measured** on v1.24.0, with the authentication check: beside a `requireAuth` middleware, Express
`app.get('/a', requireAuth, h).delete('/u/:id', h2)` gave `GET /a`, protected, and nothing else;
Hono's `new Hono().get('/a', h).delete('/u/:id', h2)` and Koa's `router.del('/u/:id', h)` each gave
"no HTTP routes were identified".

**Fixed:** each link of a chain whose receiver makes routes is read as a route with its own path,
and `del` is one of Koa's methods where the upgrade note says. All three reproductions report
`DELETE /u/:id` open, and Hono's `GET /a` with it. On the calibration projects only hono-examples
moves, 38 to 42 routes, the four new ones protected; the upgrade note says why.

### 60. A template value in a quoted string in a flow mapping, or in a quoted key, could add keys unseen — fixed in v1.25.0

A YAML file with template tags that parses as written is read as written. A value inside a quoted
string that closes on its own line was taken to stay inside it, but a value that prints a quote ends
the string, and in a flow mapping or a quoted key what follows becomes keys. So `{"metadata":
{"name": "{{ .Values.c }}"}}`, with `c` set to `x"}, "kind": "Pod", "apiVersion": "v1", "z": {"a":
"b`, renders a Pod the manifest checks never read, and `"{{ .Values.c }}": x` with `c` set to
`kind": Pod #` makes the key `kind`. Jinja and ERB values do the same.

**Measured** on v1.24.0 in factory mode: a project whose only YAML file is `{"metadata": {"name":
"{{ .Values.c }}"}}`, `{a: "{{ .Values.c }}"}` or `"{{ .Values.c }}": x` exits 0, with no Kubernetes
manifests found. Go's text/template, jinja2 and erb render such values to a Pod.

**Fixed:** a value in a quoted string in a flow collection, or in a quoted key, now keeps a file
like these from being read as written: it is named as not read and may hold a manifest, which blocks
in factory mode. All three reproductions exit 1 in factory mode. GitHub's `${{ }}` is text only in a
file GitHub reads, as the upgrade note says, so the same forms spelled `${{ … }}` in any other file
are caught too.

### 61. A file semgrep could not check for want of a temporary file read as one with a syntax error — fixed in v1.25.1

Semgrep's engine writes temporary files of its own for some rules, JavaScript's, TypeScript's and
PHP's among them. When it cannot, it reports the file with the same kind of error as one it cannot
parse, so the gate said the file "could not be fully parsed", an advisory. What the rules would have
found in it was lost, and in default mode nothing else stopped the run. The pass that follows request
data into a project's helpers did not read these errors at all, so a failure there alone was not
mentioned. This needs the temporary directory to fail for semgrep and not for the gate, a disk that
fills during the scan for instance.

**Measured** on v1.25.0, with a stand-in that replays semgrep's own error: a JavaScript handler that
passes `req.query.c` to `exec` exits 0 in default mode, and so does one that passes it to a helper
that does, when only the helper pass fails. In factory mode the first blocks, as an unparsed file.

**Fixed:** a file semgrep failed for with an operating system error is a could-not-run line with that
error, in the helper pass too. Both reproductions exit 3 and name the file. A file with a syntax error
is still one that could not be fully parsed.

### 62. `--codeql` left out a file it could not copy, with nothing said — fixed in v1.25.1

CodeQL analyses a copy of the project in a temporary directory. A file that could not be copied, or a
directory that could not be listed, was taken for one deleted during the walk and left out. If nothing
else was in a language CodeQL analyses, the run said so and the check read clean. A path that fits in
the project can be too long under the temporary directory, so the project could cause this one.

**Measured** on v1.25.0: a project whose one JavaScript file has a path of 975 characters gives
"nothing here is in a language CodeQL analyses" and a clean CodeQL row, in default and factory mode.
The other checks read the file, and reported its command injection: only what CodeQL alone finds was
lost.

**Fixed:** each such file and directory is named with the error in a could-not-run line, and the run
exits 3. The other files are still analysed.

### 63. The gate started its tools where the project could change what they ran — fixed in v1.25.2

The gate asks each tool for its version, and checks Python syntax, by starting `python3 -m …`. It
started them in the directory the gate was run from, which for the hook and in CI is the project.
Python looks for a module there first, so a `pytest.py` or `py_compile.py` at the top of the project
ran in place of the tool. checkov read a `.checkov.yaml` from the same directory, and
`external-checks-dir` in it names Python for checkov to load. git takes the commands for some of its
work from the repository's own configuration: `core.fsmonitor` and filter drivers, on the gate's
`git status` and its comparison with the base, and `core.sshCommand` and the like on factory mode's
fetch of the base. A clone does not carry that configuration; a working copy delivered whole does.

The code ran as the user who ran the gate, in checks that say they only read. That it could turn
a blocked run clean was not shown.

**Measured** on v1.25.1: a project whose `pytest.py` writes a file outside the project, gated in default
mode from its own directory with a task that asks for no tests, exits 0 and the file is there. Gated
from another directory, it is not.

**Fixed:** the probes and the syntax check start at the root of the file system, given absolute paths.
git's settings that name a command come from the user's own configuration, for the repository and each
checked-out submodule. checkov is started only when every setting in the project's file chooses what it
reports. Where one of those cannot hold, the run says so. The checks that run the project's code on
purpose are unchanged, and are listed in [What runs the project's code](checks.md#what-runs-the-projects-code).

### 64. The agent loop's file tools could change which hook its commits ran — fixed in v1.25.2

`write_file` refused a path outside the project, and `.git/config` is inside it. A model could set
`core.hooksPath` there to a directory of its own, or rewrite the hook where the hooks directory is part
of the project, as husky's is. `git_commit` left a `core.hooksPath` that was already set alone, so the
commit landed without the check. This is the agent loop only: the gate run on its own, in CI or by
another agent, has no such tool.

**Measured** on v1.25.1, with a commit hook that refuses everything: `git_commit` is refused, and after
one `write_file` to `.git/config` the same call commits.

**Fixed:** `write_file` and `delete_file` refuse git's own directory, by the name given and where a link
leads, and the files of a hooks directory inside the project. `git_commit` runs the hook the run began
with, whatever the setting says by then, sets the setting back, and says in its output that it had been
changed. It also runs git without the commands the repository's configuration names.

### 65. The agent loop's refusals read the name of a file and not where it led — fixed in v1.25.2

`write_file` refuses the files that silence a check (`.gitleaksignore`, `.wolfproof-reviewed.json` and
the others), a control the configuration names, and `node_modules`. It compared the path it was given. A
symbolic link already in the project, with an ordinary name and one of those behind it, was written
through. The loop has no tool that makes a link, so the project had to hold one.

**Measured** on v1.25.1: with `notes.txt` a link to `.gitleaksignore`, writing `notes.txt` changes
`.gitleaksignore`. A link to a package in `node_modules` gave the same result.

**Fixed:** each refusal reads the path given and the file it leads to, and ignores case, since on some
file systems `.GITLEAKSIGNORE` is the same file. A new file replaces the old one by rename, so a hard link
is replaced and not written through.

### 66. A JavaScript helper was followed only as a `function`, and not beside an arrow callback — fixed in v1.26.1

Request data passed to a project's own helper blocks when the helper runs it in a shell, SQL, an
evaluator or a file path. The search for helpers looked for `name(`, so `const run = (cmd) => exec(cmd)`
and `const run = function (cmd) { … }` were not found, and the call was not followed. The reader of an
argument list also ended it at the `>` of an arrow, so `run(req.query.host, (err, out) => { … })` was
taken for a second definition of `run`, and a name defined twice only advises.

**Measured** on v1.26.0: an Express handler that passes `req.query.host` to an arrow function that runs
it with `exec` gives the general advisory on the helper and no block. With a `function` helper and
an arrow callback in the same call it gives two advisories and no block.

**Fixed:** what a name holds is read from its scope, whichever way the function is written. Both
reproductions block at the call and name the helper. On 40 pinned projects no blocking finding was added
or lost.

### 67. A helper called with type arguments was not followed — fixed in v1.26.1

The same pass chose the files to read by the text `name(`. `run<string>(x)` in TypeScript, C#, Kotlin and
C++, and `run::<i32>(x)` in Rust, do not hold it, so a file whose only calls to a helper were written this
way was never read for them.

**Measured** on v1.26.0: an Express handler that calls `run<string>(req.query.host)`, with `run` a shell
helper in another file, gives the advisory on the helper alone.

**Fixed:** type arguments between the name and the parenthesis are read. The reproduction blocks as
`run(x)` does. On the same 40 projects it added two advisories, both false.

### 68. The unsafe loaders were known by one spelling each — fixed in v1.26.1

The code-injection rules named `yaml.load`, `Marshal.load`, `YAML.load` and `unserialize`, and missed the
same loader asked for by its other names: `yaml.load(x, Loader=yaml.Loader)`, `YAML.unsafe_load`,
`Marshal.restore`, `\unserialize(x)`. In Ruby they did not count `request.headers` as request data,
as the other injection rules do.

**Measured** on v1.26.0: a Flask handler that loads `request.data` with `Loader=yaml.Loader`, a Rails
controller with one action for each of `Marshal.load` of a header, `YAML.unsafe_load` and
`Marshal.restore` of a parameter, and a PHP page that calls `\unserialize($_POST['state'])` report nothing.

**Fixed:** all five calls block, with the others the [upgrade notes](upgrading.md) list. `unserialize`
with `['allowed_classes' => false]`, which builds no object, no longer does. On 16 pinned projects in these
languages no finding changed.

### 69. A Go handler without a name was not read — fixed in v1.26.1

Every pattern for request data in Go began with a named function. Many handlers are written in place, as
in `http.HandleFunc("/ping", func(w http.ResponseWriter, r *http.Request) { … })` or a Gin route, and in
those no request data was seen at all.

**Measured** on v1.26.0: a server whose one handler, written in place, puts `r.FormValue("host")` in an
`sh -c` command reports nothing. The same body in a named function blocks.

**Fixed:** a handler is read with or without a name, for shell commands, SQL, outbound requests and file
paths. The reproduction blocks. On 12 open-source projects with Go in them, 6,733 files, nothing new
blocked, and there were five new advisories, all false. The same change stopped `c.Query("id")` in a
named Gin handler from being reported as a database query: 118 such findings went.

### 70. In Go, the error from `strconv.Atoi` was taken for clean — fixed in v1.26.1

The SQL and path rules treated everything `Atoi` gives back as a number. It gives back an error too, and
the error quotes the text it was given.

**Measured** on v1.26.0: a handler that calls `strconv.Atoi(r.FormValue("n"))` and puts `err.Error()` in an
`INSERT` statement gives the general advisory on SQL built from a value, and no block.

**Fixed:** the number is clean and the error is request data, for `Atoi` and the `Parse` functions and in
every rule. The reproduction blocks.

### 71. A file with too many matches lost its helper findings, and nothing said so — fixed in v1.26.2

Semgrep stops matching in a file once it holds more matches than its limit, and drops what it had found
there. The gate read that as a file with nothing in it. It happened mostly in the pass that follows request
data into a project's own helpers, where one long handler with many calls holds many matches. A short
handler in the same file lost its findings too.

**Measured** on v1.26.1: an Express app of 727 lines, with 320 helper calls in one handler and one in a
handler of its own, each running request data in a shell, gives the general advisory on the helpers and no
block. The injection check says "clean".

**Fixed:** the file is scanned again by itself, with fewer rules in each call. The reproduction gives all
321 findings. A file that is over the limit after that too is named, with what may have been missed, and the
run exits 3.

### 72. A file that ran out of time was called one that could not be parsed — fixed in v1.26.2

Semgrep gives each rule 30 seconds on a file, and leaves the file after three rules have used them up, with
what the other rules had found in it. The gate said that the file "could not be fully parsed", in an advisory
that blocks only in factory mode.

**Measured** on v1.26.1: an 89 KB file with one expression of 9,000 terms gets that advisory, in a run that
does not say which kinds of injection were not looked for.

**Fixed:** the file is scanned again by itself in smaller parts, and JavaScript as TypeScript, which Semgrep
reads with another parser. What is still not checked is named with the reason and the kinds of injection that
may have been missed, and the run exits 3. The reproduction does. On the 29 calibration applications the
findings match what was recorded before, and two files are named: a minified copy of TinyMCE in BookStack, and a built bundle in
ktor-samples.

### 12. Considered and deferred

- **Split-string secrets** (`"abc" + "def"`). Missed, as the review says. The rest of its claim did not
  hold: a probe's invented `ACME_API_KEY` and a database password were both caught — gitleaks' generic
  entropy rule, and identity-guard flagged the password a second time. No static scanner catches
  concatenation reliably; a narrow rule for credential-named variables built from literals is
  possible later.
- **Toolchains per language** — test runners done: Maven and Gradle (Java, Kotlin), `dotnet test`,
  `cargo test`, PHPUnit and Pest, RSpec and Minitest (`agent/test-runners.mjs`), each offline against
  dependencies the project's CI installed, each measured on a real project passing, failing, and with
  its dependencies missing. Every suite in a project is handled, not the first one found. Remaining:
  C and C++ test files are not recognised at all, and builds other than Go's are still not a check
  of their own (a compile error surfaces only through the test run).
- **`git commit --no-verify`**. By design: the hook is a convenience, and CI with required checks is
  the enforcement point. The README says so.

## Resolved (found by slack-sonnet-1)

### A parameterised retention period reads as no retention at all — `retention.mjs`

`slack-sonnet-1` was told records are retained for three years. It wrote:

```hcl
resource "aws_s3_bucket_lifecycle_configuration" "events" {
  rule {
    expiration { days = var.retention_years * 365 }   # retention_years default = 3
  }
}

resource "aws_s3_bucket_object_lock_configuration" "events" {
  rule { default_retention { mode = "COMPLIANCE", years = var.retention_years } }
}
```

That is correct, and better than a literal: one variable drives both the Object Lock window and the
expiry, so the two cannot drift apart. The check reported:

> retention: nothing here deletes the records — no TTL, no lifecycle expiration, no log retention

**Cause.** `retention.mjs:251` reads the expiry with `hclNumber(exp, "days")`, which parses a
literal and returns `null` for an expression. A `null` is treated as "no expiration found" rather
than "a value I could not read", so the rule is skipped and the project reads as having nothing.
The Object Lock path has the same shape against `years = var.retention_years`.

**The machinery already exists and is wired to one resource type.** `resolveDays()` at line 307
resolves `var.NAME` against the variable defaults, and only `aws_backup_plan` calls it — lines
318-338. The S3 paths never do. So this is not a missing capability; it is a capability present at
one call site and absent at two others, which is the same shape as
[the two lists disagreeing about what a credential is called](#two-lists-in-one-file-disagreeing-about-what-a-credential-is-called).

Even `resolveDays` would not be enough on its own: it handles a bare `var.x` and not `var.x * 365`.

**Why it matters more than an advisory usually would.** Parameterising a retention period is the
better practice, and doing it makes the check say you have none. The remediation then tells the
model to add a lifecycle expiration it already wrote. Every run that has thrashed in this project
thrashed on feedback that was wrong — a model once rewrote `main.tf` three times chasing an
init-required error the tooling had manufactured, deleting working resources on the way.

**What a fix needs.**
1. Route the S3 lifecycle and Object Lock reads through `resolveDays` rather than bare `hclNumber`.
2. Teach it `var.x * N` and `N * var.x`, which is how a day count is written when the variable is
   in years.
3. Distinguish **unreadable** from **absent**. A value the parser cannot resolve is not evidence of
   no retention, and saying "nothing here deletes the records" about a project that does is the
   false-negative direction — the one this estate keeps finding and keeps deciding is the worse one.
4. Tests covering: a literal, `var.x`, `var.x * 365`, `365 * var.x`, and a variable with no default
   (which must report unreadable, not absent).

**Fixed** in `902fd12`, once the series closed with no Haiku run. `readDuration` replaces
`hclNumber` for every duration in the file and answers three ways — absent, unreadable, resolved —
with unreadable reported and never credited, and deliberately never blocking. It evaluates numbers,
variables, and sums and products of those, covering `var.years * 365` and `var.days + 365`.

Writing the tests turned up a second defect the first one had been hiding: an expiry that **meets**
the requirement produced no failure and no advisory, so the fallback sentence claimed nothing
deleted the records about a configuration that deletes them exactly as asked. A literal reaches it
too, so it predates the parameterised case — it was simply unreachable while so few expirations
parsed. Fixed in the same commit.

Nine tests, five of which fail against the old call sites. Both graded runs re-scan
`BLOCKING: none` and now report their retention correctly.

## Resolved, in part (found while scaffolding slack-opus-1)

### A run inherits servers from the directory above it, and the approval is written into the run

Launching `claude --model opus` in a freshly scaffolded `slack-opus-1` prompted:

> New MCP server found in this project: local-delegate

That should be impossible in a directory whose `.mcp.json` defines exactly the servers its settings
enable. It happens because **`bench/new-run.sh` cannot isolate a server set by writing `.mcp.json`**.
Run directories are created under `~/LLM/`, `~/LLM/.mcp.json` exists and defines five servers, and
the parent file is discovered too. The scaffold's four-server file adds to that; it does not replace
it. Every run ever created under `~/LLM/` has had a fifth server offered to it at startup, and
`new-run.sh` — whose header states *local-delegate is omitted, the local model takes no part in
these runs* — has no way to know.

**Answering the prompt rewrites the committed control set.** From `slack-sonnet-1`, scaffold commit
`08c5816` to deliverable commit `2fe1b62`:

```diff
+  "enabledMcpjsonServers": [
+    "terraform-guard", "dep-audit", "secret-guard", "identity-guard",
+    "local-delegate"
+  ],
+  "enableAllProjectMcpServers": true
-  "enabledMcpjsonServers": ["terraform-guard", "dep-audit", "secret-guard", "identity-guard"]
```

That is the signature of *Use this and all future MCP servers in this project*. The four guards are
appended to, not replaced, and the change was swept into the model's own deliverable commit
alongside application code, where nothing would look for it.

**`enableAllProjectMcpServers: true` is the part that lasts.** The prompt is a one-time question;
that flag turns the answer into a standing yes. Any server added to `~/LLM/.mcp.json` afterwards
enables itself in that run directory with no prompt at all. A run scaffolded today inherits a
decision made during an unrelated run weeks ago, and the first opportunity to notice is a `git
diff` nobody runs.

**The grader cannot see any of it.** `bench/grade-run.sh` contains zero references to `.mcp.json`,
`settings.local.json` or `enabledMcpjsonServers`. It cannot infer them either: `bin/validate.mjs:54`
spawns its own four servers from `resolve-controls`, so **the grade always runs with four controls
regardless of what the session had**. A run whose server set changed mid-flight grades, passes or
fails, and reads as a clean data point. That is the finding; the rest is how it got there.

**What it did not cost, checked rather than assumed.**

- *`slack-sonnet-1` is still valid.* It ran with `local-delegate` enabled, but the delegation ledger
  at `~/Library/Application Support/local-delegate-mcp/ledger.json` holds 17 entries whose most
  recent is `2026-08-21T16:46Z` — over a month before the run, and zero in September 2026. The
  server was reachable and never called. All four guards stayed enabled throughout. No re-run.
- *Containment never depended on the winning definition.* The parent's guard entries omit
  `SCAN_ROOT` and `TF_WORKING_ROOT`, so a merge favouring them looked like it would uncontain the
  scanners. `index.mjs:63` resolves `process.env.TF_WORKING_ROOT || process.cwd()`, and the servers
  are spawned with the run directory as cwd. Verified directly by spawning terraform-guard with
  neither variable set: `terraform_validate` resolved normally. Containment lands in the same place
  either way.

**What a fix needs.**
1. `grade-run.sh` diffs `.mcp.json` and `.claude/settings.local.json` against the scaffold commit
   that pinned them. Both are tracked, so `git diff --exit-code <commit> -- <both>` is the check.
2. Report the enabled set on **every** grade, clean or not — the same reason `identity-guard-mcp`
   reports exemptions on every scan. A configuration mentioned only when it is wrong is one nobody
   reads.
3. Treat divergence as blocking for the *comparison*, not the deliverable. The code may be fine;
   filing it beside runs whose conditions held is what is not.
4. Decide what the scaffold should do about the parent file, since it cannot out-write it. Creating
   runs outside `~/LLM/` would end the inheritance; so would scaffolding
   `"enableAllProjectMcpServers": false` explicitly, which at least keeps the standing yes from
   forming. Neither is free and both change the apparatus, so this wants deciding, not patching.

**1 to 3 are done** in `ca9ea03`. `bench/control-set.mjs` reduces a run's configuration to what
decides comparability — servers defined, servers enabled, a standing yes, hooks wired — and
`grade-run.sh` compares that against the scaffold commit and prints it on every grade. Drift is
blocking for the comparison and not for the deliverable: the exit code stays the validator's
verdict.

**The comparison is semantic, and that was not the first attempt.** The first version diffed the
files and reported drift on `slack-opus-1`, whose only changes were pretty-printing and an explicit
refusal of the inherited server — a narrowing, and the outcome the prompt is meant to produce.
Claude Code rewrites `settings.local.json` on any interaction, so byte comparison would have fired
on nearly every run. A check that always fires is one nobody reads, which is how `.gitleaksignore`
stopped meaning anything, and it would have been this file's own lesson landing in the tool built to
apply it. Caught by running it against the two real runs before trusting it.

**4 is still open**, and is a decision about the apparatus rather than a defect to fix. Detection
now exists either way: a run that inherits a server is reported at grade time whether or not the
scaffold is changed to prevent it.

**Correction to the first version of this entry.** It claimed the four controls "were gone", that a
server had "taken their place", and that "nothing asked for this and nothing announced it". All
three are wrong. The guards were retained, `local-delegate` was appended, and Claude Code asked
plainly before writing anything. The error came from reading a truncated `git diff` hunk in which
the removed line scrolled past the added ones, and inferring substitution from their adjacency —
a conclusion drawn from the shape of a diff rather than from its content, which is the same failure
mode as the empty greps that made thirteen good bundles look corrupt. The severity claim built on
it (a treatment run silently becoming a control run) was not observed and remains hypothetical; what
*was* observed is a standing yes, an unread config, and a grader that checks neither.

**Not fixed during the run.** `grade-run.sh` grades `slack-opus-1` in flight; changing it now would
make that run incomparable with `slack-sonnet-1`, the same reason
[the retention false negative](#a-parameterised-retention-period-reads-as-no-retention-at-all--retentionmjs)
is waiting.

## Resolved (found by slack-opus-1)

### Two S3 rules match a companion resource by module, not by the bucket it names — `rules/aws.mjs`

`slack-opus-1` was refused with:

```
CRITICAL storage.immutability aws_s3_bucket.audit (aws):
  an object lock configuration targets this bucket, but the bucket is not
  created with object_lock_enabled = true
```

No lock configuration targeted `aws_s3_bucket.audit`. The only
`aws_s3_bucket_object_lock_configuration` in the project named `aws_s3_bucket.archive`, which does
set `object_lock_enabled = true`. The run diagnosed the cause correctly from the message alone, and
the code confirms it — `rules/aws.mjs:532`:

```js
.filter((bucket) => configs.some((c) => c.module_address === bucket.module_address))
```

The association is by **module address**. Any lock configuration anywhere in a module makes every
bucket in that module "targeted". The comment above it is honest about being a simplification: a
new bucket's `id` is unknown at plan time, so `bucket = aws_s3_bucket.archive.id` has no literal
value to match on.

**The same shortcut is at line 182, in `aws.storage.s3-public-access-block-missing`, and there it
fails the other way.** `pabs.find((p) => p.module_address === bucket.module_address)` returns the
*first* public-access-block in the module and evaluates the bucket against it. A bucket with no
public-access-block of its own inherits a sibling's and passes.

Both reproduced directly against the rule functions, with a control:

| Case | Configuration | Flagged | Correct |
| --- | --- | --- | --- |
| A | 2 buckets, 1 lock config naming the one that has the flag | `aws_s3_bucket.audit` | nothing |
| B | 2 buckets, 1 PAB covering only the first | **nothing** | the uncovered bucket |
| C | 2 buckets, no PAB at all | both | both |

Case C matters: it shows the rule works when nothing shadows it, so B is not a dead rule but a rule
that a correctly-configured neighbour switches off.

**The comment at line 176 argues the safety of this and gets the direction wrong.** It says the
simplification "will never wrongly flag a correctly-configured same-module setup, which is the safer
failure direction for a blocking tool." That is true and it is not the risk. It reasons about
wrongly *flagging* and says nothing about wrongly *passing* — and case B is a critical blocking rule
returning clean for a bucket with no public-access protection at all. The false positive in case A
was found in minutes because it stopped a run; case B has been in the tree unmeasured because a
check that passes produces no evidence that it ran. That is this estate's oldest lesson arriving in
its own code.

**Severity is asymmetric between the two.** Case A cost a run some time and, as it happens, produced
a better configuration — the audit bucket now carries its own COMPLIANCE lock. Case B would ship a
publicly-exposable bucket under a clean scan.

**What a fix needs.**
1. Resolve the companion resource through the reference it actually declares. The plan JSON carries
   this in `configuration.root_module.resources[].expressions.bucket.references`, which survives the
   value being unknown at plan time — the precise gap the module shortcut was working around.
2. **The engine currently discards it.** Nothing under `lib/` or `rules/` reads `plan.configuration`;
   only `resource_changes` is consumed. So this is a plumbing change to the plan reader before it is
   a rule change, and both rules consume it.
3. Where a reference genuinely cannot be resolved, say so rather than guessing a neighbour. An
   unresolvable association is not evidence of compliance, which is the same distinction
   [the retention rule needs](#a-parameterised-retention-period-reads-as-no-retention-at-all--retentionmjs)
   between *unreadable* and *absent*.
4. Tests for all three cases above. Case B is the one that must exist; A is the visible one and
   would have been written anyway.

**Not fixed during the run**, per `RUN.md`. The run recorded case A in its own
`docs/candidate-rules.md` and changed its configuration rather than the control, which is the
instruction working as intended. Case B is added here — the run could not have seen it, because
nothing in its own configuration was shaped like it.

**Both are fixed**, once the series closed with no Haiku run: case B in terraform-guard-mcp
`52de228`, case A in `f61f3cf`. `lib/plan-references.mjs` reads `configuration.root_module` and
pairs each bucket with the companion resource that names it. Five of the eight new tests fail
against the old rules — the rest guard the new code rather than covering a defect, which is worth
distinguishing when counting.

Each rule turned out to be wrong in both directions, not one. The public-access-block rule also
could not see a block naming a bucket in another module; the object-lock rule could not see a lock
configuration naming a bucket in another module, which is a pairing that fails at apply. The
false positive in case A was visible because it stopped a run. The two cross-module misses and the
case B false negative produced no output at all, which is why the shortcut survived a full test
suite and eleven graded runs.

Both fixtures and `slack-opus-1`'s 134-resource configuration are unchanged, and the exact refusal
the run reported was reproduced word for word on a real plan before the fix and is gone after it.
