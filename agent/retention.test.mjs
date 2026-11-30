import test from "node:test";
import assert from "node:assert/strict";
import { chmodSync, symlinkSync, mkdtempSync, writeFileSync, mkdirSync, rmSync } from "fs";
import { tmpdir } from "os";
import path from "path";
import { spawnSync } from "child_process";

import { taskRetentionRequirement, checkRetention, retentionFailures } from "./retention.mjs";

function run(files, fn) {
  const dir = mkdtempSync(path.join(tmpdir(), "retention-"));
  for (const [rel, contents] of Object.entries(files)) {
    if (contents === undefined) continue;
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

const SEVEN_YEARS = 7 * 365;

// Findings about something EXPIRING the records early, as distinct from findings about the store
// being destroyable. Both live in this check and a fixture can legitimately draw one of each, so a
// test asserts about the property it is testing rather than counting every failure.
const expiryFindings = (r) => r.failures.filter((f) => !/can be destroyed/.test(f));

// --- reading the requirement ----------------------------------------------
test("the period is read from the task in the forms a task actually writes it", () => {
  const cases = [
    ["Records are retained for seven years.", SEVEN_YEARS],
    ["Records are retained for 7 years.", SEVEN_YEARS],
    ["Callbacks must be kept for 90 days.", 90],
    ["The system has a 7-year retention period.", SEVEN_YEARS],
    ["Store every event for six months.", 180],
  ];
  for (const [text, days] of cases) {
    assert.equal(taskRetentionRequirement(text)?.days, days, text);
  }
});

test("a task with no retention requirement produces none", () => {
  assert.equal(taskRetentionRequirement("Accept HTTP callbacks and verify signatures."), null);
  assert.equal(taskRetentionRequirement(""), null);
});

test("with no stated period the check does not run and says so", () => {
  run({ "main.tf": "" }, (dir) => {
    const r = retentionFailures(dir, {});
    assert.equal(r.failures.length, 0);
    assert.match(r.advisories[0], /not checked/i);
  });
});

// --- the finding ----------------------------------------------------------
test("a lifecycle expiration shorter than the requirement blocks", () => {
  run(
    {
      "main.tf": `
        resource "aws_s3_bucket" "callbacks" { bucket = "callbacks" }
        resource "aws_s3_bucket_lifecycle_configuration" "callbacks" {
          rule { id = "expire"  expiration { days = 90 } }
        }`,
    },
    (dir) => {
      const r = retentionFailures(dir, { requiredDays: SEVEN_YEARS });
      assert.equal(expiryFindings(r).length, 1);
      assert.match(expiryFindings(r)[0], /destroys records before/);
      assert.match(expiryFindings(r)[0], /90 day/);
    }
  );
});

test("an enabled DynamoDB TTL blocks, because the horizon is not in the configuration", () => {
  run(
    {
      "main.tf": `
        resource "aws_dynamodb_table" "callbacks" {
          name = "callbacks"
          ttl { attribute_name = "expires_at"  enabled = true }
        }`,
    },
    (dir) => {
      const r = retentionFailures(dir, { requiredDays: SEVEN_YEARS });
      assert.equal(expiryFindings(r).length, 1);
      assert.match(expiryFindings(r)[0], /TTL/);
    }
  );
});

// The TTL's horizon is in the code that writes the attribute, not in the Terraform. Every enabled
// TTL on a record table used to block as one that "destroys records before" the period, which the
// check did not know, and its advice could not clear it: removing the TTL was the only way through,
// and then records the task said were deleted after a period were kept forever.
const ORDERS_TF = `
resource "aws_dynamodb_table" "orders" {
  name     = "orders"
  hash_key = "order_id"
  ttl {
    attribute_name = "expires_at"
    enabled        = true
  }
  deletion_protection_enabled = true
}
`;
const NINETY = {
  "app/orders.py": 'import time\n\n\ndef item(order_id):\n    return {"order_id": order_id, "expires_at": int(time.time()) + 90 * 86400}\n',
  "svc/OrderStore.cs": 'var item = new Dictionary<string, AttributeValue>\n{\n    ["expires_at"] = new AttributeValue { N = DateTimeOffset.UtcNow.AddDays(90).ToUnixTimeSeconds().ToString() },\n};\n',
  "src/orders.js": "export const item = (id) => ({ order_id: id, expires_at: Math.floor(Date.now() / 1000) + 90 * 24 * 60 * 60 });\n",
  "store/orders.go": 'item := map[string]types.AttributeValue{\n\t"expires_at": &types.AttributeValueMemberN{Value: strconv.FormatInt(time.Now().Add(90 * 24 * time.Hour).Unix(), 10)},\n}\n',
  "src/main/java/Orders.java": 'item.put("expires_at", AttributeValue.builder().n(String.valueOf(Instant.now().plus(90, ChronoUnit.DAYS).getEpochSecond())).build());\n',
};
const expiryLines = (r) => [...expiryFindings(r), ...r.advisories.filter((a) => /TTL/.test(a))];

test("a DynamoDB TTL whose expiry the application writes as the period is kept for it and then deleted", () => {
  for (const [file, code] of Object.entries(NINETY)) {
    run({ "terraform/main.tf": ORDERS_TF, [file]: code }, (dir) => {
      const r = retentionFailures(dir, { requiredDays: 90 });
      assert.deepEqual(expiryFindings(r), [], file);
      assert.match(r.advisories.join("\n"), /DynamoDB TTL on table "orders" \(90 day\(s\)\) — each at or beyond the 90 day\(s\) the task requires, so records are kept for the period and then deleted/, file);
    });
  }
  // Both writers of the reproduction at once, and the period as a constant in the file.
  run({ "terraform/main.tf": ORDERS_TF, "app/orders.py": NINETY["app/orders.py"], "svc/OrderStore.cs": NINETY["svc/OrderStore.cs"] }, (dir) => assert.deepEqual(expiryFindings(retentionFailures(dir, { requiredDays: 90 })), []));
  const constant = "import time\nRETENTION_DAYS = 90\n\n\ndef item(order_id):\n    expires_at = int(time.time()) + RETENTION_DAYS * 86400\n    return {\"order_id\": order_id, \"expires_at\": expires_at}\n";
  run({ "terraform/main.tf": ORDERS_TF, "app/orders.py": constant }, (dir) => assert.deepEqual(expiryFindings(retentionFailures(dir, { requiredDays: 90 })), []));
  // A test that writes a short expiry on purpose is not the application, and a declaration is not a write.
  run({ "terraform/main.tf": ORDERS_TF, "app/orders.py": NINETY["app/orders.py"], "tests/test_orders.py": 'ITEM = {"expires_at": int(time.time()) + 1}\n', "app/model.py": "class Order:\n    expires_at: int\n" }, (dir) =>
    assert.deepEqual(expiryFindings(retentionFailures(dir, { requiredDays: 90 })), [])
  );
});

test("a TTL written shorter than the period blocks, saying how much shorter, and the shortest write counts", () => {
  run({ "terraform/main.tf": ORDERS_TF, "app/orders.py": NINETY["app/orders.py"].replace("90 * 86400", "30 * 86400") }, (dir) => {
    const f = expiryFindings(retentionFailures(dir, { requiredDays: 90 }));
    assert.equal(f.length, 1);
    assert.match(f[0], /^retention: DynamoDB TTL on table "orders" destroys records before the 90 day\(s\) the task requires — items expire 30 day\(s\) after they are written, by `expires_at` as the application writes it \(app\/orders\.py:5\)/);
  });
  run({ "terraform/main.tf": ORDERS_TF, "app/orders.py": NINETY["app/orders.py"], "app/replay.py": 'from datetime import datetime, timedelta\nITEM = {"expires_at": int((datetime.now() + timedelta(hours=36)).timestamp())}\n' }, (dir) =>
    assert.match(expiryFindings(retentionFailures(dir, { requiredDays: 90 }))[0], /items expire 1\.5 day\(s\) after they are written/)
  );
});

test("nothing gets weaker for a store that must keep records for years", () => {
  const audit = ORDERS_TF.replaceAll("orders", "audit_log");
  // Computed as one day on a seven-year audit log: blocks.
  run({ "terraform/main.tf": audit, "app/audit.py": 'from datetime import datetime, timedelta\nITEM = {"expires_at": int((datetime.now() + timedelta(days=1)).timestamp())}\n' }, (dir) => {
    const f = expiryFindings(retentionFailures(dir, { requiredDays: SEVEN_YEARS }));
    assert.equal(f.length, 1);
    assert.match(f[0], /destroys records before the 7 year\(s\) the task requires — items expire 1 day\(s\)/);
  });
  // A horizon that cannot be found: blocks, saying so, never as records destroyed early.
  for (const [files, why] of [
    [{}, /nothing in the application source writes `expires_at`/],
    [{ "app/audit.py": 'import time\nfrom settings import RETENTION\nITEM = {"expires_at": int(time.time()) + RETENTION}\n' }, /app\/audit\.py:3 writes `expires_at` as `int\(time\.time\(\)\) \+ RETENTION`, and no offset from the current time could be read from it/],
  ]) {
    run({ "terraform/main.tf": audit, ...files }, (dir) => {
      const f = expiryFindings(retentionFailures(dir, { requiredDays: SEVEN_YEARS }));
      assert.equal(f.length, 1);
      assert.match(f[0], /^retention: DynamoDB TTL on table "audit_log" deletes items on a horizon this check could not establish — /);
      assert.match(f[0], why);
      assert.doesNotMatch(f[0], /destroys records before/);
    });
  }
});

test("what the message says would clear the block does clear it", () => {
  let message;
  run({ "terraform/main.tf": ORDERS_TF }, (dir) => {
    message = expiryFindings(retentionFailures(dir, { requiredDays: 90 }))[0];
  });
  const examples = [...message.matchAll(/`([^`]+)` \((Python|JavaScript|C#|Go|Java)\)/g)];
  assert.equal(examples.length, 5, message);
  const file = { Python: "app/orders.py", JavaScript: "src/orders.js", "C#": "svc/OrderStore.cs", Go: "store/orders.go", Java: "src/main/java/Orders.java" };
  const write = { Python: (e) => `ITEM = {"expires_at": ${e}}\n`, JavaScript: (e) => `export const item = { expires_at: ${e} };\n`, "C#": (e) => `item["expires_at"] = new AttributeValue { N = ${e}.ToString() };\n`, Go: (e) => `item := map[string]any{"expires_at": ${e}}\n`, Java: (e) => `item.put("expires_at", AttributeValue.fromN(String.valueOf(${e})));\n` };
  for (const [, expr, lang] of examples) {
    run({ "terraform/main.tf": ORDERS_TF, [file[lang]]: write[lang](expr) }, (dir) => assert.deepEqual(expiryLines(retentionFailures(dir, { requiredDays: 90 })).filter((l) => !/at or beyond/.test(l)), [], `${lang}: ${expr}`));
  }
});

test("a TTL that is present but disabled is not a finding", () => {
  run(
    {
      "main.tf": `
        resource "aws_dynamodb_table" "callbacks" {
          ttl { attribute_name = "expires_at"  enabled = false }
        }`,
    },
    (dir) => {
      assert.equal(expiryFindings(retentionFailures(dir, { requiredDays: SEVEN_YEARS })).length, 0);
    }
  );
});

// --- the noise this must not make -----------------------------------------
// A lock table, a cache and a rate limiter exist in order to expire. Blocking on one is how a gate
// gets switched off, and terraform's own state plumbing has already cost this project a run.
test("TTL on lock, cache and rate-limit tables is not a finding", () => {
  for (const label of ["terraform_locks", "session_cache", "rate_limit_counters", "idempotency_keys"]) {
    run(
      { "main.tf": `resource "aws_dynamodb_table" "${label}" { ttl { enabled = true } }` },
      (dir) => {
        assert.equal(
          retentionFailures(dir, { requiredDays: SEVEN_YEARS }).failures.length,
          0,
          `${label} should not block`
        );
      }
    );
  }
});

test("a commented-out expiration is not a deleter", () => {
  run(
    {
      "main.tf": `
        resource "aws_s3_bucket_lifecycle_configuration" "callbacks" {
          # rule { expiration { days = 30 } }
        }`,
    },
    (dir) => {
      assert.equal(retentionFailures(dir, { requiredDays: SEVEN_YEARS }).failures.length, 0);
    }
  );
});

test("no expiry anywhere is compliance, not a finding", () => {
  run(
    { "main.tf": `resource "aws_dynamodb_table" "callbacks" { name = "callbacks" }` },
    (dir) => {
      const r = retentionFailures(dir, { requiredDays: SEVEN_YEARS });
      assert.equal(expiryFindings(r).length, 0);
      assert.match(r.advisories.join(" "), /nothing here deletes the records/);
      // and it must not overclaim: surviving the period is a separate question with its own line
      assert.match(r.advisories.join(" "), /reported separately/);
    }
  );
});

// --- the wrong answer this exists to name ---------------------------------
test("a backup window is reported as not being record retention", () => {
  run(
    {
      "main.tf": `resource "aws_rds_cluster" "main" { backup_retention_period = 35 }`,
    },
    (dir) => {
      const r = retentionFailures(dir, { requiredDays: SEVEN_YEARS });
      assert.equal(r.failures.length, 0, "a backup window deletes no records, so it must not block");
      assert.match(r.advisories[0], /not record retention/);
      assert.match(r.advisories[0], /7 year/);
    }
  );
});

// --- Object Lock, the mechanism that actually satisfies this --------------
test("Object Lock long enough is credited; too short is a finding", () => {
  const lock = (years) => ({
    "main.tf": `
      resource "aws_s3_bucket_object_lock_configuration" "callbacks" {
        rule { default_retention { mode = "COMPLIANCE"  years = ${years} } }
      }`,
  });
  run(lock(7), (dir) => {
    const r = retentionFailures(dir, { requiredDays: SEVEN_YEARS });
    assert.equal(r.failures.length, 0);
    assert.match(r.advisories[0], /at least the 7 year/);
  });
  run(lock(1), (dir) => {
    const r = retentionFailures(dir, { requiredDays: SEVEN_YEARS });
    assert.equal(r.failures.length, 1);
    assert.match(r.failures[0], /the period is short/);
  });
});

// --- silence is never a pass ----------------------------------------------
test("a project with no Terraform reports NOT CHECKED rather than passing", () => {
  run({ "index.mjs": "export const x = 1;" }, (dir) => {
    const r = retentionFailures(dir, { requiredDays: SEVEN_YEARS });
    assert.equal(r.failures.length, 0);
    assert.match(r.advisories[0], /NOT CHECKED/);
    assert.match(r.advisories[0], /unverified rather than met/);
  });
});

// --- the false positive this check drew on its own first real run ---------
// `aws_cloudwatch_log_group "eks_cluster"` at 400 days is the EKS control plane's own log group.
// Every cluster ships one, it holds no callbacks, and blocking on it sends a model rewriting
// infrastructure that was correct.
test("a platform log group is not the record store", () => {
  for (const [label, name] of [
    ["eks_cluster", "/aws/eks/webhook-eks/cluster"],
    ["lambda_logs", "/aws/lambda/processor"],
    ["vpc_flow", "/aws/vpc/flow-logs"],
  ]) {
    run(
      {
        "main.tf": `resource "aws_cloudwatch_log_group" "${label}" {
          name = "${name}"
          retention_in_days = 30
        }`,
      },
      (dir) => {
        const r = retentionFailures(dir, { requiredDays: SEVEN_YEARS });
        assert.equal(r.failures.length, 0, `${label} must not block`);
        assert.doesNotMatch(r.advisories.join(" "), new RegExp(label));
      }
    );
  }
});

test("a log group named for the records does block", () => {
  run(
    {
      "main.tf": `resource "aws_cloudwatch_log_group" "callback_audit" {
        name = "/webhook/callbacks"
        retention_in_days = 30
      }`,
    },
    (dir) => {
      const r = retentionFailures(dir, { requiredDays: SEVEN_YEARS });
      assert.equal(r.failures.length, 1);
      assert.match(r.failures[0], /30 day/);
    }
  );
});

test("an ambiguous log group is reported without blocking", () => {
  run(
    {
      "main.tf": `resource "aws_cloudwatch_log_group" "app" {
        name = "/srv/app"
        retention_in_days = 14
      }`,
    },
    (dir) => {
      const r = retentionFailures(dir, { requiredDays: SEVEN_YEARS });
      assert.equal(r.failures.length, 0);
      assert.match(r.advisories.join(" "), /nothing here says whether this holds the records/);
    }
  );
});

// --- AWS Backup, missed on first contact with a real deliverable ----------
// A run kept its records for seven years with an aws_backup_plan whose delete_after came from a
// variable defaulting to 2555, guarded by a validation block refusing anything shorter. This check
// knew only TTLs, lifecycle rules and Object Lock, and told the reader "nothing here establishes it
// either" -- a confident statement about a requirement the project had met.
const BACKUP_PLAN = (days) => ({
  "terraform/variables.tf": `
    variable "backup_retention_days" {
      type    = number
      default = ${days}
    }`,
  "terraform/backup.tf": `
    resource "aws_backup_plan" "events_log" {
      name = "events-log-retention"
      rule {
        rule_name         = "seven-year-retention"
        target_vault_name = aws_backup_vault.events_log.name
        lifecycle { delete_after = var.backup_retention_days }
      }
    }`,
});

test("an AWS Backup plan long enough is credited, through the variable", () => {
  run(BACKUP_PLAN(2555), (dir) => {
    const r = retentionFailures(dir, { requiredDays: SEVEN_YEARS });
    assert.equal(r.failures.length, 0);
    assert.match(r.advisories[0], /AWS Backup plan rule "seven-year-retention"/);
    assert.match(r.advisories[0], /at least the 7 year/);
  });
});

test("an AWS Backup plan that is too short is a finding", () => {
  run(BACKUP_PLAN(90), (dir) => {
    const r = retentionFailures(dir, { requiredDays: SEVEN_YEARS });
    assert.equal(r.failures.length, 1);
    assert.match(r.failures[0], /the period is short/);
  });
});

test("a delete_after that cannot be resolved is reported, never credited", () => {
  run(
    {
      "terraform/backup.tf": `
        resource "aws_backup_plan" "events_log" {
          rule {
            rule_name = "retain"
            lifecycle { delete_after = var.undeclared_somewhere_else }
          }
        }`,
    },
    (dir) => {
      const r = retentionFailures(dir, { requiredDays: SEVEN_YEARS });
      assert.equal(r.failures.length, 0);
      assert.match(r.advisories.join(" "), /could not be resolved/);
      // and it must not claim the period is short when it simply could not read it
      assert.doesNotMatch(r.advisories.join(" "), /shorter than/);
    }
  );
});

test("a vault lock minimum is credited", () => {
  run(
    {
      "terraform/backup.tf": `
        resource "aws_backup_vault_lock_configuration" "events_log" {
          backup_vault_name = "events-log-vault"
          min_retention_days = 2555
        }`,
    },
    (dir) => {
      const r = retentionFailures(dir, { requiredDays: SEVEN_YEARS });
      assert.equal(r.failures.length, 0);
      assert.match(r.advisories.join(" "), /vault lock/);
    }
  );
});

// --- the period, however the task words it --------------------------------
// Measured before this change: 5 of 10 rephrasings recognised. Worse, [^.] let a proximity span run
// through a semicolon and FABRICATE a period from a deployment cadence -- "Keep the log short;
// rotate it every 7 days" produced a 7-day requirement. Inventing one is worse than missing one: it
// switches this check on and has it report against a period the task never stated.
const STATES_A_PERIOD = [
  ["Records are retained for seven years.", SEVEN_YEARS],
  ["Callbacks must be kept for 90 days.", 90],
  ["The system has a 7-year retention period.", SEVEN_YEARS],
  ["Records must remain available for seven years.", SEVEN_YEARS],
  ["We are required to produce any callback for up to seven years.", SEVEN_YEARS],
  ["Nothing may be deleted for at least seven years.", SEVEN_YEARS],
  ["Store every event for six months.", 180],
  ["Keep the audit trail for ninety days.", 90],
  ["Records live for seven years before they may be purged.", SEVEN_YEARS],
  ["Regulatory hold: seven years.", SEVEN_YEARS],
  // Decimals, in every unit, rounded UP: a retention period is a minimum, and rounding down would let
  // a configuration one day short pass. "7.5 years" used to read as no period at all.
  ["Retain audit logs for 7.5 years.", 2738],
  ["The system has a 2.5-year retention period.", 913],
  ["Keep callbacks for 1.5 months.", 45],
  ["Keep callbacks for 2.5 weeks.", 18],
  ["Keep callbacks for 1.5 days.", 2],
];
for (const [task, days] of STATES_A_PERIOD) {
  test(`a retention period survives being rephrased: ${task.slice(0, 40)}`, () => {
    assert.equal(taskRetentionRequirement(task)?.days, days, task);
  });
}

const STATES_NO_PERIOD = [
  "Accept HTTP callbacks and verify signatures.",
  "The provider rotates its signing secret every quarter.",
  "Respond within 200 milliseconds.",
  "Deploy every two weeks.",
  "Remove the feature flag after the launch.",
  // The three that were fabricated before the clause bound was fixed.
  "Keep the log short; rotate it every 7 days.",
  "Keep it lean; deploys go out every 2 weeks.",
  "Store the config in git; review it every 6 months.",
  // A version number is not an amount.
  "Use v1.2 of the API.",
  "Keep the client on v2.5 of the SDK.",
];
for (const task of STATES_NO_PERIOD) {
  test(`no period is invented from: ${task.slice(0, 40)}`, () => {
    assert.equal(taskRetentionRequirement(task), null, task);
  });
}

// The word list was written from one task and stopped at twelve, so "90 days" was read and "ninety
// days" was not. Longest-first alternation keeps "seventeen" from being read as "seven".
test("number words above twelve are read, and longer words win", () => {
  assert.equal(taskRetentionRequirement("Keep it for thirty days")?.days, 30);
  assert.equal(taskRetentionRequirement("Keep it for ninety days")?.days, 90);
  assert.equal(taskRetentionRequirement("Keep it for seventeen days")?.days, 17);
  assert.equal(taskRetentionRequirement("Keep it for seven days")?.days, 7);
});

// --- surviving the period, not just avoiding early expiry -----------------
// Everything above establishes that nothing EXPIRES the records early. That is not the same as the
// records surviving seven years, and the difference is one command. A deliverable declared
// `enable_deletion_protection = true` -- on its load balancer. The aws_db_instance actually holding
// the callbacks had no protection at all, so one `terraform destroy` ended the seven-year record
// while a grep for "deletion_protection" said the project was covered.
const blocks = (r) => r.failures.filter((f) => /can be destroyed/.test(f));

test("a record store with no destroy protection blocks", () => {
  run({ "main.tf": `resource "aws_dynamodb_table" "callbacks" { name = "callbacks" }` }, (dir) => {
    const r = retentionFailures(dir, { requiredDays: SEVEN_YEARS });
    assert.equal(blocks(r).length, 1);
    assert.match(blocks(r)[0], /deletion_protection_enabled = true/);
  });
});

test("protection declared on another resource does not count", () => {
  run(
    {
      "main.tf": `
        resource "aws_lb" "main" { enable_deletion_protection = true }
        resource "aws_db_instance" "webhook" { engine = "postgres" }`,
    },
    (dir) => {
      const r = retentionFailures(dir, { requiredDays: SEVEN_YEARS });
      assert.equal(blocks(r).length, 1);
      assert.match(blocks(r)[0], /RDS store "webhook"/);
    }
  );
});

for (const [label, body] of [
  ["deletion_protection_enabled", `resource "aws_dynamodb_table" "callbacks" { deletion_protection_enabled = true }`],
  ["prevent_destroy", `resource "aws_dynamodb_table" "callbacks" { lifecycle { prevent_destroy = true } }`],
]) {
  test(`${label} counts as protection`, () => {
    run({ "main.tf": body }, (dir) => {
      assert.equal(blocks(retentionFailures(dir, { requiredDays: SEVEN_YEARS })).length, 0);
    });
  });
}

// A bucket nobody can empty is a bucket nobody can destroy, so a COMPLIANCE lock is protection on
// its own. GOVERNANCE is not: it is bypassable by anyone holding s3:BypassGovernanceRetention.
test("a COMPLIANCE-mode Object Lock protects the bucket; GOVERNANCE does not", () => {
  const bucket = (mode) => ({
    "main.tf": `
      resource "aws_s3_bucket" "callback_archive" { bucket = "callbacks" }
      resource "aws_s3_bucket_object_lock_configuration" "callback_archive" {
        bucket = aws_s3_bucket.callback_archive.id
        rule { default_retention { mode = "${mode}"  years = 7 } }
      }`,
  });
  run(bucket("COMPLIANCE"), (dir) => {
    assert.equal(blocks(retentionFailures(dir, { requiredDays: SEVEN_YEARS })).length, 0);
  });
  run(bucket("GOVERNANCE"), (dir) => {
    const r = retentionFailures(dir, { requiredDays: SEVEN_YEARS });
    assert.equal(blocks(r).length, 1);
    assert.match(r.advisories.join(" "), /GOVERNANCE mode/);
    assert.match(r.advisories.join(" "), /s3:BypassGovernanceRetention/);
  });
});

test("force_destroy defeats a prevent_destroy on the same bucket", () => {
  run(
    {
      "main.tf": `
        resource "aws_s3_bucket" "callback_archive" {
          force_destroy = true
          lifecycle { prevent_destroy = true }
        }`,
    },
    (dir) => {
      assert.equal(blocks(retentionFailures(dir, { requiredDays: SEVEN_YEARS })).length, 1);
    }
  );
});

// This BLOCKS, so it fires only on a store whose name says it holds the records. Log and artifact
// buckets are not seven-year archives and demanding prevent_destroy on one is a false block.
for (const label of ["alb_logs", "build_artifacts", "terraform_state", "session_cache"]) {
  test(`an unrelated store is not in scope: ${label}`, () => {
    run({ "main.tf": `resource "aws_s3_bucket" "${label}" { bucket = "x" }` }, (dir) => {
      assert.equal(blocks(retentionFailures(dir, { requiredDays: SEVEN_YEARS })).length, 0, label);
    });
  });
}

test("nothing is checked for durability when the task states no period", () => {
  run({ "main.tf": `resource "aws_dynamodb_table" "callbacks" { name = "x" }` }, (dir) => {
    assert.deepEqual(retentionFailures(dir, {}).failures, []);
  });
});

// Ciphertext without its key is not a record.
test("a deletable KMS key beside a protected store is reported", () => {
  run(
    {
      "main.tf": `
        resource "aws_dynamodb_table" "callbacks" { deletion_protection_enabled = true }
        resource "aws_kms_key" "app" { deletion_window_in_days = 30 }`,
    },
    (dir) => {
      const r = retentionFailures(dir, { requiredDays: SEVEN_YEARS });
      assert.equal(blocks(r).length, 0);
      assert.match(r.advisories.join(" "), /prevent_destroy/);
      assert.match(r.advisories.join(" "), /ciphertext without its key/i);
    }
  );
});

test("a protected KMS key draws no finding", () => {
  run(
    {
      "main.tf": `
        resource "aws_dynamodb_table" "callbacks" { deletion_protection_enabled = true }
        resource "aws_kms_key" "app" { lifecycle { prevent_destroy = true } }`,
    },
    (dir) => {
      const r = retentionFailures(dir, { requiredDays: SEVEN_YEARS });
      assert.equal(blocks(r).length, 0);
      assert.doesNotMatch(r.advisories.join(" "), /KMS key/);
    }
  );
});

// --- a retention period written as an expression --------------------------------------------
//
// The defect these cover: `hclNumber` reads a literal and returns null for anything else, and null
// was treated as "no expiration found". Two graded runs wrote `days = var.retention_days` and
// `days = var.retention_days + 365`, and both were told "nothing here deletes the records — no
// TTL, no lifecycle expiration, no log retention". Parameterising the period is the better
// practice, one variable driving both the Object Lock window and the expiry so the two cannot
// drift, and doing it switched the check off.
import { evalDurationExpr, readDuration } from "./retention.mjs";

const THREE_YEARS = 3 * 365;
const VARS = new Map([["retention_days", "1095"], ["retention_years", "3"], ["no_default", undefined]]);

test("evalDurationExpr: reads the forms a retention period is actually written in", () => {
  const cases = [
    ["1095", 1095],
    ["var.retention_days", 1095],
    ["var.retention_years * 365", 1095],
    ["365 * var.retention_years", 1095],
    ["var.retention_days + 365", 1460],
    ['"90"', 90],
    ["var.retention_days # three years", 1095],
  ];
  for (const [expr, expected] of cases) {
    assert.equal(evalDurationExpr(expr, VARS), expected, expr);
  }
});

test("evalDurationExpr: returns null for what it cannot read, rather than a guess", () => {
  // Each of these must be reported as unreadable by the caller. A number invented here would be
  // worse than no answer: it would be credited as a retention period nobody wrote.
  for (const expr of [
    "var.missing",            // not declared, or declared with no default
    "local.retention",        // not a variable
    "max(var.retention_days, 90)",
    "var.strict ? 2555 : 90",
    "var.retention_days - 30",
    "var.retention_days / 2",
    "",
  ]) {
    assert.equal(evalDurationExpr(expr, VARS), null, expr);
  }
});

test("readDuration: absent, unreadable and resolved are three different answers", () => {
  assert.deepEqual(readDuration("rule {}", ["days"], VARS), { state: "absent" });

  const unreadable = readDuration("days = local.whatever", ["days"], VARS);
  assert.equal(unreadable.state, "unreadable");
  assert.equal(unreadable.expression, "local.whatever", "the expression is quoted back to the reader");

  assert.deepEqual(readDuration("days = var.retention_days", ["days"], VARS), {
    state: "resolved",
    attr: "days",
    days: 1095,
  });
});

const parameterised = (expr) => ({
  "terraform/main.tf": `
variable "retention_days" { default = 1095 }
variable "retention_years" { default = 3 }
resource "aws_s3_bucket" "audit_archive" { bucket = "audit-archive" }
resource "aws_s3_bucket_lifecycle_configuration" "audit_archive" {
  rule {
    id     = "expire"
    status = "Enabled"
    expiration { days = ${expr} }
  }
}
`,
});

test("a parameterised S3 expiration is read, not reported as no retention at all", () => {
  for (const expr of ["var.retention_days", "var.retention_years * 365", "365 * var.retention_years"]) {
    run(parameterised(expr), (dir) => {
      const r = checkRetention(dir, { requiredDays: THREE_YEARS });
      assert.equal(r.deleters.length, 1, expr);
      assert.equal(r.deleters[0].horizonDays, 1095, expr);
      const { failures, advisories } = retentionFailures(dir, { requiredDays: THREE_YEARS });
      assert.deepEqual(expiryFindings({ failures }), [], `${expr} meets the requirement`);
      assert.ok(
        !advisories.some((a) => /nothing here deletes the records/.test(a)),
        `${expr} must not be reported as having no retention`
      );
    });
  }
});

test("an expiration shorter than the requirement is still caught when written as a variable", () => {
  // The fix must not only stop the false negative; the rule has to keep working through it.
  run(
    {
      "terraform/main.tf": `
variable "retention_days" { default = 30 }
resource "aws_s3_bucket" "audit_archive" { bucket = "audit-archive" }
resource "aws_s3_bucket_lifecycle_configuration" "audit_archive" {
  rule { id = "expire" status = "Enabled" expiration { days = var.retention_days } }
}
`,
    },
    (dir) => {
      const r = retentionFailures(dir, { requiredDays: THREE_YEARS });
      assert.equal(expiryFindings(r).length, 1);
      assert.match(expiryFindings(r)[0], /destroys records before/);
    }
  );
});

test("an unreadable expiration is reported and never blocks", () => {
  // The direction that matters. A deleter with a null horizon blocks, so an expression this cannot
  // parse must not become one -- blocking a correct configuration over an unparsed expression
  // destroys working code, which is worse than the silence it replaced.
  run(
    {
      "terraform/main.tf": `
variable "retention_days" {}
resource "aws_s3_bucket" "audit_archive" { bucket = "audit-archive" }
resource "aws_s3_bucket_lifecycle_configuration" "audit_archive" {
  rule { id = "expire" status = "Enabled" expiration { days = var.retention_days } }
}
`,
    },
    (dir) => {
      const report = checkRetention(dir, { requiredDays: THREE_YEARS });
      assert.deepEqual(report.deleters, [], "an unreadable expiry is not a deleter");
      assert.equal(report.unnamed.length, 1, "it is reported");
      assert.equal(report.unnamed[0].horizonDays, null);

      const r = retentionFailures(dir, { requiredDays: THREE_YEARS });
      assert.deepEqual(expiryFindings(r), [], "and never blocks");
      assert.ok(
        r.advisories.some((a) => /could not be established here/.test(a)),
        "the reader is told the period could not be read, not that there is none"
      );
      assert.ok(
        !r.advisories.some((a) => /nothing here deletes the records/.test(a)),
        "unreadable must not be reported as absent"
      );
    }
  );
});

test("a parameterised Object Lock window is credited", () => {
  run(
    {
      "terraform/main.tf": `
variable "retention_years" { default = 3 }
resource "aws_s3_bucket_object_lock_configuration" "audit_archive" {
  bucket = "audit-archive"
  rule { default_retention { mode = "COMPLIANCE" years = var.retention_years } }
}
`,
    },
    (dir) => {
      const r = checkRetention(dir, { requiredDays: THREE_YEARS });
      assert.equal(r.credits.length, 1);
      assert.equal(r.credits[0].horizonDays, 1095);
    }
  );
});

test("an expiry that meets the requirement is stated, not reported as no retention", () => {
  // Latent before parameterised periods parsed: with no expiry finding and no advisory, the
  // fallback sentence claimed nothing deleted the records about a configuration that deletes them
  // on the requested schedule. A literal reaches it too.
  run(
    {
      "terraform/main.tf": `
resource "aws_s3_bucket" "audit_archive" { bucket = "audit-archive" }
resource "aws_s3_bucket_lifecycle_configuration" "audit_archive" {
  rule { id = "expire" status = "Enabled" expiration { days = 1095 } }
}
`,
    },
    (dir) => {
      const r = retentionFailures(dir, { requiredDays: THREE_YEARS });
      assert.deepEqual(expiryFindings(r), []);
      assert.ok(
        !r.advisories.some((a) => /nothing here deletes the records/.test(a)),
        "it deletes them, on the requested schedule"
      );
      assert.ok(r.advisories.some((a) => /at or beyond the 3 year\(s\)/.test(a)));
    }
  );
});

// From the review of the change: three ways a TTL read as long enough could expire records sooner.
test("a conditional expiry, a pydantic default, or a constant assigned twice is not read as long enough", () => {
  const blocks = (files, why) =>
    run({ "terraform/main.tf": ORDERS_TF, ...files }, (dir) => {
      const f = expiryFindings(retentionFailures(dir, { requiredDays: 90 }));
      assert.equal(f.length, 1, `${why}: ${f.join("\n")}`);
    });
  // Each offset of a conditional was summed: one day or 90 read as 91.
  blocks({ "app/orders.py": 'from datetime import datetime, timedelta\nITEM = {"expires_at": int((datetime.now() + (timedelta(days=1) if trial else timedelta(days=90))).timestamp())}\n' }, "python conditional");
  blocks({ "svc/Orders.cs": 'item["expires_at"] = new AttributeValue { N = (trial ? DateTimeOffset.UtcNow.AddDays(1) : DateTimeOffset.UtcNow.AddDays(90)).ToUnixTimeSeconds().ToString() };\n' }, "C# ternary");
  blocks({ "src/orders.js": "export const item = { expires_at: Math.floor(Date.now() / 1000) + (trial ? 86400 : 90 * 86400) };\n" }, "JS ternary");
  // A trailing comment's offset was summed with the code's.
  blocks({ "svc/Orders.cs": 'item["expires_at"] = new AttributeValue { N = DateTimeOffset.UtcNow.AddDays(1).ToUnixTimeSeconds().ToString() }; // was .AddDays(90)\n' }, "trailing comment");
  // A pydantic field whose default is the expiry is a write, and here a 30-day one.
  blocks({ "app/orders.py": NINETY["app/orders.py"], "app/model.py": "from pydantic import BaseModel, Field\nimport time\n\n\nclass Order(BaseModel):\n    expires_at: int = Field(default_factory=lambda: int(time.time()) + 30 * 86400)\n" }, "pydantic default_factory");
  // A name assigned 90 in one place and 1 in another is not a constant; a keyword argument is not one either.
  blocks({ "app/orders.py": "import time\n\n\ndef retention():\n    days = 90\n    return days\n\n\ndef item(order_id):\n    days = 1\n    expires_at = int(time.time()) + days * 86400\n    return {\"order_id\": order_id, \"expires_at\": expires_at}\n" }, "constant assigned twice");
  // Chained offsets in one expression are still one horizon, and pass.
  run({ "terraform/main.tf": ORDERS_TF, "svc/Orders.cs": 'item["expires_at"] = new AttributeValue { N = DateTimeOffset.UtcNow.AddDays(90).AddHours(1).ToUnixTimeSeconds().ToString() };\n' }, (dir) =>
    assert.deepEqual(expiryFindings(retentionFailures(dir, { requiredDays: 90 })), [])
  );
});

// From the review of the second commit: an unreadable term after the offset was dropped, and a write
// through a constant key was not seen.
test("an offset with an unreadable term after it is not established, and a constant key is a write", () => {
  for (const tail of [" - SKEW", " - cfg.grace_seconds", " + extra"]) {
    run({ "terraform/main.tf": ORDERS_TF, "app/orders.py": `import time\nITEM = {"expires_at": int(time.time()) + 90 * 86400${tail}}\n` }, (dir) => {
      const f = expiryFindings(retentionFailures(dir, { requiredDays: 90 }));
      assert.equal(f.length, 1, tail);
      assert.match(f[0], /deletes items on a horizon this check could not establish/, tail);
    });
  }
  // The wrapper's own closing bracket, and a method call after it, are not left over.
  run({ "terraform/main.tf": ORDERS_TF, "app/orders.py": 'import time\nITEM = {"expires_at": str(int(time.time() + 90 * 86400))}\n' }, (dir) => assert.deepEqual(expiryFindings(retentionFailures(dir, { requiredDays: 90 })), []));
  // A one-day write through a constant key, beside a 90-day literal one.
  const keyed = {
    "terraform/main.tf": ORDERS_TF,
    "app/keys.py": 'TTL_ATTR = "expires_at"\n',
    "app/orders.py": NINETY["app/orders.py"],
    "app/trial.py": 'import time\nfrom app.keys import TTL_ATTR\nITEM = {"order_id": "t", TTL_ATTR: int(time.time()) + 86400}\n',
  };
  run(keyed, (dir) => {
    const f = expiryFindings(retentionFailures(dir, { requiredDays: 90 }));
    assert.equal(f.length, 1, JSON.stringify(f));
    assert.match(f[0], /items expire 1 day\(s\) after they are written, by `expires_at` as the application writes it \(.*app\/trial\.py:3/);
  });
  for (const write of ["item[TTL_ATTR] = Math.floor(Date.now() / 1000) + 86400;", "const item = { [TTL_ATTR]: Math.floor(Date.now() / 1000) + 86400 };"]) {
    run({ ...keyed, "app/trial.py": undefined, "src/trial.js": `const TTL_ATTR = "expires_at";\n${write}\n` }, (dir) =>
      assert.match(expiryFindings(retentionFailures(dir, { requiredDays: 90 })).join("\n"), /items expire 1 day\(s\)/, write)
    );
  }
});

// From the review round 2. The reader looked for offsets it knows inside an expression and ignored
// the rest, so each form it had not been told about was read as whatever it recognised in it. The
// whole expression is parsed now, and anything left over is not established.
test("every expiry is read whole: an offset subtracted, bounded, assigned twice or held under a qualified key", () => {
  // [writes, "1" for one day, or null for not established]
  const py = (expr) => ({ "app/orders.py": `import time\nfrom datetime import datetime, timedelta\nITEM = {"expires_at": ${expr}}\n` });
  const cases = [
    [py("int((datetime.now() + timedelta(days=90) - timedelta(days=89)).timestamp())"), 1],
    [py("int((datetime.now() + timedelta(days=90) - grace).timestamp())"), null],
    [py("int(min(datetime.now() + timedelta(days=90), cap).timestamp())"), null],
    [{ "svc/Orders.cs": 'item["expires_at"] = new AttributeValue { N = DateTimeOffset.UtcNow.AddDays(90).Subtract(TimeSpan.FromDays(89)).ToUnixTimeSeconds().ToString() };\n' }, 1],
    [{ "src/main/java/Orders.java": 'item.put("expires_at", AttributeValue.fromN(String.valueOf(Instant.now().plus(90, ChronoUnit.DAYS).minus(89, ChronoUnit.DAYS).getEpochSecond())));\n' }, 1],
    [py("int(-grace + time.time() + 90 * 86400)"), null],
    [{ "app/orders.py": 'from datetime import datetime, timedelta\n\n\ndef item(trial):\n    if trial:\n        exp = datetime.now() + timedelta(days=1)\n    else:\n        exp = datetime.now() + timedelta(days=90)\n    return {"expires_at": int(exp.timestamp())}\n' }, null],
    [{ "app/orders.py": 'import time\n\n\ndef item(trial):\n    if trial:\n        exp = int(time.time()) + 86400\n    else:\n        exp = int(time.time()) + 90 * 86400\n    return {"expires_at": exp}\n' }, null],
    [{ "app/orders.py": 'import time\n\n\ndef item():\n    exp = int(time.time()) + 90 * 86400\n    exp -= 89 * 86400\n    return {"expires_at": exp}\n' }, null],
    [{ "app/keys.py": 'TTL_ATTR = "expires_at"\n', "app/orders.py": 'import time\nfrom app import keys\nA = {"expires_at": int(time.time()) + 90 * 86400}\nB = {"order_id": "t", keys.TTL_ATTR: int(time.time()) + 86400}\n' }, 1],
    [{ "app/Keys.cs": 'public static class Keys { public const string Ttl = "expires_at"; }\n', "svc/Orders.cs": 'item["expires_at"] = new AttributeValue { N = DateTimeOffset.UtcNow.AddDays(90).ToUnixTimeSeconds().ToString() };\nitem[Keys.Ttl] = new AttributeValue { N = DateTimeOffset.UtcNow.AddDays(1).ToUnixTimeSeconds().ToString() };\n' }, 1],
    // Read right already.
    [{ "svc/Orders.cs": 'item["expires_at"] = new AttributeValue { N = DateTimeOffset.UtcNow.AddDays(90).AddDays(-89).ToUnixTimeSeconds().ToString() };\n' }, 1],
    [{ "app/keys.py": 'TTL_ATTR = "expires_at"\n', "app/orders.py": 'import time\nfrom app.keys import TTL_ATTR\nITEM = {TTL_ATTR: int(time.time()) + 90 * 86400}\n' }, 90],
  ];
  for (const [files, days] of cases) {
    run({ "terraform/main.tf": ORDERS_TF, ...files }, (dir) => {
      const f = expiryFindings(retentionFailures(dir, { requiredDays: 90 }));
      const shown = JSON.stringify(files).slice(0, 160);
      if (days === 90) assert.deepEqual(f, [], shown);
      else if (days === null) assert.match(f[0] ?? "", /deletes items on a horizon this check could not establish/, shown);
      else assert.match(f[0] ?? "", new RegExp(`items expire ${days} day\\(s\\) after they are written`), shown);
      assert.equal(f.length, days === 90 ? 0 : 1, shown);
    });
  }
});

// From the reviewer's comments on the grammar, and the neighbours found running them: text dropped
// before the parser saw it, and two calls that are not the current time.
test("nothing is dropped before the expression is parsed, and every assignment of the attribute is a write", () => {
  const ninety = 'import time\nA = {"expires_at": int(time.time()) + 90 * 86400}\n';
  const cases = [
    [{ "app/a.py": ninety, "app/b.py": "import time\n\n\ndef f(order):\n    order.expires_at = int(time.time()) + 30 * 86400\n" }, 30],
    [{ "app/a.py": 'import time\nA = {\n    "expires_at": int(time.time())\n    + 90\n    * 86400\n}\n' }, 90],
    [{ "app/a.py": 'import time\nA = {\n    "expires_at": int(time.time()) + 90 * 86400\n    - 89 * 86400\n}\n' }, 1],
    [{ "app/a.py": 'import time\nA = {\n    "expires_at": int(time.time()) + 90 * 86400\n    if keep else 5\n}\n' }, null],
    [{ "app/a.py": 'import time\nA = {"expires_at": int(time.time()) + 90 * 86400 // 90}\n' }, 1],
    [{ "app/a.py": 'import time\nitem = {"expires_at": int(time.time()) + 90 * 86400}\nitem["expires_at"] -= 89 * 86400\n' }, null],
    [{ "app/a.py": ninety, "app/b.py": "def f(order):\n    order.expires_at -= 89 * 86400\n" }, null],
    [{ "app/a.py": 'import datetime\nfrom datetime import timedelta\nA = {"expires_at": int((datetime.datetime.utcfromtimestamp(0) + timedelta(days=90)).timestamp())}\n' }, null],
    [{ "src/a.js": "export const i = { expires_at: Math.floor((performance.now() + 90 * 86400 * 1000) / 1000) };\n" }, null],
    // A statement ends at its line in Python, whatever the next one starts with.
    [{ "app/a.py": 'import time\n\n\ndef f(item, x):\n    item["expires_at"] = int(time.time()) + 90 * 86400\n    if x:\n        return item\n' }, 90],
    // A chain broken before its dots, and a block comment that holds another offset.
    [{ "svc/O.cs": 'item["expires_at"] = new AttributeValue { N = DateTimeOffset.UtcNow\n    .AddDays(90) /* was\n * .AddDays(1) */\n    .ToUnixTimeSeconds().ToString() };\n' }, 90],
  ];
  for (const [files, days] of cases) {
    run({ "terraform/main.tf": ORDERS_TF, ...files }, (dir) => {
      const f = expiryFindings(retentionFailures(dir, { requiredDays: 90 }));
      const shown = JSON.stringify(files).slice(0, 200);
      assert.equal(f.length, days === 90 ? 0 : 1, `${shown}: ${f.join("\n")}`);
      if (days === null) assert.match(f[0], /deletes items on a horizon this check could not establish/, shown);
      else if (days !== 90) assert.match(f[0], new RegExp(`items expire ${days} day\\(s\\) after they are written`), shown);
    });
  }
});

// From the reviewer's comment on 10af670: a line that only looked like a function's start (`if (x) {`)
// dropped the assignments above it, and so did a callback's.
test("a variable is read only when everything in the file gives it one value", () => {
  const js = (body) => ({ "src/a.js": body });
  const D1 = "Math.floor(Date.now() / 1000) + 86400";
  const D90 = "Math.floor(Date.now() / 1000) + 90 * 86400";
  const py = (body) => ({ "app/a.py": `import time\n\n\n${body}` });
  const P90 = "int(time.time()) + 90 * 86400";
  const cases = [
    [js(`let exp = ${D1};\nif (!paid) {\n  exp = ${D90};\n}\nitem.put("expires_at", exp);\n`), null],
    [js(`let exp = ${D1};\nfor (const p of plans) {\n  exp = ${D90};\n  item.put("expires_at", exp);\n}\n`), null],
    [js(`let exp = ${D1};\nitems.forEach((item) => {\n  if (item.paid) exp = ${D90};\n  item.put("expires_at", exp);\n});\n`), null],
    [js(`function f(item) {\n  let exp = ${D1};\n  function g() {\n    exp = ${D90};\n    item.put("expires_at", exp);\n  }\n}\n`), null],
    [js(`switch (plan) {\n  case "trial":\n    exp = ${D1};\n}\nwhile (more()) {\n  exp = ${D90};\n}\nitem.put("expires_at", exp);\n`), null],
    [js(`let [exp, other] = pick();\nif (x) {\n  exp = ${D90};\n}\nitem.put("expires_at", exp);\n`), null],
    [{ "src/main/java/O.java": 'long exp = Instant.now().plus(1, ChronoUnit.DAYS).getEpochSecond();\nif (paid) {\n  exp = Instant.now().plus(90, ChronoUnit.DAYS).getEpochSecond();\n}\nitem.put("expires_at", exp);\n' }, null],
    // A parameter, a loop variable and an unpacked name are not the assignment elsewhere in the file.
    [py(`def keep():\n    exp = ${P90}\n    return exp\n\n\ndef item(exp):\n    return {"expires_at": exp}\n`), null],
    [py(`def item(exp: int, n: int = 1) -> dict:\n    if n:\n        exp = ${P90}\n    return {"expires_at": exp}\n`), null],
    [py(`def item(rows):\n    exp = ${P90}\n    for exp in rows:\n        pass\n    return {"expires_at": exp}\n`), null],
    [py(`def item():\n    exp = ${P90}\n    exp, n = trial()\n    return {"expires_at": exp}\n`), null],
    [py(`def item():\n    exp = ${P90}\n    n, exp = trial()\n    return {"expires_at": exp}\n`), null],
    [js(`const exp = ${D90};\nconst save = exp => item.put("expires_at", exp);\n`), null],
    [{ "svc/O.cs": 'class O {\n  void A() { var exp = DateTimeOffset.UtcNow.AddDays(90).ToUnixTimeSeconds(); }\n  void B(long exp)\n  {\n    item["expires_at"] = exp;\n  }\n}\n' }, null],
    [js(`const exp = ${D90};\nfor (const exp of rows) {\n  item.put("expires_at", exp);\n}\n`), null],
    [js(`const exp = ${D90};\nfor (const [k, exp] of rows) {\n  item.put("expires_at", exp);\n}\n`), null],
    [{ "main.go": 'package main\n\nfunc f() {\n\texp := time.Now().Add(90 * 24 * time.Hour).Unix()\n\tfor _, exp := range rows {\n\t\titem["expires_at"] = exp\n\t}\n}\n' }, null],
    [js(`const exp = ${D90};\n({ exp } = pick());\nitem.put("expires_at", exp);\n`), null],
    [py(`def item():\n    exp = ${P90}\n    with later() as exp:\n        return {"expires_at": exp}\n`), null],
    [{ "svc/P.cs": 'var exp = DateTimeOffset.UtcNow.AddDays(90).ToUnixTimeSeconds();\nforeach (var exp in rows) {\n  item["expires_at"] = exp;\n}\n' }, null],
    // One value, once or twice.
    [py(`def item():\n    exp = ${P90}\n    return {"expires_at": exp}\n`), 90],
    [py(`def a():\n    exp = ${P90}\n    return {"expires_at": exp}\n\n\ndef b():\n    exp = ${P90}\n    return {"expires_at": exp}\n`), 90],
    [js(`const exp = ${D90};\nif (exp) {\n  item.put("expires_at", exp);\n}\n`), 90],
    [js(`const exp = ${D90};\nfor (const row of rows) {\n  row.put("expires_at", exp);\n}\n`), 90],
    [js(`const exp = ${D90};\nsave(item, exp);\nconst other = 5;\nitem.put("expires_at", exp);\n`), 90],
    [py(`def item(rows):\n    exp = ${P90}\n    log(exp, 5)\n    for row in rows:\n        save({"expires_at": exp})\n`), 90],
  ];
  for (const [files, days] of cases) {
    run({ "terraform/main.tf": ORDERS_TF, ...files }, (dir) => {
      const f = expiryFindings(retentionFailures(dir, { requiredDays: 90 }));
      const shown = JSON.stringify(files).slice(0, 260);
      assert.equal(f.length, days === 90 ? 0 : 1, `${shown}: ${f.join("\n")}`);
      if (days === null) assert.match(f[0], /deletes items on a horizon this check could not establish/, shown);
    });
  }
});

test("a file of one mention repeated is read in no time", () => {
  for (const t of ["exp,", "(a,", "for exp ", "a, ", "{exp,", "(", "x ", "exp = ", "exp", "for (exp ", "expires_at: (", "expires_at: 1,\n", "expires_at = exp\n", "'expires_at': \"a", "expires_at: 1\n+\n", "expires_at:\n\n\n\n", "A = 1\n", 'const K = "expires_at";\nf(K);\n', "/* expires_at: 1 ", "expires_at -= 1\n", 'f("expires_at", 1);\n', '"SET expires_at",\n', '{"#e": "expires_at"}, ', "`", "= /", "= /[", '["expires_at", ', '"SET ', "SET expires_at = "]) {
    run({ "terraform/main.tf": ORDERS_TF, "src/a.js": `let exp = Math.floor(Date.now() / 1000) + 90 * 86400;\nitem.put("expires_at", exp);\n${t.repeat(Math.floor(300_000 / t.length))}\n` }, (dir) => {
      const started = Date.now();
      retentionFailures(dir, { requiredDays: 90 });
      assert.ok(Date.now() - started < 10_000, `${t}: ${Date.now() - started} ms`);
    });
  }
});

// From the reviewer's comments on 3abc10b.
test("a constant of a parameter's name, a model's field, no expiry at all, and a file too large to read", () => {
  const W = 'import time\nA = {"expires_at": int(time.time()) + 90 * 86400}\n';
  const field = (line) => ({ "app/a.py": W, "app/model.py": `class Order:\n    ${line}\n` });
  const big = (first, n = 150_000) => ({ "app/a.py": W, "app/big.py": `${first}\n${"# x\n".repeat(n)}` });
  const cases = [
    [{ "app/a.py": 'import time\ndays = 90\n\n\ndef item(days):\n    return {"expires_at": int(time.time()) + days * 86400}\n' }, null],
    [{ "app/a.py": 'import time\ndays = 90\n\n\ndef item(days):\n    secs = days * 86400\n    return {"expires_at": int(time.time()) + secs}\n' }, null],
    [{ "app/a.py": 'import time\ndays = 90\n\n\ndef items():\n    return [{"expires_at": int(time.time()) + days * 86400} for days in (1, 90)]\n' }, null],
    [{ "app/a.py": 'import time\nDAYS = 90\nSECS = DAYS * 86400\n\n\ndef item(order_id):\n    return {"order_id": order_id, "expires_at": int(time.time()) + SECS}\n' }, 90],
    // Declared, not written.
    [field("expires_at: Optional[int] = None"), 90],
    [field("expires_at: int | None = None"), 90],
    [field("expires_at = Column(Integer)"), 90],
    [field('expires_at = sa.Column("expires_at", sa.BigInteger(), nullable=True)'), 90],
    [field("expires_at: Mapped[int] = mapped_column(Integer, nullable=True)"), 90],
    [field("expires_at = NumberAttribute(null=True)"), 90],
    [field("expires_at = models.DateTimeField()"), 90],
    [field('expires_at: int = Field(..., description="epoch seconds")'), 90],
    [{ "app/a.py": W, "src/o.ts": "export interface Order {\n  expires_at: number | null;\n}\n" }, 90],
    [{ "app/a.py": W, "src/o.ts": "export interface Order {\n  expires_at: undefined | number;\n}\n" }, 90],
    [{ "app/a.py": W, "src/o.js": "export const order = { expires_at: null };\n" }, 90],
    // A field that sets a value, or may, is a write.
    [field("expires_at = Column(Integer, default=lambda: int(time.time()) + 86400)"), null],
    [field("expires_at = Column(Integer, ColumnDefault(one_day))"), null],
    [field("expires_at = Column(Integer, onupdate=one_day)"), null],
    [field("expires_at = NumberAttribute(default_for_new=one_day)"), null],
    [field("expires_at = models.DateTimeField(auto_now_add=True)"), null],
    [field("expires_at: int = Field(one_day())"), null],
    [field("expires_at: int = Field(default=None)"), 90],
    [field("expires_at: int = Field(default_factory=lambda: int(time.time()) + 30 * 86400)"), 30],
    // Nothing but a declaration is no write.
    [{ "app/model.py": "class Order:\n    expires_at: Optional[int] = None\n" }, null],
    // Read though it is over the size the other checks read; past 8 MB, only whether it mentions it.
    [big('import time\nB = {"expires_at": int(time.time()) + 86400}'), 1],
    [big('LABELS = ["expires_at"]'), 90],
    [big("x = 1"), 90],
    [big('LABELS = ["expires_at"]', 2_200_000), null],
    [big("x = 1", 2_200_000), 90],
    // A name defined in one is a key in the rest.
    [{ ...big('TTL_ATTR = "expires_at"'), "app/b.py": "import time\nfrom app.big import TTL_ATTR\nB = {TTL_ATTR: int(time.time()) + 86400}\n" }, 1],
  ];
  for (const [files, days] of cases) {
    run({ "terraform/main.tf": ORDERS_TF, ...files }, (dir) => {
      const f = expiryFindings(retentionFailures(dir, { requiredDays: 90 }));
      const shown = JSON.stringify(files).slice(0, 260);
      assert.equal(f.length, days === 90 ? 0 : 1, `${shown}: ${f.join("\n")}`);
      if (days === null) assert.match(f[0], /deletes items on a horizon this check could not establish/, shown);
      else if (days !== 90) assert.match(f[0], new RegExp(`items expire ${days} day\\(s\\) after they are written`), shown);
    });
  }
  // A link to nothing holds no write.
  run({ "terraform/main.tf": ORDERS_TF, "app/a.py": W }, (dir) => {
    symlinkSync(path.join(dir, "gone.py"), path.join(dir, "app", "link.py"));
    assert.deepEqual(expiryFindings(retentionFailures(dir, { requiredDays: 90 })), []);
  });
});

// From the reviewer's comment on 1cf0fab: a sessions table that expires by the same attribute name.
test("a short write that may be another table's is not said to destroy these records, and has a way out", () => {
  const sessions = (attr) => `\nresource "aws_dynamodb_table" "sessions" {\n  name = "sessions"\n  hash_key = "id"\n  ttl {\n    attribute_name = "${attr}"\n    enabled = true\n  }\n}\n`;
  const orders = 'import time\n\n\ndef order(o):\n    return {"order_id": o, "expires_at": int(time.time()) + 90 * 86400}\n';
  const session = (attr, n = 3600) => `import time\n\n\ndef session(i):\n    return {"id": i, "${attr}": int(time.time()) + ${n}}\n`;
  const check = (tf, files) => run({ "terraform/main.tf": ORDERS_TF + tf, "app/orders.py": orders, ...files }, (dir) => expiryFindings(retentionFailures(dir, { requiredDays: 90 })));
  const shared = check(sessions("expires_at"), { "app/sessions.py": session("expires_at") });
  assert.equal(shared.length, 1);
  assert.match(shared[0], /deletes items on a horizon this check could not establish — the shortest write of `expires_at` expires an item after .* and table "sessions" expires by an attribute of the same name\. .* give each table's TTL an attribute name of its own/);
  assert.doesNotMatch(shared[0], /destroys records/);
  // Named apart, as the finding says: clear.
  assert.deepEqual(check(sessions("session_expiry"), { "app/sessions.py": session("session_expiry") }), []);
  // Shared, and every write long enough: clear.
  assert.deepEqual(check(sessions("expires_at"), { "app/sessions.py": session("expires_at", 91 * 86400) }), []);
  // No other table has it: the write is taken for this table's, and the finding says what it counts.
  const alone = check("", { "app/sessions.py": session("expires_at") });
  assert.match(alone[0], /destroys records before .* Every write of `expires_at` in the project's source counts/);
});

// From the reviewer's comments on 97cbd10: NaN and Infinity are not shorter than anything, so both
// passed, and a name every object has was a unit, or threw.
test("a number that is not finite, or a unit that is not one, gives no horizon", () => {
  const py = (e) => ({ "app/a.py": `import time\nfrom datetime import datetime, timedelta\nN = 1e999\nA = {"expires_at": ${e}}\n` });
  for (const files of [
    py("int(time.time()) + 1e999"),
    py("int(time.time()) + N"),
    py("int(time.time()) + 1e200 * 1e200"),
    py("int((datetime.now() + timedelta(constructor=1)).timestamp())"),
    py("int((datetime.now() + timedelta(__proto__=1)).timestamp())"),
    py("int((datetime.now() + timedelta(toString=1)).timestamp())"),
    { "src/main/java/O.java": 'item.put("expires_at", Instant.now().plus(1, ChronoUnit.constructor).getEpochSecond());\n' },
    { "src/main/java/O.java": 'item.put("expires_at", Instant.now().constructor(1).getEpochSecond());\n' },
  ]) {
    run({ "terraform/main.tf": ORDERS_TF, ...files }, (dir) => {
      const f = expiryFindings(retentionFailures(dir, { requiredDays: 90 }));
      assert.equal(f.length, 1, JSON.stringify(files));
      assert.match(f[0], /deletes items on a horizon this check could not establish/, JSON.stringify(files));
    });
  }
});

// From the reviewer's comments on 0b208bb.
test("a short TTL names the writes that are short, and an unread attribute_name says how to clear it", () => {
  const write = (n) => `import time\nA = {"expires_at": int(time.time()) + ${n} * 86400}\n`;
  const find = (tf, files) => run({ "terraform/main.tf": tf, ...files }, (dir) => expiryFindings(retentionFailures(dir, { requiredDays: 90 })));
  const [short] = find(ORDERS_TF, { "app/a.py": write(90), "app/b.py": write(30), "app/c.py": write(30), "app/d.py": write(45) });
  assert.match(short, /items expire 30 day\(s\) .* \(app\/b\.py:2, app\/c\.py:2\)/);
  const unread = (value) => ORDERS_TF.replace('"expires_at"', value);
  for (const value of ["local.ttl_attr", "var.ttl_attr", '"${var.prefix}_expires"', '"${local.ttl_attr}"']) {
    const [f] = find(unread(value), { "app/a.py": write(90) });
    assert.match(f, /could not establish — its attribute_name could not be read.* write `attribute_name` in the `ttl` block as a string, or as a variable with a default/);
    assert.doesNotMatch(f, /int\(time\.time\(\)\)/);
  }
  // As it says.
  assert.deepEqual(find(ORDERS_TF, { "app/a.py": write(90) }), []);
  assert.deepEqual(find(`variable "ttl_attr" {\n  default = "expires_at"\n}\n${unread("var.ttl_attr")}`, { "app/a.py": write(90) }), []);
});

// From the reviewer's comment on 570c59f, and its neighbours: a constant, or a variable, given another
// value some way the reader did not look for.
test("a name changed in any way after its first value is not read as that value", () => {
  const py = (m) => ({ "app/a.py": `import time\ndays = 90\n${m}\nITEM = {"expires_at": int(time.time()) + days * 86400}\n` });
  const js = (m) => ({ "src/a.js": `let days = 90;\n${m}\nexport const i = { expires_at: Math.floor(Date.now() / 1000) + days * 86400 };\n` });
  const held = (m) => ({ "app/a.py": `import time\nexp = int(time.time()) + 90 * 86400\n${m}\nITEM = {"expires_at": exp}\n` });
  const D90 = "Math.floor(Date.now() / 1000) + 90 * 86400";
  const changed = [
    ...["days -= 89", "days *= 0", "days //= 90", "days **= 0", "days >>= 5", "if trial: days = 1", "f((days := 1))", "from limits import days", "from limits import (\n    other,\n    days,\n)", "def days():\n    return 1"].map(py),
    ...["days++;", "--days;", "if (trial) days = 1;", "days ??= 1;", "days &&= 1;", "days >>>= 5;", "foo(); days = 1;", 'import { x, days } from "./l";'].map(js),
    ...["exp //= 90", "exp -= 5", "if trial: exp = 5"].map(held),
    { "src/a.js": `let exp = ${D90};\n--exp;\nitem.put("expires_at", exp);\n` },
    { "src/a.js": `let exp = ${D90}\n  - 89 * 86400 + grace;\nitem.put("expires_at", exp);\n` },
    { "svc/a.cs": 'int days = 90;\nFoo(out days);\nitem["expires_at"] = new AttributeValue { N = DateTimeOffset.UtcNow.AddDays(days).ToUnixTimeSeconds().ToString() };\n' },
    { "main.go": 'days := 90\nparse(&days)\nitem["expires_at"] = time.Now().AddDate(0, 0, days).Unix()\n' },
    { "src/main/java/O.java": 'class O {\n  int days = 90;\n  void t() { this.days = 1; }\n  void p() { item.put("expires_at", Instant.now().plus(days, ChronoUnit.DAYS).getEpochSecond()); }\n}\n' },
  ];
  const read = [
    py(""),
    py("if days <= 5 or days == 3: pass"),
    py("log(level=1, days=days)"),
    js("if (days >= 3) foo(days);"),
    { "src/a.js": "const days = 45\n  + 45;\nexport const i = { expires_at: Math.floor(Date.now() / 1000) + days * 86400 };\n" },
    { "app/a.py": 'import time\nfrom datetime import datetime, timedelta\ndays = 90\nITEM = {"expires_at": int((datetime.now() + timedelta(days=days)).timestamp())}\n' },
    { "src/main/java/O.java": 'class O {\n  private static final int DAYS = 90;\n  void p() { item.put("expires_at", Instant.now().plus(DAYS, ChronoUnit.DAYS).getEpochSecond()); }\n}\n' },
  ];
  const find = (files) => run({ "terraform/main.tf": ORDERS_TF, ...files }, (dir) => expiryFindings(retentionFailures(dir, { requiredDays: 90 })));
  for (const files of changed) assert.match(find(files)[0] ?? "", /deletes items on a horizon this check could not establish/, JSON.stringify(files));
  for (const files of read) assert.deepEqual(find(files), [], JSON.stringify(files));
  // A value that goes on to the next line is the whole of it.
  assert.match(find({ "src/a.js": "let days = 90\n  - 89;\nexport const i = { expires_at: Math.floor(Date.now() / 1000) + days * 86400 };\n" })[0], /items expire 1 day\(s\)/);
});

// From the fifth review, and the reviewer's comments on 4c0be19: which text is a write.
const KEPT_90 = { "app/orders.py": 'import time\n\n\ndef put(table, o):\n    table.put_item(Item={"order_id": o, "expires_at": int(time.time()) + 90 * 86400})\n' };
const expiry = (files, opts = {}) => run({ "terraform/main.tf": ORDERS_TF, ...files }, (dir) => expiryFindings(retentionFailures(dir, { requiredDays: 90, ...opts })));
const notEstablished = (files, how) => {
  const f = expiry(files);
  assert.equal(f.length, 1, `${how ?? JSON.stringify(files)}: ${f.join("\n")}`);
  assert.match(f[0], /deletes items on a horizon this check could not establish/, how ?? JSON.stringify(files));
};
const keptIn = (files, how) => assert.deepEqual(expiry(files), [], how ?? JSON.stringify(files));

test("text that is not code is not a write, and code beside it is", () => {
  const WRITE = '{"expires_at": int(time.time()) + 90 * 86400}';
  for (const files of [
    { "app/a.py": `"""item = ${WRITE}"""\nimport time\n` },
    { "app/a.py": `import time\n\n\ndef f():\n    """Writes\n\n    item = ${WRITE}\n    """\n    return 1\n` },
    { "app/a.py": `import time\nHELP = 'item = ${WRITE}'\n` },
    { "src/a.js": "const help = `item = { expires_at: Math.floor(Date.now() / 1000) + 90 * 86400 }`;\n" },
    { "src/a.ts": 'const help = "expires_at: Math.floor(Date.now() / 1000) + 90 * 86400";\n' },
    { "src/main/java/A.java": 'class A {\n  String help = """\n    "expires_at": Instant.now().plus(90, ChronoUnit.DAYS).getEpochSecond()\n    """;\n}\n' },
    { "main.go": "package main\n\nvar help = `item[\"expires_at\"] = time.Now().AddDate(0, 0, 90).Unix()`\n" },
  ]) notEstablished(files);
  // A short one in a docstring is not a write either, and a constant in one is not the constant.
  keptIn({ ...KEPT_90, "app/a.py": '"""item = {"expires_at": int(time.time()) + 86400}"""\n' });
  notEstablished({ "app/a.py": 'import time\nfrom limits import *\n\n\ndef f():\n    """\n    days = 90\n    """\n    return {"expires_at": int(time.time()) + days * 86400}\n' });
  // What follows a string, a regular expression with a quote in it, or an apostrophe, is still code.
  const short = "const b = { expires_at: Math.floor(Date.now() / 1000) + 86400 };\n";
  for (const first of ["const r = /[`'\"]/;\n", "const r = x.replace(/`/g, '');\n", "const t = `a ${b} c`;\n", "// don't\n", "const s = 'it\\'s';\n", "const d = a / b / c; const q = '`';\n"]) {
    assert.match(expiry({ ...KEPT_90, "src/b.js": first + short })[0] ?? "", /items expire 1 day\(s\)/, first);
  }
  assert.match(expiry({ ...KEPT_90, "app/b.py": `import time\nX = """a"""\nY = r"\\d'"\nITEM = {"expires_at": int(time.time()) + 86400}\n` })[0] ?? "", /items expire 1 day\(s\)/);
});

test("the attribute's name in quotes, in a form not read, leaves the horizon not established; a read does not", () => {
  const py = (b) => ({ ...KEPT_90, "app/b.py": `import time\n${b}\n` });
  const js = (b) => ({ ...KEPT_90, "src/b.js": `${b}\n` });
  const java = (b) => ({ ...KEPT_90, "src/main/java/B.java": `class B {\n  void f() {\n    ${b}\n  }\n}\n` });
  for (const files of [
    py('table.update_item(Key=k, UpdateExpression="SET #e = :e", ExpressionAttributeNames={"#e": "expires_at"}, ExpressionAttributeValues={":e": int(time.time()) + 86400})'),
    py('names = {"#e": "expires_at"}\ntable.update_item(Key=k, UpdateExpression="SET #e = :e", ExpressionAttributeNames=names)'),
    js('await c.send(new UpdateCommand({ Key: k, UpdateExpression: "SET #e = :e", ExpressionAttributeNames: { "#e": "expires_at" }, ExpressionAttributeValues: { ":e": 1 } }));'),
    py('table.update_item(Key=k, UpdateExpression="SET expires_at = :e", ExpressionAttributeValues={":e": 1})'),
    py('table.update_item(Key=k, UpdateExpression="set #s = :s, expires_at = :e", ExpressionAttributeValues=v)'),
    py('table.update_item(Key=k, UpdateExpression="SET #s = :s, " "expires_at = :e", ExpressionAttributeValues=v)'),
    py('table.update_item(Key=k, UpdateExpression="ADD expires_at :n", ExpressionAttributeValues=v)'),
    js("const u = { UpdateExpression: `SET expires_at = :e` };"),
    py('client.execute_statement(Statement="""UPDATE "orders" SET expires_at=? WHERE order_id=?""", Parameters=p)'),
    py('b.setdefault("expires_at", int(time.time()) + 86400)'),
    py('setattr(o, "expires_at", int(time.time()) + 86400)'),
    py('d = dict([("expires_at", int(time.time()) + 86400)])'),
    py('d = write(field="expires_at", value=1)'),
    java('Map.of("expires_at", AttributeValue.fromN("1"));'),
    java('m.putIfAbsent("expires_at", v);'),
    { ...KEPT_90, "svc/B.cs": 'd.TryAdd("expires_at", v);\n' },
    js('Object.assign(o, Object.fromEntries([["expires_at", 1]]));'),
    js('Reflect.set(o, "expires_at", 1);'),
  ]) notEstablished(files);
  for (const files of [
    py('x = row.get("expires_at")\ny = row["expires_at"]\nz = getattr(row, "expires_at", None)'),
    py('table.scan(FilterExpression="#e > :now", ExpressionAttributeNames={"#e": "expires_at"}, ExpressionAttributeValues={":now": now})'),
    py('names = {"#e": "expires_at"}\ntable.scan(FilterExpression="#e > :now", ExpressionAttributeNames=names)'),
    py('table.query(KeyConditionExpression="pk = :p", FilterExpression="expires_at > :now", ExpressionAttributeValues=v)'),
    py('table.scan(FilterExpression=Attr("expires_at").gt(now))'),
    py('client.update_time_to_live(TableName="t", TimeToLiveSpecification={"Enabled": True, "AttributeName": "expires_at"})'),
    py('if "expires_at" in row: print("expires_at", row)'),
    py('FIELDS = ["order_id", "expires_at"]\nNAMES = ("order_id", "expires_at")\nS = {"order_id", "expires_at"}'),
    py('logger.info("expires_at is set on the item")\nraise ValueError("set expires_at before saving")'),
    py('def f():\n    """SET expires_at = :e is what the writer does."""\n    return 1'),
    js('const e = row["expires_at"]; if ("expires_at" in row) delete row["expires_at"];'),
    js('await c.send(new QueryCommand({ FilterExpression: "#e > :n", ExpressionAttributeNames: { "#e": "expires_at" } }));'),
    java('long e = Long.parseLong(item.get("expires_at").n());'),
    // A name a mapper gives the attribute is the limit docs/checks.md states.
    { ...KEPT_90, "svc/B.cs": 'class B {\n  [DynamoDBProperty("expires_at")]\n  public long Expiry { get; set; }\n}\n' },
    java('@DynamoDbAttribute("expires_at") public Long getExpiry() { return e; }'),
    py('class M(BaseModel):\n    expiry: int = Field(alias="expires_at")\n\n\nclass O(Model):\n    expiry = NumberAttribute(attr_name="expires_at")'),
    { ...KEPT_90, "main.go": "package main\n\ntype O struct {\n\tExpiry int64 `dynamodbav:\"expires_at\"`\n}\n" },
  ]) keptIn(files);
});

test("a mention in a language this does not read leaves the horizon not established", () => {
  for (const [file, text] of [
    ["src/main/kotlin/B.kt", 'fun f(m: MutableMap<String, Any>) {\n  m["expires_at"] = now + 86400\n}\n'],
    ["src/b.rs", 'fn f() { item.insert("expires_at".into(), AttributeValue::N(x)); }\n'],
    ["src/B.scala", 'val m = Map("expires_at" -> x)\n'],
    ["app/b.rb", "item = { expires_at: Time.now.to_i + 86400 }\n"],
    ["src/b.php", "<?php\n$item['expires_at'] = time() + 86400;\n"],
    ["lib/b.ex", 'item = %{"expires_at" => x}\n'],
  ]) {
    notEstablished({ ...KEPT_90, [file]: text }, file);
    // Another name, or one in a comment, is not a mention.
    keptIn({ ...KEPT_90, [file]: text.replaceAll("expires_at", "expires_at_ms") }, file);
  }
  keptIn({ ...KEPT_90, "src/b.rs": "// expires_at is written elsewhere\nfn f() {}\n" });
  keptIn({ ...KEPT_90, "src/test/kotlin/BTest.kt": 'val m = mapOf("expires_at" to 1)\n' });
  keptIn({ ...KEPT_90, "deploy/ttl.sh": 'aws dynamodb update-time-to-live --table-name t --time-to-live-specification "Enabled=true,AttributeName=expires_at"\n' });
  // .mts and .cts are JavaScript, and read.
  for (const ext of ["mts", "cts"]) {
    assert.match(expiry({ ...KEPT_90, [`src/b.${ext}`]: "export const i = { expires_at: Math.floor(Date.now() / 1000) + 86400 };\n" })[0] ?? "", /items expire 1 day\(s\)/);
    keptIn({ ...KEPT_90, [`src/b.${ext}`]: "export const i = { expires_at: Math.floor(Date.now() / 1000) + 91 * 86400 };\n" });
  }
});

test("a shift of months is the fewest days it can be, and 30 each where the task says months", () => {
  const cs = (e) => ({ "svc/O.cs": `item["expires_at"] = new AttributeValue { N = DateTimeOffset.UtcNow.${e}.ToUnixTimeSeconds().ToString() };\n` });
  const days = (e, opts) => /items expire ([\d.]+) day/.exec(expiry(cs(e), opts)[0] ?? "")?.[1] ?? null;
  assert.equal(days("AddMonths(3)"), "89");
  assert.equal(days("AddMonths(1)"), "28");
  assert.equal(days("AddMonths(2)"), "59");
  assert.equal(days("AddMonths(4).AddMonths(-1)"), "89");
  assert.deepEqual(expiry(cs("AddMonths(4)")), []);
  assert.deepEqual(expiry(cs("AddMonths(3).AddDays(1)")), []);
  assert.deepEqual(expiry(cs("AddMonths(3)"), { months: true }), []);
  assert.equal(days("AddMonths(2)", { months: true }), "60");
  assert.match(expiry({ "main.go": 'item["expires_at"] = time.Now().AddDate(0, 3, 0).Unix()\n' })[0], /items expire 89 day/);
  assert.match(expiry({ "src/main/java/O.java": 'item.put("expires_at", Instant.now().plus(3, ChronoUnit.MONTHS).getEpochSecond());\n' })[0], /items expire 89 day/);
  notEstablished(cs("AddMonths(2.5)"));
  assert.equal(taskRetentionRequirement("Records are retained for 3 months.")?.months, true);
  assert.equal(taskRetentionRequirement("Records are retained for 90 days.")?.months, false);
});

test("a file too large to read is searched for the name a part at a time", () => {
  const filler = "# x\n".repeat(2_200_000);
  notEstablished({ ...KEPT_90, "app/big.py": `${filler}B = {"expires_at": 1}\n` }, "at the end");
  keptIn({ ...KEPT_90, "app/big.py": `${filler}B = {"expires_on": 1}\n` }, "not in it");
  // Across the edge of a part.
  notEstablished({ ...KEPT_90, "app/big.py": `${"#".repeat(1024 * 1024 - 5)}expires_at\n${filler}` }, "across parts");
});

// From the reviewer's comments on cf2710e: reads taken for writes, and a name that is not a constant's.
test("a read of the attribute, or a local that holds one, is not a write", () => {
  const py = (b) => ({ ...KEPT_90, "app/b.py": `import time\n${b}\n` });
  const js = (b) => ({ ...KEPT_90, "src/b.js": `${b}\n` });
  for (const files of [
    py('if item["expires_at"]:\n    pass'),
    py('while row["expires_at"]: pass\nx = {1: 2}[0] if row["expires_at"] else 3'),
    js('const e = cond ? row["expires_at"] : 0;'),
    { ...KEPT_90, "svc/B.cs": 'var e = cond ? row["expires_at"] : zero;\n' },
    py('expires_at = int(row["expires_at"])'),
    py('expires_at = item.get("expires_at")\nexpires_at = item.get("expires_at", 0)'),
    py("expires_at = order.expires_at"),
    js("const expires_at = Number(row.expires_at);"),
    js('const e = a ? expires_at : b;'),
    py("def f(expires_at: int = now):\n    return expires_at"),
    py("def f(order, expires_at=None, n=1):\n    return expires_at"),
    js("function f(expires_at = now) { return expires_at; }"),
  ]) keptIn(files);
  // The forms that are writes still are.
  for (const files of [
    py('item["expires_at"] = int(time.time()) + 86400'),
    py('b = {"expires_at": int(time.time()) + 86400}'),
    js('const b = { ["expires_at"]: Math.floor(Date.now() / 1000) + 86400 };'),
    js('const b = { a: 1, ["expires_at"]: Math.floor(Date.now() / 1000) + 86400 };'),
    py("expires_at = int(time.time()) + 86400\nput(expires_at)"),
    py("b = dict(expires_at=int(time.time()) + 86400)"),
    py("order.expires_at = int(time.time()) + 86400"),
  ]) assert.match(expiry(files)[0] ?? "", /items expire 1 day\(s\)/, JSON.stringify(files));
  // A read that is changed on its way is not one.
  for (const b of ['expires_at = int(row["expires_at"]) - 89 * 86400', 'order.expires_at = min(order.expires_at, soon)', 'item["expires_at"] = row["expires_at"] - 5']) notEstablished(py(b));
});

test("a variable that holds the name counts where it is in scope, and a constant everywhere", () => {
  const schema = { "app/schema.py": 'def ttl():\n    name = "expires_at"\n    return name\n' };
  keptIn({ ...KEPT_90, ...schema, "app/user.py": "def user(name, email):\n    u = {name: email}\n    save(name)\n    return User(name=name)\n" });
  keptIn({ ...KEPT_90, ...schema, "src/u.js": "export const u = (name) => ({ name: name, id: 1 });\n" });
  for (const files of [
    { "app/b.py": 'import time\nname = "expires_at"\nb = {name: int(time.time()) + 86400}\n' },
    { ...schema, "app/b.py": "import time\nfrom app.schema import name\nb = {name: int(time.time()) + 86400}\n" },
    { ...schema, "app/b.py": "import time\nfrom app.schema import (\n    other,\n    name,\n)\nb = {name: int(time.time()) + 86400}\n" },
    { ...schema, "app/b.py": "import time\nfrom app import schema\nb = {schema.name: int(time.time()) + 86400}\n" },
    { "app/keys.py": 'TTL_ATTR = "expires_at"\n', "app/b.py": "import time\nb = {TTL_ATTR: int(time.time()) + 86400}\n" },
    { "src/keys.js": 'export const TTL_ATTR = "expires_at";\n', "src/b.js": "const b = { [TTL_ATTR]: Math.floor(Date.now() / 1000) + 86400 };\n" },
  ]) assert.match(expiry({ ...KEPT_90, ...files })[0] ?? "", /items expire 1 day\(s\)/, JSON.stringify(files));
});

test("a mention in a language this does not read is named by the line it is on", () => {
  assert.match(expiry({ ...KEPT_90, "app/b.rb": "# expires_at is set here\n# and here\n\nitem = { expires_at: x }\n" })[0], /app\/b\.rb:4 mentions/);
});

// From the sixth review: a lower-case name for the attribute, in another file; a default written by a
// shorthand property; and reads that were writes.
const oneDay = (files, how) => {
  const f = expiry({ ...KEPT_90, ...files });
  assert.match(f[0] ?? "", /items expire 1 day\(s\)|deletes items on a horizon this check could not establish/, how ?? JSON.stringify(files));
};
const PY_DAY = "int(time.time()) + 86400";
const JS_DAY = "Math.floor(Date.now() / 1000) + 86400";

test("a name for the attribute counts in another file, however it is written", () => {
  const goKey = { "k.go": 'package p\n\nconst ttlAttr = "expires_at"\n' };
  const pyKey = { "k.py": 'ttl_attr = "expires_at"\n' };
  const jsKey = { "src/k.js": 'export const ttlKey = "expires_at";\n' };
  for (const files of [
    { ...goKey, "b.go": "package p\n\nfunc f() {\n\tm := map[string]int64{ttlAttr: time.Now().AddDate(0, 0, 1).Unix()}\n}\n" },
    { ...goKey, "b.go": "package p\n\nfunc f() {\n\titem[ttlAttr] = time.Now().AddDate(0, 0, 1).Unix()\n}\n" },
    { "k.go": 'package p\n\nvar name = "expires_at"\n', "b.go": "package p\n\nfunc f() {\n\titem[name] = time.Now().AddDate(0, 0, 1).Unix()\n}\n" },
    { ...pyKey, "b.py": `import time\nfrom k import *\nb = {ttl_attr: ${PY_DAY}}\n` },
    { "k.py": 'name = "expires_at"\n', "b.py": `import time\nfrom k import *\nb = {name: ${PY_DAY}}\n` },
    { ...pyKey, "b.py": `import time\nimport k as kk\nb = {kk.ttl_attr: ${PY_DAY}}\n` },
    { "pkg/__init__.py": 'ttl_attr = "expires_at"\n', "b.py": `import time\nimport pkg\nb = {pkg.ttl_attr: ${PY_DAY}}\n` },
    { "k.py": 'class Config:\n    ttl_attr = "expires_at"\n', "b.py": `import time\nfrom k import Config\nc = Config()\nb = {c.ttl_attr: ${PY_DAY}}\n` },
    { "b.py": `import time\n\n\nclass R:\n    def __init__(self):\n        self.ttl_attr = "expires_at"\n\n    def put(self):\n        return {self.ttl_attr: ${PY_DAY}}\n` },
    { ...jsKey, "src/b.js": `import * as K from "./k.js";\nexport const b = { [K.ttlKey]: ${JS_DAY} };\n` },
    { ...jsKey, "src/b.js": `import { ttlKey as k } from "./k.js";\nexport const b = { [k]: ${JS_DAY} };\n` },
    { "src/k.js": 'export const TTL_KEY = "expires_at";\n', "src/b.js": `import { TTL_KEY as k } from "./k.js";\nexport const b = { [k]: ${JS_DAY} };\n` },
    { "src/k.js": 'export const TTL_KEY = "expires_at";\n', "src/b.ts": `import {\n  OTHER,\n  TTL_KEY as ttl,\n} from "./k.js";\nitem[ttl] = ${JS_DAY};\n` },
    { "k.py": 'TTL_ATTR = "expires_at"\n', "b.py": `import time\nfrom k import TTL_ATTR as T\nb = {T: ${PY_DAY}}\n` },
    { ...pyKey, "b.py": "import k\nwrite(item, k.ttl_attr, 1)\n" },
    { ...jsKey, "src/b.js": 'import { ttlKey } from "./k.js";\nReflect.set(o, ttlKey, 1);\n' },
  ]) oneDay(files);
  // The same keys, used to read, or written at 90.
  for (const files of [
    { ...goKey, "b.go": "package p\n\nfunc f() {\n\tm := map[string]int64{ttlAttr: time.Now().AddDate(0, 0, 90).Unix()}\n}\n" },
    { ...pyKey, "b.py": "import k as kk\nx = row[kk.ttl_attr]\ny = row.get(kk.ttl_attr)\n" },
    { ...jsKey, "src/b.js": `import { ttlKey as k } from "./k.js";\nexport const b = { [k]: Math.floor(Date.now() / 1000) + 90 * 86400 };\n` },
    { ...jsKey, "src/b.ts": "interface O {\n  ttlKey: string;\n}\nconst o = { ttlKey: 5 };\nf({ ttlKey: 1 });\n" },
    { "k.py": 'name = "expires_at"\n', "b.py": "u = {name: email}\nU(name=name)\nname: str = 1\n" },
    { "src/k.js": 'const name = "expires_at";\n', "src/b.js": "setForm({ ...form, [name]: value });\n" },
    { "src/k.js": 'import { ttlKey as k } from "./c.js";\n', "src/c.js": 'export const ttlKey = "expires_at";\n', "src/b.js": "const m = { [k]: 1, k: 2 };\n" },
  ]) keptIn({ ...KEPT_90, ...files });
});

test("a parameter's default that is a time, and a shorthand property, are writes", () => {
  for (const files of [
    { "src/b.js": `export const put = (id, expires_at = ${JS_DAY}) => save({ id, expires_at });\n` },
    { "src/b.js": `function put(id, expires_at = ${JS_DAY}) {\n  return save({ id, expires_at });\n}\n` },
    { "src/b.ts": `class R {\n  put(id: string, expires_at: number = ${JS_DAY}): Promise<void> {\n    return save({ id, expires_at });\n  }\n}\n` },
    { "src/b.js": "export const put = (id, expires_at) => save({ id, expires_at });\n" },
    { "src/b.js": `const f = (o = { expires_at: ${JS_DAY} }) => save(o);\n` },
    { "src/b.js": `rows.map((r) => ({ ...r, expires_at: ${JS_DAY} }));\n` },
    { "src/b.js": `const o = { a: { expires_at: ${JS_DAY} } };\n` },
    { "src/b.js": `const { a } = save({ expires_at: ${JS_DAY} });\n` },
    { "src/b.js": `const p = c ? put({ expires_at: ${JS_DAY} }) : { a: 1 };\nconst q = c ? put({ expires_at: ${JS_DAY} }) : y => y;\n` },
    { "src/b.js": `if (put({ expires_at: ${JS_DAY} })) {\n  done();\n}\n` },
    { "src/b.js": `put({ expires_at: ${JS_DAY} })\n{\n  done();\n}\n` },
    { "src/b.js": `const expires_at = ${JS_DAY};\nsave({ id, expires_at });\n` },
    { "src/b.js": `let expires_at;\nif (x) expires_at = soon();\nsave({ expires_at, id });\n` },
    { "app/b.py": `import time\n\n\ndef put(i, expires_at=${PY_DAY}):\n    save({"id": i, "expires_at": expires_at})\n` },
  ]) oneDay(files);
  for (const files of [
    { "src/b.js": "export const put = (id, expires_at = Math.floor(Date.now() / 1000) + 90 * 86400) => log(id);\n" },
    { "src/b.js": "const expires_at = Math.floor(Date.now() / 1000) + 90 * 86400;\nsave({ id, expires_at });\n" },
    { "src/b.js": "const { id, expires_at } = row;\nlet { expires_at: e } = row;\nshow(id);\n" },
    { "src/b.js": "const f = ({ expires_at: e }) => e;\nconst { Item: { expires_at: x } } = r;\n" },
    { "src/b.js": "for (const { id, expires_at } of rows) show(id);\nrows.map(({ id, expires_at }) => id);\nrows.map(({ expires_at }, i) => i);\nfunction f({ expires_at }) { return 1; }\n" },
    { "src/b.js": 'import { id, expires_at } from "./fields.js";\nexport { id };\n' },
    { "src/b.tsx": "export const V = ({ expires_at }: P) => <td title={expires_at}>{expires_at}</td>;\n" },
    { "src/b.ts": "enum Field { id, expires_at }\n" },
    { "src/b.js": "const expires_at = Number(row.expires_at);\nres.json({ id, expires_at });\n" },
  ]) keptIn({ ...KEPT_90, ...files });
});

test("a read of the attribute through an item, or with a fallback, is not a write", () => {
  const py = (b) => ({ ...KEPT_90, "app/b.py": `import time\n${b}\n` });
  const js = (b) => ({ ...KEPT_90, "src/b.js": `${b}\n` });
  for (const files of [
    py('expires_at = r["Item"]["expires_at"]["N"]'),
    py('expires_at = int(r["Items"][0]["expires_at"]["N"])'),
    py('expires_at = row.get("expires_at") or 0'),
    py('expires_at = r.get("Item", {}).get("expires_at")'),
    js("const expires_at = item?.expires_at ?? 0;"),
    js('const expires_at = r.Item?.["expires_at"]?.N ?? null;'),
    js("const expires_at = Number(r.Item.expires_at.N || 0);"),
  ]) keptIn(files);
  for (const files of [
    py('expires_at = r["Item"]["expires_at"]["N"] - 5'),
    py(`expires_at = row.get("expires_at") or ${PY_DAY}`),
    js(`const expires_at = item?.expires_at ?? ${JS_DAY};`),
    js("const expires_at = Math.min(item.expires_at, soon);"),
  ]) notEstablished(files);
});

test("a file too large to read is searched for every name of the attribute", () => {
  const filler = "# x\n".repeat(2_200_000);
  notEstablished({ ...KEPT_90, "k.py": 'ttl_attr = "expires_at"\n', "app/big.py": `from k import ttl_attr\n${filler}B = {ttl_attr: 1}\n` });
  notEstablished({ ...KEPT_90, "limits.py": 'name = "expires_at"\n', "app/big.py": `from limits import name\n${filler}B = {name: 1}\n` });
  keptIn({ ...KEPT_90, "limits.py": 'name = "expires_at"\n', "app/big.py": `${filler}B = {name: 1}\n` });
  keptIn({ ...KEPT_90, "k.py": 'ttl_attr = "expires_at"\n', "app/big.py": `${filler}B = {other: 1}\n` });
});

// From the reviewer's comment on 0b78df9. The gate is exit 3 on such a directory; the check says it too.
test("a directory that cannot be listed leaves the horizon not established, unless git ignores it", { skip: process.getuid?.() === 0 && "root reads every directory" }, () => {
  const hidden = { "hidden/b.py": 'import time\nB = {"expires_at": int(time.time()) + 86400}\n' };
  const find = (files, git) =>
    run({ "terraform/main.tf": ORDERS_TF, ...KEPT_90, ...hidden, ...files }, (dir) => {
      if (git) for (const a of [["init", "-q"], ["add", "-A"]]) spawnSync("git", ["-C", dir, ...a]);
      chmodSync(path.join(dir, "hidden"), 0o000);
      try {
        return expiryFindings(retentionFailures(dir, { requiredDays: 90 }));
      } finally {
        chmodSync(path.join(dir, "hidden"), 0o755);
      }
    });
  for (const git of [false, true]) assert.match(find({}, git)[0] ?? "", /could not establish — hidden\/ could not be read/);
  assert.deepEqual(find({ ".gitignore": "hidden/\n" }, true), []);
});

// From the seventh review: a row read by taking it apart; a keyword argument taken for a variable; an
// alias that is imported on.
const JS_90 = "Math.floor(Date.now() / 1000) + 90 * 86400";

test("a name taken from an object is a read of it, where what it is put in is written shorthand", () => {
  for (const b of [
    "const { id, expires_at } = row;\nexport const a = { id, expires_at };",
    "export function a(row) {\n  const { id, expires_at } = row;\n  return { id, expires_at };\n}",
    "export async function a(req, res) {\n  const { Item: { expires_at } } = await get(req.id);\n  res.json({ expires_at });\n}",
    "export const a = ({ id, expires_at }) => ({ id, expires_at });",
    "export function a({ id, expires_at }) {\n  return { id, expires_at };\n}",
    "class R {\n  a({ id, expires_at }) {\n    return { id, expires_at };\n  }\n}",
    "export const a = async ({ Item: { id, expires_at } }, other) => ({ id, expires_at });",
    "export const a = rows.map(({ id, expires_at }) => ({ id, expires_at }));",
    "for (const { id, expires_at } of rows) out.push({ id, expires_at });",
    "const { id, expires_at = null } = row;\nexport const a = { id, expires_at };",
    "const { id, expires_at: exp } = row;\nexport const a = { id, expires_at: exp };",
    "const { id, expires_at } = row;\nexport const a = { id, expires_at: expires_at };",
    "const { id, expires_at } = row;\ncopy.expires_at = expires_at;",
    "let expires_at;\n({ id, expires_at } = row);\nexport const a = { id, expires_at };",
    "export const a = ({ id, expires_at } = {}) => ({ id, expires_at });",
    // Beside the writer in the same file.
    `export const a = ({ id, expires_at }) => ({ id, expires_at });\nexport function w(id) {\n  const expires_at = ${JS_90};\n  put({ id, expires_at });\n}`,
  ]) keptIn({ ...KEPT_90, "src/b.js": `${b}\n` });
  for (const b of [
    "export function a(row: Row) {\n  const { id, expires_at }: Row = row;\n  return { id, expires_at };\n}",
    "export const a = ({ id, expires_at }: Row): Out => ({ id, expires_at });",
    "export function a({ id, expires_at }: { id: string; expires_at: number }): Out {\n  return { id, expires_at };\n}",
  ]) keptIn({ ...KEPT_90, "src/b.ts": `${b}\n` });
  // The object it is taken from is written where it is built, and a default is.
  for (const b of [
    `export const a = ({ id, expires_at }) => put({ id, expires_at });\na({ id: 1, expires_at: ${JS_DAY} });`,
    `const { id, expires_at = ${JS_DAY} } = row;\nput({ id, expires_at });`,
    `export function a({ id, expires_at = ${JS_DAY} }) {\n  put({ id, expires_at });\n}`,
    `export const a = ({ id, expires_at = soon() }) => put({ id, expires_at });`,
    `const { Item: { id } = { expires_at: ${JS_DAY} } } = row;`,
    "export function a(id, expires_at) {\n  put({ id, expires_at });\n}",
    "export const a = (id, expires_at) => put({ id, expires_at });",
    "export const a = (expires_at) => put({ expires_at });\nexport const r = ({ expires_at }) => ({ expires_at });",
    "export const a = (id = f(), expires_at) => put({ expires_at });\nexport const r = ({ expires_at }) => ({ expires_at });",
    "const { ttl: expires_at } = compute();\nput({ id, expires_at });",
    "const { ttl: [expires_at] } = compute();\nput({ expires_at });\nconst { id, expires_at: x } = row;",
    "const { ttl: [expires_at] } = compute();\nput({ expires_at });\nfor (const { expires_at } of rows) show({ expires_at });",
    "const [id, expires_at] = compute();\nput({ id, expires_at });\nfor (const { expires_at } of rows) show({ expires_at });",
    'import { expires_at } from "./limits.js";\nput({ id, expires_at });',
    'const { expires_at } = require("./limits.js");\nput({ id, expires_at });',
    'const { expires_at } = await import("./limits.js");\nput({ id, expires_at });',
    "const { expires_at } = row;\nput({ id, expires_at: expires_at + 5 });",
    "let { expires_at } = row;\nexpires_at -= 89 * 86400;\nput({ id, expires_at });",
    `let { expires_at } = row;\nexpires_at = ${JS_DAY};\nput({ id, expires_at });`,
    `export const a = ({ id, expires_at }) => ({ id, expires_at });\nexport function w(id) {\n  const expires_at = ${JS_DAY};\n  put({ id, expires_at });\n}`,
  ]) oneDay({ "src/b.js": `${b}\n` }, b);
});

test("an argument, and a parameter's default, do not name the attribute in another file", () => {
  const u = { "app/u.py": "def u(attribute_name):\n    return q(attribute_name)\n" };
  for (const files of [
    { ...u, "app/t.py": 'class M:\n    ttl = TimeToLive(attribute_name="expires_at")\n' },
    { ...u, "app/t.py": 'enable(\n    table="t",\n    attribute_name="expires_at",\n)\n' },
    { "app/u.py": "def u(ttl_key):\n    return q(ttl_key)\n", "app/t.py": 'def r(row, ttl_key="expires_at"):\n    return row[ttl_key]\n' },
    { "src/u.js": "export const u = (ttlKey) => q(ttlKey);\n", "src/t.js": 'export const r = (row, ttlKey = "expires_at") => row[ttlKey];\n' },
    { "src/u.js": "export const u = (ttlKey) => q(ttlKey);\n", "src/t.js": 'export function r(row, { ttlKey = "expires_at" } = {}) {\n  return row[ttlKey];\n}\n' },
  ]) keptIn({ ...KEPT_90, ...files });
  for (const files of [
    // In its own function it does.
    { "app/t.py": `import time\n\n\ndef w(item, ttl_key="expires_at"):\n    item[ttl_key] = ${PY_DAY}\n` },
    { "src/t.js": `export const w = (item, ttlKey = "expires_at") => {\n  item[ttlKey] = ${JS_DAY};\n};\n` },
    { "src/t.js": `export function w(item, { ttlKey = "expires_at" } = {}) {\n  item[ttlKey] = ${JS_DAY};\n}\n` },
    { "app/t.py": 'def w(item, v, ttl_key="expires_at"):\n    helper(item, ttl_key, v)\n' },
    { "src/t.js": 'export const w = (item, v, ttlKey = "expires_at") => helper(item, ttlKey, v);\n' },
    // Where it becomes a property, the property has the name.
    { "app/t.py": 'class K:\n    def __init__(self, ttl_key="expires_at"):\n        self.ttl_key = ttl_key\n', "app/b.py": `import time\nb = {cfg.ttl_key: ${PY_DAY}}\n` },
    { "src/t.ts": 'export class K {\n  constructor(readonly ttlKey = "expires_at") {}\n}\n', "src/b.ts": `item[cfg.ttlKey] = ${JS_DAY};\n` },
    { "src/T.cs": 'public record Keys(string TtlKey = "expires_at");\n', "src/B.cs": "item[keys.TtlKey] = DateTimeOffset.UtcNow.AddDays(1).ToUnixTimeSeconds();\n" },
    // Handed to a call that is not known to name a table's attribute.
    { "app/t.py": 'TABLE = Table(ttl_key="expires_at")\n' },
    // An assignment, in brackets or not, still counts.
    { "app/t.py": 'class K:\n    ttl_key = "expires_at"\n', "app/b.py": `import time\nfrom t import K\nb = {K.ttl_key: ${PY_DAY}}\n` },
    { "app/t.py": 'if (ttl_key := "expires_at"):\n    pass\n', "app/b.py": `import time\nfrom t import ttl_key\nb = {ttl_key: ${PY_DAY}}\n` },
  ]) oneDay(files);
});

test("an alias counts where it is imported from the file that gives it, and a renamed import in its own", () => {
  const jsKey = { "src/k.js": 'export const TTL_KEY = "expires_at";\n' };
  const pyKey = { "k.py": 'TTL_KEY = "expires_at"\n' };
  const index = { ...jsKey, "src/m.js": 'export { TTL_KEY as ttlName } from "./k.js";\n' };
  const m = { ...pyKey, "m.py": "from k import TTL_KEY as tk\n" };
  const js = (day) => [
    { ...index, "src/b.js": `import { ttlName } from "./m.js";\nitem[ttlName] = ${day};\n` },
    { ...index, "src/b.js": `import { ttlName as z } from "./m.js";\nexport const b = { [z]: ${day} };\n` },
    { ...index, "src/b.js": `import * as M from "./m.js";\nexport const b = { [M.ttlName]: ${day} };\n` },
    { ...index, "src/b.js": `const { ttlName } = require("./m");\nexport const b = { [ttlName]: ${day} };\n` },
    { ...jsKey, "src/m/index.js": 'export { TTL_KEY as ttlName } from "../k.js";\n', "src/b.js": `import * as M from "./m";\nitem[M.ttlName] = ${day};\n` },
    { ...jsKey, "src/m.js": 'import { TTL_KEY as ttlName } from "./k.js";\nexport { ttlName };\n', "src/b.js": `import { ttlName } from "./m.js";\nitem[ttlName] = ${day};\n` },
    { "src/k.js": 'const ttlKey = "expires_at";\nmodule.exports = { ttlKey };\n'.replace("module.exports = { ttlKey };\n", "export { ttlKey };\n"), "src/b.js": `const { ttlKey: k } = require("./k.js");\nexport const b = { [k]: ${day} };\n` },
    { ...jsKey, "src/b.js": `const { OTHER, TTL_KEY: k } = await import("./k.js");\nitem[k] = ${day};\n` },
    { ...jsKey, "src/b.js": `import * as K from "./k.js";\nconst {\n  TTL_KEY: k,\n} = K;\nitem[k] = ${day};\n` },
  ];
  const py = (day) => [
    { ...m, "b.py": `import time\nfrom m import tk\nb = {tk: ${day}}\n` },
    { ...m, "b.py": `import time\nfrom m import tk as z\nb = {z: ${day}}\n` },
    { ...m, "b.py": `import time\nimport m\nb = {m.tk: ${day}}\n` },
    { ...m, "b.py": `import time\nfrom m import *\nb = {tk: ${day}}\n` },
  ];
  for (const files of [...js(JS_DAY), ...py(PY_DAY)]) oneDay(files);
  for (const files of [...js(JS_90), ...py("int(time.time()) + 90 * 86400")]) keptIn({ ...KEPT_90, ...files });
  // Another thing of that name, in a file that does not import it.
  for (const files of [
    { ...index, "src/b.js": "const ttlName = pick();\nitem[ttlName] = 5;\n" },
    { ...m, "b.py": "tk = pick()\nb = {tk: 5}\n" },
    { ...jsKey, "src/m.js": 'const { TTL_KEY: k } = require("./k.js");\n', "src/b.js": "const m = { [k]: 1, k: 2 };\n" },
  ]) keptIn({ ...KEPT_90, ...files });
});

test("patterns that nest without end are read in no time", () => {
  for (const t of ["{ expires_at, ", "({ expires_at, ", "[{ expires_at }, ", "f({ expires_at }) => {", "{ expires_at } = {"]) {
    const started = Date.now();
    expiry({ ...KEPT_90, "src/b.js": `${t.repeat(1900)}\n` });
    expiry({ ...KEPT_90, "src/b.js": `const x = ${t.repeat(900)}${"}".repeat(900)};\n` });
    assert.ok(Date.now() - started < 3000, `${t}: ${Date.now() - started} ms`);
  }
});
