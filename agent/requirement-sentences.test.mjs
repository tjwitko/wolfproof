import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync, mkdtempSync, mkdirSync, writeFileSync, rmSync } from "fs";
import { spawnSync } from "child_process";
import { tmpdir } from "os";
import path from "path";
import { fileURLToPath } from "url";

import { splitSentences, judgeSentences, unjudgedSentences, RECOGNISERS, alwaysOnCoverage, INJECTION_NOT_COVERED, injectionNotCovered } from "./requirement-sentences.mjs";
import { taskRetentionRequirement } from "./retention.mjs";
import { taskRequiresRotation } from "./secret-rotation.mjs";
import { taskRequiresImmutability } from "./immutability.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const FIXTURES = path.join(__dirname, "fixtures");
const TASK_FILES = readdirSync(FIXTURES).filter((f) => /task.*\.txt$/.test(f));

// Re-wrap paragraph and list-item text at `width`, as an editor would: list markers kept,
// continuation lines indented under the item, headings and blank lines left alone.
function rewrap(text, width) {
  const out = [];
  let buf = null;
  const flush = () => {
    if (!buf) return;
    let line = buf.prefix;
    for (const w of buf.text.split(/\s+/)) {
      if (line.trim() && (line + w).length > width) { out.push(line.trimEnd()); line = " ".repeat(buf.prefix.length); }
      line += `${w} `;
    }
    out.push(line.trimEnd());
    buf = null;
  };
  for (const raw of text.split("\n")) {
    const t = raw.trim();
    if (!t || (/[A-Z]/.test(t) && !/[a-z]/.test(t))) { flush(); out.push(t); continue; }
    const m = /^([-*]|\d+[.)])\s+(.*)$/.exec(t);
    if (m) { flush(); buf = { prefix: `${m[1]} `, text: m[2] }; }
    else if (buf) buf.text += ` ${t}`;
    else buf = { prefix: "", text: t };
  }
  flush();
  return out.join("\n");
}

// The rephrasings each predicate is tested with, read from those tests' own source so this test
// cannot drift from them. Every named list must be found and non-empty, or the invariant would
// quietly cover less.
function phraseLists() {
  const lists = {
    "code-quality.test.mjs": ["WANTS_TESTS", "WANTS_NO_TESTS", "WANTS_ERROR_DISTINCTION", "NO_ERROR_DISTINCTION"],
    "immutability.test.mjs": ["REQUIRES", "DOES_NOT_REQUIRE"],
    "retention.test.mjs": ["STATES_A_PERIOD", "STATES_NO_PERIOD"],
    "artifact-presence.test.mjs": ["REPHRASINGS", "NAMES_NO_ARTIFACT"],
  };
  const strings = (src) => [...src.matchAll(/"((?:[^"\\]|\\.)*)"/g)].map((m) => JSON.parse(`"${m[1]}"`));
  const out = {};
  for (const [file, names] of Object.entries(lists)) {
    const src = readFileSync(path.join(__dirname, file), "utf8");
    for (const name of names) {
      const m = new RegExp(`const ${name} = \\[([\\s\\S]*?)\\n\\];`).exec(src);
      assert.ok(m, `${file}: ${name} not found`);
      out[name] = strings(m[1]);
      assert.ok(out[name].length > 0, `${file}: ${name} is empty`);
    }
  }
  const rotation = readFileSync(path.join(__dirname, "secret-rotation.test.mjs"), "utf8");
  out.ROTATION = [...rotation.matchAll(/for \(const task of \[([\s\S]*?)\]\) \{/g)].flatMap((m) => strings(m[1]));
  assert.ok(out.ROTATION.length >= 15, `secret-rotation.test.mjs: ${out.ROTATION.length} rephrasings found`);
  return out;
}

/** Each check's answer on the whole text, and the answer its per-sentence results combine to. */
function compare(text) {
  const judged = judgeSentences(text);
  const diffs = [];
  for (const r of RECOGNISERS) {
    const whole = r.recognises(text);
    const combined = judged.some((s) => s.checks.includes(r.check));
    if (whole !== combined) diffs.push(`${r.check}: whole text ${whole}, sentences ${combined}`);
  }
  const days = taskRetentionRequirement(text)?.days ?? null;
  const first = judged.map((s) => taskRetentionRequirement(s.text)).find(Boolean)?.days ?? null;
  if (days !== first) diffs.push(`retention period: whole text ${days}, first sentence ${first}`);
  return diffs;
}

// --- the invariant ---------------------------------------------------------------------------
//
// The report names sentences no check read. It is only true if the checks read sentence by sentence
// too: if the whole text switched a check on that no single sentence did, the report would list as
// unread the very sentence that was read, and the other way round.

for (const f of TASK_FILES) {
  test(`${f}: each check's answer is its sentences' answers combined, at any wrap width`, () => {
    const text = readFileSync(path.join(FIXTURES, f), "utf8");
    for (const [label, t] of [["as written", text], ...[30, 40, 50, 60, 72, 80, 100].map((w) => [`wrapped at ${w}`, rewrap(text, w)])]) {
      assert.deepEqual(compare(t), [], `${f}, ${label}`);
    }
  });

  // Wrapping is presentation. Measured before sentences were shared: at 30 columns "- Records are
  // retained for / seven years" switched retention off for the webhook and Slack tasks.
  test(`${f}: re-wrapping does not change what any check reads`, () => {
    const text = readFileSync(path.join(FIXTURES, f), "utf8");
    const answers = (t) => RECOGNISERS.map((r) => r.recognises(t)).concat(taskRetentionRequirement(t)?.days ?? null);
    const reference = answers(text);
    for (const w of [30, 40, 50, 60, 72, 80, 100]) assert.deepEqual(answers(rewrap(text, w)), reference, `wrapped at ${w}`);
  });
}

test("every rephrasing the predicates are tested with: alone, and all of them as one document", () => {
  const lists = phraseLists();
  const all = Object.values(lists).flat();
  for (const phrase of all) assert.deepEqual(compare(phrase), [], phrase);
  // One document, each phrase its own paragraph, so no check can combine two of them into a
  // requirement neither states.
  assert.deepEqual(compare(all.join("\n\n")), []);
  assert.ok(all.length >= 60, `${all.length} phrases`);
});

// --- what crossing a sentence used to invent ------------------------------------------------------

test("a rotation word and a secret in different sentences state no rotation", () => {
  // Each half is one of secret-rotation's own negative cases. Side by side, the whole-text
  // conjunction read them as a rotation requirement, and a correctly cached secret would block.
  assert.equal(taskRequiresRotation("We rotate the on-call engineer weekly. Store the API key in Secrets Manager."), false);
  assert.equal(taskRequiresRotation("Rotate the logs daily. The API key is kept in Secrets Manager."), false);
});

test("a rotation stated through a pronoun is not read -- and is reported as not read", () => {
  // The cost of scoping rotation to a sentence, made visible rather than silent.
  const text = "The signing secret is kept in Secrets Manager. It must be rotated every 90 days.";
  assert.equal(taskRequiresRotation(text), false);
  assert.deepEqual(unjudgedSentences(text).map((s) => s.text), [
    "The signing secret is kept in Secrets Manager.",
    "It must be rotated every 90 days.",
  ]);
});

// --- the split -----------------------------------------------------------------------------------

test("a list item continues on its indented lines, and a sentence reports the line it starts on", () => {
  const s = splitSentences("REQUIREMENTS\n- Records are retained for\n  seven years. Nothing is deleted.\n- Tests run in CI.\n");
  assert.deepEqual(s, [
    { text: "REQUIREMENTS", line: 1, heading: true },
    { text: "Records are retained for seven years.", line: 2, heading: false },
    { text: "Nothing is deleted.", line: 3, heading: false },
    { text: "Tests run in CI.", line: 4, heading: false },
  ]);
  assert.equal(taskRetentionRequirement("- Records are retained for\n  seven years.")?.days, 2555);
});

test("any other line break still ends a thought", () => {
  // task-phrases.mjs trap 1. Joining these invented an immutability requirement.
  assert.equal(taskRequiresImmutability("The queue must not back up\nworkers delete messages after processing."), false);
});

test("e.g. and a version number do not end a sentence", () => {
  assert.deepEqual(splitSentences("Use a managed store, e.g. Secrets Manager v1.2 or later.").map((s) => s.text),
    ["Use a managed store, e.g. Secrets Manager v1.2 or later."]);
});

test("headings are read by the checks but never reported as unread", () => {
  const text = "DEPLOYMENT\nTERRAFORM\n- AWS, single region.\n";
  assert.ok(judgeSentences(text).find((s) => s.text === "TERRAFORM").checks.includes("artifact_presence (terraform)"));
  assert.deepEqual(unjudgedSentences(text), [{ line: 3, text: "AWS, single region." }]);
});

test("the webhook task: the sentences no check reads are the ones no check could", () => {
  const text = readFileSync(path.join(FIXTURES, "webhook-receiver-task.txt"), "utf8");
  assert.deepEqual(unjudgedSentences(text).map((s) => s.line), [1, 4, 5, 6, 8, 9, 14, 14, 27]);
  assert.match(unjudgedSentences(text)[3].text, /^Keep every callback received, so that a chargeback dispute raised weeks later can be settled/);
});

// --- the report, from the real CLI ------------------------------------------------------------

test("baseline sentences no check read are printed above the verdict; task sentences are counted", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "reqsent-"));
  try {
    mkdirSync(path.join(dir, "proj"));
    writeFileSync(path.join(dir, "proj", "app.py"), "def handler(event):\n    return event\n");
    writeFileSync(path.join(dir, "task.txt"), "Build a small service.\n- Ship tests someone else can run.\n");
    writeFileSync(path.join(dir, "baseline.txt"), "The webhook signing secret must be rotated every 90 days.\nAll endpoints must log the caller.\n");
    const cli = path.resolve(__dirname, "..", "bin", "validate.mjs");
    const args = [cli, path.join(dir, "proj"), path.join(dir, "task.txt"), `--baseline=${path.join(dir, "baseline.txt")}`];

    const human = spawnSync(process.execPath, args, { encoding: "utf8", timeout: 300_000 }).stdout;
    assert.match(human, /^task sentences : 2, 1 read by a check, 1 by none \(--json lists them\)$/m);
    const banner = human.indexOf("!! 1 BASELINE SENTENCE(S) NO CHECK READ");
    assert.ok(banner > 0, human);
    assert.ok(banner < human.indexOf("\nBLOCKING"), "above the verdict");
    assert.match(human, /^ {3}- line 2: All endpoints must log the caller\.$/m);
    assert.doesNotMatch(human, /line 1: The webhook signing secret/, "the rotation sentence was read");

    const doc = JSON.parse(spawnSync(process.execPath, [...args, "--json"], { encoding: "utf8", timeout: 300_000 }).stdout);
    assert.deepEqual(doc.requirementsRead.task, { sentences: 2, read: 1, covered: [], unread: [{ line: 1, text: "Build a small service." }] });
    assert.deepEqual(doc.requirementsRead.baseline.unread, [{ line: 2, text: "All endpoints must log the caller." }]);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// --- sentences an always-on check already holds the project to ------------------------------------

const EVERYTHING_RAN = { languages: { "JavaScript/TypeScript": 3 }, ran: ["scan_path", "sast", "authentication", "check_dependencies"], couldNotRun: [] };

test("a baseline sentence asking for what an always-on check blocks on is covered by that check", () => {
  for (const [sentence, check] of [
    ["Verify that the application uses parameterized queries for all database access.", "sast"],
    ["Verify that credentials are not hardcoded in source code.", "scan_path"],
    ["Verify that all routes require authentication except health checks.", "authentication"],
    ["Secrets must never be committed to the repository.", "scan_path"],
    ["The application must not be vulnerable to SSRF.", "sast"],
    ["Verify that no dependencies have high or critical vulnerabilities.", "check_dependencies"],
  ]) {
    assert.deepEqual(alwaysOnCoverage(sentence, EVERYTHING_RAN), { coveredBy: check }, sentence);
  }
});

test("on the same topic is not covered: the check has to block on what the sentence asks", () => {
  for (const sentence of [
    "Verify that passwords are hashed with a memory-hard function such as argon2id.", // not secret scanning
    "Verify that authorization checks enforce least privilege.",                      // not authentication
    "Verify that the application sets a Content-Security-Policy header.",              // nothing checks it
    "Verify that no dependencies have known vulnerabilities.",                         // more than high and critical
    "Verify that all routes require MFA.",                                             // not what authentication checks
  ]) {
    assert.equal(alwaysOnCoverage(sentence, EVERYTHING_RAN), null, sentence);
  }
});

// A class the injection rules do not block on: not covered either, and the reason names it.
test("a sentence pairing SQL injection with LDAP injection is not covered, and the reason names LDAP", () => {
  assert.deepEqual(alwaysOnCoverage("Verify that the application is protected against SQL and LDAP injection.", EVERYTHING_RAN), {
    notCoveredBecause: "sast does not check for LDAP injection",
  });
});

// A sentence naming a class the injection rules block on and one they do not asks for more than they
// read, whichever the second is: open redirect, prototype pollution, mass assignment, ReDoS and unsafe
// reflection were missing from the list, and a sentence pairing one with SQL injection read as covered.
test("a sentence naming any class the injection rules do not block on is not covered by them", () => {
  for (const [sentence, named] of [
    ["The app must prevent SQL injection and open redirects.", "open redirect"],
    ["Inputs must be safe from SQL injection and prototype pollution.", "prototype pollution"],
    ["Prevent SQL injection and mass assignment.", "mass assignment"],
    ["Prevent command injection and ReDoS.", "regex injection and ReDoS"],
    ["Prevent code injection and unsafe reflection.", "unsafe reflection"],
    ["Prevent SQL injection and insecure deserialization.", "deserialization"],
    ["Request data must never reach eval or getattr.", "unsafe reflection"],
    ["Prevent code injection through ObjectInputStream.", "deserialization"],
    ["Prevent SQL injection and NoSQL injection.", "NoSQL injection"],
    ["Prevent SQL injection and XSS.", "cross-site scripting"],
  ]) {
    assert.deepEqual(alwaysOnCoverage(sentence, EVERYTHING_RAN), { notCoveredBecause: `sast does not check for ${named}` }, sentence);
  }
  assert.deepEqual(alwaysOnCoverage("Prevent SQL injection.", EVERYTHING_RAN), { coveredBy: "sast" });
});

// Not every class is listed by name. Any other `<word> injection` asks for more than the injection
// rules read, and so do weaknesses of other kinds a requirement names beside injection.
test("any other injection, and other weaknesses named beside injection, are not covered by the injection rules", () => {
  for (const [sentence, named] of [
    ["Prevent SQL injection and GraphQL injection.", "GraphQL injection"],
    ["Prevent SQL injection and SMTP injection.", "SMTP injection"],
    ["Prevent SQL injection and CSV injection.", "CSV injection"],
    ["Prevent command injection and prompt-injection.", "prompt injection"],
    ["Prevent eval or CSV injection.", "CSV injection"],
    ["Prevent SQL injection and Mongo operator injection.", "NoSQL injection"],
    ["Prevent SQL injection and $where injection.", "NoSQL injection"],
    ["Prevent SQL injection and MongoDB injection.", "NoSQL injection"],
    ["Prevent SQL injection and query operator injection.", "NoSQL injection"],
    ["Prevent SQL injection and CSRF.", "CSRF"],
    ["Prevent SQL injection and cross-site request forgery.", "CSRF"],
    ["Prevent SQL injection and IDOR.", "IDOR"],
    ["Prevent SQL injection and insecure direct object references.", "IDOR"],
    ["Prevent SQL injection and session fixation.", "session fixation"],
    ["Prevent command injection and clickjacking.", "clickjacking"],
    ["Prevent SQL injection and broken access control.", "broken access control"],
    // Named outside the list, or inside an item that also names a covered class.
    ["Prevent SQL injection and CSRF in every form.", "CSRF"],
    ["Prevent SQL injection and eval-based CSV injection.", "CSV injection"],
  ]) {
    assert.deepEqual(alwaysOnCoverage(sentence, EVERYTHING_RAN), { notCoveredBecause: `sast does not check for ${named}` }, sentence);
  }
  // A named class keeps its own name in the note however the sentence writes it, and is found by the
  // words that do not end in "injection".
  for (const [sentence, named] of [
    ["prevent sql injection and ldap injection.", "LDAP injection"],
    ["prevent sql injection and xpath injection.", "XPath injection"],
    ["Prevent SQL injection and SSTI.", "template injection"],
    ["Prevent SQL injection and HTTP response splitting.", "header and CRLF injection"],
    ["Prevent SQL injection and log forging.", "log injection"],
  ]) {
    assert.deepEqual(alwaysOnCoverage(sentence, EVERYTHING_RAN), { notCoveredBecause: `sast does not check for ${named}` }, sentence);
  }
  // The covered classes, however they are written around, stay covered.
  for (const sentence of [
    "Prevent SQL injection.",
    "Prevent SQL injection and path traversal.",
    "Prevent OS command injection.",
    "Use parameterized queries to prevent injection.",
    "Prevent second-order SQL injection.",
  ]) {
    assert.deepEqual(alwaysOnCoverage(sentence, EVERYTHING_RAN), { coveredBy: "sast" }, sentence);
  }
});

// The whole sentence is read, not a list it has to find first: whatever joins something else to a
// covered class, the sentence asks for more than the injection rules read. What may stand beside a
// covered class is framing, a scope ("in the login form"), a means that is itself covered or framing
// ("with prepared statements", "with request data"), other covered classes, and named classes.
test("anything in the sentence besides framing, scope, means and classes makes it not covered", () => {
  const notOurs = (item) => `${item} is not one of the injection classes the SAST rules check`;
  const byExample = "the classes it asks for are given by example or left open, so not every one is named";
  for (const [sentence, reason] of [
    ["Prevent SQL injection together with race conditions.", notOurs("together with race conditions")],
    ["Prevent SQL injection in addition to race conditions.", notOurs("in addition to race conditions")],
    ["Prevent SQL injection; also prevent race conditions.", notOurs("also prevent race conditions")],
    ["Prevent SQL injection (and race conditions).", notOurs("race conditions")],
    ["Prevent SQL injection and against race conditions.", notOurs("race conditions")],
    ["Prevent SQL injection and, of course, race conditions.", `${notOurs("of course")}; ${notOurs("race conditions")}`],
    ["Prevent SQL injection with race conditions.", notOurs("race conditions")],
    ["Prevent SQL injection with an ORM.", notOurs("ORM")],
    ["Prevent SQL injection in the login form and race conditions.", notOurs("race conditions")],
    ["Prevent spam, SQL injection and path traversal.", notOurs("spam")],
    ["Prevent SQL injection and spoofing attacks.", notOurs("spoofing")],
    ["Prevent SQL injection and other NoSQL injection attacks.", byExample],
    ["Prevent SQL injection, on top of race conditions.", notOurs("on top of race conditions")],
    ["Prevent SQL injection in the context of race conditions.", notOurs("in the context of race conditions")],
    ["The login form and the search page must prevent SQL injection.", `${notOurs("login form")}; ${notOurs("search page")}`],
    // After "and", only another class: framing there is a second requirement.
    ["Prevent SQL injection and protect request data.", notOurs("request data")],
    ["Prevent SQL injection and insecure endpoints.", notOurs("insecure endpoints")],
    ["Never pass request data to eval or to the database.", notOurs("database")],
    ["Prevent insecure endpoints and SQL injection.", notOurs("insecure endpoints")],
    ["Protect request data and prevent SQL injection.", notOurs("request data")],
    ["Request data and the race conditions must never reach eval.", `${notOurs("Request data")}; ${notOurs("race conditions")}`],
    // Nor a verb or a means: those belong to the classes before the "and", not to a new item.
    ["Prevent SQL injection and protect against attacks.", notOurs("attacks")],
    // A clause before the classes is named once, whole, auxiliaries and all.
    ["Race conditions must be fixed and SQL injection prevented.", notOurs("Race conditions must be fixed")],
    // A scope before the "and" stays a scope; only what is not one is named.
    ["Logging in every route and SQL injection must be prevented.", notOurs("Logging")],
    // A scope or means inside a clause before the "and" is part of that clause.
    ["Protect data in every route and prevent SQL injection.", notOurs("data in every route")],
    ["Protect request data with care and prevent SQL injection.", notOurs("care")],
    // Framing after a note starts a clause of its own; a class before the "and" ends one.
    ["Prevent spoofing, always, and SQL injection.", `${notOurs("spoofing injection")}; ${notOurs("always")}`],
    ["Prevent SQL and spoofing injection.", "sast does not check for spoofing injection"],
    ["The service and request data must never reach eval.", `${notOurs("service")}; ${notOurs("request data")}`],
    // "Of" ends a scope's phrase before its head, and a note keeps the object of a preposition.
    ["Prevent SQL injection on top of insecure endpoints.", notOurs("on top of insecure endpoints")],
    ["Prevent SQL injection for the users.", notOurs("for the users")],
    ["Prevent SQL injection on top of the users.", notOurs("on top of the users")],
    // "Of" ends a scope's phrase before its head; a means is not a place.
    ["Prevent SQL injection in the context of routes.", notOurs("in the context of routes")],
    ["Prevent SQL injection with the login form.", notOurs("login form")],
    ["Prevent SQL injection and, with request data, race conditions.", `${notOurs("request data")}; ${notOurs("race conditions")}`],
    // A scope's head is a place in code or data, and so is the head of one joined to it.
    ["Prevent SQL injection in the login form and the race conditions.", notOurs("race conditions")],
    // A scope goes on after "and" or "or" only with a determiner and a noun phrase; a verb ends it.
    ["Prevent SQL injection in every route, and encrypt the database.", notOurs("encrypt the database")],
    ["Prevent SQL injection in every route, and log every request.", notOurs("log every request")],
    ["Prevent SQL injection in the API, and validate all input.", notOurs("validate all input")],
    ["Prevent SQL injection in every route, and hash all passwords.", notOurs("hash all passwords")],
    ["Prevent SQL injection in every route and use the database.", notOurs("database")],
    // A scope's phrase starts with a determiner, a data word or a place, and after "and" a scope may
    // only follow another scope.
    ["Prevent SQL injection for logging every request.", notOurs("for logging every request")],
    ["Prevent SQL injection and for logging every request.", notOurs("for logging every request")],
    ["Prevent SQL injection, and in encrypting the database.", notOurs("in encrypting the database")],
    ["Prevent SQL injection and in every route.", notOurs("in every route")],
    ["Prevent SQL injection in every route and user input.", notOurs("user input")],
    ["Prevent SQL injection in every route and log, and in every form.", `${notOurs("log")}; ${notOurs("in every form")}`],
    // Hedges and quantifiers over injection in general leave the classes open.
    ["Prevent SQL injection at a minimum.", byExample],
    ["Prevent SQL injection in particular.", byExample],
    ["Prevent SQL injection at least.", byExample],
    ["Prevent SQL injection within reason.", byExample],
    ["Prevent SQL injection, especially in forms.", byExample],
    ["Prevent SQL injection, notably in forms.", byExample],
    ["Prevent SQL injection, among other things.", byExample],
    ["Prevent SQL injection and all attacks.", byExample],
    ["Prevent all injection attacks with parameterized queries.", byExample],
    ["Prevent any kind of injection with prepared statements.", byExample],
    // An example of injection in general is not every class it asks for.
    ["The service must resist injection attacks such as SQL injection.", byExample],
    ["Prevent injection, e.g. SQL injection.", byExample],
    ["Prevent injection attacks, including SQL injection.", byExample],
    ["Prevent injection like SQL injection.", byExample],
    ["Prevent injection, for example SQL injection.", byExample],
  ]) {
    assert.deepEqual(alwaysOnCoverage(sentence, EVERYTHING_RAN), { notCoveredBecause: reason }, sentence);
  }
  // Across a semicolon too: the sentence asks for whatever the rest says.
  assert.ok(alwaysOnCoverage("Prevent SQL injection; logging and metrics are out of scope.", EVERYTHING_RAN).notCoveredBecause);
  for (const sentence of [
    // The instruction is the means, and the means is checked.
    "Use parameterized queries to prevent injection.",
    "Always use prepared statements for database access.",
    "Prevent SQL injection by using prepared statements.",
    "Use parameterized queries for every database call.",
    "Never pass unsafe input to eval.",
    "Request data and user input must never reach eval.",
    "Prevent SQL injection in the routes and every form.",
    "Prevent SQL injection in the login form, and in the search page.",
    "Prevent SQL injection in routes.",
    "Prevent SQL injection in each route.",
    "Prevent SQL injection in user input.",
    "Prevent SQL injection in every database call.",
    "All database queries must use parameterized queries.",
    "The service must be protected from SQL injection attacks.",
    "Do not call eval on user input.",
    "Prevent SQL injection and path traversal on request data.",
    "Prevent SQL injection in the login form, and the search page.",
    "Prevent SQL injection and command-injection.",
    "Protect against SQL-injection.",
    "The API must be protected from SQL injection.",
    "All of the endpoints must prevent SQL injection.",
    "Never call Type.GetType with request data.",
  ]) {
    assert.deepEqual(alwaysOnCoverage(sentence, EVERYTHING_RAN), { coveredBy: "sast" }, sentence);
  }
});

// The claim is an allow-list: every item of the list a covered class is named in has to be a class the
// injection rules block on. An item that is none of theirs, named anywhere or not, makes the sentence
// uncovered, and so does a list that ends open.
test("every item of the list a covered class is named in has to be a class the injection rules block on", () => {
  const notOurs = (item) => `${item} is not one of the injection classes the SAST rules check`;
  for (const [sentence, reason] of [
    ["Prevent SQL injection and race conditions.", notOurs("race conditions")],
    ["Prevent SQL injection and weak hashing.", notOurs("weak hashing")],
    ["Prevent SQL injection and broken authentication.", notOurs("broken authentication")],
    ["Prevent SQL injection and spam.", notOurs("spam")],
    ["Prevent SQL injection and use strong cryptography.", notOurs("strong cryptography")],
    ["Prevent SQL injection, and never log request bodies.", notOurs("log request bodies")],
    ["Prevent SQL injection as well as race conditions.", notOurs("race conditions")],
    ["Prevent SQL injection or race conditions.", notOurs("race conditions")],
    ["Prevent SQL injection, race conditions.", notOurs("race conditions")],
    ["Prevent all SQL injection and race conditions.", notOurs("race conditions")],
    ["Prevent SQL injection issues, and race conditions.", notOurs("race conditions")],
    ["Prevent race conditions, SQL injection and path traversal.", notOurs("race conditions")],
    ["Prevent SQL, GraphQL and command injection.", notOurs("GraphQL injection")],
    ["Prevent SQL, LDAP and command injection.", "sast does not check for LDAP injection"],
    ["Prevent SQL injection, command injection, etc.", "the classes it asks for are given by example or left open, so not every one is named"],
    ["Prevent SQL injection and command injection etc.", "the classes it asks for are given by example or left open, so not every one is named"],
    ["Prevent SQL injection, command injection and so on.", "the classes it asks for are given by example or left open, so not every one is named"],
    ["Prevent SQL injection and other attacks.", "the classes it asks for are given by example or left open, so not every one is named"],
    ["Prevent SQL injection and the like.", "the classes it asks for are given by example or left open, so not every one is named"],
    ["Prevent SQL injection and all other attacks.", "the classes it asks for are given by example or left open, so not every one is named"],
    ["Prevent race conditions and all SQL injection.", notOurs("race conditions")],
    ["Prevent SQL injection and all race conditions.", notOurs("race conditions")],
  ]) {
    assert.deepEqual(alwaysOnCoverage(sentence, EVERYTHING_RAN), { notCoveredBecause: reason }, sentence);
  }
  for (const sentence of [
    "Prevent SQL injection.",
    "Prevent SQL injection and path traversal.",
    "Prevent SQL injection attacks and path traversal vulnerabilities.",
    "Protect against SQL and command injection.",
    "Protect against SQL attacks and command injection.",
    "Prevent SQL injection, command injection and SSRF.",
    "Verify that SQL injection and command injection are prevented.",
    "Verify that, in every handler, SQL injection is prevented.",
    "Verify that, in every route, SQL injection is prevented.",
    "Prevent SQL injection in the login form and the search page.",
    "Never call pickle.loads on request data.",
    "Never call constantize on params.",
  ]) {
    assert.deepEqual(alwaysOnCoverage(sentence, EVERYTHING_RAN), { coveredBy: "sast" }, sentence);
  }
});

test("a loader or call by name the code-injection rules read is covered when named alone", () => {
  for (const sentence of [
    "Request data must never reach eval or pickle.loads.",
    "Never pass request input to yaml.load.",
    "Request parameters must never be passed to constantize or const_get.",
    "User input must not reach unserialize or call_user_func.",
    "Never call Type.GetType with request data.",
    "Request data must never reach Marshal.load.",
    "Never pass request data to YAML.load.",
  ]) {
    assert.deepEqual(alwaysOnCoverage(sentence, EVERYTHING_RAN), { coveredBy: "sast" }, sentence);
  }
  // Python's `marshal.load` is not read: not covered alone, and an item that is none of theirs in a list.
  assert.equal(alwaysOnCoverage("Never call marshal.loads on request data.", EVERYTHING_RAN), null);
  assert.deepEqual(alwaysOnCoverage("Prevent SQL injection and marshal.loads.", EVERYTHING_RAN), {
    notCoveredBecause: "marshal.loads is not one of the injection classes the SAST rules check",
  });
  assert.equal(alwaysOnCoverage("Never call marshal.load on request data.", EVERYTHING_RAN), null);
  assert.deepEqual(alwaysOnCoverage("Prevent SQL injection and marshal.load.", EVERYTHING_RAN), {
    notCoveredBecause: "marshal.load is not one of the injection classes the SAST rules check",
  });
});

// A word before "injection" that names no class is not taken for one.
test("a word before injection that is not a class does not make a covered sentence uncovered", () => {
  for (const sentence of [
    "Use parameterized queries to reject injection.",
    "Defend against common injection attacks with prepared statements.",
    "Use prepared statements to block possible injection.",
  ]) {
    assert.deepEqual(alwaysOnCoverage(sentence, EVERYTHING_RAN), { coveredBy: "sast" }, sentence);
  }
  assert.deepEqual(alwaysOnCoverage("Prevent SQL injection and other injection attacks.", EVERYTHING_RAN), {
    notCoveredBecause: "the classes it asks for are given by example or left open, so not every one is named",
  });
});

// Only a sentence that names a class the injection rules block on is told what they do not check.
test("a sentence that names no covered class gets no note about what sast does not check", () => {
  for (const sentence of [
    "Uploaded files use CRLF line endings.",
    "Plugins are loaded by reflection.",
    "Add CSRF tokens to every form.",
    "The service must unmarshal protobuf messages.",
    "Prevent open redirects.",
  ]) {
    assert.equal(alwaysOnCoverage(sentence, EVERYTHING_RAN), null, sentence);
  }
  assert.deepEqual(alwaysOnCoverage("Prevent open redirects and SQL injection.", EVERYTHING_RAN), {
    notCoveredBecause: "sast does not check for open redirect",
  });
});

test("a sentence asking about XXE is said to get an advisory, not to be read by nothing", () => {
  for (const sentence of ["The XML parser must not resolve external entities (XXE).", "Prevent SQL injection and XXE.", "Prevent SQL injection and XML external entity injection."]) {
    const { notCoveredBecause } = alwaysOnCoverage(sentence, EVERYTHING_RAN);
    assert.match(notCoveredBecause, /reports an XML parser that resolves external entities as an advisory, and does not block on it/, sentence);
    assert.doesNotMatch(notCoveredBecause, /does not check for/, sentence);
  }
});

// The docs name what the injection rules do not cover. The task-text reading has to say the same, so
// a class added to one and not the other fails here.
test("the classes the docs say the injection rules do not cover are the ones the task text reads as uncovered", () => {
  const readme = readFileSync(path.join(__dirname, "..", "README.md"), "utf8").replace(/\s+/g, " ");
  const listed = /Not covered by these rules: (.*?)\. CodeQL/.exec(readme)[1];
  const items = [];
  let depth = 0;
  let item = "";
  for (const c of listed) {
    if (c === "(") depth++;
    if (c === ")") depth--;
    if (c === "," && depth === 0) {
      items.push(item);
      item = "";
    } else item += c;
  }
  items.push(item);
  const readmeItems = items.map((i) => i.trim().replace(/^and /, ""));
  const checks = readFileSync(path.join(__dirname, "..", "docs", "checks.md"), "utf8");
  const section = checks.slice(checks.indexOf("- **Other classes of injection.**"), checks.indexOf("- **Memory safety in C and C++.**"));
  const neither = /Neither is (.*?), or:/s.exec(section)[1].replace(/\s+/g, " ").split(/, /);
  const bullets = [...section.matchAll(/^ {2}- ([^:;\n]+)/gm)].map((m) => m[1]);
  const docItems = [...readmeItems, ...neither, ...bullets];
  assert.ok(readmeItems.length >= 13 && bullets.length >= 8, `${readmeItems.length} README items, ${bullets.length} bullets`);
  for (const d of docItems) {
    assert.ok(injectionNotCovered(d).length > 0, `the docs name "${d}" and the task text does not read it as uncovered`);
    assert.equal(alwaysOnCoverage(`Prevent SQL injection and ${d}.`, EVERYTHING_RAN).coveredBy, undefined, d);
  }
  for (const c of INJECTION_NOT_COVERED.filter((x) => x.name !== "XXE")) {
    assert.ok(readmeItems.some((d) => c.re.test(d)), `the task text reads ${c.name} as uncovered and the README does not name it`);
  }
});

test("covered only where the check reads the project's code, and only when it ran", () => {
  const sql = "Verify that the application uses parameterized queries for all database access.";
  const auth = "Verify that all routes require authentication except health checks.";
  const secrets = "Verify that credentials are not hardcoded in source code.";
  const withSwift = { ...EVERYTHING_RAN, languages: { "JavaScript/TypeScript": 3, Swift: 2 } };
  assert.match(alwaysOnCoverage(sql, withSwift).notCoveredBecause, /sast would cover it, but reads no Swift code/);
  assert.match(alwaysOnCoverage(auth, withSwift).notCoveredBecause, /authentication would cover it, but reads no Swift code/);
  assert.deepEqual(alwaysOnCoverage(secrets, withSwift), { coveredBy: "scan_path" }, "secret scanning reads every file");
  // sast reads Rust and C/C++; authentication reads neither.
  for (const language of ["Rust", "C/C++"]) {
    const withIt = { ...EVERYTHING_RAN, languages: { "JavaScript/TypeScript": 3, [language]: 2 } };
    assert.deepEqual(alwaysOnCoverage(sql, withIt), { coveredBy: "sast" }, language);
    assert.match(alwaysOnCoverage(auth, withIt).notCoveredBecause, new RegExp(`authentication would cover it, but reads no ${language.replace(/[+]/g, "\\+")} code`));
  }
  // Both read C#, PHP and Kotlin.
  for (const language of ["C#", "PHP", "Kotlin"]) {
    const withIt = { ...EVERYTHING_RAN, languages: { [language]: 4 } };
    assert.deepEqual(alwaysOnCoverage(sql, withIt), { coveredBy: "sast" }, language);
    assert.deepEqual(alwaysOnCoverage(auth, withIt), { coveredBy: "authentication" }, language);
  }
  // A check that could not run holds the project to nothing.
  const noSemgrep = { ...EVERYTHING_RAN, couldNotRun: ["sast: semgrep is not installed, so 3 file(s) were not checked"] };
  assert.equal(alwaysOnCoverage(sql, noSemgrep).notCoveredBecause, "sast did not run here");
});

test("a baseline made only of covered sentences changes no verdict and no exit code", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "reqcover-"));
  try {
    mkdirSync(path.join(dir, "proj"));
    writeFileSync(path.join(dir, "proj", "app.py"), "def handler(event):\n    return event\n");
    writeFileSync(path.join(dir, "task.txt"), "Build a small service.\n");
    writeFileSync(path.join(dir, "baseline.txt"),
      "Verify that the application uses parameterized queries for all database access.\n" +
      "Verify that credentials are not hardcoded in source code.\n" +
      "Verify that all routes require authentication except health checks.\n");
    const cli = path.resolve(__dirname, "..", "bin", "validate.mjs");
    const run = (...extra) => {
      const r = spawnSync(process.execPath, [cli, path.join(dir, "proj"), path.join(dir, "task.txt"), "--json", ...extra], { encoding: "utf8", timeout: 300_000 });
      return { code: r.status, doc: JSON.parse(r.stdout) };
    };
    const without = run();
    const withBaseline = run(`--baseline=${path.join(dir, "baseline.txt")}`);
    assert.equal(withBaseline.code, without.code);
    const verdict = (d) => JSON.stringify([d.exitCode, d.blocking, d.findings, d.advisories, d.validatorsRun]);
    assert.equal(verdict(withBaseline.doc), verdict(without.doc));
    // Each sentence is covered by its check where that check ran, and says it did not run where it
    // did not -- CI's unit job has no gitleaks, so scan_path is absent there. Never anything else.
    const ran = (check) => withBaseline.doc.validatorsRun.includes(check) && !withBaseline.doc.couldNotRun.some((c) => c.startsWith(`${check}:`));
    const { covered, unread } = withBaseline.doc.requirementsRead.baseline;
    const expected = { 1: "sast", 2: "scan_path", 3: "authentication" };
    assert.equal(covered.length + unread.length, 3);
    for (const c of covered) assert.ok(ran(c.coveredBy) && expected[c.line] === c.coveredBy, JSON.stringify(c));
    for (const u of unread) assert.equal(u.notCoveredBecause, `${expected[u.line]} did not run here`, JSON.stringify(u));
    for (const [line, check] of Object.entries(expected)) {
      assert.equal(covered.some((c) => c.line === Number(line)), ran(check), `line ${line}: ${check} ran=${ran(check)}`);
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a long list or a long word in one sentence is read in time that grows with its length", () => {
  // Each shape is timed in a child process of its own, so a match that backtracks without end fails
  // the test when the child is stopped after 20 s, instead of stalling the run. The bound is 1000 ms,
  // far above what each takes (under 40 ms here), so a loaded machine does not fail it, while a match
  // that grows faster than its input does: at these sizes each such one takes several seconds.
  const shapes = {
    "8000 items joined by and": `Prevent SQL injection and ${"x and ".repeat(8000)}y.`,
    "8000 items joined by slashes": `Prevent SQL injection and ${"x / ".repeat(8000)}y.`,
    "8000 items joined by commas": `Prevent SQL injection, ${"x, ".repeat(8000)}and y.`,
    "8000 items between spaced commas": `Prevent SQL injection and ${"x   ,   ".repeat(8000)}y.`,
    "200 other injections": `Prevent ${"x injection, ".repeat(200)}and SQL injection.`,
    "200 places in one scope": `Prevent SQL injection in ${"the form and ".repeat(200)}the page.`,
    "a word of 64000 letters": `Prevent SQL injection and ${"a".repeat(64000)} race.`,
  };
  const here = path.dirname(fileURLToPath(import.meta.url));
  const time = (names) => {
    const script = `
      const { alwaysOnCoverage } = await import(${JSON.stringify(path.join(here, "requirement-sentences.mjs"))});
      const shapes = ${JSON.stringify(Object.fromEntries(names.map((n) => [n, shapes[n]])))};
      const best = Object.fromEntries(Object.keys(shapes).map((n) => [n, Infinity]));
      // Interleaved, best of five, so the shapes of one child see the same load.
      for (let r = 0; r < 5; r++) {
        for (const [name, s] of Object.entries(shapes)) {
          if (best[name] > 1000 && r > 0) continue;
          const t0 = performance.now();
          alwaysOnCoverage(s, { languages: {}, ran: ["sast"] });
          best[name] = Math.min(best[name], performance.now() - t0);
        }
      }
      console.log(JSON.stringify(best));`;
    const r = spawnSync(process.execPath, ["--input-type=module", "-e", script], { encoding: "utf8", timeout: 20000 });
    assert.equal(r.signal, null, `reading ${names.join(" and ")} was stopped after 20 s: ${r.stderr}`);
    assert.equal(r.status, 0, r.stderr);
    return JSON.parse(r.stdout);
  };
  const andSlash = time(["8000 items joined by and", "8000 items joined by slashes"]);
  const times = { ...andSlash };
  for (const name of Object.keys(shapes)) if (!(name in times)) Object.assign(times, time([name]));
  for (const [name, ms] of Object.entries(times)) assert.ok(ms < 1000, `${name}: ${ms.toFixed(0)} ms`);
  // "And" is a list's separator, never one of its words, so a list joined by "and" costs about what
  // the same list joined by slashes does (up to 3 times as much here with 12 copies running at once;
  // over 40 times as much when "and" can also be an item's word). Timed side by side in one child, the
  // comparison does not depend on how fast the machine is.
  const ratio = andSlash["8000 items joined by and"] / andSlash["8000 items joined by slashes"];
  assert.ok(ratio < 12, `a list joined by "and" took ${ratio.toFixed(1)} times as long as one joined by slashes`);
});
