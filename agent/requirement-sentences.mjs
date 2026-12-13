// Which sentences of the requirements any check read, and which none did.
//
// Six checks are gated on the task text, and each asks one yes/no question of the whole of it:
// does it want tests, does it state a retention period, does it say a secret rotates. A yes switches
// a check on and a no switches it off, and a no is silent -- a gated-off check reports "not
// checked", which reads as unremarkable rather than as a requirement nobody looked at. That is how
// "Both Slack tokens must be rotatable" left secret_rotation off for two graded runs: the word was
// not in its list, and nothing said that the sentence had been read by nothing.
//
// So the text is split into sentences and every check's recogniser is run on each one. A sentence
// that no recogniser takes is a requirement the gate does not hold the project to. It may be one no
// check could hold it to ("accept callbacks at a public endpoint"), or one a check should have
// recognised and did not; either way the reader is told, rather than left to infer it from a
// "not checked" line.
//
// The split has to agree with the checks. If combining the per-sentence answers did not give each
// check's answer on the whole text, the report would name a sentence as unread while a check had
// read it, or the other way round. So the checks split the same way (task-phrases.mjs), and
// requirement-sentences.test.mjs holds the invariant against every task file in agent/fixtures,
// re-wrapped at several widths, and every rephrasing the predicates are tested with.

import { taskRequiresImmutability } from "./immutability.mjs";
import { taskRetentionRequirement } from "./retention.mjs";
import { taskRequiresRotation } from "./secret-rotation.mjs";
import { taskWantsTests, taskWantsErrorDistinction } from "./code-quality.mjs";
import { artifactRequirements } from "./artifact-presence.mjs";
import { splitSentences } from "./task-phrases.mjs";

export { splitSentences };

/**
 * Each task-gated check's recogniser: the predicate the check itself uses, asked of one sentence.
 * The names are the validators' own, as they appear in "validators run".
 */
export const RECOGNISERS = [
  { check: "immutability", recognises: (s) => taskRequiresImmutability(s) },
  { check: "retention", recognises: (s) => Boolean(taskRetentionRequirement(s)) },
  { check: "secret_rotation", recognises: (s) => taskRequiresRotation(s) },
  { check: "tests", recognises: (s) => taskWantsTests(s) },
  { check: "error distinction", recognises: (s) => taskWantsErrorDistinction(s) },
  ...artifactRequirements().map((a) => ({ check: `artifact_presence (${a.id})`, recognises: (s) => a.taskPhrase(s) })),
];

/** Every sentence, with the checks that read it. */
export function judgeSentences(text = "") {
  return splitSentences(text).map((s) => ({
    ...s,
    checks: RECOGNISERS.filter((r) => r.recognises(s.text)).map((r) => r.check),
  }));
}

/**
 * The sentences no check read -- headings aside, which are labels rather than requirements -- as
 * { line, text }, with any line break inside one shown as a space.
 */
export function unjudgedSentences(text = "") {
  return judgeSentences(text)
    .filter((s) => !s.heading && s.checks.length === 0)
    .map((s) => ({ line: s.line, text: s.text.replace(/\s*\n\s*/g, " ") }));
}

// --- sentences an always-on check already holds the project to ----------------------------------
//
// Some checks run on every project and switch on for nothing: secrets, injection, authentication,
// dependencies. A baseline sentence asking for what one of them blocks on is not a requirement the
// project escapes, and listing it as one made the "not held to these" headline false for most of an
// ASVS-style baseline -- and a headline people learn to skim is a control switched off.
//
// These recognisers label; they switch nothing on. Two rules keep the label honest:
//
//  1. Covered means the check BLOCKS ON what the sentence asks for -- the README's "blocks on" column --
//     not that it is about the same topic. Hashing passwords is not secret scanning; authorisation
//     and least privilege are not authentication; "no known vulnerabilities" is more than the high
//     and critical ones the dependency scan blocks on; a sentence naming LDAP or template injection
//     alongside SQL asks for more than the injection rules read. Each of those stays unread.
//  2. Covered only where the check reads the project's code, and only when it ran. authentication
//     reads eight languages and sast ten; a project with Rust in it is not covered for authentication,
//     and the sentence says why instead.

const SAST_LANGUAGES = ["Python", "JavaScript/TypeScript", "Go", "Java", "Ruby", "C#", "Rust", "C/C++", "PHP", "Kotlin"];
const AUTH_LANGUAGES = ["Python", "JavaScript/TypeScript", "Go", "Java", "Ruby", "C#", "PHP", "Kotlin"];

const NEGATED = /\b(?:not|never|no|without|free of|must not|mustn't|cannot)\b/i;
const CREDENTIAL = /\b(?:credentials?|secrets?|api[- ]keys?|passwords?|tokens?|private keys?|access keys?|keys)\b/i;
const IN_SOURCE = /\b(?:hard[- ]?cod\w*|embedded in (?:the )?(?:source|code)|in (?:the )?(?:source(?: code)?|code(?:base)?|repositor(?:y|ies)|repo|version control|git)|committed|checked in(?:to)?)\b/i;

// The classes the injection rules block on. Any other class named in the same sentence means it asks
// for more than they read. The loaders and calls by name the code-injection rules take request data
// into count when a sentence names them alone: `pickle.loads`, `yaml.load`, Ruby's `Marshal.load`,
// PHP's `unserialize`, Ruby's `constantize`, `const_get` and `public_send`, C#'s `Type.GetType`, PHP's
// `call_user_func`.
const INJECTION_COVERED = [
  /\bparameteri[sz]ed (?:quer(?:y|ies)|statements?|sql)\b|\bprepared statements?\b|\bbind (?:variables|parameters)\b|\bsql injection\b/i,
  /\b(?:os |shell )?command injection\b|\bshell injection\b/i,
  /\bcode injection\b|\beval\(?\b|\bpickle\.loads\b|\byaml\.load\b|\bunserialize\b|\bconstantize\b|\bconst_get\b|\bpublic_send\b|\bType\.GetType\b|\bcall_user_func(?:_array)?\b/i,
  // Ruby's `Marshal.load` by its capital: Python's `marshal.load` is not read.
  /\bMarshal\.load\b/,
  /\bssrf\b|\bserver[- ]side request forgery\b/i,
  /\b(?:path|directory) traversal\b/i,
];

// What the injection rules do not block on, as the README's "Not covered by these rules" names it,
// each with the words a requirement uses for it. Deserialization and reflection in general are here:
// the rules read only the loaders and calls above, so a sentence asking for either in general asks
// for more, and so does one naming a loader or call they do not read (Java's `ObjectInputStream`,
// which only the Kotlin rule reads; Python's `getattr`).
export const INJECTION_NOT_COVERED = [
  { name: "cross-site scripting", re: /\bcross[- ]site scripting\b|\bxss\b|\bcross[- ]site injection\b|\b(?:html|css) injection\b/i },
  { name: "template injection", re: /\btemplate injection\b|\bssti\b|\b(?:expression language|el) injection\b/i },
  { name: "LDAP injection", re: /\bldap injection\b/i },
  { name: "open redirect", re: /\bopen[- ]redirect\w*\b|\bunvalidated redirect\w*\b|\burl redirection\b/i },
  {
    name: "deserialization",
    re: /\bdeserializ\w*\b|\bunmarshal\w*\b|\bObjectInputStream\b|\breadObject\b|\bBinaryFormatter\b|\bXMLDecoder\b|\bjsonpickle\b|\bnode-serialize\b/i,
  },
  {
    name: "unsafe reflection",
    re: /\breflect(?:ion|ive)\b|\bgetattr\b|\bimportlib\b|\b__import__\b|\bforName\b|\bActivator\.CreateInstance\b|\bdynamic (?:imports?|method calls?|dispatch)\b/i,
  },
  { name: "mass assignment", re: /\bmass[- ]assignment\b|\bover[- ]?posting\b/i },
  {
    name: "NoSQL injection",
    re: /\bnosql injection\b|\bmongo\w*\s+(?:(?:query|operator)\s+)?injection\b|\b(?:query )?operator injection\b|(?<![\w$])\$where\b/i,
  },
  { name: "prototype pollution", re: /\bprototype[- ]pollution\b|\b__proto__\b/i },
  { name: "header and CRLF injection", re: /\b(?:header|crlf|email|mail header) injection\b|\bresponse splitting\b|\bcrlf\b/i },
  { name: "log injection", re: /\blog (?:injection|forging)\b/i },
  { name: "XPath injection", re: /\bxpath injection\b/i },
  { name: "regex injection and ReDoS", re: /\bredos\b|\bregexp? injection\b|\bregular[- ]expression (?:injection|denial)\b|\bregular expressions? (?:built|made) from (?:request|user) (?:data|input)\b|\bcatastrophic backtracking\b/i },
  // An XML parser resolving external entities is an advisory, not a block: named apart, so a
  // sentence asking for it is not said to be read by nothing.
  { name: "XXE", re: /\bxxe\b|\bxml (?:external entit\w*|injection)\b|\bexternal entit\w*\b/i },
];

// Weaknesses of other kinds that a requirement names beside injection, and the injection rules do not
// read. Not in the README's injection list: other checks, or none, are about them.
const OTHER_NOT_COVERED = [
  { name: "CSRF", re: /\bcsrf\b|\bxsrf\b|\bcross[- ]site request forgery\b/i },
  { name: "IDOR", re: /\bidors?\b|\binsecure direct object references?\b/i },
  { name: "session fixation", re: /\bsession fixation\b/i },
  { name: "clickjacking", re: /\bclick[- ]?jacking\b/i },
  { name: "broken access control", re: /\bbroken access control\b/i },
];

// Any other injection: `<word> injection` that neither a covered class nor a named one accounts for.
// GraphQL, SMTP and CSV injection need no entry each. The words before it are read with it, so
// `OS command injection` and `XML external entity injection` are the classes they are.
const ANY_INJECTION = /((?:[\w$]+[- ]){0,2})([\w$]+)[- ]injection\b/gi;
const NOT_A_CLASS = /^(?:reject\w*|refus\w*|den(?:y|ies|ied)|disallow\w*|forbid\w*|prohibit\w*|common|typical|possible|potential|known|basic|classic|generic|general|various|many|most|these|those|this|that|further|future|more|prevent\w*|against|from|to|and|or|nor|any|all|no|of|the|an?|avoid\w*|block\w*|stop\w*|resist\w*|for|other|such|by|via|through|including|like|as|with|without|its|their|every|each|mitigat\w*|protect\w*|guard\w*|detect\w*|safe|secure|is|are|be|must|should|not|never|on|in|at|vs|versus|against)$/i;

/** The classes a sentence names that the injection rules do not block on. */
export function injectionNotCovered(s) {
  const named = [...INJECTION_NOT_COVERED, ...OTHER_NOT_COVERED].filter((c) => c.re.test(s)).map((c) => c.name);
  for (const m of s.matchAll(ANY_INJECTION)) {
    const word = m[2];
    if (NOT_A_CLASS.test(word)) continue;
    const phrase = m[0];
    if (INJECTION_COVERED.some((re) => re.test(`${word} injection`))) continue;
    if ([...INJECTION_NOT_COVERED, ...OTHER_NOT_COVERED].some((c) => c.re.test(phrase))) continue;
    const name = `${word} injection`;
    if (!named.includes(name)) named.push(name);
  }
  return named;
}

// The list a covered class is named in. A sentence is held to by the injection rules only when every
// item of that list is a class they block on: anything else asks for more than they read, whether it
// has a name here or not ("prevent SQL injection and race conditions"). Items are what the list's
// separators join next to a covered class, read up to the first word that ends a noun phrase.
const LIST_SEPARATOR =
  /(\s*[,;:()]\s*(?:(?:and\/or|and|or|as well as|nor|plus|along with)\s+)?|\s+(?:and\/or|and|or|as well as|nor|plus|along with)\s+|\s*[\/&]\s*)/i;
const HARD_SEPARATOR = /[;:()]/;
const CONJUNCTION = /\b(?:and|or|as well as|nor|plus|along with)\b|[\/&]/i;
const ITEM_ENDS =
  /^(?:in|on|at|by|for|from|to|of|with|within|into|through|via|across|under|over|when|where|while|if|unless|before|after|using|use|that|which|who|whose|must|should|shall|will|would|can|could|may|might|is|are|was|were|be|been|being|do|does|not|no|never|free|safe|secure|vulnerable|susceptible|immune|such|like|e\.g\.?|i\.e\.?|against|prevent\w*|avoid\w*|block\w*|stop\w*|mitigat\w*|protect\w*|guard\w*|resist\w*|detect\w*|defend\w*|handl(?:e|es|ed|ing)|address\w*|ensur\w*|verif\w*|check\w*|test\w*|includ\w*)$/i;
// A clause joined to the list ("and use strong cryptography") asks for something besides it.
const CLAUSE_START =
  /^(?:use|using|must|should|shall|will|not|no|never|ensur\w*|verif\w*|check\w*|test\w*|prevent\w*|avoid\w*|block\w*|stop\w*|mitigat\w*|protect\w*|guard\w*|resist\w*|detect\w*|defend\w*|handl(?:e|es|ed|ing)|address\w*)$/i;
const LEAD_FILLER = /^(?:(?:the|a|an|all|any|every|both|either|neither|possible|potential|common|known|basic|classic)\s+)+/i;
const TAIL_FILLER = /(?:\s+(?:attacks?|vulnerabilit(?:y|ies)|issues?|flaws?|bugs?|risks?|exploits?|weakness(?:es)?|attempts?|payloads?|holes?|problems?|threats?))+$/i;
// A list that ends open does not name every class it asks for.
const OPEN_ITEM = /^(?:etc\.?|so on|so forth|the like|(?:many )?more|others|(?:similar|other|related)\b.*)$/i;
const OPEN_TAIL = /(?:^|\s)(?:etc\.?|and so on|and so forth|and the like|among others)\W*$/i;

const coveredSpan = (seg) => {
  let start = -1;
  let end = -1;
  for (const re of INJECTION_COVERED) {
    const m = new RegExp(re.source, `${re.flags.replace("g", "")}g`);
    for (const x of seg.matchAll(m)) {
      if (start < 0 || x.index < start) start = x.index;
      end = Math.max(end, x.index + x[0].length);
    }
  }
  return start < 0 ? null : { start, end };
};
const bare = (t) => t.replace(/[^\w$.]+$/, "").replace(/^[^\w$]+/, "");
const tidy = (t) => bare(t).replace(LEAD_FILLER, "").replace(TAIL_FILLER, "").trim();

function takeItem(seg, side) {
  const words = seg.trim().split(/\s+/).filter(Boolean);
  const kept = [];
  const order = side === "right" ? words : [...words].reverse();
  const clause = side === "right" && words.length > 0 && CLAUSE_START.test(bare(words[0]));
  for (const w of order) {
    if ((!clause && ITEM_ENDS.test(bare(w))) || kept.length === 6) break;
    kept.push(w);
  }
  if (side === "left") kept.reverse();
  const text = kept.join(" ");
  const open = [text, seg.trim()].some((t) => OPEN_ITEM.test(bare(t)) || OPEN_ITEM.test(tidy(t)) || OPEN_TAIL.test(t));
  return { text, cut: kept.length < words.length, open };
}

/**
 * What the list a covered class is named in asks for beyond the classes the injection rules block on:
 * classes they do not, by name, items that are none of theirs, and whether the list ends open.
 */
export function injectionListGaps(s) {
  const named = [];
  const unknown = [];
  let open = false;
  const parts = s.replace(/(?<!\betc)\s*[.!?]\s*$/i, "").split(LIST_SEPARATOR);
  const segs = parts.filter((_, i) => i % 2 === 0);
  const seps = parts.filter((_, i) => i % 2 === 1);
  const spans = segs.map(coveredSpan);
  const items = new Map(); // segment index -> item text
  for (let i = 0; i < segs.length; i++) {
    const span = spans[i];
    if (!span) continue;
    const seg = segs[i];
    items.set(i, seg.slice(span.start, span.end));
    if (OPEN_TAIL.test(seg.slice(span.end))) open = true;
    const run = [];
    const joins = []; // every separator the list is joined by, to the next covered class included
    const walk = (dir, allowed) => {
      if (!allowed) return;
      for (let j = i + dir; j >= 0 && j < segs.length; j += dir) {
        const sep = seps[dir > 0 ? j - 1 : j];
        if (HARD_SEPARATOR.test(sep)) break;
        joins.push(sep);
        if (spans[j]) break;
        const r = takeItem(segs[j], dir > 0 ? "right" : "left");
        if (r.open) { open = true; break; }
        if (!r.text) break;
        run.push({ j, text: r.text, sep, cut: r.cut });
        if (r.cut) break;
      }
    };
    // The list goes on past the covered class only where nothing but filler stands between them.
    const after = bare(seg.slice(span.end));
    const before = seg.slice(0, span.start).trim();
    walk(1, !` ${after}`.replace(TAIL_FILLER, "").trim());
    walk(-1, !`${before} `.replace(LEAD_FILLER, "").trim());
    // A clause set off by commas is not a list: one joined by commas alone keeps only whole segments.
    const joined = joins.some((sep) => CONJUNCTION.test(sep));
    for (const x of run) if (joined || !x.cut) items.set(x.j, x.text);
  }
  const ordered = [...items.entries()].sort((a, b) => a[0] - b[0]).map(([j, text]) => ({ text, covered: Boolean(spans[j]) }));
  const shared = ordered.length > 1 && /\binjection$/i.test(tidy(ordered[ordered.length - 1].text));
  const NAMED = [...INJECTION_NOT_COVERED, ...OTHER_NOT_COVERED];
  for (const it of ordered) {
    if (it.covered) continue;
    const item = tidy(it.text);
    if (!item) continue;
    const words = item.split(/\s+/).length;
    const whole = shared && words <= 2 && !/\binjection\b/i.test(item) ? `${item} injection` : item;
    if (INJECTION_COVERED.some((re) => re.test(item) || re.test(whole))) continue;
    const names = injectionNotCovered(item);
    const elided = NAMED.filter((c) => c.re.test(whole)).map((c) => c.name);
    const found = names.length ? names : elided;
    if (found.length) {
      for (const n of found) if (!named.includes(n)) named.push(n);
    } else if (!unknown.includes(shared && words === 1 ? whole : item)) {
      unknown.push(shared && words === 1 ? whole : item);
    }
  }
  return { named, unknown, open };
}

const AUTH_EVERY_ROUTE =
  /\bauthenticat\w*\b[^.;]{0,60}\b(?:all|every|each|any)\s+(?:\w+\s+)?(?:routes?|endpoints?|requests?|apis?|pages?|handlers?)\b|\b(?:all|every|each)\s+(?:\w+\s+)?(?:routes?|endpoints?|apis?|handlers?)\b[^.;]{0,60}\bauthenticat\w*\b|\bno unauthenticated (?:access|routes?|endpoints?|requests?)\b/i;
const NOT_AUTHENTICATION = /\bauthori[sz]\w*|\bleast privilege\b|\bpermissions?\b|\broles?\b|\baccess control\b|\brbac\b|\bmfa\b|\bmulti[- ]factor\b|\b2fa\b|\bsessions?\b|\bpasswords?\b|\blockout\b/i;

const DEPENDENCY = /\b(?:dependenc\w*|components?|librar(?:y|ies)|packages?|third[- ]party)\b/i;
const VULNERABLE = /\b(?:vulnerabilit\w*|cves?)\b/i;
const SEVERE = /\b(?:high|critical)\b/i;

export const ALWAYS_ON = [
  {
    check: "scan_path",
    recognises: (s) => CREDENTIAL.test(s) && IN_SOURCE.test(s) && NEGATED.test(s),
    reads: null, // every file, whatever the language
  },
  {
    check: "sast",
    recognises: (s) => {
      if (!INJECTION_COVERED.some((re) => re.test(s)) || injectionNotCovered(s).length) return false;
      const gaps = injectionListGaps(s);
      return !gaps.named.length && !gaps.unknown.length && !gaps.open;
    },
    reads: SAST_LANGUAGES,
  },
  {
    check: "authentication",
    recognises: (s) => AUTH_EVERY_ROUTE.test(s) && !NOT_AUTHENTICATION.test(s),
    reads: AUTH_LANGUAGES,
  },
  {
    check: "check_dependencies",
    recognises: (s) => DEPENDENCY.test(s) && VULNERABLE.test(s) && SEVERE.test(s),
    reads: null, // every lockfile OSV reads
  },
];

// A sentence names a class the injection rules block on, by itself or as part of a shared "injection"
// ("protected against SQL and LDAP injection"). Only such a sentence is told what `sast` does not
// check for: "Add CSRF tokens to every form" is not about the injection rules at all.
const COVERED_BY_ELLIPSIS = /\b(?:sql|(?:os )?command|shell|code)\b(?:\s*(?:,|\band\b|\bor\b|\/|&)\s*[\w$-]+){1,4}\s+injection\b/i;
const namesCoveredClass = (s) => INJECTION_COVERED.some((re) => re.test(s)) || COVERED_BY_ELLIPSIS.test(s);

/**
 * Whether an always-on check holds this project to `sentence`.
 * Returns { coveredBy } when it does, { notCoveredBecause } when a check would but cannot here, or
 * when the sentence names an injection class the rules do not block on, and null when no always-on
 * check is about it.
 *
 * @param {{ languages?: Record<string, number>, ran?: string[], couldNotRun?: string[] }} project
 */
export function alwaysOnCoverage(sentence, { languages = {}, ran = [], couldNotRun = [] } = {}) {
  const r = ALWAYS_ON.find((x) => x.recognises(sentence));
  if (!r) {
    // A class the injection rules do not block on is named beside one they do, so the sentence is not
    // held to; say what it asks that they do not. XXE is reported, only not blocked on, and a
    // sentence asking about it is told so on its own.
    const about = namesCoveredClass(sentence);
    const names = injectionNotCovered(sentence).filter((n) => about || n === "XXE");
    const gaps = INJECTION_COVERED.some((re) => re.test(sentence)) ? injectionListGaps(sentence) : { named: [], unknown: [], open: false };
    for (const n of gaps.named) if (!names.includes(n)) names.push(n);
    if (!names.length && !gaps.unknown.length && !gaps.open) return null;
    const blocked = names.filter((n) => n !== "XXE");
    const parts = [];
    if (blocked.length) parts.push(`sast does not check for ${blocked.join(", ")}`);
    if (names.includes("XXE")) parts.push("sast reports an XML parser that resolves external entities as an advisory, and does not block on it");
    for (const u of gaps.unknown) parts.push(`${u} is not one of the injection classes the SAST rules check`);
    if (gaps.open) parts.push("the list ends open, so not every class it asks for is named");
    return { notCoveredBecause: parts.join("; ") };
  }
  if (!ran.some((x) => x === r.check || x.startsWith(`${r.check}(`)) || couldNotRun.some((c) => c.startsWith(`${r.check}:`) || c.startsWith(`${r.check} `))) {
    return { notCoveredBecause: `${r.check} did not run here` };
  }
  const unread = r.reads ? Object.keys(languages).filter((l) => !r.reads.includes(l)) : [];
  if (unread.length) {
    return { notCoveredBecause: `${r.check} would cover it, but reads no ${unread.join(" or ")} code, which this project has` };
  }
  return { coveredBy: r.check };
}
