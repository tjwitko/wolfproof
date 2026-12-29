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
// into count when a sentence names them alone: `pickle.loads`, `yaml.load` and `yaml.unsafe_load`,
// Ruby's `Marshal.load` and `Marshal.restore`, PHP's `unserialize`, Ruby's `constantize`, `const_get`
// and `public_send`, C#'s `Type.GetType`, PHP's `call_user_func`.
const INJECTION_COVERED = [
  /\bparameteri[sz]ed (?:quer(?:y|ies)|statements?|sql)\b|\bprepared statements?\b|\bbind (?:variables|parameters)\b|\bsql[- ]injection\b/i,
  /\b(?:os[- ]|shell[- ])?command[- ]injection\b|\bshell[- ]injection\b/i,
  /\bcode[- ]injection\b|\beval\(?\b|\bpickle\.loads\b|\byaml\.(?:unsafe_)?load\b|\bunserialize\b|\bconstantize\b|\bconst_get\b|\bpublic_send\b|\bType\.GetType\b|\bcall_user_func(?:_array)?\b/i,
  // Ruby's `Marshal.load` by its capital: Python's `marshal.load` is not read.
  /\bMarshal\.(?:load|restore)\b/,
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
  { name: "header and CRLF injection", re: /\b(?:header|crlf|email|mail header) injection\b|\b(?:http )?response splitting\b|\bcrlf\b/i },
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
// GraphQL, SMTP and CSV injection need no entry each. One that starts inside a covered or named class
// (`OS command injection`, `XML external entity injection`), or where one does, is that class.
// Starts only at the beginning of a word, so a long word is not scanned again from each of its letters.
const ANY_INJECTION = /(?<![\w$])([\w$]+)[- ]injection\b/gi;
const NOT_A_CLASS = /^(?:reject\w*|refus\w*|den(?:y|ies|ied)|disallow\w*|forbid\w*|prohibit\w*|common|typical|possible|potential|known|basic|classic|generic|general|various|many|most|these|those|this|that|further|future|more|prevent\w*|against|from|to|and|or|nor|any|all|no|of|the|an?|avoid\w*|block\w*|stop\w*|resist\w*|for|other|such|by|via|through|including|like|as|with|without|its|their|every|each|mitigat\w*|protect\w*|guard\w*|detect\w*|safe|secure|is|are|be|must|should|not|never|on|in|at|vs|versus|against)$/i;

/** The classes a sentence names that the injection rules do not block on. */
export function injectionNotCovered(s) {
  const named = [];
  for (const sp of sentenceSpans(s)) if (sp.kind === "named" && !named.includes(sp.name)) named.push(sp.name);
  return named;
}

// The rest of a sentence that names a covered class. It is held to by the injection rules only when
// everything else in it is part of the requirement's frame or of its classes. Before the first covered
// class: the subject and verb ("Request data must never reach", "Prevent"), a scope, a means. After
// it: the class's own suffix ("attacks"), more classes after "and", "or" or a comma, a scope whose
// head is a place in code or data ("in the login form and the search page", "on request data"), a
// means that is itself covered or data ("with prepared statements", "with request data"), and a verb
// that says what happens to the classes ("are prevented", "to prevent injection"). Anything else asks
// for something besides, whatever joins it ("and protect request data", "together with race
// conditions"), and an example, a hedge or a quantifier over injection in general ("such as SQL
// injection", "at a minimum", "all injection attacks") means not every class asked for is named.
const FRAME_WORD =
  /^(?:the|a|an|all|any|every|each|both|either|neither|this|these|those|its|their|our|your|it|they|there|that|which|who|also|too|always|only|ever|properly|correctly|strictly|fully|completely|consistently|and|or|nor|plus|as|well|to|from|of|against|be|is|are|was|were|been|being|do|does|must|should|shall|will|would|can|cannot|could|may|might|not|no|never|none|prevent\w*|protect\w*|guard\w*|defend\w*|resist\w*|avoid\w*|block\w*|stop\w*|mitigat\w*|detect\w*|reject\w*|refus\w*|den(?:y|ies|ied)|disallow\w*|forbid\w*|prohibit\w*|ensur\w*|verif\w*|check\w*|make|makes|sure|use|uses|used|reach\w*|pass|passes|passed|call|calls|called|send|sends|sent|flow|flows|go|goes|feed|feeds|fed|given|safe|safely|secure|secured|securely|free|immune|vulnerable|susceptible|resistant|attacks?|vulnerabilit(?:y|ies)|issues?|flaws?|risks?|exploits?|exploitation|weakness(?:es)?|bugs?|holes?|threats?|problems?|attempts?|payloads?|injections?|based|unsafe|insecure|dangerous|malicious|common|typical|possible|potential|known|basic|classic|generic|general|blind|stored|reflected|second-order|error-based|union-based|time-based|boolean-based|application|applications|app|apps|service|services|system|systems|server|servers|backend|api|apis|endpoints?|routes?|handlers?|controllers?|code|codebase|project|software|user|users|untrusted|external|request|requests|data|input|inputs|parameters?|params|values?|fields?|query|queries|database|databases)$/i;
const SCOPE_WORD = /^(?:in|on|for|across|within|at|throughout|inside|into)$/i;
// A means is a covered class ("with prepared statements") or framing ("with request data"), nothing else.
const MEANS_WORD = /^(?:with|using|via|through|by)$/i;
const DETERMINER = /^(?:the|a|an|all|any|every|each|its|their|our|your|this|these|those)$/i;
// Words a noun phrase after a scope or means does not run past.
const PHRASE_ENDS =
  /^(?:and|or|nor|plus|to|from|of|against|that|which|who|whose|as|such|like|including|is|are|be|been|was|were|must|should|shall|will|would|can|cannot|could|may|might|do|does|not|no|never|also|prevent\w*|protect\w*|guard\w*|defend\w*|resist\w*|avoid\w*|block\w*|stop\w*|mitigat\w*|ensur\w*|verif\w*)$/i;
// "SQL and command injection": a covered class's word that shares a later "injection". An item shares
// it only where that "injection" ends the list: "race conditions, SQL injection and path traversal"
// has none to share.
const ELIDED_COVERED = /^(?:sql|os|shell|command)$/i;
const OPEN_MARKER =
  /\bsuch as\b|\bat (?:least|a minimum)\b|\bin particular\b|\bespecially\b|\bnotably\b|\bamong other things\b|\bwithin reason\b|\b(?:all|every|any)\s+(?:(?:kinds?|types?|forms?|sorts?)\s+of\s+)?(?:injections?|attacks?)\b|\be\.g\.?|\bfor (?:example|instance)\b|\bincluding\b|\blike\b|\betc\b\.?|\band so (?:on|forth)\b|\band the like\b|\bamong others\b|\band (?:many )?more\b|\band others\b|\b(?:other|similar|related)\s+(?:[\w-]+\s+)?(?:attacks?|vulnerabilit\w*|issues?|classes|kinds|types|injections?|flaws?|threats?|weakness\w*|risks?)\b/gi;
const CLASS_SUFFIX = /^(?:based|attacks?|vulnerabilit(?:y|ies)|issues?|flaws?|risks?|exploits?|weakness(?:es)?|bugs?|holes?|threats?|problems?|attempts?|payloads?|injections?)$/i;
const CLASS_MODIFIER = /^(?:blind|stored|reflected|second-order|error-based|union-based|time-based|boolean-based|unsafe|insecure)$/i;
const COORDINATOR = /^(?:and|or|nor|plus|&|\/)$/i;
// The head of a scope: a place in code, or the data that reaches it.
const CODE_PLACE =
  /^(?:routes?|endpoints?|handlers?|controllers?|forms?|pages?|views?|quer(?:y|ies)|calls?|requests?|apis?|apps?|applications?|services?|microservices?|codebases?|code|modules?|files?|functions?|methods?|components?|templates?|models?|actions?|resolvers?|jobs?|scripts?|layers?|access|paths?|urls?|backends?|servers?|databases?|data|inputs?|params|parameters?|fields?|values?|uploads?|bod(?:y|ies))$/i;
const DATA_WORD = /^(?:the|a|an|all|any|every|its|their|request|requests|user|users|untrusted|external|client|uploaded|query|input|inputs|data|params|parameters?|values?|fields?|bod(?:y|ies))$/i;
const POST_AUX = /^(?:to|is|are|be|been|being|must|should|shall|will|never|not|always|properly|correctly|strictly)$/i;
const POST_VERB =
  /^(?:prevent\w*|block\w*|reject\w*|stop\w*|avoid\w*|mitigat\w*|defend\w*|guard\w*|protect\w*|detect\w*|refus\w*|den(?:y|ies|ied)|disallow\w*|forbid\w*|prohibit\w*|resist\w*)$/i;
const POST_TAIL = /^(?:against|from|common|possible|potential|known|injections?|attacks?)$/i;
// Where a clause turns in the frame: words a run left of "and" is trimmed back to.
const FRAME_VERB = /^(?:must|should|shall|will|can|may|never|not|no|use|uses|used|reach\w*|pass\w*|call\w*|send\w*|ensur\w*|verif\w*|check\w*|make|be|is|are|do|does)$/i;
// A list item's words are never "and" or "or", so the separators and the items cannot share them and
// the match cannot try each way of splitting a long list; and the list is at most 8 items, so each
// test of it costs the same whatever follows. A longer list only loses the "<word> injection" label.
const LIST_WORD = String.raw`(?!(?:and|or)\b)[\w$-]+`;
// Whitespace around a separator belongs to the separator alone, so it cannot be split two ways either.
const LIST_SEP = String.raw`(?:\s*,\s*(?:(?:and|or)\s+)?|\s+(?:and|or)\s+|\s*[/&]\s*)`;
const ELIDED_TAIL = new RegExp(
  String.raw`^${LIST_SEP}(?:(?:${LIST_WORD}\s+){0,2}${LIST_WORD}${LIST_SEP}){0,8}(?:${LIST_WORD}\s+){0,2}injection\b(?!\s*(?:,|&|\/|\band\b|\bor\b))`,
  "i",
);

const NAMED_UNCOVERED = () => [...INJECTION_NOT_COVERED, ...OTHER_NOT_COVERED];

function sentenceSpans(s) {
  const spans = [];
  const add = (start, end, kind, name) => spans.push({ start, end, kind, name });
  const all = (re) => s.matchAll(new RegExp(re.source, `${re.flags.replace("g", "")}g`));
  for (const re of INJECTION_COVERED) for (const m of all(re)) add(m.index, m.index + m[0].length, "covered");
  for (const c of NAMED_UNCOVERED()) for (const m of all(c.re)) add(m.index, m.index + m[0].length, "named", c.name);
  for (const m of s.matchAll(ANY_INJECTION)) {
    const word = m[1];
    if (NOT_A_CLASS.test(word)) continue;
    add(m.index, m.index + m[0].length, "named", `${word} injection`);
  }
  for (const m of s.matchAll(OPEN_MARKER)) add(m.index, m.index + m[0].length, "open");
  // Earliest first; a span that starts inside one already kept ("NoSQL injection" in "other NoSQL
  // injection attacks") is dropped.
  spans.sort((x, y) => x.start - y.start);
  const kept = [];
  for (const sp of spans) if (!kept.length || sp.start >= kept[kept.length - 1].end) kept.push(sp);
  return kept;
}

function sentenceTokens(s) {
  const tokens = [];
  let at = 0;
  const words = (from, to) => {
    for (const m of s.slice(from, to).matchAll(/[A-Za-z0-9_$](?:[\w$'’-]|\.(?=[\w$]))*|[^\sA-Za-z0-9_$]+/g)) {
      const text = m[0];
      const start = from + m.index;
      tokens.push(/^[A-Za-z0-9_$]/.test(text) ? { kind: "word", text, start, end: start + text.length } : { kind: "sep", text, start, end: start + text.length });
    }
  };
  for (const sp of sentenceSpans(s)) {
    words(at, sp.start);
    tokens.push({ ...sp, text: s.slice(sp.start, sp.end) });
    at = sp.end;
  }
  words(at, s.length);
  return tokens;
}

/**
 * What a sentence naming a covered class asks for beyond the classes the injection rules block on:
 * classes they do not, by name, the rest of it that is none of a requirement's framing, a scope or a
 * means, and whether it names its classes only by example or leaves the list open.
 */
export function injectionSentenceGaps(s) {
  const named = [];
  const unknown = [];
  let open = false;
  const t = sentenceTokens(s);
  const word = (k, re) => t[k]?.kind === "word" && re.test(t[k].text);
  const nextOf = (k) => { let j = k + 1; while (t[j]?.kind === "sep") j++; return j; };
  const prevOf = (k) => { let j = k - 1; while (t[j]?.kind === "sep") j--; return j; };
  const injectionSoon = (k) => t.slice(k + 1, k + 9).some((x) => x.kind === "word" ? /^injections?$/i.test(x.text) : (x.kind === "covered" || x.kind === "named") && /injection/i.test(x.text));
  const isClass = (k) => t[k]?.kind === "covered" || (word(k, ELIDED_COVERED) && injectionSoon(k));
  const note = (from, to) => {
    // A run's words, without the determiners and framing at either end.
    let a = from;
    let b = to;
    if (t.slice(from, to + 1).every((x) => x.kind !== "word" || DETERMINER.test(x.text))) return;
    while (a < b && t[a].kind === "word" && (DETERMINER.test(t[a].text) || FRAME_VERB.test(t[a].text) || POST_VERB.test(t[a].text) || MEANS_WORD.test(t[a].text) || /^(?:to|against|from)$/i.test(t[a].text))) a++;
    // Trailing framing goes too, unless it is all there is ("protect request data" after "and" is itself
    // the something else), it is the object of a preposition ("on top of insecure endpoints"), or it
    // ends in a place ("encrypt the database").
    let c = b;
    let dangling = false;
    while (c > a && t[c].kind === "word") {
      if (/^(?:of|in|on|to|for|with|from|at|by|against|into)$/i.test(t[c].text)) { dangling = true; break; }
      if (CODE_PLACE.test(t[c].text) || !(FRAME_WORD.test(t[c].text) || CLASS_SUFFIX.test(t[c].text))) break;
      c--;
    }
    if (c === a && /^(?:of|in|on|to|for|with|from|at|by|against|into)$/i.test(t[c].text)) dangling = true;
    if (!dangling && !(t[c].kind === "word" && (FRAME_WORD.test(t[c].text) || CLASS_SUFFIX.test(t[c].text)))) b = c;
    const text = s.slice(t[a].start, t[b].end);
    // "GraphQL" in "GraphQL and command injection" is GraphQL injection; "care" in "with care and
    // prevent SQL injection" is not, since the list's last item holds a verb.
    const tail = a === b && !FRAME_WORD.test(t[a].text) ? ELIDED_TAIL.exec(s.slice(t[b].end)) : null;
    const last = tail ? tail[0].split(/\s*,\s*|\s+(?:and|or)\s+|\s*[/&]\s*/i).pop().split(/\s+/) : [];
    const elided = !!tail && !last.some((w) => FRAME_VERB.test(w) || POST_VERB.test(w));
    const whole = elided ? `${text} injection` : text;
    const names = elided ? NAMED_UNCOVERED().filter((c) => c.re.test(whole)).map((c) => c.name) : [];
    if (names.length) for (const n of names) !named.includes(n) && named.push(n);
    else if (!unknown.includes(whole)) unknown.push(whole);
  };
  // A scope whose head is a place in code or data, and more such joined by "and" or "or" and a
  // determiner: "in the login form and the search page". A phrase starts with a determiner, a data
  // word or a place, so "for logging every request" is not one, and a coordinator followed by
  // anything but a determiner ends the scope ("and encrypt the database").
  const scope = (k) => {
    const one = (j) => {
      if (!(word(j, DETERMINER) || word(j, DATA_WORD) || word(j, CODE_PLACE))) return -1;
      for (let n = 0; n < 4 && t[j + n]?.kind === "word"; n++) {
        const w = t[j + n].text;
        if (CODE_PLACE.test(w) && !word(j + n + 1, CODE_PLACE)) return j + n + 1;
        if (PHRASE_ENDS.test(w) || SCOPE_WORD.test(w) || MEANS_WORD.test(w)) return -1;
      }
      return -1;
    };
    let end = one(k + 1);
    if (end < 0) return -1;
    for (;;) {
      let j = end;
      if (t[j]?.kind === "sep" && t[j].text === ",") j++;
      if (!word(j, /^(?:and|or)$/i) || !word(j + 1, DETERMINER)) break;
      const more = one(j + 1);
      if (more < 0) break;
      end = more;
    }
    return end;
  };
  const means = (k) => {
    let j = k + 1;
    while (word(j, MEANS_WORD)) j++;
    if (t[j]?.kind === "covered" || t[j]?.kind === "named") return j;
    let n = 0;
    while (word(j, DATA_WORD) && n < 4) j++, n++;
    return n && CODE_PLACE.test(t[j - 1].text) ? j : -1;
  };
  const first = t.findIndex((x) => x.kind === "covered");
  const frameEnd = first < 0 ? t.length : first;
  let i = 0;
  // The frame: subject and verb. Framing words since the last note or class make a clause of their
  // own when a coordinator follows them, with any scope or means after them: "protect request data
  // and", "protect data in every route and".
  let clause = -1;
  while (i < frameEnd) {
    const x = t[i];
    if (x.kind === "named") { if (!named.includes(x.name)) named.push(x.name); i++; continue; }
    if (x.kind === "open") { open = true; i++; continue; }
    if (x.kind !== "word") { i++; continue; }
    if (COORDINATOR.test(x.text)) {
      // Only inside a list of classes sharing an "injection": "SQL, GraphQL and command injection".
      let p = prevOf(i);
      while (word(p, CLASS_SUFFIX) && p > 0) p = prevOf(p);
      const q = nextOf(i);
      if (word(p, ELIDED_COVERED) && (q === frameEnd || isClass(q))) { i++; continue; }
      // A subject that lists data asks for nothing more: "request data and user input must never reach".
      const data = (from, to) => from <= to && t.slice(from, to + 1).every((y) => y.kind === "word" && DATA_WORD.test(y.text)) && CODE_PLACE.test(t[to].text);
      let d = q;
      while (word(d, DATA_WORD)) d++;
      if (clause >= 0 && data(clause, p) && data(q, d - 1)) { i = d; clause = -1; continue; }
      if (clause >= 0) note(clause, p);
      clause = -1;
      let b = q;
      while (b < frameEnd && t[b].kind === "word" && !COORDINATOR.test(t[b].text) && !FRAME_VERB.test(t[b].text) && !POST_VERB.test(t[b].text)) b++;
      if (b > q) note(q, b - 1);
      i = Math.max(b, i + 1);
      continue;
    }
    if (SCOPE_WORD.test(x.text) && scope(i) > 0) { i = scope(i); continue; }
    if (MEANS_WORD.test(x.text) && (nextOf(i) === frameEnd || means(i) > 0)) { i = nextOf(i) === frameEnd ? i + 1 : means(i); continue; }
    if (isClass(i)) { i++; clause = -1; continue; }
    if (FRAME_WORD.test(x.text)) { if (clause < 0) clause = i; i++; continue; }
    let j = i;
    while (word(j, /./) && (j === i || (!SCOPE_WORD.test(t[j].text) && !MEANS_WORD.test(t[j].text) && !COORDINATOR.test(t[j].text)))) j++;
    note(i, j - 1);
    clause = -1;
    i = j;
  }
  // After the first class: more classes, their scope, means and the verb. After a coordinator only a
  // class may follow, or another scope when the coordinator joins two: "in the form, and in the page".
  let afterAnd = false;
  let scopeEnd = -1;
  let joinsScopes = false;
  while (i < t.length) {
    const x = t[i];
    if (x.kind === "covered" || x.kind === "named") {
      if (x.kind === "named" && !named.includes(x.name)) named.push(x.name);
      i++;
      while (word(i, CLASS_SUFFIX) || (t[i]?.text === "-" && word(i + 1, CLASS_SUFFIX))) i++;
      afterAnd = false;
      continue;
    }
    if (x.kind === "open") {
      open = true;
      i++;
      while (word(i, CLASS_SUFFIX)) i++;
      afterAnd = false;
      continue;
    }
    if (x.kind !== "word") { i++; continue; }
    if (COORDINATOR.test(x.text) || (word(i, /^as$/i) && word(i + 1, /^well$/i) && word(i + 2, /^as$/i))) {
      joinsScopes = prevOf(i) === scopeEnd - 1;
      i += COORDINATOR.test(x.text) ? 1 : 3;
      afterAnd = true;
      continue;
    }
    if (CLASS_MODIFIER.test(x.text)) {
      let j = i;
      while (word(j, CLASS_MODIFIER)) j++;
      if (t[j]?.kind === "covered" || t[j]?.kind === "named") { i = j; continue; }
    }
    if (isClass(i)) { i++; afterAnd = false; continue; }
    if (SCOPE_WORD.test(x.text) && (!afterAnd || joinsScopes) && scope(i) > 0) { i = scopeEnd = scope(i); afterAnd = false; continue; }
    if (!afterAnd && MEANS_WORD.test(x.text) && means(i) > 0) { i = means(i); continue; }
    if (!afterAnd && (POST_AUX.test(x.text) || POST_VERB.test(x.text))) {
      let j = i;
      while (word(j, POST_AUX)) j++;
      if (word(j, POST_VERB)) {
        j++;
        while (word(j, POST_TAIL)) j++;
        i = j;
        continue;
      }
    }
    // Something else: the words up to the next separator, span or "and".
    let j = i;
    while (word(j, /./) && (j === i || !COORDINATOR.test(t[j].text))) j++;
    note(i, j - 1);
    i = j;
    afterAnd = false;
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
      if (!INJECTION_COVERED.some((re) => re.test(s))) return false;
      const gaps = injectionSentenceGaps(s);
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
    const gaps = about ? injectionSentenceGaps(sentence) : { named: [], unknown: [], open: false };
    const names = about ? gaps.named : injectionNotCovered(sentence).filter((n) => n === "XXE");
    if (!names.length && !gaps.unknown.length && !gaps.open) return null;
    const blocked = names.filter((n) => n !== "XXE");
    const parts = [];
    if (blocked.length) parts.push(`sast does not check for ${blocked.join(", ")}`);
    if (names.includes("XXE")) parts.push("sast reports an XML parser that resolves external entities as an advisory, and does not block on it");
    for (const u of gaps.unknown) parts.push(`${u} is not one of the injection classes the SAST rules check`);
    if (gaps.open) parts.push("the classes it asks for are given by example or left open, so not every one is named");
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
