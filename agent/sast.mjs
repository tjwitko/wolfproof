// Static analysis for injection: request data reaching a shell, a SQL statement or an evaluator.
//
// An outside review found nothing here looked for it, and a probe confirmed it: a Flask service with
// a command injection and a SQL injection was blocked only because a route lacked authentication.
// ruff runs with `--select F` -- undefined names -- and no security rules.
//
// Semgrep, with this project's own rules in agent/sast-rules/, not the registry's: the registry rules
// are under a licence that restricts redistribution, and fetching them at run time would make the gate
// depend on a network it often does not have. The rules are few and specific on purpose:
//
// - ERROR rules are taint rules and BLOCK. They fire only when data from an HTTP request reaches the
//   sink inside one function. Measured before anything was allowed to block: zero hits across 9,940
//   files of real code -- every deliverable and control repository on the development machine, 4,593
//   files of installed Python packages, and 5,066 of installed JavaScript including Express itself.
// - WARNING rules are pattern rules and are ADVISORY: a SQL statement built by formatting, a shell
//   command built from a non-literal. They see the construction without knowing where its input came
//   from, which is also how they catch what the taint rules cannot.
// - Open-source Semgrep's taint analysis stays inside one function. Request data passed to a project
//   helper that injects it is followed by sast-hops.mjs: the helpers are summarised in the first pass,
//   and later passes treat calls to them as sinks, blocking only where the call cannot mean another
//   function (see that file, and docs/candidate-rules.md #22).
//
// Two ways a project could hide code from the scan, both closed: files are passed to semgrep
// explicitly, from the same walk every other validator uses, because given a directory it obeys the
// project's .semgrepignore and a probe with `src/` in one scanned nothing; and `--disable-nosem`,
// because an inline `# nosemgrep` is a suppression the code's author writes -- the .gitleaksignore
// defect in another form.
import { constants, mkdirSync, readdirSync, readFileSync, realpathSync, rmSync, statSync, writeFileSync } from "fs";
import { isBuiltin } from "module";
import path from "path";
import { spawnSync } from "child_process";
import { fileURLToPath } from "url";
import { tmpdir } from "os";

import { SKIP_DIRS } from "./skip-dirs.mjs";
import { isDeclaredFixture } from "./fixture-markers.mjs";
import { inRepository } from "./downloaded-modules.mjs";
import { readSource } from "./source-files.mjs";
import { taskWantsErrorDistinction } from "./code-quality.mjs";
import { lineFingerprint, withIds, applyReviews } from "../lib/reviewed.mjs";
import { locate, splitAt } from "../lib/known.mjs";
import { sastFixLine } from "./sast-fixes.mjs";
import { MAX_HOPS, LANG_OF_EXT, JS_LANGS, loadRules, loadTaintRules, summaryRules, SINKS_PER_RULE, hopEntries, hopRules, hopResults, inOrder, patternRules, withoutRefused, toSummary, charOffset, mentionOf, definitionsIn, qualifierOf, writeRules } from "./sast-hops.mjs";
import { againAs, cutAt, eachLost, lostBy, lostCallLines, lostIn, lostLines, looksBuilt, readThrough, sameAs, stillCut, timedOutOrCut, WARNING } from "./sast-lost.mjs";
import { rulesFor, unreadAdvisory, unreadIn, unreadOf } from "./sast-unread.mjs";
import { callsOf, isKeyword, readJs } from "./js-functions.mjs";
import { gitEnv } from "../lib/git-guard.mjs";
import { makeTempDir, TempDirError } from "../lib/temp-dir.mjs";
import { runGroup } from "../lib/run-group.mjs";

const RULES = fileURLToPath(new URL("./sast-rules/", import.meta.url));
export const SAST_EXT = new Set([".py", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".go", ".java", ".rb", ".cs", ".rs", ".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".php", ".kt"]);
const LANGUAGE = {
  ".py": "Python", ".go": "Go", ".java": "Java", ".rb": "Ruby", ".cs": "C#", ".rs": "Rust",
  ".c": "C/C++", ".h": "C/C++", ".cc": "C/C++", ".cpp": "C/C++", ".cxx": "C/C++", ".hpp": "C/C++", ".hh": "C/C++",
  ".php": "PHP", ".kt": "Kotlin",
};
// Exported for agent/coverage.mjs, which says which files this scan read and the 512 KB checks did not.
export const MAX_FILE_BYTES = 1024 * 1024;
// A helper pass gives Semgrep no more rules than this at once, so that no one call grows with the helpers.
const RULES_PER_CALL = 150;
// Files go to Semgrep in batches, and a call that does not finish is stopped (inBatches). A stopped
// batch is split in half and each half tried again, down to minBatch files, and the rest of that pass
// goes in batches no larger than the halves. Files that still do not finish at the smallest size are
// named as not checked, and every other batch's results are kept. Before, one stopped batch made the
// whole check could-not-run: on a busy machine bitwarden had a batch finish at 290s and the next one
// stopped, and the findings of every batch that had finished were dropped. The calls that time out and
// the retries after them share retryBudgetMs, across every pass of a scan: once it is spent nothing more
// is run, and the files not yet scanned are named too. So timeouts add at most that, and one more call,
// to what the scan takes anyway. Files whose results Semgrep dropped (sast-lost.mjs) are scanned again in
// againMs of their own, for all of them and every pass together, and those with a function it stopped
// early in (sast-unread.mjs) in earlyMs.
export const LIMITS = { batch: 400, minBatch: 25, timeoutMs: 300_000, retryBudgetMs: 15 * 60_000, againMs: 5 * 60_000, earlyMs: 5 * 60_000 };

// A code file over the limit that the other checks read without its longest string literals
// (source-files.mjs readSource) is given to semgrep the same way, as a copy with them replaced: semgrep
// skips a file over --max-target-bytes. The copy keeps every line where it was, and results on it are
// named by the file's own path (run, below).
export function sastTargets(projectDir) {
  return targetsOf(projectDir).files;
}

// The files to give semgrep, and the symbolic links among them it cannot be given. Semgrep refuses a
// target that is itself a symbolic link ("Invalid scanning root ... is a symbolic link"), and one
// refused target fails the whole call. So a link is given as the file it points to, once, when that
// file is in the project and named as code (`link.py -> app.py` scans app.py); a link to a file
// outside the project, or to one whose name is not code, is named as not checked.
function targetsOf(projectDir) {
  const out = new Set();
  const links = [];
  const literals = new Map();
  // Not scanned, and asked whether they hold request data (sast-unread.mjs): a marked fixture's files, and
  // those too large to give to semgrep.
  const aside = [];
  const tooLarge = [];
  const neverRead = [];
  let realRoot;
  const walk = (dir, marked = false) => {
    let entries;
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const e of entries) {
      const full = path.join(dir, e.name);
      if (e.isDirectory()) {
        if (!SKIP_DIRS.has(e.name)) walk(full, marked || isDeclaredFixture(full));
        else if (e.name !== ".git") neverRead.push(full);
      } else if (SAST_EXT.has(path.extname(e.name))) {
        try {
          if (marked) {
            if (e.isFile()) (statSync(full).size <= MAX_FILE_BYTES ? aside : tooLarge).push(full);
            continue;
          }
          let target = full;
          if (e.isSymbolicLink()) {
            realRoot ??= realpathSync(projectDir);
            const rel = path.relative(realRoot, realpathSync(full));
            if (rel.startsWith(".." + path.sep) || path.isAbsolute(rel) || !SAST_EXT.has(path.extname(rel))) {
              if (statSync(full).isFile()) links.push(full);
              continue;
            }
            target = path.join(projectDir, rel);
          }
          const st = statSync(target);
          if (st.isFile() && st.size <= MAX_FILE_BYTES) out.add(target);
          else if (st.isFile()) {
            const read = readSource(target, MAX_FILE_BYTES);
            if (read) {
              out.add(target);
              literals.set(target, read.text);
            } else tooLarge.push(target);
          }
        } catch {
          /* vanished mid-walk, or a link to nothing */
        }
      }
    }
  };
  walk(projectDir);
  return { files: [...out].sort(), links: links.sort(), literals, aside: aside.sort(), tooLarge: tooLarge.sort(), neverRead: neverRead.sort() };
}

function semgrepEnv() {
  return { ...process.env, SEMGREP_SEND_METRICS: "off", SEMGREP_ENABLE_VERSION_CHECK: "0" };
}

// `copies` maps a file to the copy semgrep is given in its place (targetsOf, literals). The copy's
// path is put back in every result and error, so nothing after this sees it. `patient` is for a file by
// itself: rules that run out of time on it do not make semgrep leave the others.
// `jobs` is how many files it reads at once, where that is not left to it.
function run(files, configs, timeoutMs, copies = null, patient = false, jobs = null) {
  const given = copies?.size ? files.map((f) => copies.get(f) || f) : files;
  const r = runGroup(
    "semgrep",
    ["scan", ...configs.flatMap((c) => ["--config", c]), "--json", "--quiet", "--metrics=off", "--disable-version-check",
     "--disable-nosem", "--no-git-ignore", "--timeout", "30", ...(patient ? ["--timeout-threshold", "0"] : []), ...(jobs ? ["--jobs", String(jobs)] : []), "--max-target-bytes", String(MAX_FILE_BYTES), ...given],
    // The output holds the source text of every argument a helper pass reports (sast-hops.mjs).
    { env: semgrepEnv(), timeoutMs, maxBuffer: 512 * 1024 * 1024, remove: [copies?.dir, copies?.tsxDir].filter(Boolean) }
  );
  // Not installed is found by running the scan, not by a `semgrep --version` first: each probe was a
  // full Python start-up, about 2.3s of CPU, and in the unit suite 51 of them were 117s of roughly 412s.
  // The scan's own JSON carries the version.
  if (r.error?.code === "ENOENT") return { missing: true };
  // A call stopped at the time limit timed out. One stopped by a signal from anything else -- the
  // kernel's out-of-memory killer, a crash -- did not, and is not reported as slow; it is split and
  // retried all the same, since a smaller batch may fit.
  if (r.error?.code === "ETIMEDOUT") return { stopped: "timeout" };
  if (r.signal) return { stopped: r.signal };
  if (r.error) return { error: `semgrep could not be run: ${r.error.message}` };
  let doc;
  try {
    doc = JSON.parse(r.stdout);
  } catch {
    return { error: `semgrep exited ${r.status} without a readable result. ${(r.stderr || "").trim().slice(0, 300)}` };
  }
  // A fatal error (bad rules, a crash) reports results it never produced. Per-file problems are
  // level "warn" and are reported separately below.
  if (given !== files) {
    const back = new Map(files.map((f, i) => [given[i], f]));
    const places = (doc.time?.fixpoint_timeouts || []).map((e) => e.location || {});
    for (const x of [...(doc.results || []), ...(doc.errors || []), ...places]) if (x.path && back.has(x.path)) x.path = back.get(x.path);
    if (doc.paths?.scanned) doc.paths.scanned = doc.paths.scanned.map((f) => back.get(f) || f);
  }
  const fatal = (doc.errors || []).filter((e) => e.level === "error");
  // A target semgrep will not scan -- a file gone since the walk, a path it refuses -- fails the whole
  // call, and it names only the first. It is returned to be left out, and the rest run again.
  const named = r.status !== 0 && fatal.length ? refusedRoot(fatal[0].message || "", given) : null;
  const refused = named && files[given.indexOf(named)];
  if (refused) return { refused };
  // A rule Semgrep refused was not run, and its exit status does not always say so: it is that of the
  // last error, and 0 when a file that parses only in part comes after the rule.
  const refusedRules = (doc.errors || []).filter((e) => RULE_ERRORS.has([e.type].flat()[0])).map((e) => e.message || "");
  if (refusedRules.length) return { error: `semgrep failed: ${refusedRules[0].slice(0, 300)}`, refusedRules };
  const broken = fatal.find((e) => r.status !== 0 || !e.path);
  if (broken) return { error: `semgrep failed: ${broken.message?.slice(0, 300)}` };
  return { doc };
}

const isBuilt = (file) => {
  try {
    return looksBuilt(file, readFileSync(file, "utf8"));
  } catch {
    return false;
  }
};

/**
 * What is asked about files semgrep stopped early in (sast-unread.mjs), in every pass, in earlyMs. `judge` and
 * `judgeCalls` say which rules left something unread that request data could reach, and, unless they are only
 * asked, note in `notes` the calls for which there is no such data, for an advisory. `untold` are those for which
 * no search read the whole file: what its text does not show can be there, so the file is not left unnamed.
 */
function earlyStops(projectDir, files, taint, { aside, tooLarge, neverRead, partRead, copies, limits, readScript }) {
  const budget = { left: limits.earlyMs ?? LIMITS.earlyMs, used: 0 };
  // One process: with one for each processor, the files compete for the time each function has.
  const scan = (these, rules) => {
    if (budget.left <= 0) return { stopped: "timeout" };
    const started = Date.now();
    let config;
    try {
      config = writeRules(rules);
      return run(these, [config.file], Math.min(budget.left, limits.timeoutMs), copies, true, 1);
    } catch (e) {
      if (!(e instanceof TempDirError)) throw e;
      return { error: e.message };
    } finally {
      config?.done();
      const took = Date.now() - started;
      budget.left -= took;
      budget.used += took;
    }
  };
  const texts = new Map();
  const large = new Set(tooLarge);
  const textOf = (f) => {
    if (!texts.has(f)) {
      let text = null;
      try {
        if (!large.has(f) || statSync(f).size <= MOST_READ_AS_TEXT) text = asText(readFileSync(copies.get(f) || f, { flag: constants.O_RDONLY | constants.O_NOFOLLOW }));
      } catch {
        /* one that cannot be read could hold anything, and so could one a link has replaced */
      }
      texts.set(f, text);
    }
    return texts.get(f);
  };
  const scriptOf = (f) => {
    try {
      return JS_LANGS.has(LANG_OF_EXT[path.extname(f)]) ? readScript(textOf(f), { jsx: !/\.[cm]?ts$/.test(f) }) : null;
    } catch {
      return null;
    }
  };
  const ask = unreadIn({ taint, files, aside, unsearched: tooLarge, partRead, textOf, scriptOf, scan });
  const notes = new Map();
  const note = (file, category, calls, base) => {
    if (!calls.length) return;
    const name = path.relative(projectDir, file);
    const of = notes.get(name) || notes.set(name, { calls: new Map(), languages: new Set(), found: false, others: false, built: isBuilt(file) }).get(name);
    of.languages.add(LANGUAGE[path.extname(file)] || "JavaScript/TypeScript");
    of.found ||= Boolean(ask.inProject(base));
    const lines = of.calls.get(category) || of.calls.set(category, new Set()).get(category);
    for (const c of calls) if (c.line) lines.add(c.line);
  };
  // Whether an advisory names `file` for want of request data in the project. It then says so where rules of
  // other `categories` than those of its calls ran out of time as well, and no search told of their calls.
  const advised = (file, categories) => {
    const of = notes.get(path.relative(projectDir, file));
    if (!of || of.found) return false;
    of.others ||= categories.some((c) => !of.calls.has(c));
    return true;
  };
  const seen = new Map();
  const lookFor = (these) => {
    const need = these.filter((f) => !seen.has(f));
    if (!need.length) return;
    for (const [f, held] of ask.callsIn(need, taint)) seen.set(f, held);
  };
  const seenCalls = new Map();
  const unitRules = new Map();
  const ruleOf = (unit) => unitRules.get(unit) || unitRules.set(unit, hopRules(unit, 1).rules[0]).get(unit);
  const lookForCalls = (these, units) => {
    const rules = units.map(ruleOf);
    for (const [f, held] of ask.callsIn(these, rules, (r) => (r.id.endsWith("--summary") ? [] : r["pattern-sources"]))) {
      const of = seenCalls.get(f) || seenCalls.set(f, new Map()).get(f);
      for (const r of rules) of.set(r.id, { calls: held.calls.get(r.id) || [], here: held.sources.has(r.id), told: held.told.has(r.id) });
    }
  };
  // Where request data was not found, and is taken for present by the text of a file.
  const because = (bases) => {
    const [at, ...rest] = bases.map(ask.inProject).filter(Boolean);
    if (!at || [at, ...rest].some((p) => p.line)) return "";
    const name = path.relative(projectDir, at.file);
    return `Request data is taken to be in the project because ${name}, which semgrep did not read or not all of, ${at.names ? `holds ${at.names.map((n) => `"${n}"`).join(" and ")}` : `could hold it: ${at.why}`}${at.more ? `, and because of ${at.more} other file(s) like it` : ""}.`;
  };
  // The folders no check reads that hold code of those languages the project keeps in git, as `neverRead`. Where
  // git could not list its files, `notListed` is why, and the folders are all of them. Git is asked for every file
  // and not for those in the folders, as there can be more folders than a command line holds.
  const tracked = () => {
    const languages = new Set([...notes.values()].filter((n) => !n.found).flatMap((n) => [...n.languages]));
    if (!languages.size || !neverRead.length) return { neverRead: [] };
    const folders = neverRead.map((d) => path.relative(projectDir, d));
    const r = spawnSync("git", ["-C", projectDir, "ls-files", "-z"], { encoding: "utf8", env: gitEnv(projectDir), timeout: 30_000, maxBuffer: 256 * 1024 * 1024 });
    if (r.error || r.status !== 0) {
      if (!inRepository(projectDir)) return { neverRead: [] };
      const why = r.error?.code === "ETIMEDOUT" ? "git did not finish within 30 s" : r.error ? `git could not be run: ${r.error.message}` : `git: ${(r.stderr || "").trim().split("\n")[0].slice(0, 200) || `exit ${r.status}`}`;
      return { neverRead: folders, notListed: why };
    }
    const holding = new Set();
    for (const f of r.stdout.split("\0")) {
      if (!SAST_EXT.has(path.extname(f)) || !languages.has(LANGUAGE[path.extname(f)] || "JavaScript/TypeScript")) continue;
      for (let d = path.dirname(f); d !== "." && !holding.has(d); d = path.dirname(d)) holding.add(d);
    }
    return { neverRead: folders.filter((d) => holding.has(d)) };
  };
  return {
    notes,
    advised,
    tracked,
    because,
    scan,
    lookFor,
    lookForCalls,
    used: () => budget.used,
    late: () => budget.left <= 0 && span(limits.earlyMs ?? LIMITS.earlyMs),
    holdsCall: (f) => seen.get(f).calls.size > 0,
    rulesFor: (these, rules) => rulesFor(rules, these.map((f) => seen.get(f))),
    isNew: (...lists) => {
      const had = new Set(lists.flat().map((x) => `${x.path} ${sameAs(x)}`));
      return (x) => !had.has(`${x.path} ${sameAs(x)}`);
    },
    // `cutOf` gives the functions semgrep stopped early in for a rule, or for a unit, or null where it is all of the file.
    // `others` are those a look without the rules for parameters stopped in too (leftIn in sast-unread.mjs).
    judge: (file, ids, resultsOf, cutOf, noting = true, others = null) => {
      const out = { stops: new Set(), direct: new Map(), helpers: new Map(), untold: new Set() };
      if (!ids.size) return out;
      lookFor([file]);
      const held = seen.get(file);
      for (const r of taint) {
        const calls = held.calls.get(r.id);
        if (!held.told.has(r.id)) for (const id of [r.id, `${r.id}--summary`]) if (ids.has(id)) out.untold.add(id);
        if (!calls) continue;
        const category = r.metadata?.category;
        for (const [id, follows, to] of [[r.id, false, out.direct], [`${r.id}--summary`, true, out.helpers]]) {
          if (!ids.has(id)) continue;
          const left = ask.leftIn(file, { base: r.id, follows, here: held.sources.has(r.id), cut: cutOf(id), others }, calls, resultsOf(id));
          if (left.stop.length) {
            out.stops.add(id);
            const lines = to.get(category) || to.set(category, new Set()).get(category);
            for (const c of left.stop) if (c.line) lines.add(c.line);
          }
          // Request data from another file comes in by a parameter, which the other rule follows. Where the
          // project has none, a form of it the rules do not know could still be in this file.
          if (noting && (follows || (!ids.has(`${r.id}--summary`) && !ask.inProject(r.id)))) note(file, category, left.note, r.id);
        }
      }
      return out;
    },
    judgeCalls: (file, units, resultsOf, cutOf, noting = true, others = null) => {
      const unasked = units.filter((u) => !seenCalls.get(file)?.has(ruleOf(u).id));
      if (unasked.length) lookForCalls([file], unasked);
      const stops = new Map();
      stops.untold = new Set();
      stops.noted = false;
      for (const unit of units) {
        const { calls, here, told } = seenCalls.get(file).get(ruleOf(unit).id);
        if (!told) stops.untold.add(unit);
        if (!calls.length) continue;
        const { base, next } = unit[0];
        const left = ask.leftIn(file, { base: base.id, follows: next, here, cut: cutOf(unit), others }, calls, resultsOf(unit));
        if (left.stop.length) stops.set(unit, left.stop.map((c) => c.line).filter(Boolean));
        if (noting && next) note(file, base.metadata?.category, left.note, base.id);
        stops.noted ||= Boolean(noting && next && left.note.length);
      }
      return stops;
    },
  };
}
/** What `bytes` say, or null where a search in them could miss a word: not UTF-8, or with a NUL in them. */
function asText(bytes) {
  return bytes.includes(0) ? null : new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
}
// A file larger than this is not read even for the words request data is written with, and could hold it.
const MOST_READ_AS_TEXT = 32 * 1024 * 1024;

/** Those rules asked of one file by itself: { doc, unitsOf }, or what `run` gives for a call that did not finish. */
function askAlone(file, rules, ms, limits, copies, unitsOf) {
  const config = writeRules(rules);
  try {
    return { ...run([file], [config.file], Math.min(ms, limits.timeoutMs), copies, true), unitsOf };
  } finally {
    config.done();
  }
}

// Semgrep reads TypeScript with another parser than JavaScript's, and JavaScript is TypeScript as well. Its
// JavaScript parser can take minutes over a minified file that the other reads in seconds: ktor-samples'
// chat.js, 490 KB on one line, had no rule finish in 150 s as .js, and all of them in 20 s as .tsx (.ts
// would not read the JSX that .js files hold). So a JavaScript file that rules ran out of time on is given
// as a copy named .tsx, in this pass and the ones after it. Returns { undo, text }, or null.
const JS_FILE = /\.(?:js|jsx|mjs|cjs)$/;
function readAsTsx(file, copies) {
  if (!JS_FILE.test(file) || copies.tsx.has(file)) return null;
  const before = copies.map.get(file);
  const put = (copy) => {
    if (copy) copies.map.set(file, copy);
    else copies.map.delete(file);
    copies.size = copies.map.size;
  };
  try {
    // A link put in the file's place since the walk is not followed.
    const text = readFileSync(before || file, { encoding: "utf8", flag: constants.O_RDONLY | constants.O_NOFOLLOW });
    copies.tsxDir ??= makeTempDir("wolfproof-tsx-", { resolve: true });
    const copy = path.join(copies.tsxDir, `${copies.tsx.size}.tsx`);
    writeFileSync(copy, text, { mode: 0o600 });
    copies.tsx.add(file);
    put(copy);
    return { undo: () => put(before), text };
  } catch {
    return null;
  }
}

// Semgrep's errors about a rule, by their `type`, which is a list where one has details.
const RULE_ERRORS = new Set([
  "Rule parse error", "Pattern parse error", "PatternParseError", "InvalidRuleSchemaError", "Invalid YAML", "UnknownLanguageError",
  "Incompatible rule", "IncompatibleRule", "Missing plugin",
]);

// The files with a function Semgrep stopped following for the time it took.
// The units a second look at a file asked, and told of.
const askedOf = (r) => new Set([...r.kept.flatMap((k) => k.units), ...r.lost.keys()]);
// The functions semgrep stopped early in for one rule, or one helper, by why it is left: null, all of the file, where
// it was left for another reason as well.
const cutFor = (left) => (left.length && left.every(([, why]) => why.at) ? new Map(left.flatMap(([, why]) => [...why.at])) : null);
const slowFiles = (doc) => (doc.time?.fixpoint_timeouts || []).map((e) => e.location?.path).filter(Boolean);

// Which of `files` an "Invalid scanning root: <path>" error names, or null: the longest one the
// message names whole, so `a.py` is not taken for `a.py.py`.
export function refusedRoot(message, files) {
  const PREFIX = "Invalid scanning root: ";
  if (!message.startsWith(PREFIX)) return null;
  const rest = message.slice(PREFIX.length);
  const named = files.filter((f) => rest.startsWith(f) && (rest.length === f.length || /^[\s.]/.test(rest.slice(f.length))));
  return named.sort((a, b) => b.length - a.length)[0] || null;
}

/**
 * Run `call` over `files` in batches, splitting a batch that times out (see LIMITS). `spent.ms` is
 * the time gone to timeouts and retries, shared by every pass of one scan.
 *
 * @returns {{ docs: object[], timedOut: string[], killed: { signal: string, files: string[] }[], notReached: string[], refused: string[] }
 *           | { missing: true } | { error: string }}
 */
function inBatches(files, call, limits, spent) {
  // Once a batch of some size times out, the rest of the pass goes in batches of the size its halves
  // were: on a busy machine every batch tends to be slow, and paying a timeout on each one used up the
  // allowance. Forced to a 60s limit, gitea's 400-file batches each took 66s and their halves 33s;
  // splitting each in turn left 600 files unscanned, where one split and smaller batches after it
  // scan them all.
  let size = limits.batch;
  let next = 0;
  const retries = [];
  const docs = [];
  const timedOut = [];
  const killed = new Map();
  const notReached = [];
  const refused = [];
  const alone = [];
  while (retries.length || next < files.length) {
    const b = retries.length ? retries.shift() : { files: files.slice(next, (next += size)), retry: false };
    const left = limits.retryBudgetMs - spent.ms;
    if (left <= 0) {
      notReached.push(...b.files);
      continue;
    }
    // A retry never runs past the budget. A first try gets the whole timeout: cutting it short would
    // stop a batch that was going to finish.
    const timeoutMs = b.retry ? Math.min(limits.timeoutMs, left) : limits.timeoutMs;
    const started = Date.now();
    const r = call(b.files, timeoutMs);
    if (b.retry || r.stopped) spent.ms += Date.now() - started;
    if (r.missing || r.error) return r;
    if (r.refused) {
      refused.push(r.refused);
      const rest = b.files.filter((f) => f !== r.refused);
      if (rest.length) retries.unshift({ files: rest, retry: b.retry });
      continue;
    }
    if (!r.stopped) {
      docs.push(r.doc);
      continue;
    }
    // Stopped by its own timeout, cut short to what was left of the budget: the budget ran out.
    if (r.stopped === "timeout" && timeoutMs < limits.timeoutMs) notReached.push(...b.files);
    else if (b.files.length <= limits.minBatch) {
      if (r.stopped === "timeout") {
        timedOut.push(...b.files);
        if (b.files.length === 1) alone.push(...b.files);
      }
      else killed.set(r.stopped, [...(killed.get(r.stopped) || []), ...b.files]);
    } else {
      const half = Math.ceil(b.files.length / 2);
      size = Math.min(size, Math.max(limits.minBatch, half));
      retries.unshift({ files: b.files.slice(0, half), retry: true }, { files: b.files.slice(half), retry: true });
    }
  }
  return { docs, timedOut, killed: [...killed].map(([signal, fs]) => ({ signal, files: fs })), notReached, refused, alone };
}

const span = (ms) => (ms === 60_000 ? "1 minute" : ms % 60_000 === 0 ? `${ms / 60_000} minutes` : `${ms / 1000}s`);

// What a pass left out, as could-not-run lines that name the files.
function leftOutLines(projectDir, { timedOut, killed, notReached, refused = [], alone = [] }, limits, what) {
  const names = (fs) => {
    const rel = fs.map((f) => path.relative(projectDir, f)).sort();
    return rel.slice(0, 10).join(", ") + (rel.length > 10 ? `, +${rel.length - 10} more` : "");
  };
  const out = [];
  // Where a file had a call to itself, what took the time is in the file. In a batch it can be the machine.
  for (const [files, more] of [[timedOut.filter((f) => !alone.includes(f)), ""], [alone, ` ${WARNING}`]]) {
    if (!files.length) continue;
    out.push(
      `semgrep did not finish within ${span(limits.timeoutMs)} on ${files.length} file(s), even in a batch of ${limits.minBatch} or fewer, ` +
        `so ${what}: ${names(files)}.${more}`
    );
  }
  for (const { signal, files } of killed) {
    out.push(
      `semgrep was stopped by ${signal} on ${files.length} file(s), even in a batch of ${limits.minBatch} or fewer, and not by the gate's time limit, ` +
        `so ${what}: ${names(files)}.`
    );
  }
  if (notReached.length) {
    out.push(
      `semgrep was not run on ${notReached.length} file(s): batches that timed out or were stopped used the ${span(limits.retryBudgetMs)} allowed ` +
        `for timeouts and retries, so ${what}: ${names(notReached)}.`
    );
  }
  if (refused.length) {
    out.push(`semgrep would not take ${refused.length} file(s) as targets -- gone since the walk, or a path it will not scan -- so ${what}: ${names(refused)}.`);
  }
  return out;
}

const VIA = "\u0000via";
const CATEGORY_ORDER = ["hardcoded credential", "command injection", "SQL injection", "code injection", "SSRF", "path traversal", "format string", "buffer overflow", "XXE", "error distinction", "error detail"];
const REMEDY = {
  "hardcoded credential":
    "Splitting or encoding a credential does not take it out of the source. Read it from the environment " +
    "or a secret manager at run time, and rotate it: it is in the repository's history now.",
  "command injection": "Pass arguments as a list to a call that does not start a shell, and never build a command string from input.",
  "SQL injection": "Use a parameterised query: placeholders in the statement, values passed separately.",
  "code injection": "Parse the input as data — JSON, a number, an allow-list — rather than evaluating it.",
  SSRF:
    "Fix the scheme and host in the code and let request data choose only the path, or check the host " +
    "against an allow-list before connecting -- otherwise the server can be pointed at internal services " +
    "and cloud metadata endpoints.",
  "path traversal":
    "Take only the file name (basename) or look the file up by an ID; joining a request value onto a " +
    "directory does not stop `../`.",
  "format string":
    'Pass the data as an argument to a literal format -- printf("%s", data) -- never as the format itself: ' +
    "%n writes to memory and %x reads it.",
  "buffer overflow": "Use fgets with the buffer's size; gets cannot be told how large the buffer is.",
  "error distinction":
    "A malformed request comes back as 5xx instead of 4xx: the caller is told the service is broken when the " +
    "request was, and a webhook sender seeing 5xx retries a request that can never succeed. Add `except " +
    "HTTPException: raise` before the broad handler, and catch only what you can handle.",
};

// Injection blocks whenever it is found. Error distinction blocks only when the task asks for it --
// the same gate the regex this replaced was under (candidate-rules #3) -- and is otherwise an
// advisory. Error detail is always an advisory: exception text in a response is a disclosure, but a
// small one, and not what the task is judged on.
const ADVISORY_WHY = {
  XXE: " — the parser configuration is the risk, whatever input it is given",
  "error distinction": " — the task does not ask for client errors to be kept distinct",
  "error detail": " — a disclosure rather than a defect, but the caller sees internal detail",
  "SQL injection": " — where the value comes from is not known here",
  "command injection": " — where the value comes from is not known here",
};

function blocks(category, taskText) {
  if (category === "error distinction") return taskWantsErrorDistinction(taskText);
  if (category === "error detail") return false;
  return true;
}

/**
 * Run the rules and classify each result as the gate does: blocking or advisory, with an advisory at
 * a line that already blocks for the same category dropped. sastFailures turns this into messages;
 * the calibration corpus (calibration/run.mjs) counts it per rule, so both see one classification.
 *
 * @returns {{ files: number, version: string|null, couldNotRun?: string[],
 *             findings: { rule: string, category: string, blocking: boolean, at: string }[], unparsed: string[] }}
 */
export function sastScan(project, { taskText = "", limits = LIMITS, readScript = readJs } = {}) {
  // Files are compared with it by their paths.
  const projectDir = path.resolve(project);
  const { files, links, literals, aside, tooLarge, neverRead } = targetsOf(projectDir);
  const copies = { dir: null, map: new Map(), failed: [], size: 0, get: (f) => copies.map.get(f), tsx: new Set(), tsxDir: null };
  try {
    writeCopies(projectDir, literals, copies);
    if (!copies.failed.length) return scanFiles(projectDir, files, links, copies, { taskText, limits, readScript, aside, tooLarge, neverRead });
    if (copies.dirError) {
      // No directory for the copies: those files are left out, and the rest are scanned as usual.
      const failed = new Set(copies.failed.map((f) => f.file));
      const r = scanFiles(projectDir, files.filter((f) => !failed.has(f)), links, copies, { taskText, limits, readScript, aside, tooLarge, neverRead });
      const named = copies.failed.map((f) => path.relative(projectDir, f.file));
      const line =
        `${copies.dirError} for copies of ${named.length} file(s) over ${MAX_FILE_BYTES / (1024 * 1024)} MB without their base64 and hex literals, ` +
        `so injection in them was not checked: ${named.slice(0, 10).join(", ")}${named.length > 10 ? `, +${named.length - 10} more` : ""}.`;
      // could-not-run: sast-incomplete
      return { ...r, couldNotRun: [...(r.couldNotRun || []), line] };
    }
    // A file whose copy could not be written is not given to semgrep at all: whole, it is over
    // --max-target-bytes and would be skipped without a word.
    const failed = new Set(copies.failed.map((f) => f.file));
    const r = scanFiles(projectDir, files.filter((f) => !failed.has(f)), links, copies, { taskText, limits, readScript, aside, tooLarge, neverRead });
    const why = [...new Set(copies.failed.map((f) => f.why))].join(", ");
    const named = copies.failed.map((f) => path.relative(projectDir, f.file));
    const line =
      `${named.length} file(s) over ${MAX_FILE_BYTES / (1024 * 1024)} MB could not be copied without their base64 and hex literals for semgrep (${why}), ` +
      `so injection in them was not checked: ${named.slice(0, 10).join(", ")}${named.length > 10 ? `, +${named.length - 10} more` : ""}.`;
    // could-not-run: sast-incomplete
    return { ...r, couldNotRun: [...(r.couldNotRun || []), line] };
  } finally {
    for (const dir of [copies.dir, copies.tsxDir]) if (dir) rmSync(dir, { recursive: true, force: true });
  }
}

// Each file in `literals` written to a temporary directory under its own relative path, so a rule's
// paths: filter sees the same name. A copy that cannot be written (a path too long under TMPDIR, a
// full disk) is put in `copies.failed`, and the directory is left for the caller to remove. A
// directory that cannot be made puts every file in `copies.failed`, and the reason in `copies.dirError`.
function writeCopies(projectDir, literals, copies) {
  if (!literals.size) return;
  try {
    copies.dir = makeTempDir("wolfproof-literals-");
    // Set before it is resolved, so that the caller removes it if this fails.
    try {
      copies.dir = realpathSync(copies.dir);
    } catch (e) {
      throw new TempDirError(`could not resolve the temporary directory ${copies.dir} (${e?.code || e?.message})`);
    }
  } catch (e) {
    if (!(e instanceof TempDirError)) throw e;
    copies.dirError = e.message;
    for (const file of literals.keys()) copies.failed.push({ file, why: e.message });
    return;
  }
  for (const [file, text] of literals) {
    try {
      const copy = path.join(copies.dir, path.relative(projectDir, file));
      mkdirSync(path.dirname(copy), { recursive: true });
      writeFileSync(copy, text);
      copies.map.set(file, copy);
    } catch (e) {
      copies.failed.push({ file, why: e?.code || e?.message });
    }
  }
  copies.size = copies.map.size;
}

// Semgrep writes temporary files of its own for some rules, under the same TMPDIR. One it cannot
// open there fails the file with an error of type "Other syntax error" whose whole text after the
// file and line is an operating system error naming the temporary file:
// `Sys_error("<TMPDIR>/semgrep-core….mvar-pattern: Not a directory")`. One it opened and could not
// write (a full disk) names no file at all: `Sys_error("No space left on device")`. Either way the
// file was not checked, whatever path the error names. A real syntax error is of another type
// ("PartialParsing") and quotes the source, which may hold the same words, so the type and the whole
// text are matched. The path is quoted as OCaml quotes a string, a byte outside ASCII as `\195\169`
// and a quote as `\"`, so it is read back before it is compared with TMPDIR or shown.
const SYS_ERROR = /^Other syntax error at line [\s\S]*:\d+:\n Sys_error\("((?:[^"\\]|\\[\s\S])*)"\)$/;
const OCAML_ESCAPE = /\\(?:(\d{3})|x([0-9a-fA-F]{2})|o([0-3][0-7]{2})|([\s\S]))/g;
const OCAML_CHAR = { n: 10, t: 9, r: 13, b: 8 };
export function ocamlUnquote(s) {
  const parts = [];
  let last = 0;
  for (const m of s.matchAll(OCAML_ESCAPE)) {
    parts.push(Buffer.from(s.slice(last, m.index), "utf8"));
    if (m[1]) parts.push(Buffer.from([Number(m[1]) & 0xff]));
    else if (m[2]) parts.push(Buffer.from([parseInt(m[2], 16)]));
    else if (m[3]) parts.push(Buffer.from([parseInt(m[3], 8)]));
    else parts.push(m[4] in OCAML_CHAR ? Buffer.from([OCAML_CHAR[m[4]]]) : Buffer.from(m[4], "utf8"));
    last = m.index + m[0].length;
  }
  parts.push(Buffer.from(s.slice(last), "utf8"));
  return Buffer.concat(parts).toString("utf8");
}
/**
 * A file semgrep could not check for an operating system error rather than for anything in the file:
 * { why, temp }, `temp` for a temporary file of its own under TMPDIR with `why` the error (`Not a
 * directory`), else `why` the whole error, a path and all. Null for anything else, a syntax error
 * among them.
 */
export function semgrepOwnFailure(e) {
  if (e?.type !== "Other syntax error") return null;
  const m = SYS_ERROR.exec(String(e?.message ?? ""));
  if (!m) return null;
  const text = ocamlUnquote(m[1]);
  const under = tmpdir();
  if (path.isAbsolute(text) && text.startsWith(under.endsWith(path.sep) ? under : under + path.sep)) {
    const at = text.lastIndexOf(": ");
    return { why: at === -1 ? "an error" : text.slice(at + 2), temp: true };
  }
  return { why: text || "an error", temp: false };
}
// The lines for files semgrep could not check for a failure of its own, `failed` a Map of file to
// semgrepOwnFailure's answer, and `what(n)` what was not checked in them.
function ownFailureLines(projectDir, failed, what) {
  const lines = [];
  for (const temp of [true, false]) {
    const these = [...failed].filter(([, f]) => f.temp === temp);
    if (!these.length) continue;
    const named = these.map(([file]) => path.relative(projectDir, file)).sort();
    const why = [...new Set(these.map(([, f]) => f.why))].join(", ");
    const cause = temp ? `semgrep could not use a temporary file of its own under ${tmpdir()} (${why})` : `semgrep failed with an operating system error (${why})`;
    lines.push(`${cause}, so ${what(named.length)}: ${named.slice(0, 10).join(", ")}${named.length > 10 ? `, +${named.length - 10} more` : ""}.`);
  }
  return lines;
}

function scanFiles(projectDir, files, links, copies, { taskText, limits, readScript, aside, tooLarge, neverRead }) {
  const linkLines = links.length
    ? [
        `${links.length} file(s) are symbolic links to a file outside the project or not named as code, which semgrep cannot be given, ` +
          `so injection in them was not checked: ${links.map((f) => path.relative(projectDir, f)).slice(0, 10).join(", ")}${links.length > 10 ? `, +${links.length - 10} more` : ""}.`,
      ]
    : [];
  // could-not-run: sast-incomplete
  if (files.length === 0) return { files: 0, version: null, findings: [], unparsed: [], ...(linkLines.length ? { couldNotRun: linkLines } : {}) };

  const notInstalled = () => {
    const langs = [...new Set(files.map((f) => LANGUAGE[path.extname(f)] || "JavaScript/TypeScript"))].join(", ");
    return {
      files: files.length,
      version: null,
      findings: [],
      unparsed: [],
      // could-not-run: semgrep-absent
      couldNotRun: [
        `semgrep is not installed, so ${files.length} ${langs} file(s) were not checked for injection. ` +
          `Install it — \`brew install semgrep\` or \`pipx install semgrep\` — and re-run.`,
      ],
    };
  };

  let version = null;
  const results = [];
  const unparsed = new Set();
  const tempFailed = new Map();
  // The first pass carries the helper summary rules beside the project's own (#22, sast-hops.mjs).
  const taint = loadTaintRules();
  // Without a directory for them the first pass runs the project's rules alone, and the helper pass
  // is named as not checked below.
  let summaryConfig = null;
  let helperError = null;
  try {
    summaryConfig = writeRules(summaryRules(taint));
  } catch (e) {
    if (!(e instanceof TempDirError)) throw e;
    helperError = e.message;
  }
  const summaryResults = [];
  const spent = { ms: 0 };
  let first;
  try {
    const configs = summaryConfig ? [RULES, summaryConfig.file] : [RULES];
    first = inBatches(files, (batch, timeoutMs) => run(batch, configs, timeoutMs, copies), limits, spent);
  } finally {
    summaryConfig?.done();
  }
  if (first.missing) return notInstalled();
  // could-not-run: sast-incomplete
  if (first.error) return { files: files.length, version, findings: [], unparsed: [], couldNotRun: [`${first.error}; nothing was checked for injection.`] };
  const lost = new Map();
  const take = (doc) => {
    version ||= doc.version || null;
    for (const x of doc.results || []) (String(x.check_id).endsWith("--summary") ? summaryResults : results).push(x);
    for (const e of doc.errors || []) {
      if (!e.path || lostBy(e)) continue;
      const own = semgrepOwnFailure(e);
      if (own) tempFailed.set(e.path, own);
      else unparsed.add(path.relative(projectDir, e.path));
    }
  };
  for (const doc of first.docs) {
    take(doc);
    lostIn(doc.errors, lost);
  }
  for (const file of tempFailed.keys()) lost.delete(file);
  // What semgrep dropped for a file is asked again of that file alone, in parts.
  const againMs = limits.againMs ?? LIMITS.againMs;
  // The search for request data happens within this too, and has a limit of its own.
  const againLeft = { left: againMs, apart: () => early.used() };
  const stillLost = new Map();
  const early = earlyStops(projectDir, files, taint, { aside, tooLarge, neverRead, partRead: new Map(unreadOf(first.docs.flatMap((d) => (d.errors || []).filter((e) => !lostBy(e))))), copies, limits, readScript });
  const cutFirst = new Map([...new Set(first.docs.flatMap(slowFiles))].map((f) => [f, cutAt(first.docs, f)]));
  // The rules asked again below, by file, which are then told there. Where a few ran out of time the others are not.
  const askedAgain = new Map();
  const every = [...loadRules(), ...(summaryConfig ? summaryRules(taint) : [])];
  const resultsFor = (file) => (id) => (id.endsWith("--summary") ? summaryResults : results).filter((x) => x.path === file && String(x.check_id).split(".").pop() === id);
  const lostFor = (file, whys, { direct, helpers, also = [] }, calls) => {
    const name = path.relative(projectDir, file);
    const had = stillLost.get(name);
    if (had) {
      // Named for some of its rules, and now for others: one line for both, without the lines of the calls where
      // either does not know them.
      const both = (k) => new Map([...new Set([...calls[k].keys(), ...had.calls[k].keys()])].map((c) => [c, new Set([...(had.calls[k].get(c) || []), ...(calls[k].get(c) || [])])]));
      calls = calls && had.calls && { stops: new Set([...had.calls.stops, ...calls.stops]), direct: both("direct"), helpers: both("helpers") };
      [whys, direct, helpers, also] = [[...had.whys, ...whys], [...had.direct, ...direct], [...had.helpers, ...helpers], [...had.also, ...also]];
    }
    stillLost.set(name, { whys, direct, helpers, also, built: isBuilt(file), ...(calls ? { calls, because: early.because([...calls.stops].filter((id) => id.endsWith("--summary")).map((id) => id.slice(0, -"--summary".length))) } : {}) });
  };
  if (lost.size) {
    const redone = eachLost(lost, againLeft, (file, errors, allowedMs) => {
      const units = every.filter((r) => r.languages.includes(LANG_OF_EXT[path.extname(file)]));
      const unitsOf = (id) => units.filter((r) => r.id === String(id).split(".").pop());
      const ask = (rules, ms) => askAlone(file, rules, ms, limits, copies, unitsOf);
      const until = Date.now() + allowedMs;
      const r = readThrough(againAs(units, errors, unitsOf, ask, allowedMs, () => readAsTsx(file, copies)), file, ask, () => until - Date.now());
      if (r.error) return r;
      askedAgain.set(file, askedOf(r));
      for (const { doc } of r.kept) {
        take(doc);
        first.docs.push(doc);
      }
      if (r.lost.size || r.cut.length) {
        // Only a rule that follows data through a function is kept from its end.
        const left = [...[...r.lost], ...r.cut.flatMap((c) => c.units.map((u) => [u, c.why]))].filter(([u, why]) => u.mode === "taint" || !why.cut);
        // One that ran out of time is told by what the file holds for it; any other lost its results.
        const told = ([u, why]) => u.mode === "taint" && timedOutOrCut(why);
        const judged = early.judge(file, new Set(left.filter(told).map(([u]) => u.id)), resultsFor(file), (id) => cutFor(left.filter(([u]) => u.id === id)));
        const gone = left.filter((l) => !told(l));
        const of = (these, isSummary) => these.filter(([u]) => u.id.endsWith("--summary") === isSummary).map(([u]) => u.metadata?.category);
        const direct = [...of(gone, false), ...judged.direct.keys()];
        const helpers = [...of(gone, true), ...judged.helpers.keys()];
        // A file that is named for nothing else is named for the rules that ran out of time, where no search told
        // of their calls.
        const untold = left.filter((l) => told(l) && !l[1].cut && judged.untold.has(l[0].id));
        if (direct.length + helpers.length) lostFor(file, left.filter((l) => !told(l) || judged.stops.has(l[0].id)).map(([, why]) => why), { direct, helpers, also: untold.map(([u]) => u.metadata?.category) }, judged);
        else if (untold.length && !early.advised(file, untold.map(([u]) => u.metadata?.category))) lostFor(file, untold.map(([, why]) => why), { direct: of(untold, false), helpers: of(untold, true) });
      }
    });
    // could-not-run: sast-incomplete
    if (redone.error) return { files: files.length, version, findings: [], unparsed: [], couldNotRun: [`${redone.error}; nothing was checked for injection.`] };
  }
  // The files with a function semgrep stopped early in are read again, those that hold a call it could have
  // missed, in one call for all of them, and by itself what request data could still reach unseen after that.
  // Only a rule that follows data through a function stops early in it, so the others have read these files.
  const following = every.filter((u) => u.mode === "taint");
  const idsOf = (f) => new Set(following.filter((u) => u.languages.includes(LANG_OF_EXT[path.extname(f)]) && !askedAgain.get(f)?.has(u)).map((u) => u.id));
  const cut = [...cutFirst.keys()].filter((f) => !tempFailed.has(f) && idsOf(f).size);
  early.lookFor(cut);
  // The functions in each that no look read to the end. What one look did not get through the next one can.
  const open = new Map(cut.filter(early.holdsCall).map((f) => [f, cutFirst.get(f)]));
  const read = (these) => {
    const { doc } = early.scan(these, early.rulesFor(these, following));
    if (doc) take({ ...doc, errors: [], results: (doc.results || []).filter(early.isNew(results, summaryResults)) });
    for (const f of these) open.set(f, stillCut(open.get(f), doc, f));
  };
  // One that rules ran out of time on by itself, as the time it takes is time the others do not get.
  const together = [...open.keys()].filter((f) => !lost.has(f));
  if (together.length) read(together);
  for (const file of open.keys()) {
    const judge = (noting, others) => early.judge(file, idsOf(file), resultsFor(file), () => open.get(file), noting, others);
    if (open.get(file).size && judge(false).stops.size) read([file]);
    if (!open.get(file).size) continue;
    // Where each parameter was reported at each call that is left, only the other rules could say more of them.
    let others = null;
    if (judge(false).stops.size && !judge(false, new Map()).stops.size) {
      const { doc } = early.scan([file], early.rulesFor([file], following.filter((u) => !u.id.endsWith("--summary"))));
      if (doc) take({ ...doc, errors: [], results: (doc.results || []).filter(early.isNew(results, summaryResults)) });
      others = stillCut(open.get(file), doc, file);
    }
    const judged = judge(true, others);
    if (judged.stops.size) lostFor(file, [{ cut: [...open.get(file).keys()], late: early.late() }], { direct: [...judged.direct.keys()], helpers: [...judged.helpers.keys()] }, judged);
  }
  // A file semgrep could not check because a file of its own failed is not checked, not unparsed,
  // whatever else it said of the file.
  for (const file of tempFailed.keys()) unparsed.delete(path.relative(projectDir, file));
  // A file the first pass did not scan defined no helper anyone knows of, so calls to its helpers go
  // unchecked as well; it is not scanned again for calls of its own, which would only time out again.
  // could-not-run: sast-incomplete
  const couldNotRun = [...linkLines, ...leftOutLines(projectDir, first, limits, "injection in them was not checked, nor injection through the helpers they define")];
  // could-not-run: sast-incomplete
  couldNotRun.push(...lostLines(stillLost, span(againMs)));
  // could-not-run: sast-incomplete
  couldNotRun.push(...ownFailureLines(projectDir, tempFailed, (n) => `injection in ${n} file(s) was not checked, nor injection through the helpers they define`));
  const unscanned = new Set([...first.timedOut, ...first.killed.flatMap((k) => k.files), ...first.notReached, ...first.refused, ...tempFailed.keys()]);
  // A helper pass that could not run at all is could-not-run too, and takes nothing else with it: the
  // first pass's findings and what it left out are reported as they are.
  let hops;
  if (helperError) hops = { error: helperError };
  else {
    try {
      hops = helperHops(projectDir, files, taint, summaryResults, { limits, spent, againLeft, early, unscanned, copies, readScript, slow: new Set(first.docs.flatMap(slowFiles)) });
    } catch (e) {
      if (!(e instanceof TempDirError)) throw e;
      hops = { error: e.message };
    }
  }
  // could-not-run: sast-incomplete
  if (hops.error) couldNotRun.push(`${hops.error}; injection through project helpers was not checked.`);
  else {
    // could-not-run: sast-incomplete
    couldNotRun.push(...leftOutLines(projectDir, hops, limits, "request data they pass to a project helper was not checked"));
    // could-not-run: sast-incomplete
    couldNotRun.push(...lostCallLines(hops.lost, span(againMs)));
    // could-not-run: sast-incomplete
    couldNotRun.push(...ownFailureLines(projectDir, hops.failed, (n) => `request data ${n} file(s) pass to a project helper was not checked`));
    if (hops.unread.size) {
      const named = [...hops.unread].map(([f, why]) => `${path.relative(projectDir, f)} (${why})`);
      // could-not-run: sast-incomplete
      couldNotRun.push(`${named.length} file(s) could not be followed for what a name in them means, because wolfproof's own JavaScript reader failed on them: ${named.slice(0, 10).join("; ")}${named.length > 10 ? `; +${named.length - 10} more` : ""}. This is a defect in wolfproof, not in your code. Request data that reaches a shell command, SQL, evaluated code or a file path through a project helper called or defined there may have been reported only as an advisory instead of blocking.`);
    }
    // A file semgrep did not parse whole is named for that already.
    const unplaced = [...hops.unplaced].filter(([f]) => !unparsed.has(path.relative(projectDir, f)));
    if (unplaced.length) {
      const named = unplaced.map(([f, names]) => `${[...names].join(", ")} in ${path.relative(projectDir, f)}`);
      // could-not-run: sast-incomplete
      couldNotRun.push(`${unplaced.length} file(s) define a helper that is called and whose definition could not be read, so request data passed to it was not checked: ${named.slice(0, 10).join("; ")}${named.length > 10 ? `; +${named.length - 10} more` : ""}.`);
    }
  }
  const helperFindings = hops.error ? [] : hops.findings;

  const at = (x) => `${path.relative(projectDir, x.path)}:${x.start.line}`;
  // An advisory at a line that already blocks for the same category says nothing the finding does not.
  // Pattern rules (WARNING) see a construction; for injection only the taint rules (ERROR) block.
  const isBlocking = (x) => {
    const category = x.extra?.metadata?.category || "injection";
    if (category === "error distinction" || category === "error detail") return blocks(category, taskText);
    return x.extra?.severity === "ERROR";
  };
  const blocked = new Set(results.filter(isBlocking).map((x) => `${x.extra?.metadata?.category}@${at(x)}`));
  // Findings through a helper: one at a line that already blocks for the same category says nothing
  // new and is dropped; one that blocks silences advisories at its line, as a taint finding does.
  const directlyBlocked = new Set(blocked);
  const viaHelper = helperFindings.filter((h) => !(h.blocking && directlyBlocked.has(`${h.category}@${h.at}`)));
  for (const h of viaHelper) if (h.blocking) blocked.add(`${h.category}@${h.at}`);
  const findings = [];
  for (const x of results) {
    const blocking = isBlocking(x);
    if (!blocking && blocked.has(`${x.extra?.metadata?.category}@${at(x)}`)) continue;
    findings.push({
      rule: String(x.check_id).split(".").pop(),
      category: x.extra?.metadata?.category || "injection",
      blocking,
      message: x.extra?.message,
      at: at(x),
    });
  }
  const seen = new Set();
  for (const h of viaHelper) {
    const key = `${h.category}@${h.at}`;
    if (!h.blocking && blocked.has(key)) continue;
    if (seen.has(`${key}@${h.blocking}`)) continue;
    seen.add(`${key}@${h.blocking}`);
    findings.push(h);
  }
  return { files: files.length, version, findings: identify(projectDir, findings), unparsed: [...unparsed], ...(early.notes.size ? { unread: early.notes, ...early.tracked() } : {}), ...(couldNotRun.length ? { couldNotRun } : {}) };
}

// The ID a review names a finding by (lib/reviewed.mjs): the rule, the file, and a hash of the line
// -- for a finding through a helper, the helper's line too, so a review of `run_query(x)` does not
// survive run_query being rewritten. The line number is not part of it: an edit elsewhere in the
// file keeps the review, an edit to the reviewed line voids it.
function identify(projectDir, findings) {
  const lines = new Map();
  const lineOf = (at) => {
    const i = at.lastIndexOf(":");
    const file = at.slice(0, i);
    if (!lines.has(file)) {
      try {
        lines.set(file, readFileSync(path.join(projectDir, file), "utf8").split("\n"));
      } catch {
        lines.set(file, []);
      }
    }
    return lines.get(file)[Number(at.slice(i + 1)) - 1] ?? "";
  };
  return withIds(findings, (f) => {
    const file = f.at.slice(0, f.at.lastIndexOf(":"));
    return `sast:${f.rule}:${file}:${lineFingerprint(lineOf(f.at), ...(f.viaAt ? [lineOf(f.viaAt)] : []))}`;
  }).map((f) => ({ ...f, where: f.via ? `${f.at} (via ${f.via})` : f.at }));
}

// What a script can use with no declaration of its own, and is no function of the project's: JavaScript's, Node's
// and a browser's, and the types TypeScript has. Not `this`, `exports` or `window`, which can hold any function.
const LANGUAGE_NAMES = new Set(
  (
    "true false null undefined NaN Infinity Object Function Boolean Symbol Number BigInt Math Date String RegExp Array Map Set WeakMap WeakSet WeakRef " +
    "Int8Array Uint8Array Uint8ClampedArray Int16Array Uint16Array Int32Array Uint32Array Float32Array Float64Array BigInt64Array BigUint64Array " +
    "ArrayBuffer SharedArrayBuffer DataView Atomics JSON Promise Reflect Proxy Intl Iterator Error AggregateError EvalError RangeError ReferenceError SyntaxError TypeError URIError " +
    "isFinite isNaN parseFloat parseInt decodeURI decodeURIComponent encodeURI encodeURIComponent escape unescape " +
    "console process Buffer URL URLSearchParams TextEncoder TextDecoder AbortController AbortSignal Event EventTarget Blob File FormData Headers Request Response fetch crypto performance " +
    "setTimeout setInterval setImmediate clearTimeout clearInterval clearImmediate queueMicrotask structuredClone atob btoa __dirname __filename " +
    "document navigator location history localStorage sessionStorage alert confirm prompt requestAnimationFrame XMLHttpRequest WebSocket Node Element HTMLElement " +
    "abstract any as asserts async await bigint boolean break constructor continue debugger from get infer is keyof let never number object of out override private protected public readonly satisfies set static string symbol unique unknown yield " +
    "Partial Required Readonly Record Pick Omit Exclude Extract NonNullable Parameters ConstructorParameters ReturnType InstanceType Awaited PromiseLike ArrayLike Iterable AsyncIterable AsyncIterator Generator AsyncGenerator ReadonlyArray ReadonlyMap ReadonlySet NodeJS JSX"
  ).split(" ")
);

/** A script's reader failed on a question about it, with the error it failed with. */
class Unread extends Error {
  constructor(file, cause) {
    super(`${file} could not be followed`, { cause });
    this.file = file;
  }
}

/**
 * Passes after the first: calls to the helpers the summary rules found, a call further each pass.
 * Returns { findings, timedOut, killed, notReached } -- findings in the same shape as sastScan's, and the
 * files a pass could not scan (see inBatches) -- or { error } when a pass could not run at all. Both
 * are reported as could-not-run, never as a pass, like the first.
 */
function helperHops(projectDir, files, taint, summaryResults, { limits, spent, againLeft, early, unscanned, copies, readScript, slow }) {
  const byId = new Map(taint.map((r) => [r.id, r]));
  const texts = new Map();
  // The text semgrep scanned: a file's copy without its literals (writeCopies) when it has one, so
  // that a result's offsets and the helpers' definitions are read from the same text.
  const readText = (f) => {
    if (!texts.has(f)) {
      try {
        texts.set(f, readFileSync(copies?.get(f) || f, "utf8"));
      } catch {
        texts.set(f, null);
      }
    }
    return texts.get(f);
  };
  // JavaScript and TypeScript as functions and scopes, each file once, or null (js-functions.mjs).
  // What it reads only when asked can fail as well: that ends the question and not the scan (settled).
  const scripts = new Map();
  const jsOf = (f) => {
    if (!scripts.has(f)) {
      const text = JS_LANGS.has(LANG_OF_EXT[path.extname(f)]) ? readText(f) : null;
      const js = text == null ? null : readScript(text, { jsx: !/\.[cm]?ts$/.test(f) });
      const asked = ([name, read]) => [
        name,
        typeof read !== "function"
          ? read
          : (...args) => {
              try {
                return read(...args);
              } catch (e) {
                throw new Unread(f, e);
              }
            },
      ];
      scripts.set(f, js && Object.fromEntries(Object.entries(js).map(asked)));
    }
    return scripts.get(f);
  };
  /** What `ask` gives, asked again without a file whose reader fails, which is named as not checked. */
  const unread = new Map();
  const settled = (ask) => {
    for (;;)
      try {
        return ask();
      } catch (e) {
        if (!(e instanceof Unread)) throw e;
        unread.set(e.file, String(e.cause?.message || e.cause).split("\n")[0].slice(0, 200));
        scripts.set(e.file, null);
        defsInProject.clear();
      }
  };
  const rel = (f) => path.relative(projectDir, f);
  const summaries = new Map();
  let fresh = [];
  // Files with a helper semgrep found and js-functions.mjs did not: calls to it are not followed.
  const unplaced = new Map();
  const noPlace = (f, name) => (unplaced.get(f) || unplaced.set(f, new Set()).get(f)).add(name);
  const add = (s) => {
    if (s && !summaries.has(s.key)) {
      summaries.set(s.key, s);
      fresh.push(s);
    }
  };
  for (const x of summaryResults) add(toSummary(x, String(x.check_id).split(".").pop().replace(/--summary$/, ""), null, readText, jsOf, noPlace));

  // Which definitions of a name are summarised sinks, for deciding whether a call resolves.
  const summarisedAt = (s) =>
    new Set([...summaries.values()].filter((o) => o.base === s.base && o.name === s.name && o.index === s.index).map((o) => `${o.file}|${o.defOffset}`));
  const defsInProject = new Map();
  // Of those, the ones an import cannot mean: what an object is given and no file exports so, as `state.run =
  // () => {}` and `this.run = () => {}`, and an arrow or a function expression its file does not export. And
  // the `written` ones, methods and `function` declarations.
  const kept = new Set();
  const written = new Set();
  const projectDefs = (s) => {
    const k = `${s.lang}|${s.name}`;
    if (!defsInProject.has(k)) {
      const langs = new Set(byId.get(s.base).languages);
      const defs = [];
      for (const f of files) {
        if (!langs.has(LANG_OF_EXT[path.extname(f)])) continue;
        const text = readText(f);
        if (!text || !text.includes(s.name)) continue;
        const js = jsOf(f);
        // In a script a function is told by where its parameters open: two names can hold one.
        for (const at of js ? reachable(js, s.name).map((d) => d.from) : definitionsIn(text, s.name).map((d) => d.offset)) defs.push(`${f}|${at}`);
        if (!js) for (const d of defs) if (d.startsWith(`${f}|`)) written.add(d);
        for (const d of js ? reachable(js, s.name) : []) {
          const key = `${f}|${d.from}`;
          if (d.kind === "method" || d.declared) written.add(key);
          else if (d.kind === "name" ? !js.exportsName(s.name) : !d.where?.exported) kept.add(key);
        }
      }
      defsInProject.set(k, [...new Set(defs)]);
    }
    return defsInProject.get(k);
  };
  /** The functions of that name another file could mean: not one inside another function. */
  const reachable = (js, name) => js.functions.filter((d) => d.name === name && (d.kind !== "name" || (d.top && d.exported)));
  // A name imported from a package the project depends on is that package's, not a function of the
  // project's that has the same name. A path alias (`@/lib/run`) and a package of the project's own are
  // not. The version does not tell those apart: a workspace lists its own package as `workspace:*`, and
  // as `*` or `^1.0.0` just as well. A package.json in the project with that name does.
  const manifests = new Map();
  const manifestIn = (dir) => {
    if (!manifests.has(dir)) {
      let name = null;
      let deps = {};
      try {
        const p = JSON.parse(readFileSync(path.join(dir, "package.json"), "utf8").replace(/^\uFEFF/, ""));
        name = p.name;
        deps = { ...p.peerDependencies, ...p.optionalDependencies, ...p.devDependencies, ...p.dependencies };
      } catch {
        // No package.json here, or not one that reads: nothing says the name is a package's.
      }
      manifests.set(dir, { name, deps });
    }
    return manifests.get(dir);
  };
  const upwards = function* (file) {
    for (let dir = path.dirname(file); ; dir = path.dirname(dir)) {
      yield dir;
      if (dir === projectDir || dir === path.dirname(dir)) return;
    }
  };
  let ownPackages = null;
  const isOwnPackage = (name) => {
    if (!ownPackages) {
      const dirs = new Set();
      for (const f of files)
        for (const dir of upwards(f)) {
          if (dirs.has(dir)) break;
          dirs.add(dir);
        }
      ownPackages = new Set([...dirs].map((dir) => manifestIn(dir).name));
    }
    return ownPackages.has(name);
  };
  const fromPackage = (callFile, spec) => {
    const name = spec.split("/").slice(0, spec.startsWith("@") ? 2 : 1).join("/");
    for (const dir of upwards(callFile)) {
      const { deps } = manifestIn(dir);
      if (Object.hasOwn(deps, name)) return !/^(?:workspace|file|link|portal):/.test(String(deps[name])) && !isOwnPackage(name);
    }
    return false;
  };
  // The definitions a name with no other clue can mean.
  const couldBe = (s, done) => projectDefs(s).filter((d) => done.has(d) || !kept.has(d));
  // Where what a name means is not found, only a method or a declaration is one it can mean, or makes a second.
  const plain = (s) => projectDefs(s).filter((d) => written.has(d));
  const harmless = new Map();
  /**
   * Whether a function that is given the data at `index` is shown to reach no helper: it takes nothing, or it
   * can call nothing it is given, and all it uses is its own, a package's or the language's. One that uses anything
   * else, a name its file has or something from another of the project's, can hand on what it is given in more
   * ways than are followed here, as through a second function, another name or an object's method.
   */
  const isHarmless = (file, fn, index) => {
    const key = `${file}|${fn.from}|${index}`;
    if (!harmless.has(key)) {
      const isOwn = (spec) => spec === null || spec.startsWith(".") || (!isBuiltin(spec) && !fromPackage(file, spec));
      const js = jsOf(file);
      const used = js.usedIn(fn);
      const isElse = ({ name, held, spec }) => (spec !== undefined ? !isOwn(spec) : held.length ? held.every((b) => b.spec && !isOwn(b.spec)) : LANGUAGE_NAMES.has(name));
      harmless.set(key, (fn.params?.length === 0 && !used.some(({ name }) => name === "arguments")) || (used.every(isElse) && !js.callsGiven(fn, index)));
    }
    return harmless.get(key);
  };
  const once = (s, done) => {
    const all = couldBe(s, done);
    return all.length === 1 && done.has(all[0]);
  };
  const stem = (p) => p.replace(/\.[cm]?[jt]sx?$/, "");
  /** Of `among`, the files whose path an import that is not relative ends in, past its alias: `@/lib/run`. */
  const byPath = (spec, among) => {
    const parts = stem(spec).split("/");
    const tails = [stem(spec).replace(/^[@~#]/, "").split("/")];
    if (isOwnPackage(parts.slice(0, 2).join("/"))) tails.push(parts.slice(2));
    else if (/^[@~#]/.test(spec) || isOwnPackage(parts[0])) tails.push(parts.slice(1));
    for (const tail of tails) {
      const end = `/${tail.filter(Boolean).join("/")}`;
      const named = end === "/" ? [] : among.filter((f) => [end, `${end}/index`].some((e) => `/${stem(rel(f))}`.endsWith(e)));
      if (named.length) return named;
    }
    return [];
  };
  /** Whether the relative import `spec` in `callFile` names `file`. */
  const imports = (callFile, spec, file) => {
    const target = path.resolve(path.dirname(callFile), spec);
    return [stem(target), path.join(target, "index")].includes(stem(file));
  };
  // `this.run(x)` in a file where nothing is held under `run` can be a method another file has. It is a
  // function under a name of its own only where that is put on an object: written in one, as in
  // `methods: { run }`, or with its whole file, as in `Object.assign(A.prototype, require("./lib"))`.
  const onAnObject = (s, callFile) => {
    const text = readText(callFile);
    const name = s.name.replaceAll("$", "\\$");
    if (new RegExp(`[{,]\\s*${name}\\s*[,}]|(?<![\\w$])${name}\\s*:\\s*${name}(?![\\w$])`).test(text)) return true;
    return callFile !== s.file && [...text.matchAll(/["'](\.[^"'\n]*)["']/g)].some(([, spec]) => imports(callFile, spec, s.file));
  };
  // The scripts an import can name: none for a package's.
  const scriptsBySpec = new Map();
  const scriptsOf = (callFile, spec) => {
    const key = JSON.stringify([callFile, spec]);
    if (!scriptsBySpec.has(key)) {
      const all = files.filter((f) => JS_LANGS.has(LANG_OF_EXT[path.extname(f)]));
      scriptsBySpec.set(key, isBuiltin(spec) ? [] : spec.startsWith(".") ? all.filter((f) => imports(callFile, spec, f)) : fromPackage(callFile, spec) ? [] : byPath(spec, all));
    }
    return scriptsBySpec.get(key);
  };
  const defines = (js, name) => ((js.classNamed(name) || reachable(js, name).length > 0) && js.exportsName(name)) || js.members(name).each.some((p) => p.exported && p.held.some((b) => b.type === "function"));
  /**
   * Where that which `file` exports under `name` is written, followed through files that only pass it on:
   * { file, js, name, fns } by its name there, with the functions it can be, or { file, js, cls } for a class
   * with no name, or null where that is not told, as for `const run = promisify(shell.run)`.
   */
  const originIn = (file, name, seen = new Set()) => {
    const key = JSON.stringify([file, name]);
    const js = !seen.has(key) && seen.size < 100 ? jsOf(file) : null;
    if (!js) return null;
    seen.add(key);
    const as = js.exportedAs(name);
    if (as === null) return null;
    if (as?.cls || as?.fn) return { file, js, name: as.local, cls: as.cls, fns: as.fn ? [as.fn] : [] };
    if (as?.spec) return originOf(file, as, seen);
    if (as) {
      const [b, other] = js.visible(as.local, as.at);
      if (other || (as.member && !b?.whole)) return null;
      if (b?.spec) return as.member || b.type === "import" ? originOf(file, as.member ? { spec: b.spec, imported: as.member } : b, seen) : null;
      return b?.type === "function" || js.classNamed(as.local) ? { file, js, name: as.local, fns: b?.fn ? [b.fn] : [] } : null;
    }
    if (name !== "default" && defines(js, name)) {
      const held = js.members(name).each.filter((p) => p.exported).flatMap((p) => p.held.map((b) => b.fn));
      return { file, js, name, fns: [...reachable(js, name).filter((d) => d.kind === "name"), ...held.filter(Boolean)] };
    }
    const found = name === "default" ? [] : js.passedOn().map((from) => originOf(file, { spec: from, imported: name }, seen)).filter(Boolean);
    return found.length === 1 ? found[0] : null;
  };
  /** The same for what `callFile` imports. */
  const originOf = (callFile, { spec, imported, whole }, seen) => {
    const [file, second] = scriptsOf(callFile, spec);
    return file && !second ? originIn(file, whole ? "default" : imported, seen) : null;
  };
  /** The class that `of` extends, where it is written: { file, js, of }, or null where that is not told. */
  const parentOf = ({ file, js, of: { parent } }) => {
    if (!parent?.object) return null;
    const [given, second] = js.visible(parent.object, parent.at);
    if (second) return null;
    if (!given?.spec) {
      const of = parent.member ? null : js.classNamed(parent.object);
      return of && { file, js, of };
    }
    const from = originOf(file, parent.member ? { spec: given.spec, imported: parent.member } : given);
    const of = from && (from.cls || from.js.classNamed(from.name));
    return of && { file: from.file, js: from.js, of };
  };
  /** What `this.name` is at `at`: what the nearest class up from the call's has under it, or null. */
  const heldAt = (name, file, js, at) => {
    for (let c = { file, js, of: js.thisAt(at) }, up = 0; c && up < 10; c = parentOf(c), up++) {
      const { set, proto } = c.js.onClass(name, c.of);
      if (set.length || proto.length) return { file: c.file, set, proto };
    }
    return null;
  };
  /** The scripts that give the helper to an object under its name. */
  const givers = new Map();
  const givenIn = (s, isIn) => {
    if (!givers.has(s.key))
      givers.set(
        s.key,
        files.filter((f) => {
          const each = (JS_LANGS.has(LANG_OF_EXT[path.extname(f)]) && readText(f)?.includes(s.name) && jsOf(f)?.members(s.name).each) || [];
          return each.some(isIn(f, each));
        })
      );
    return givers.get(s.key);
  };
  // What a call means in JavaScript and TypeScript, where the name is a binding like any other: the
  // nearest scope that has it decides, and it counts only when that is the summarised function itself,
  // or an import of it. A parameter, a value or a second definition of the name is something else.
  const resolvesJs = (s, js, callFile, at) => {
    const done = summarisedAt(s);
    const isDone = (f, d) => done.has(`${f}|${d.from}`);
    // A name that can hold one of several values is the helper where any of them is: request data can
    // reach it. Of two declarations only the last counts, and which is not told apart.
    const canBe = (held, is) => (held.filter((b) => b.fn?.declared).length > 1 ? held.every(is) : held.some(is));
    // Where the import does not say which: the one definition it could mean. A class's method is not what a
    // bare name in another file is.
    const elsewhere = (file, beside = [], among = couldBe(s, done)) => {
      const others = among.filter((d) => !beside.some((b) => b.fn && d === `${file}|${b.fn.from}`));
      return !s.ofClass && others.length === 1 && done.has(others[0]);
    };
    // What a file gives under the name: what it exports so, else its own function, else an object's.
    const gives = (home) => {
      const there = jsOf(home);
      const own = reachable(there, s.name);
      const is = (b) => Boolean(b.fn) && isDone(home, b.fn);
      // With a method of the name that is not the helper, which one is meant is not told apart.
      if (own.some((fn) => fn.kind === "method" && !is({ fn }))) return false;
      const out = there.members(s.name).each.filter((p) => p.exported);
      if (out.length) return out.some((p) => canBe(p.held, is));
      const names = own.filter((fn) => fn.kind === "name").map((fn) => ({ fn }));
      return names.length ? canBe(names, is) : own.some((fn) => is({ fn }));
    };
    // `beside` is what else the name is given in `file`: a function among it is not the one imported.
    const imported = ({ imported: name, spec }, file, beside) => {
      if (name !== s.name || isBuiltin(spec)) return false;
      let homes = [s.file];
      if (spec.startsWith(".")) homes = imports(file, spec, s.file) ? homes : [];
      else if (fromPackage(file, spec)) return false;
      else homes = byPath(spec, [...new Set(projectDefs(s).filter((d) => !kept.has(d)).map((d) => d.slice(0, d.lastIndexOf("|"))))]);
      const home = homes.length === 1 && jsOf(homes[0]) ? homes[0] : null;
      // What the file exports under the name comes first, which can be another function of its own or of a
      // file it passes on. Where that is not told, it is what the file has, or the project.
      const from = home ? originIn(home, name) : originOf(file, { spec, imported: name });
      if (from) return from.name === name ? gives(from.file) || unsure(from.file, from.fns.map(asHeld)) : handsOn(from, file, beside);
      if (home) return gives(home);
      const to = scriptsOf(file, spec);
      return elsewhere(file, beside, to.length > 0 && to.every((f) => jsOf(f) && !defines(jsOf(f), name)) ? counted() : undefined);
    };
    // The methods and declarations of the name, where there are any.
    const counted = () => {
      const all = plain(s);
      return all.length ? all : undefined;
    };
    // What v1.26.0 went by: the project's only one, or each its file has where the call is in it.
    const byCount = () => {
      const all = plain(s);
      const here = callFile === s.file ? all.filter((d) => d.startsWith(`${s.file}|`)) : [];
      return here.length ? here.every((d) => done.has(d)) : all.length === 1 && done.has(all[0]);
    };
    const asHeld = (fn) => ({ type: "function", fn });
    // A function that is no known helper is not taken to be harmless unless that is shown.
    const unsure = (home, held) => byCount() && held.some((b) => b.type === "function" && !isHarmless(home, b.fn, s.index));
    // A function exported under a name that is not its own is not the helper of that name, and can be a
    // helper itself. Where it is one of another kind, has a helper's name in it, so that it can hand on what
    // it is given, or is not found, the one called has to be all the project has under the name.
    const handsOn = ({ file: home, js: there, name, cls, fns = [] }, file, beside) => {
      const helpers = [...summaries.values()];
      const its = helpers.filter((o) => o.file === home && o.index === s.index && fns.some((fn) => o.defOffset === fn.from));
      if (its.some((o) => o.base === s.base)) return true;
      const words = new Set(fns.filter((fn) => !isHarmless(home, fn, s.index)).flatMap((fn) => readText(home).slice(fn.from, fn.to).match(/[\w$]+/g)));
      const lost = !fns.length && !cls && !there.classNamed(name);
      return ((its.length > 0 || lost || helpers.some((o) => words.has(o.name))) && elsewhere(file, beside, counted())) || unsure(home, fns.map(asHeld));
    };
    const isHelper = (file, beside) => (b) => (b.type === "function" ? isDone(file, b.fn) : b.type === "import" && imported(b, file, beside));
    const call = js.calleeAt(s.name, at);
    if (!call || call.form === "receiver") return false;
    if (call.form === "this") {
      const { each } = js.members(s.name);
      const isIn = (file, all) => (p) => canBe(p.held, isHelper(file, all.flatMap((q) => q.held)));
      // With another class's or object's method of the name, which one is called is not told apart.
      if (each.some((p) => p.method && !isIn(callFile, each)(p))) return false;
      const found = heldAt(s.name, callFile, js, call.at);
      if (found) {
        const { file, set, proto } = found;
        const all = [...set, ...proto];
        const is = isIn(file, all);
        const isOne = () => {
          if (file !== callFile && projectDefs(s).some((d) => written.has(d) && !done.has(d))) return false;
          if (set.length && proto.length) return all.every(is);
          if (proto.length) return proto.some(is);
          // Given more than once, it can be any of them, but not a method that what is set always replaces.
          return set.some((p) => !p.method && is(p)) || (set.some((p) => p.method) && !set.some((p) => !p.method && p.always));
        };
        return isOne() || unsure(file, all.flatMap((p) => p.held));
      }
      // Nothing found gives the object one. It can be a method or a declaration that it gets in a way not read
      // here, as by `util.inherits` or a mixin, and not an arrow or a function of some other object.
      // One that is not a method is on an object here, or in a class that extends one, in any file.
      const onObject = () => each.some((p) => p.holder === null && isIn(callFile, each)(p)) || onAnObject(s, callFile);
      const inherited = () => Boolean(js.thisAt(call.at).parent) && givenIn(s, isIn).some((f) => f !== callFile);
      if (s.bare && !onObject() && !inherited()) return false;
      return byCount();
    }
    const seen = js.visible(s.name, call.at);
    if (!seen.length) return elsewhere(callFile);
    return canBe(seen, isHelper(callFile, seen)) || unsure(callFile, seen);
  };
  const resolves = (s, form, callFile, at) => {
    if (form === "receiver") return false;
    // SSRF through a helper is an advisory, whatever the call. SSRF is about who controls the host,
    // and a helper that takes a whole URL cannot tell whether its caller fixed one. Measured on the
    // calibration set: SSRF was the only category to block falsely on clean code -- three on Lemmy,
    // a URL built from configuration with request data only in its query, and one fetched from a
    // database row the request picked -- and most of the advisories, against one real finding,
    // WebGoat's SSRF lesson, which stays reported as an advisory.
    if (s.category === "SSRF") return false;
    const js = jsOf(callFile);
    if (js) return resolvesJs(s, js, callFile, charOffset(readText(callFile), at));
    const done = summarisedAt(s);
    const inFile = projectDefs(s).filter((d) => d.startsWith(`${s.file}|`));
    const fileClean = inFile.length > 0 && inFile.every((d) => done.has(d));
    if (form === "qualified") {
      // `main.ssrf_lab(x)` could be any module named main, and `User.find(x)` any class named User:
      // every definition under that name, wherever it is, has to be a summarised sink.
      const q = qualifierOf(s);
      if (!q) return false;
      const named = new RegExp(`\\b(?:class|object|module|struct|impl)\\s+${q}\\b`);
      const under = projectDefs(s).filter((d) => {
        const f = d.slice(0, d.lastIndexOf("|"));
        return path.basename(f).replace(/\.[^.]+$/, "") === q || named.test(readText(f) || "");
      });
      return fileClean && under.every((d) => done.has(d));
    }
    if (callFile === s.file && fileClean) return true;
    return once(s, done);
  };
  const chain = (s) => {
    const names = [];
    for (let c = s; c; c = c.via) names.push(`${c.name}() at ${rel(c.file)}:${c.defLine}`);
    return names.join(" → ");
  };

  const findings = [];
  const timedOut = new Set();
  const killed = new Map();
  const notReached = new Set();
  const refused = new Set();
  const alone = new Set();
  // Files semgrep could not check in a helper pass for a failure of its own (semgrepOwnFailure): their
  // calls to a helper were not checked, and they are not given to a later pass.
  const failed = new Map();
  // Files whose calls to a helper semgrep gave up on, also when asked again (sast-lost.mjs).
  const lost = new Map();
  const leftOut = (f) => unscanned.has(f) || timedOut.has(f) || notReached.has(f) || refused.has(f) || failed.has(f) || [...killed.values()].some((k) => k.has(f));
  for (let hop = 1; hop <= MAX_HOPS && fresh.length; hop++) {
    const current = fresh;
    fresh = [];
    let entries = hopEntries(current, byId, hop);
    if (!entries.length) break;
    // By language: a rule made from a helper reads only files its own rule does.
    const mentions = new Map();
    const mention = (lang) => {
      if (!mentions.has(lang)) mentions.set(lang, mentionOf(current.filter((s) => byId.get(s.base).languages.includes(lang)).map((s) => s.name), lang));
      return mentions.get(lang);
    };
    const targets = files.filter((f) => {
      if (leftOut(f)) return false;
      const called = mention(LANG_OF_EXT[path.extname(f)]);
      const text = called && readText(f);
      return text != null && called.test(text);
    });
    if (!targets.length) break;
    // One Semgrep call after another over `paths`, with `perRule` helpers to a rule. Where Semgrep cannot
    // read a call to a helper as a pattern -- one named in a way no pattern can spell -- it drops the rule
    // and every helper in it, so it is asked for all such patterns and the pass is run again without
    // them, rather than failing the whole check over one helper. Found on NetBox, whose Django migration
    // modules are named 0096_multi_protocol_services.
    const refusedPatterns = () => {
      const config = writeRules(patternRules(entries));
      try {
        // Of a file in no language the rules are for: they are read, and nothing is scanned.
        return run([config.file], [config.file], limits.timeoutMs).refusedRules || [];
      } finally {
        config.done();
      }
    };
    const scan = (paths, perRule) => {
      const { rules, sinks } = hopRules(entries, perRule);
      const found = [];
      const redone = new Map();
      const dropped = new Map();
      const direct = new Map(); // a look at a file without the rules for parameters
      for (let i = 0; i < rules.length; i += RULES_PER_CALL) {
        const config = writeRules(rules.slice(i, i + RULES_PER_CALL));
        let pass;
        try {
          pass = inBatches(paths.filter((f) => !leftOut(f)), (batch, timeoutMs) => run(batch, [config.file], timeoutMs, copies), limits, spent);
        } finally {
          config.done();
        }
        const kept = pass.refusedRules && withoutRefused(entries, refusedPatterns());
        if (kept) {
          entries = kept;
          return scan(paths, perRule);
        }
        if (pass.error || pass.missing) return { error: pass.error || "semgrep could not be run" };
        for (const f of pass.timedOut) timedOut.add(f);
        for (const f of pass.alone) alone.add(f);
        for (const f of pass.notReached) notReached.add(f);
        for (const f of pass.refused) refused.add(f);
        for (const { signal, files: fs } of pass.killed) for (const f of fs) (killed.get(signal) || killed.set(signal, new Set()).get(signal)).add(f);
        const lost = new Map();
        const take = (doc) => {
          for (const f of slowFiles(doc)) slow.add(f);
          for (const e of doc.errors || []) {
            const own = e.path ? semgrepOwnFailure(e) : null;
            if (own && !failed.has(e.path)) failed.set(e.path, own);
          }
        };
        const cut = new Map();
        for (const doc of pass.docs) {
          found.push(...(doc.results || []));
          take(doc);
          lostIn(doc.errors, lost);
        }
        if (perRule === 1) for (const f of new Set(pass.docs.flatMap(slowFiles))) cut.set(f, cutAt(pass.docs, f));
        // What semgrep dropped for a file is asked again of that file alone, in parts: a call to a helper
        // each, those that are written alike together. A file with a function that used up its time is
        // read again below in any case.
        for (const f of lost.keys()) if (failed.has(f) || (perRule > 1 && slow.has(f))) lost.delete(f);
        for (const f of failed.keys()) cut.delete(f);
        const asked = rules.slice(i, i + RULES_PER_CALL).flatMap((r) => sinks.get(r.id));
        const askedAgain = new Map();
        // A second look at `f` alone: at what was lost in it, or at the functions semgrep stopped early on.
        const second = (f, look, allowedMs) => {
          const until = Date.now() + allowedMs;
          const units = asked.filter(([e]) => e.base.languages.includes(LANG_OF_EXT[path.extname(f)]));
          const of = (groups) => (id) => groups.get(String(id).split(".").pop());
          const ask = (these, ms) => {
            const part = hopRules(these.flat(), perRule);
            // The same lists of entries as were asked, for what is still lost to be told by.
            const same = new Map(these.map((u) => [u[0], u]));
            const groups = new Map([...part.sinks].map(([id, list]) => [id, list.map(([e]) => same.get(e))]));
            const got = askAlone(f, part.rules, ms, limits, copies, of(groups));
            return got.doc ? { ...got, found: hopResults(got.doc.results || [], part.sinks) } : got;
          };
          const first = look(units, of(sinks), ask);
          // With a rule for many helpers it is read again below, with one for each.
          const r = perRule > 1 ? { ...first, cut: [] } : readThrough(first, f, ask, () => until - Date.now());
          if (r.error) return r;
          askedAgain.set(f, askedOf(r));
          for (const k of r.kept) {
            take(k.doc);
            redone.set(f, [...(redone.get(f) || []), ...(k.found || [])]);
          }
          drop(f, [...r.lost, ...r.cut.flatMap((c) => c.units.map((u) => [u, c.why]))]);
        };
        const foundFor = (f, unit) => [...hopResults(found.filter((x) => x.path === f), sinks), ...(redone.get(f) || [])].filter(({ entry }) => unit.includes(entry)).map(({ x }) => x);
        // Those that ran out of time are told by what the file holds for them, as in the first pass.
        const drop = (f, left, others = null) => {
          const told = left.filter(([, why]) => timedOutOrCut(why));
          const stops = early.judgeCalls(f, told.map(([unit]) => unit), (unit) => foundFor(f, unit), (unit) => cutFor(told.filter(([u]) => u === unit)), true, others);
          const kept = left.filter(([unit, why]) => !timedOutOrCut(why) || stops.has(unit)).map(([unit, why]) => [unit, why, stops.get(unit)]);
          // As in the first pass, a file that rules ran out of time on is named for what no search told of it.
          // A helper whose name is nowhere in the file is not called there, as for the files a pass asks about.
          const lang = LANG_OF_EXT[path.extname(f)];
          const untold = told.filter(([unit, why]) => !why.cut && stops.untold.has(unit) && unit.some(({ summary: s }) => mentionOf([s.name], lang).test(readText(f) || "")));
          if (kept.length || dropped.has(f)) kept.push(...untold.filter(([unit]) => !stops.has(unit)).map(([unit, why]) => [unit, why, null, true]));
          else if (untold.length && !(stops.noted && early.advised(f, untold.map(([[e]]) => e.base.metadata?.category)))) kept.push(...untold);
          if (kept.length) dropped.set(f, [...(dropped.get(f) || []), ...kept]);
        };
        const r = eachLost(lost, againLeft, (f, errors, ms) => second(f, (units, of, ask) => againAs(units, errors, of, ask, ms, () => readAsTsx(f, copies)), ms));
        if (r.error) return r;
        // The others semgrep stopped early in are read again as in the first pass, where request data could
        // reach a call to a helper in them.
        const chunk = rules.slice(i, i + RULES_PER_CALL);
        const unitsIn = (f) => asked.filter((u) => u[0].base.languages.includes(LANG_OF_EXT[path.extname(f)]) && !askedAgain.get(f)?.has(u));
        const look = (these, asking) => {
          const { doc } = early.scan(these, asking);
          if (doc) {
            take(doc);
            const isNew = early.isNew(found, [...redone.values()].flat().map(({ x }) => x));
            for (const f of these) redone.set(f, [...(redone.get(f) || []), ...hopResults((doc.results || []).filter((x) => x.path === f && isNew(x)), sinks)]);
          }
          return doc;
        };
        const readCalls = (these) => {
          const doc = look(these, chunk);
          for (const f of these) cut.set(f, stillCut(cut.get(f), doc, f));
        };
        for (const f of [...cut.keys()].filter((f) => !unitsIn(f).length)) cut.delete(f);
        if (!cut.size) continue;
        early.lookForCalls([...cut.keys()], asked);
        const reach = (f, others) => early.judgeCalls(f, unitsIn(f), (unit) => foundFor(f, unit), () => cut.get(f), false, others).size > 0;
        const again = [...cut.keys()].filter((f) => reach(f));
        if (again.length) readCalls(again);
        for (const f of cut.keys()) {
          if (again.includes(f) && cut.get(f).size && reach(f)) readCalls([f]);
          const at = cut.get(f);
          if (!at.size) continue;
          let others = null;
          if (reach(f) && !reach(f, new Map())) {
            // One look for all the rules of this pass.
            if (!direct.has(f)) direct.set(f, look([f], rules.filter((r) => !r.id.endsWith("--summary") && r.languages.includes(LANG_OF_EXT[path.extname(f)]))));
            others = stillCut(at, direct.get(f), f);
          }
          drop(f, unitsIn(f).map((unit) => [unit, { cut: [...at.keys()], at, late: early.late() }]), others);
        }
      }
      const once = hopResults(found, sinks);
      const also = [...redone].flatMap(([f, more]) => inOrder([...once.filter(({ x }) => x.path === f), ...more]));
      return { found: [...once.filter(({ x }) => !redone.has(x.path)), ...also], dropped };
    };
    // Semgrep allows a function so much time under each rule, and a rule for forty helpers asks more of it
    // than a rule for one. So a file with a function that has used it up, in this pass or one before, is
    // read with a rule for each helper.
    const shared = scan(targets.filter((f) => !slow.has(f)), SINKS_PER_RULE);
    if (shared.error) return { error: shared.error };
    const apart = scan(targets.filter((f) => slow.has(f)), 1);
    if (apart.error) return { error: apart.error };
    const found = [...shared.found.filter(({ x }) => !slow.has(x.path)), ...apart.found];
    for (const [f, units] of [...[...shared.dropped].filter(([f]) => !slow.has(f)), ...apart.dropped]) {
      const of = lost.get(rel(f)) || lost.set(rel(f), { whys: [], direct: [], through: [], lines: new Set(), bases: new Set(), also: [], built: isBuilt(f) }).get(rel(f));
      for (const [entries, why, lines, also] of units) {
        // Its rule ran out of time too, and nothing tells whether the file holds a call to its helper.
        if (also) {
          of.also.push(...entries.map(({ summary: s }) => s.category));
          continue;
        }
        of.whys.push(why);
        for (const line of lines || []) of.lines.add(line);
        if (lines && entries[0].next) of.bases.add(entries[0].base.id);
        for (const { summary: s } of entries) {
          of.direct.push(s.category);
          of.through.push(`${s.name} (${rel(s.file)}:${s.defLine})`);
        }
      }
    }
    for (const { x, entry: m } of found.sort((a, b) => (a.x.path < b.x.path ? -1 : a.x.path > b.x.path ? 1 : 0))) {
      if (m.next) {
        // A helper of a helper is only as sure as the call that links them: through an overloaded
        // or twice-defined name, the inner function may not be the one that injects.
        const next = toSummary(x, m.summary.base, m.summary, readText, jsOf, noPlace);
        if (next) next.sure = m.summary.sure !== false && settled(() => resolves(m.summary, m.form, x.path, x.start.offset));
        add(next);
        continue;
      }
      const s = m.summary;
      findings.push({
        rule: `${s.base}--via-helper`,
        category: s.category,
        blocking: s.sure !== false && settled(() => resolves(s, m.form, x.path, x.start.offset)),
        message: `${byId.get(s.base).message}, through a call to a project helper`,
        at: `${rel(x.path)}:${x.start.line}`,
        via: chain(s),
        viaAt: `${rel(s.file)}:${s.defLine}`,
      });
    }
  }
  // A helper that could not be read leaves something unchecked only where a call with an argument could
  // mean it. `cache.get(x)` is another object's, and a name the calling file defines itself, takes as a
  // parameter or imports from elsewhere is not the helper either.
  const handedOn = new Map();
  const couldMean = (name, home, f, text, { index, open }) => {
    const js = jsOf(f);
    if (js?.opensParams(open) || js?.declares(index) || /^\s*\)/.test(text.slice(open + 1, open + 200))) return false;
    const before = text.slice(Math.max(0, index - 200), index);
    const own = /\bthis\s*(?:\?\s*)?\.\s*#?$/.test(before);
    // Semgrep calls a function with no name that is exported `default`.
    if (!own && isKeyword(name)) return false;
    if (!own && /\.\s*$/.test(before)) return false;
    // In the helper's own file what was read is not to be relied on, nor where the reader saw no call.
    if (f === home || !js?.calleeAt(name, open + 1)) return true;
    const fromHelper = ({ spec, imported }) => {
      if (imported !== name || isBuiltin(spec)) return false;
      if (!spec.startsWith(".")) return !fromPackage(f, spec);
      // The file imported can be the helper's own, or hand it on from there.
      const key = JSON.stringify([f, spec, name]);
      if (!handedOn.has(key)) handedOn.set(key, files.some((p) => imports(f, spec, p) && jsOf(p) && reachable(jsOf(p), name).length));
      return !handedOn.get(key);
    };
    // A name or a property given several values can be the helper where any of them can.
    if (own) {
      const found = heldAt(name, f, js, index);
      const its = found ? [...found.set, ...found.proto].flatMap((p) => p.held) : [];
      return !its.some((b) => b.type === "function") || its.some((b) => b.type === "import" && (found.file !== f || fromHelper(b)));
    }
    const seen = js.visible(name, index);
    return seen.length ? seen.some(fromHelper) : !Object.hasOwn(globalThis, name);
  };
  const called = (name, home) =>
    files.some((f) => {
      const text = JS_LANGS.has(LANG_OF_EXT[path.extname(f)]) ? readText(f) : null;
      return Boolean(text?.includes(name)) && callsOf(text, name).some((call) => couldMean(name, home, f, text, call));
    });
  for (const [f, names] of unplaced) {
    for (const name of names) if (!settled(() => called(name, f))) names.delete(name);
    if (!names.size) unplaced.delete(f);
  }
  // The first there is, whichever pass or rule came first.
  for (const of of lost.values()) of.because = [...of.bases].sort().map((id) => early.because([id])).find(Boolean) || "";
  return { findings, unplaced, unread, failed, lost, timedOut: [...timedOut], killed: [...killed].map(([signal, fs]) => ({ signal, files: [...fs] })), notReached: [...notReached], refused: [...refused], alone: [...alone] };
}

export function sastFailures(projectDir, { taskText = "", reviews = [], limits } = {}) {
  const scan = sastScan(projectDir, { taskText, ...(limits ? { limits } : {}) });

  // A finding a review covers is set aside before anything is counted, and returned so the run can
  // list it -- a review hides nothing from the reader, only from the verdict.
  const { kept, reviewed } = applyReviews(scan.findings, reviews);
  const blocking = new Map();
  const advisory = new Map();
  for (const f of kept) {
    const target = f.blocking ? blocking : advisory;
    // A helper advisory is unsure of something else -- which function the call reaches -- and says so.
    const key = !f.blocking && f.via ? `${f.category}${VIA}` : f.category;
    if (!target.has(key)) target.set(key, { message: f.message, at: [], rules: [] });
    target.get(key).at.push(f.via ? `${f.at} (via ${f.via})` : f.at);
    target.get(key).rules.push(f.rule);
  }
  const order = (m) => [...m].sort(([a], [b]) => CATEGORY_ORDER.indexOf(a.replace(VIA, "")) - CATEGORY_ORDER.indexOf(b.replace(VIA, "")));
  const list = (a) => [...new Set(a)].slice(0, 10).join(", ") + (new Set(a).size > 10 ? `, +${new Set(a).size - 10} more` : "");

  // The remedy, then the form it takes in each language the category was found in.
  const failures = order(blocking).map(
    ([category, { message, at, rules }]) =>
      `sast: ${category} — ${message}: ${list(at)}. ${[REMEDY[category] || "", sastFixLine(category, rules)].filter(Boolean).join(" ")}`.trimEnd()
  );
  const advisories = order(advisory).map(([key, { message, at }]) => {
    const category = key.replace(VIA, "");
    const why = key.endsWith(VIA)
      ? " — the call is through an object whose type is not known here, or the name is defined more than once, so it may reach a different function"
      : ADVISORY_WHY[category] || "";
    return `sast: ${message} (${category}, not blocking${why}): ${list(at)}.`;
  });
  advisories.push(...unreadAdvisory(scan.unread || new Map(), scan.neverRead, scan.notListed));
  const unparsed = scan.unparsed;
  if (unparsed.length) {
    advisories.push(
      `sast: ${unparsed.length} file(s) could not be fully parsed, so parts of them were not checked — ${unparsed.slice(0, 5).join(", ")}${unparsed.length > 5 ? ", …" : ""}.`
    );
  }
  // The blocking findings by ID, for the report's pointer to `wolfproof review`. Not in `failures`:
  // the agent loop reads those, and a model is not the one to decide a finding is acceptable.
  const blockingIds = kept.filter((f) => f.blocking).map((f) => f.id);
  // When part of the scan did not run, what it found is reported, and the run is could-not-run. Its
  // IDs are not returned: they are what a review or a snapshot entry is judged stale against, and a
  // finding in a file that was not scanned would read as fixed.
  if (scan.couldNotRun) return { failures, advisories, reviewed, blockingIds, couldNotRun: scan.couldNotRun };
  return {
    failures,
    advisories,
    reviewed,
    ids: scan.findings.map((f) => f.id),
    blockingIds,
    located: locate("sast", scan.findings.map((f) => ({ ...f, ...splitAt(f.at) }))),
  };
}
