import test from "node:test";
import assert from "node:assert/strict";

import { markerSteps } from "./fixture-markers.mjs";
import { again, againAs, eachLost, lostBy, lostCallLines, lostIn, lostLines, looksBuilt, skippedShare, cutAt, cutIn, readThrough, stillCut } from "./sast-lost.mjs";

const error = (type, rule = "x.a") => ({ type, path: "app.js", rule_id: rule, level: "warn" });
const MANY = "Too many matches";

/** Semgrep for units that are letters, each a rule: `limit` letters at most in one call, `slow` ones time out. */
function asker({ limit = Infinity, slow = "", stop = null, bad = "" }) {
  const calls = [];
  const unitsOf = (id) => [id.split(".").pop()];
  const ask = (units) => {
    calls.push(units.join(""));
    if (stop && units.includes(stop)) return { stopped: "SIGKILL" };
    if (units.some((u) => bad.includes(u))) return { doc: { errors: [error("Stack overflow")] }, unitsOf };
    if (units.length > limit) return { doc: { errors: [error(MANY)] }, unitsOf };
    return { doc: { errors: units.filter((u) => slow.includes(u)).map((u) => error("Timeout", `x.${u}`)), got: units.filter((u) => !slow.includes(u)) }, unitsOf };
  };
  return { ask, unitsOf, calls };
}
const why = (r) => [...r.lost].map(([u, l]) => [u, l.why, ...(l.late ? ["late"] : [])]);
const got = (r) => r.kept.flatMap((k) => k.doc.got).sort().join("");

test("an error that names a file loses its results, unless the file was read in part", () => {
  for (const type of ["Lexical error", "Syntax error", "Other syntax error", "AST builder error", ["PartialParsing", []], "Fixpoint timeout"]) assert.equal(lostBy(error(type)), null, String(type));
  for (const type of [MANY, "Timeout", "Out of memory", "Stack overflow", "Internal matching error", "Fatal error", "a type of tomorrow"]) assert.equal(lostBy(error(type)), type);
  assert.equal(lostBy({ path: "a.js" }), "an error with no type");
  assert.equal(lostBy({ type: MANY }), null, "no file named");
  assert.deepEqual([...lostIn([error(MANY), error("Syntax error"), { ...error("Timeout"), path: "b.js" }]).keys()], ["app.js", "b.js"]);
});

test("what had too many matches is asked again in eight parts, until it fits", () => {
  const s = asker({ limit: 1 });
  const units = [..."abcdefghijklmno"];
  const r = again(units, [error(MANY)], s.unitsOf, s.ask, 60_000);
  assert.equal(got(r), units.join(""));
  assert.equal(r.lost.size, 0);
  assert.deepEqual(s.calls, ["ai", "bj", "ck", "dl", "em", "fn", "go", "h", ..."aibjckdlemfngo"]);
});

test("one part that fails alone is what is lost, and nothing beside it", () => {
  const s = asker({ bad: "f" });
  const r = again([..."abcdefgh"], [error(MANY)], s.unitsOf, s.ask, 60_000);
  assert.equal(got(r), "abcdegh");
  assert.deepEqual(why(r), [["f", "Stack overflow"]]);
});

test("where three rules ran out of time every rule is asked again, and only the slow ones are lost", () => {
  const s = asker({ slow: "bde" });
  const r = again([..."abcdef"], ["b", "d", "e"].map((u) => error("Timeout", `x.${u}`)), s.unitsOf, s.ask, 60_000);
  assert.deepEqual(s.calls, ["a", "c", "f", "bde"], "the others first, so that what they find is kept");
  assert.equal(got(r), "acf");
  assert.deepEqual(why(r), [["b", "Timeout"], ["d", "Timeout"], ["e", "Timeout"]]);
});

test("a file that is gone by its second scan is not asked for piece by piece, and is still lost", () => {
  const calls = [];
  const ask = (units) => (calls.push(units.join("")), { refused: "app.js" });
  const r = again([..."abcd"], ["a", "b"].map((u) => error("Timeout", `x.${u}`)), (id) => [id.split(".").pop()], ask, 60_000);
  assert.deepEqual(calls, ["ab"]);
  assert.deepEqual(why(r), [["a", "Timeout"], ["b", "Timeout"]]);
});

test("what was found before the time ran out is kept", () => {
  const s = asker({ slow: "bde" });
  const ask = (units, ms) => (units.includes("b") ? { stopped: "timeout" } : s.ask(units, ms));
  const r = again([..."abcdef"], ["b", "d", "e"].map((u) => error("Timeout", `x.${u}`)), s.unitsOf, ask, 60_000);
  assert.equal(got(r), "acf");
  assert.deepEqual([...r.lost], [..."bde"].map((u) => [u, { why: "Timeout", late: true }]));
});

test("where fewer did the others were not lost, so only the slow ones are asked again, and count if they finish", () => {
  const s = asker({ slow: "d" });
  const r = again([..."abcdef"], ["b", "d"].map((u) => error("Timeout", `x.${u}`)), s.unitsOf, s.ask, 60_000);
  assert.deepEqual(s.calls, ["bd"]);
  assert.equal(got(r), "b");
  assert.deepEqual(why(r), [["d", "Timeout"]]);
});

test("a slow rule that stands for several helpers is asked again in halves", () => {
  const calls = [];
  const unitsOf = () => [..."abcd"];
  const ask = (units) => {
    calls.push(units.join(""));
    const errors = units.includes("c") ? [error("Timeout")] : [];
    return { doc: { errors, got: errors.length ? [] : units }, unitsOf: () => units };
  };
  const r = again([..."abcdefgh"], [error("Timeout")], unitsOf, ask, 60_000);
  assert.deepEqual(calls, ["abcd", "ac", "bd", "a", "c"]);
  assert.equal(got(r), "abd");
  assert.deepEqual(why(r), [["c", "Timeout"]]);
});

test("a slow rule Semgrep does not name can be any of those asked", () => {
  const ask = (units) => ({ doc: { errors: [{ ...error("Timeout"), rule_id: undefined }], got: [] }, unitsOf: () => undefined });
  const r = again(["a", "b"], [error("Timeout")], () => undefined, ask, 60_000);
  assert.deepEqual([...r.lost.keys()], ["a", "b"]);
});

test("without time left what was not asked again is lost, for the reason it was lost before", () => {
  const s = asker({});
  const r = again([..."abcd"], [error(MANY)], s.unitsOf, s.ask, 0);
  assert.deepEqual(s.calls, []);
  assert.deepEqual(why(r), [..."abcd"].map((u) => [u, MANY, "late"]));
  const late = again([..."abcd"], [error(MANY)], s.unitsOf, () => ({ stopped: "timeout" }), 60_000);
  assert.deepEqual(why(late), [..."abcd"].map((u) => [u, MANY, "late"]));
});

test("a call that is killed is asked again in halves, and says by what", () => {
  const s = asker({ stop: "c" });
  const r = again([..."abcd"], [error(MANY)], s.unitsOf, s.ask, 60_000);
  assert.equal(got(r), "abd");
  assert.deepEqual(why(r), [["c", "SIGKILL"]]);
});

test("a call that cannot run at all is an error, not a file with nothing in it", () => {
  assert.deepEqual(again(["a", "b"], [error(MANY)], () => [], () => ({ error: "semgrep failed: x" }), 60_000), { error: "semgrep failed: x" });
  assert.deepEqual(again(["a", "b"], [error(MANY)], () => [], () => ({ missing: true }), 60_000), { error: "semgrep could not be run" });
});

// Semgrep that can read a file two ways: `ways` holds an asker for each, and `log` which was asked for what.
function twoWays(js, tsx) {
  const log = [];
  let other = false;
  const ask = (units, ms) => (log.push(`${other ? "other" : "same"} ${units.join("")}`), (other ? tsx : js).ask(units, ms));
  const read = () => ((other = true), { undo: () => (other = false), text: "x".repeat(1000) });
  return { ask, read, log };
}
const timeouts = (letters) => [...letters].map((u) => error("Timeout", `x.${u}`));

test("a file rules ran out of time on is read the other way, once, with all that was asked of it", () => {
  const { ask, read, log } = twoWays(asker({ slow: "abcdef" }), asker({}));
  const r = againAs([..."abcdef"], timeouts("abc"), asker({}).unitsOf, ask, 60_000, read);
  assert.deepEqual(log, ["other abcdef"]);
  assert.equal(got(r), "abcdef");
  assert.equal(r.lost.size, 0);
});

test("where fewer rules ran out of time than make semgrep leave the file, only those are asked for the other way", () => {
  const { ask, read, log } = twoWays(asker({ slow: "ab" }), asker({}));
  assert.equal(got(againAs([..."abcd"], timeouts("ab"), asker({}).unitsOf, ask, 60_000, read)), "ab");
  assert.deepEqual(log, ["other ab"]);
  const unknown = twoWays(asker({}), asker({}));
  againAs([..."abcd"], [error("Timeout", undefined)], () => undefined, unknown.ask, 60_000, unknown.read);
  assert.deepEqual(unknown.log, ["other abcd"], "a rule nobody knows can be any of them");
});

test("rules that run out of time the other way too are asked once more, and then lost, and the rest is kept", () => {
  const { ask, read, log } = twoWays(asker({}), asker({ slow: "b" }));
  const r = againAs([..."abcd"], timeouts("abc"), asker({}).unitsOf, ask, 60_000, read);
  assert.deepEqual(log, ["other abcd", "other b"]);
  assert.equal(got(r), "acd");
  assert.deepEqual(why(r), [["b", "Timeout"]]);

  const three = twoWays(asker({}), asker({ slow: "abc" }));
  const most = againAs([..."abcde"], timeouts("abc"), asker({}).unitsOf, three.ask, 60_000, three.read);
  assert.equal(got(most), "de", "each once");
  assert.equal(most.lost.size, 3);
});

test("too many matches the other way is asked for in parts, that way", () => {
  const { ask, read, log } = twoWays(asker({}), asker({ limit: 1 }));
  assert.equal(got(againAs([..."abcd"], timeouts("abc"), asker({}).unitsOf, ask, 60_000, read)), "abcd");
  assert.deepEqual(log, ["other abcd", "other a", "other b", "other c", "other d"]);
});

test("a file that cannot be read the other way is asked for as it was", () => {
  for (const type of ["Syntax error", "Other syntax error", "Lexical error"]) {
    const { ask, read, log } = twoWays(asker({ slow: "ab" }), { ask: () => ({ doc: { errors: [error(type)], got: ["none"] }, unitsOf: asker({}).unitsOf }) });
    const r = againAs([..."abcd"], timeouts("ab"), asker({}).unitsOf, ask, 60_000, read);
    assert.deepEqual(log, ["other ab", "same ab"], type);
    assert.deepEqual(why(r), [["a", "Timeout"], ["b", "Timeout"]]);
  }
  const stopped = twoWays(asker({}), { ask: () => ({ stopped: "SIGKILL" }) });
  assert.equal(got(againAs([..."ab"], timeouts("ab"), asker({}).unitsOf, stopped.ask, 60_000, stopped.read)), "ab");
  const partly = twoWays(asker({}), { ask: () => ({ doc: { errors: [error(["PartialParsing", []])], got: ["a"] }, unitsOf: asker({}).unitsOf }) });
  assert.equal(got(againAs(["a"], timeouts("a"), asker({}).unitsOf, partly.ask, 60_000, partly.read)), "a");
  assert.deepEqual(partly.log, ["other a"], "read in part is read");
  for (const [end, log] of [[11, ["other a"]], [12, ["other a", "same a"]]]) {
    const part = error(["PartialParsing", [{ start: { line: 1, col: 1 }, end: { line: 1, col: end } }]]);
    const much = twoWays(asker({}), { ask: () => ({ doc: { errors: [part], got: ["a"] }, unitsOf: asker({}).unitsOf }) });
    againAs(["a"], timeouts("a"), asker({}).unitsOf, much.ask, 60_000, much.read);
    assert.deepEqual(much.log, log, `${end - 1} of 1,000 characters skipped`);
  }
});

const stop = (line, col = 0, file = "app.js") => ({ message: `Fixpoint timeout while performing taint analysis at /x/${file}:${line}:${col} [rules: 3, first: x.a]`, location: { path: file, start: { line, col: 1 } } });
const result = (offset, dir = "one") => ({ check_id: `tmp.${dir}.rule`, path: "app.js", start: { offset }, end: { offset: offset + 1 }, extra: { message: "m" } });
const docOf = (stops, offsets = [], dir) => ({ errors: [], time: { fixpoint_timeouts: stops }, results: offsets.map((o) => result(o, dir)) });

test("the functions semgrep stopped early on in one file, each once", () => {
  assert.deepEqual(cutIn(docOf([stop(1), stop(1), stop(1, 40), stop(7), stop(3, 0, "b.js"), { location: { path: "app.js", start: { line: 9 } } }]), "app.js"), ["1:0", "1:40", "7:0", "9:0"]);
  assert.deepEqual([cutIn({}, "app.js"), cutIn(null, "app.js")], [[], []]);
});

test("the functions semgrep stopped early in, with where their names stand, and which of them another look read", () => {
  const named = (line, offset, end = offset + 3) => ({ ...stop(line), location: { path: "app.js", start: { line, offset }, end: { line, offset: end } } });
  const cut = cutAt(docOf([named(4, 30), named(1, 0, 0), stop(9), stop(3, 0, "b.js")]), "app.js");
  assert.deepEqual([...cut], [["4:0", 30], ["1:0", null], ["9:0", null]], "code outside all functions has no name");
  assert.deepEqual([...cutAt([docOf([named(4, 30)]), null, docOf([named(4, 31), named(6, 50)])], "app.js")], [["4:0", null], ["6:0", 50]], "one told two ways is not known");
  const left = (doc) => [...stillCut(cut, doc, "app.js").keys()];
  const all = ["4:0", "1:0", "9:0"];
  assert.deepEqual(left(docOf([])), []);
  assert.deepEqual(left(docOf([named(4, 30), named(7, 70)])), ["4:0"], "one that only the later look stopped in was read before");
  assert.deepEqual(left(null), all, "no second look");
  for (const errors of [[error(MANY)], [error("Timeout", "x.a")], [error("Syntax error")], [{ type: "Timeout", level: "warn" }]]) assert.deepEqual(left({ ...docOf([]), errors }), all, `it did not read the file: ${JSON.stringify(errors)}`);
  assert.deepEqual(left({ ...docOf([]), errors: [error(["PartialParsing", []]), { ...error(MANY), path: "b.js" }] }), [], "what is said of a part no look can read, or of another file");
  assert.deepEqual(left({ ...docOf([]), paths: { scanned: ["b.js"] } }), all, "it does not say that it read the file");
  assert.deepEqual(left({ ...docOf([]), paths: { scanned: ["app.js"] } }), []);
});

test("what semgrep stopped early on is read once more, and only what both scans stopped at is left", () => {
  const read = (first, ask, left = () => 1000) => {
    const asked = [];
    const r = readThrough({ kept: [{ doc: first, units: ["a", "b"] }], lost: new Map() }, "app.js", (units, ms) => (asked.push([units.join(""), ms]), ask), left);
    return { asked, offsets: r.kept.flatMap((k) => k.doc.results.map((x) => x.start.offset)).sort(), cut: r.cut };
  };
  assert.deepEqual(read(docOf([], [1]), null), { asked: [], offsets: [1], cut: [] }, "read to its end");
  assert.deepEqual(read(docOf([stop(1)], [1]), { doc: docOf([], [1, 2]) }), { asked: [["ab", 1000]], offsets: [1, 2], cut: [] });
  // Found by one scan and not the other, and a rule's id has the name of a temporary directory in it.
  assert.deepEqual(read(docOf([stop(1), stop(5)], [1, 2]), { doc: docOf([stop(5), stop(8)], [2, 3], "two") }), { asked: [["ab", 1000]], offsets: [1, 2, 3], cut: [{ units: ["a", "b"], why: { cut: ["5:0"], at: new Map([["5:0", null]]), late: false } }] });
  const left = (late) => [{ units: ["a", "b"], why: { cut: ["1:0"], at: new Map([["1:0", null]]), late } }];
  assert.deepEqual(read(docOf([stop(1)], [1]), null, () => 0), { asked: [], offsets: [1], cut: left(true) }, "no time for it");
  assert.deepEqual(read(docOf([stop(1)], [1]), { stopped: "timeout" }).cut, left(true));
  assert.deepEqual(read(docOf([stop(1)], [1]), { stopped: "SIGKILL" }).cut, left(false));
  assert.deepEqual(read(docOf([stop(1)], [1]), { doc: { ...docOf([]), errors: [error(MANY)] } }), { asked: [["ab", 1000]], offsets: [1], cut: left(false) });
  assert.deepEqual(readThrough({ error: "x" }, "app.js"), { error: "x" });
});

test("the share of a file that was skipped, over lines, and what two errors both name once", () => {
  const span = (a, b, c, d) => ({ start: { line: a, col: b }, end: { line: c, col: d } });
  const share = (...spans) => skippedShare([error(["PartialParsing", spans]), error("Fixpoint timeout")], "12345678\n1\n345678901\n");
  assert.equal(share(), 0);
  assert.equal(share(span(1, 1, 1, 4)), 3 / 21);
  assert.equal(share(span(1, 8, 3, 3)), 6 / 21);
  assert.equal(share(span(1, 1, 1, 5), span(1, 3, 1, 7), span(1, 2, 1, 3)), 6 / 21);
  assert.equal(share(span(1, 1, 9, 1)), 1, "to a line past the end");
  assert.equal(skippedShare([], ""), 0);
});

test("the other way is not tried for another reason than time, nor where there is none, and an error stays one", () => {
  const { ask, read, log } = twoWays(asker({}), asker({}));
  againAs([..."ab"], [error(MANY), error("Timeout", "x.a")], asker({}).unitsOf, ask, 60_000, read);
  againAs([..."ab"], timeouts("a"), asker({}).unitsOf, ask, 60_000, () => null);
  assert.ok(log.length && log.every((l) => l.startsWith("same ")), log.join(", "));
  assert.deepEqual(againAs(["a"], timeouts("a"), asker({}).unitsOf, () => ({ error: "x" }), 60_000, read), { error: "x" });
});

test("each file gets an equal part of the time that is left, and never less than a scan needs", () => {
  const lost = new Map([["a", []], ["b", []], ["c", []]]);
  const shares = (left, least, spend = {}) => {
    const allowed = [];
    const spent = { left };
    eachLost(lost, spent, (file, errors, ms) => {
      allowed.push(Math.round(ms / 100));
      if (spend[file]) Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, spend[file]);
    }, least);
    return [allowed, spent.left];
  };
  const [allowed, left] = shares(3000, 0, { a: 1000 });
  assert.deepEqual(allowed, [10, 10, 20]);
  assert.ok(left <= 2000);
  assert.deepEqual(shares(3000, 2000, { a: 1800 })[0], [20, 12, 12], "the least, or what there is");
  // What has a limit of its own is not taken off this one.
  let used = 500;
  const spent = { left: 3000, apart: () => used };
  eachLost(lost, spent, () => {
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 200);
    used += 200;
  });
  assert.ok(spent.left > 2700 && spent.left <= 3000, String(spent.left));
  eachLost(lost, { left: 1000 }, (file, errors, ms) => void assert.ok(Number.isInteger(ms), `${ms}: a time limit has to be whole`), 0);
  assert.deepEqual(eachLost(lost, { left: 1 }, () => ({ error: "x" })), { error: "x" });
});

const lines = (of) => lostLines(new Map(Object.entries(of)), "5 minutes");
const calls = (of) => lostCallLines(new Map(Object.entries(of)), "5 minutes");
const lost = (reason, late = false) => ({ why: reason, late });
const WARNING = "Warning: treat this file as suspicious until someone has read it. Padding or unusual formatting that a security check can't read is a known way to get past security controls, or to hide something worse.";
const SPLIT = `To fix: split its longest functions, or move them to files of their own, and run again. ${WARNING}`;
const BUILT = (files) => `To fix: ${files.length === 1 ? "it looks minified or generated, so stop committing it and install it as a package or build it in CI" : "they look minified or generated, so stop committing them and install them as a package or build them in CI"}. ${markerSteps(files)} ${WARNING}`;
const SHELL = "command injection (request data run as a command on the server)";
const NO_HELP = "and scanning the file again by itself did not help";

test("a line names the file, the reason, the kinds that may be missed with what each lets through, and the fix", () => {
  assert.deepEqual(lines({ "src/app.js": { whys: [lost("Timeout"), lost("Timeout")], direct: ["code injection", "SQL injection", "command injection", "SQL injection"], helpers: [], built: false } }), [
    "src/app.js was not fully checked for injection. Reason: semgrep ran out of the 30 seconds it gives each rule on one file, and scanning the file again by itself did not help. " +
      "May be missed: command injection (request data run as a command on the server), SQL injection (request data that changes a database query), code injection (request data run as code). " +
      "To fix: split its longest functions, or move them to files of their own, and run again. " +
      "Warning: treat this file as suspicious until someone has read it. Padding or unusual formatting that a security check can't read is a known way to get past security controls, or to hide something worse.",
  ]);
});

test("a file that looks minified or generated gets a fix that suits it", () => {
  const [line] = lines({ "static/lib.min.js": { whys: [lost("Timeout")], direct: ["command injection"], helpers: [], built: true } });
  assert.ok(line.endsWith(BUILT(["static/lib.min.js"])), line);
  assert.doesNotMatch(line, /dist\/|build\//, "where no check reads and no line says so");
});

test("what looks minified or generated, and what does not", () => {
  for (const [file, text] of [["a.min.js", ""], ["a-min.js", ""], ["a.bundle.js", ""], ["a.js", `x\n${"a".repeat(5001)}\n`], ["a.go", "// Code generated by protoc-gen-go. DO NOT EDIT.\n"], ["a.ts", "/* @generated */\n"], ["a.py", "# This file is auto-generated from x\n"], ["a.rb", "# Do not edit: copied from the vendor\n"]])
    assert.equal(looksBuilt(file, text), true, `${file} ${text.slice(0, 50)}`);
  for (const [file, text] of [["admin.js", ""], ["min.js", ""], ["bundle.js", ""], ["a.js", "a".repeat(5000)], ["a.js", `${"\n".repeat(1001)}// do not edit`], ["a.js", "// the generated report is sent\n"]])
    assert.equal(looksBuilt(file, text), false, `${file} ${text.slice(0, 50)}`);
});

test("a line says where there was no time to scan the file again, and what its own functions may hide", () => {
  assert.deepEqual(lines({ "app.js": { whys: [lost(MANY), lost(MANY, true)], direct: ["command injection"], helpers: ["path traversal", "command injection"] } }), [
    "app.js was not fully checked for injection. Reason: semgrep reached its limit on matches in one file and dropped its results for it, " +
      "and the 5 minutes for scanning such files again, all of them together, ran out before this was done. " +
      `May be missed: ${SHELL}; and in calls to its functions, from any file: command injection, path traversal (request data that opens a file outside its folder). ${SPLIT}`,
  ]);
  assert.deepEqual(lines({ "lib.js": { whys: [lost("SIGKILL"), lost("a type of tomorrow")], direct: [], helpers: ["XXE"] } }), [
    `lib.js was not fully checked for injection. Reason: semgrep failed with "a type of tomorrow", semgrep was stopped by SIGKILL, ${NO_HELP}. ` +
      `May be missed: in calls to its functions, from any file: XXE (an XML document that reads files on the server). ${SPLIT}`,
  ]);
});

test("a line says which functions semgrep stopped reading early", () => {
  const direct = ["command injection"];
  const line = (...whys) => lines({ "app.js": { whys, direct, helpers: [] } })[0];
  const cut = (...at) => ({ cut: at, late: false });
  assert.equal(
    line(cut("90:2"), cut("14:0"), cut("14:0")),
    `app.js was not fully checked for injection. Reason: semgrep stopped reading 2 function(s) in it early (at line 14, 90), ${NO_HELP}. May be missed: ${SHELL}. ${SPLIT}`
  );
  assert.match(line(cut("1:0", "1:40", "1:90")), /stopped reading 3 function\(s\) in it early \(at line 1\), and/, "three in one line");
  assert.match(line(cut("7:0", "6:0", "5:0", "4:0", "3:0", "2:0", "1:0")), /stopped reading 7 function\(s\) in it early \(at line 1, 2, 3, 4, 5, \+2 more\), and/);
  assert.match(line({ cut: ["3:0"], late: true }), /in it early \(at line 3\), and the 5 minutes for scanning such files again, all of them together, ran out before this was done\. /);
  assert.match(line(cut("3:0"), lost(MANY)), /Reason: semgrep reached its limit on matches in one file and dropped its results for it, semgrep stopped reading 1 function\(s\) in it early \(at line 3\), and scanning/);
  assert.equal(
    calls({ "app.js": { whys: [cut("3:0")], direct, through: ["run (lib.js:1)"] } })[0],
    `calls to project helpers in app.js were not all checked. Reason: semgrep stopped reading 1 function(s) in it early (at line 3), ${NO_HELP}. May be missed: ${SHELL} through run (lib.js:1). ${SPLIT}`
  );
});

test("a line for a helper pass names the helpers and their lines, five at most", () => {
  const through = Array.from({ length: 7 }, (_, i) => `run${i} (lib.js:${i + 1})`);
  assert.deepEqual(calls({ "app.js": { whys: [lost(MANY)], direct: ["command injection"], through: [...through, through[0]] } }), [
    `calls to project helpers in app.js were not all checked. Reason: semgrep reached its limit on matches in one file and dropped its results for it, ${NO_HELP}. ` +
      `May be missed: ${SHELL} through run0 (lib.js:1), run1 (lib.js:2), run2 (lib.js:3), run3 (lib.js:4), run4 (lib.js:5), +2 more. ${SPLIT}`,
  ]);
});

test("after ten files the rest are told a group at a time, each with its reason and kinds, and every one is named", () => {
  const name = (i) => `f${String(i).padStart(2, "0")}.js`;
  const of = (l) => Object.fromEntries(Array.from({ length: 25 }, (_, i) => [name(24 - i), { ...l, whys: [lost(24 - i > 21 ? MANY : "Timeout")] }]));
  const said = lines(of({ direct: ["command injection"], helpers: [] }));
  assert.equal(said.length, 12);
  assert.match(said[0], /^f00\.js was not/);
  const early = Array.from({ length: 12 }, (_, i) => name(i + 10)).join(", ");
  assert.equal(said[10], `12 more file(s) were not fully checked for injection: ${early}. Reason: semgrep ran out of the 30 seconds it gives each rule on one file, ${NO_HELP}. May be missed: ${SHELL}. ${SPLIT}`);
  assert.equal(said[11], `3 more file(s) were not fully checked for injection: f22.js, f23.js, f24.js. Reason: semgrep reached its limit on matches in one file and dropped its results for it, ${NO_HELP}. May be missed: ${SHELL}. ${SPLIT}`);

  const helped = calls(Object.fromEntries(Object.entries(of({ direct: ["command injection"] })).map(([f, l], i) => [f, { ...l, through: [`run${i} (lib.js:${i})`] }])));
  assert.equal(helped.length, 12);
  assert.equal(helped[11], `calls to project helpers in 3 more file(s) were not all checked: f22.js, f23.js, f24.js. Reason: semgrep reached its limit on matches in one file and dropped its results for it, ${NO_HELP}. May be missed: ${SHELL}. ${SPLIT}`);
  assert.equal(lines(Object.fromEntries(Object.entries(of({ direct: ["XXE"], helpers: [] })).slice(0, 10))).length, 10);

  const mixed = Object.fromEntries(Array.from({ length: 13 }, (_, i) => [`d${String(i).padStart(2, "0")}/a.js`, { whys: [lost("Timeout")], direct: ["XXE"], helpers: [], built: i !== 11 }]));
  const last = lines(mixed).slice(10);
  assert.equal(last.length, 2, "one for those that look minified, one for the other");
  assert.ok(last[0].includes(": d10/a.js, d12/a.js. ") && last[0].endsWith(BUILT(["d10/a.js", "d12/a.js"])), last[0]);
  assert.ok(last[1].includes(": d11/a.js. ") && last[1].endsWith(SPLIT), last[1]);
  assert.equal(last[0].split("Warning: ").length, 2, "said once");
});

test("a line is the same whatever order its kinds, files, helpers and line numbers were noted in", () => {
  const whys = [{ why: "Timeout" }, { why: "SIGKILL" }, { cut: ["9:1", "4:2", "30:1"] }];
  const some = ["path traversal", "a kind of its own", "SSRF", "command injection", "another"];
  const lines = (n) => new Map(some.map((c, i) => [c, new Set([30 + i, 4, 100, n])]));
  const of = (turn) => ({
    whys: turn(whys), direct: turn(some.slice(0, 3)), helpers: turn(some.slice(1, 4)), built: false, also: turn([...some, "code injection", "SQL injection", "new", "kind"]),
    calls: { direct: new Map(turn([...lines(7)]).map(([c, l]) => [c, new Set(turn([...l]))])), helpers: new Map(turn([...lines(8)])) },
    through: turn(["run (b.js:2)", "run (a.js:10)", "go (c.js:1)", "a (z.js:1)", "b (z.js:2)", "c (z.js:3)"]), lines: new Set(turn([12, 3, 101])),
  });
  const files = Array.from({ length: 14 }, (_, i) => `f${i}.js`);
  const all = (turn) => new Map(turn(files).map((f) => [f, of(turn)]));
  const [ahead, back] = [(x) => [...x], (x) => [...x].reverse()];
  for (const told of [lostLines, lostCallLines]) assert.deepEqual(told(all(back), "5 minutes"), told(all(ahead), "5 minutes"));
});

test("a line names the kinds of calls whose rules ran out of time without anything telling of them", () => {
  const l = { whys: [{ why: "Timeout" }], direct: ["SSRF"], built: false };
  const said = (also, more = {}) => lostLines(new Map([["a.js", { ...l, helpers: ["path traversal"], also, ...more }]]), "5 minutes")[0];
  assert.match(said(["SQL injection", "command injection", "SSRF", "path traversal", "SQL injection"], { because: "Because." }), /May be missed: SSRF .*\. That may not be all: rules for command injection and SQL injection ran out of time there as well, so calls of those kinds may be unread too\. Because\. To fix: /);
  assert.match(said(["code injection"]), /rules for code injection ran out of time there as well, so calls of that kind may be unread too\./);
  assert.match(said(["SQL injection", "command injection", "code injection"]), /rules for command injection, SQL injection and code injection ran/);
  for (const also of [undefined, [], ["SSRF", "path traversal"]]) assert.doesNotMatch(said(also), /That may not be all/);
  const calls = (also) => lostCallLines(new Map([["a.js", { ...l, through: ["run (lib.js:2)"], also }]]), "5 minutes")[0];
  assert.match(calls(["SQL injection"]), /through run \(lib\.js:2\)\. That may not be all: rules for SQL injection ran/);
  assert.doesNotMatch(calls(["SSRF"]), /That may not be all/);
});
