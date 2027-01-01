import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "fs";
import path from "path";
import { asSaid, notChecked } from "./not-checked.mjs";
import { lostLines, lostCallLines } from "../agent/sast-lost.mjs";

const why = "semgrep stopped reading 1 function(s) in it early (at line 1), and scanning the file again by itself did not help.";
const direct = (file, reason = why) => `${file} was not fully checked for injection. Reason: ${reason}`;
const calls = (file, reason = why) => `calls to project helpers in ${file} were not all checked. Reason: ${reason}`;
const rest = " May be missed: x.";

test("the expected lines are set aside, and nothing else is", () => {
  const expected = [direct("a.js"), calls("a.js")];
  const said = expected.map((l) => l + rest);
  assert.deepEqual(notChecked(said, expected), { other: [], gone: [] });
  assert.deepEqual(notChecked([...said].reverse(), expected), { other: [], gone: [] });
  for (const more of [direct("b.js"), calls("b.js"), direct("lib/a.js"), direct("a.js"), direct("a.js", "semgrep ran out of the 30 seconds"), "semgrep failed: x"])
    assert.deepEqual(notChecked([...said, more + rest], expected), { other: [more + rest], gone: [] }, more);
});

test("another reason, or a line that is not said any more, is told", () => {
  const changed = direct("a.js", "semgrep was stopped by SIGKILL, and scanning the file again by itself did not help.");
  assert.deepEqual(notChecked([changed], [direct("a.js")]), { other: [changed], gone: [direct("a.js")] });
  assert.deepEqual(notChecked(undefined, [direct("a.js")]), { other: [], gone: [direct("a.js")] });
  assert.deepEqual(notChecked([direct("a.js")], undefined), { other: [direct("a.js")], gone: [] });
});

test("the count of functions may vary in a line that says so, and nothing else in it may", () => {
  const reading = (n, at = "1") => why.replace(" 1 function(s)", `${n === "" ? "" : ` ${n}`} function(s)`).replace("line 1", `line ${at}`);
  const known = [{ countMayVary: true, line: direct("a.js") }];
  for (const n of [1, 2, 12]) for (const after of ["", rest]) assert.deepEqual(notChecked([direct("a.js", reading(n)) + after], known), { other: [], gone: [] }, String(n));
  for (const line of [
    ...[0, "", -1, "01", 1.5, "two", "2 3"].map((n) => direct("a.js", reading(n))),
    ...["2", "1, 2", "11"].map((at) => direct("a.js", reading(2, at))),
    direct("b.js", reading(2)),
    direct("lib/a.js", reading(2)),
    calls("a.js", reading(2)),
    direct("a.js", "semgrep ran out of the 30 seconds it gives each rule on one file, and scanning the file again by itself did not help."),
    direct("a.js", `${reading(2)} And more.`),
    direct("a.js", `${reading(2)}x`),
  ])
    assert.deepEqual(notChecked([line + rest], known), { other: [line + rest], gone: [direct("a.js")] }, line);
  const two = direct("a.js", reading(2)) + rest;
  assert.deepEqual(notChecked([two], [direct("a.js")]), { other: [two], gone: [direct("a.js")] }, "a line that does not say so");
  assert.deepEqual(notChecked([two, two], known), { other: [two], gone: [] }, "it stands for one line");
  assert.deepEqual(notChecked([], known), { other: [], gone: [direct("a.js")] }, "one that is not said any more");
});

test("a mark the manifest gets wrong stops the run", () => {
  for (const known of [{ line: direct("a.js") }, { countMayVary: "yes", line: direct("a.js") }, { countMayVary: true, line: direct("a.js", "semgrep was stopped by SIGKILL.") }])
    assert.throws(() => notChecked([direct("a.js")], [known]), /no count that may vary/);
});

test("the count printed is the one of this run", () => {
  assert.equal(asSaid([direct("a.js", why.replace(" 1 ", " 7 ")) + rest, calls("b.js") + rest]), `${direct("a.js", why.replace(" 1 ", " 7 "))} ${calls("b.js")}`);
});

test("what the manifest expects is two lines of one file and one of each minified file beside it, each with its whole reason, and no other", () => {
  const { apps } = JSON.parse(readFileSync(new URL("manifest.json", import.meta.url), "utf8"));
  const early = { cut: ["1:0"], late: false };
  const slow = { why: "Timeout", late: false };
  const known = {
    "ktor-samples": ["chat/src/backendMain/resources/js/chat.js", early, slow, ["client-mpp/jsApp/src/jsMain/resources/require.min.js", "fullstack-mpp/src/frontendMain/resources/require.min.js"]],
    bookstack: ["public/libs/tinymce/tinymce.min.js", slow, early, ["public/libs/tinymce/themes/silver/theme.min.js"]],
  };
  const some = apps.filter((a) => a.notChecked);
  assert.deepEqual(some.map((a) => a.name).sort(), Object.keys(known).sort());
  // As the scan says them: of the file, and of its calls to helpers.
  const both = (file, ...whys) => {
    const of = new Map([[file, { whys, direct: ["SSRF"], helpers: [], through: ["f (a.js:1)"], built: true }]]);
    return [lostLines(of, "5 minutes"), lostCallLines(of, "5 minutes")];
  };
  const say = (file, ...whys) => both(file, ...whys).flat();
  for (const { name, notChecked: expected } of some) {
    const [file, why, another, minified] = known[name];
    const [first, beside] = [say(file, why), minified.map((f) => both(f, early)[0])];
    assert.equal(expected.length, first.length + beside.flat().length, name);
    assert.deepEqual(notChecked([...first, ...beside.flat()], expected), { other: [], gone: [] }, name);
    // The count may vary in those of the minified files, and in no other.
    const text = expected.map((e) => e.line ?? e);
    assert.deepEqual(expected.filter((e) => e.countMayVary).map((e) => e.line.split(" ")[0]), minified, name);
    for (const start of text) assert.match(start, / Reason: .*\.$/, "to the end of the reason");
    const wrong = (f, is, isNot) => [say(`${f}x`, is), say(path.posix.join(path.posix.dirname(f), "other.js"), is), say(f, isNot), say(f, is, isNot), say(f, { ...is, late: true })];
    for (const said of wrong(file, why, another)) assert.deepEqual(notChecked([...said, ...beside.flat()], expected), { other: said, gone: text.slice(0, 2) }, said[0]);
    for (const [i, f] of minified.entries()) {
      const rest = [...first, ...beside.filter((_, k) => k !== i).flat()];
      const more = both(f, { ...early, cut: ["1:0", "1:9"] })[0];
      assert.match(more[0], /reading 2 function/);
      assert.deepEqual(notChecked([...rest, ...more], expected), { other: [], gone: [] }, more[0]);
      for (const said of [...wrong(f, early, slow), say(f, { ...early, cut: ["1:0", "2:9"] })]) assert.deepEqual(notChecked([...rest, ...said], expected), { other: said, gone: [text[2 + i]] }, said[0]);
      const calls = both(f, early)[1];
      assert.deepEqual(notChecked([...rest, ...beside[i], ...calls], expected), { other: calls, gone: [] }, "its calls to helpers are not among the known ones");
    }
    const more = say("app/other.js", why);
    assert.deepEqual(notChecked([...first, ...beside.flat(), ...more], expected), { other: more, gone: [] }, "beside the known ones");
  }
});
