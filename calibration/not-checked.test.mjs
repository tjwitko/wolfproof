import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "fs";
import path from "path";
import { notChecked } from "./not-checked.mjs";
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
    for (const start of expected) assert.match(start, / Reason: .*\.$/, "to the end of the reason");
    const wrong = (f, is, isNot) => [say(`${f}x`, is), say(path.posix.join(path.posix.dirname(f), "other.js"), is), say(f, isNot), say(f, is, isNot), say(f, { ...is, late: true })];
    for (const said of wrong(file, why, another)) assert.deepEqual(notChecked([...said, ...beside.flat()], expected), { other: said, gone: expected.slice(0, 2) }, said[0]);
    for (const [i, f] of minified.entries()) {
      const rest = [...first, ...beside.filter((_, k) => k !== i).flat()];
      for (const said of [...wrong(f, early, slow), say(f, { ...early, cut: ["1:0", "1:9"] })]) assert.deepEqual(notChecked([...rest, ...said], expected), { other: said, gone: [expected[2 + i]] }, said[0]);
      const calls = both(f, early)[1];
      assert.deepEqual(notChecked([...rest, ...beside[i], ...calls], expected), { other: calls, gone: [] }, "its calls to helpers are not among the known ones");
    }
    const more = say("app/other.js", why);
    assert.deepEqual(notChecked([...first, ...beside.flat(), ...more], expected), { other: more, gone: [] }, "beside the known ones");
  }
});
