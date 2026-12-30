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

test("what the manifest expects is two lines of one file, each with its whole reason, and no other", () => {
  const { apps } = JSON.parse(readFileSync(new URL("manifest.json", import.meta.url), "utf8"));
  const early = { cut: ["1:0"], late: false };
  const slow = { why: "Timeout", late: false };
  const known = { "ktor-samples": ["chat/src/backendMain/resources/js/chat.js", early, slow], bookstack: ["public/libs/tinymce/tinymce.min.js", slow, early] };
  const some = apps.filter((a) => a.notChecked);
  assert.deepEqual(some.map((a) => a.name).sort(), Object.keys(known).sort());
  // As the scan says them.
  const say = (file, ...whys) => {
    const of = new Map([[file, { whys, direct: ["SSRF"], helpers: [], through: ["f (a.js:1)"], built: true }]]);
    return [...lostLines(of, "5 minutes"), ...lostCallLines(of, "5 minutes")];
  };
  for (const { name, notChecked: expected } of some) {
    const [file, why, another] = known[name];
    assert.deepEqual(notChecked(say(file, why), expected), { other: [], gone: [] }, name);
    for (const start of expected) assert.match(start, / Reason: .*\.$/, "to the end of the reason");
    for (const said of [say(`${file}x`, why), say(path.posix.join(path.posix.dirname(file), "other.js"), why), say(file, another), say(file, why, another), say(file, { ...why, late: true })])
      assert.deepEqual(notChecked(said, expected), { other: said, gone: expected }, said[0]);
    const more = say("app/other.js", why);
    assert.deepEqual(notChecked([...say(file, why), ...more], expected), { other: more, gone: [] }, "beside the known ones");
  }
});
