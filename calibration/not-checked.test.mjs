import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "fs";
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

test("what the manifest expects is a line the scan can say, of one file, with its whole reason", () => {
  const { apps } = JSON.parse(readFileSync(new URL("manifest.json", import.meta.url), "utf8"));
  const some = apps.filter((a) => a.notChecked);
  assert.deepEqual(some.map((a) => a.name), ["ktor-samples"]);
  const l = { whys: [{ cut: ["1:0"], late: false }], direct: ["SSRF"], helpers: [], through: ["f (a.js:1)"], built: true };
  const file = "chat/src/backendMain/resources/js/chat.js";
  const said = [...lostLines(new Map([[file, l]]), "5 minutes"), ...lostCallLines(new Map([[file, l]]), "5 minutes")];
  assert.deepEqual(notChecked(said, some[0].notChecked), { other: [], gone: [] });
  for (const start of some[0].notChecked) assert.match(start, / Reason: .*\.$/, "to the end of the reason");
});
