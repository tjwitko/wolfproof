// scripts/check-held-advisories.mjs: whether what .wolfproof-known.json holds still has to be held.
// PyPI's answers are made up here; nothing asks it.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "fs";
import { tmpdir } from "os";
import path from "path";
import { fileURLToPath } from "url";

import { REASONS, fromPyPI, heldPackages, main, pinnedVersions, requirementsOn } from "../scripts/check-held-advisories.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const release = (name, version, requires_dist = null) => ({ info: { name, version, requires_dist } });
// What PyPI says while every reason stands, for the pins the repository has.
const LOCKS = path.join(ROOT, "sandbox", "requirements");
const PINS = pinnedVersions(readdirSync(LOCKS).map((f) => readFileSync(path.join(LOCKS, f), "utf8")));
const pin = (name) => [...PINS.get(name)][0];
const TODAY = {
  ecdsa: release("ecdsa", pin("ecdsa")),
  orjson: release("orjson", pin("orjson")),
  semgrep: release("semgrep", "9.9.9", ["attrs>=21.3", `mcp==${pin("mcp")}`, "mcp-extras>=2"]),
};

// The check on the repository's own snapshot and lock files, with `changes` to what PyPI says.
async function run(changes = {}, root = ROOT) {
  const says = { ...TODAY, ...changes };
  const lines = [];
  const asked = [];
  const project = async (name) => {
    asked.push(name);
    if (says[name] instanceof Error) throw says[name];
    return says[name];
  };
  const code = await main({ root, project, say: (l) => lines.push(l) });
  return { code, lines, asked, text: lines.join("\n") };
}

test("every package the snapshot holds has a reason here, and no other package has one", () => {
  const held = heldPackages(JSON.parse(readFileSync(path.join(ROOT, ".wolfproof-known.json"), "utf8")));
  assert.deepEqual(held, Object.keys(REASONS).sort());
  for (const name of held) assert.equal(PINS.get(name)?.size, 1, `${name} is pinned once`);
});

test("every reason standing is exit 0, a line for each", async () => {
  const { code, lines, asked } = await run();
  assert.equal(code, 0);
  assert.deepEqual(lines, [
    `stands: ecdsa ${pin("ecdsa")}: still the newest release`,
    `stands: mcp ${pin("mcp")}: the newest semgrep (9.9.9) still requires exactly it`,
    `stands: orjson ${pin("orjson")}: still the newest release`,
  ]);
  assert.deepEqual(asked, ["ecdsa", "semgrep", "orjson"]);
});

test("a reason that no longer stands is exit 1, naming what changed and what to do", async () => {
  for (const [changes, line] of [
    [{ ecdsa: release("ecdsa", "99.0") }, `ecdsa: pinned at ${pin("ecdsa")} as the newest release, and the newest is now 99.0`],
    [{ orjson: release("orjson", "99.1") }, `orjson: pinned at ${pin("orjson")} as the newest release, and the newest is now 99.1`],
    [{ semgrep: release("semgrep", "10.0", ["mcp==2.2.0"]) }, `mcp: pinned at ${pin("mcp")} because semgrep requires exactly that, and the newest semgrep (10.0) requires mcp==2.2.0`],
    [{ semgrep: release("semgrep", "10.0", [`mcp>=${pin("mcp")},<3`]) }, `and the newest semgrep (10.0) requires mcp>=${pin("mcp")},<3`],
    // One Python version's requirement moved, the other's not.
    [{ semgrep: release("semgrep", "10.0", [`mcp==${pin("mcp")}; python_version < "3.10"`, 'mcp (==2.2.0) ; python_version >= "3.10"']) }, `requires mcp==${pin("mcp")}, mcp==2.2.0`],
    [{ semgrep: release("semgrep", "10.0", ["attrs", "mcp-extras==1"]) }, "and the newest semgrep (10.0) does not require mcp"],
    [{ semgrep: release("semgrep", "10.0", []) }, "does not require mcp"],
  ]) {
    const { code, lines, text } = await run(changes);
    assert.equal(code, 1, text);
    assert.equal(lines.filter((l) => l.startsWith("NO LONGER STANDS: ")).length, 1);
    assert.ok(text.includes(line), text);
    assert.equal(lines.filter((l) => l.startsWith("stands: ")).length, 2, "the others are still said");
    assert.match(lines.at(-1), /^Read docs\/sandbox\.md, .*move the pin.*wolfproof known/);
  }
});

test("what could not be asked is exit 3 and said, never a reason that stands", async () => {
  for (const [changes, line] of [
    [{ ecdsa: new Error("https://pypi.org/pypi/ecdsa/json could not be read (ENOTFOUND)") }, /^COULD NOT CHECK: ecdsa: .*ENOTFOUND/m],
    [{ semgrep: new Error("no answer") }, /^COULD NOT CHECK: mcp: no answer$/m],
    [{ semgrep: release("semgrep", "10.0", null) }, /^COULD NOT CHECK: mcp: PyPI does not say what semgrep 10\.0 requires$/m],
    [{ orjson: {} }, /^COULD NOT CHECK: orjson: what PyPI gave for orjson names no release of it$/m],
    [{ orjson: null }, /^COULD NOT CHECK: orjson: /m],
    [{ orjson: release("other", pin("orjson")) }, /^COULD NOT CHECK: orjson: /m],
  ]) {
    const { code, text } = await run(changes);
    assert.equal(code, 3, text);
    assert.match(text, line);
    assert.equal(text.match(/^stands: /gm).length, 2);
    assert.doesNotMatch(text, /NO LONGER STANDS/);
  }
  // Beside one that no longer stands, that one decides, and both are said.
  const { code, text } = await run({ ecdsa: release("ecdsa", "99.0"), orjson: new Error("no answer") });
  assert.equal(code, 1);
  assert.match(text, /^NO LONGER STANDS: ecdsa/m);
  assert.match(text, /^COULD NOT CHECK: orjson/m);
});

// A repository with this snapshot and these lock files.
async function withRoot(ids, locks, fn) {
  const root = mkdtempSync(path.join(tmpdir(), "held-"));
  try {
    mkdirSync(path.join(root, "sandbox", "requirements"), { recursive: true });
    if (ids) writeFileSync(path.join(root, ".wolfproof-known.json"), JSON.stringify({ known: ids.map((id) => ({ id })) }));
    for (const [f, text] of Object.entries(locks)) writeFileSync(path.join(root, "sandbox", "requirements", f), text);
    return await fn(root);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

test("a held entry with no reason here, or with no one pin, is exit 1; no snapshot to read is exit 3; nothing held is exit 0", async () => {
  const ecdsa = "dependencies:PyPI/ecdsa:X-1";
  for (const [ids, locks, code, line] of [
    [["dependencies:PyPI/constructor:X-1"], { "a.txt": "constructor==1.0 \\\n" }, 1, /^NO LONGER STANDS: constructor: .*nothing here says why/m],
    [["dependencies:npm/ecdsa:X-1"], {}, 1, /^NO LONGER STANDS: dependencies:npm\/ecdsa:X-1: .*nothing here says why/m],
    [[ecdsa], { "a.txt": "other==1.0\n" }, 1, /^NO LONGER STANDS: ecdsa: .*no version of it$/m],
    [[ecdsa], { "a.txt": "ecdsa==0.19.2 \\\n", "b.txt": "ecdsa==0.18.0 \\\n" }, 1, /^NO LONGER STANDS: ecdsa: .*2 versions of it \(0\.19\.2, 0\.18\.0\)$/m],
    [null, {}, 3, /^COULD NOT CHECK: .*wolfproof-known\.json/m],
    [[], {}, 0, /^No advisories are held/m],
  ]) {
    await withRoot(ids, locks, async (root) => {
      const r = await run({}, root);
      assert.equal(r.code, code, r.text);
      assert.match(r.text, line);
      assert.deepEqual(r.asked, [], "PyPI is not asked");
    });
  }
});

test("requirementsOn reads the ways a requirement is written", () => {
  assert.deepEqual(requirementsOn(["mcp==1.0", "MCP [cli] == 1.0", "mcp (==1.0) ; extra == 'x'", "mcp", "mcp-x==1", "xmcp==1", "a; extra == 'mcp'"], "mcp"), ["==1.0", "==1.0", "==1.0", ""]);
  assert.deepEqual(requirementsOn(["policy.sentry>=1"], "policy_sentry"), [">=1"]);
});

test("fromPyPI asks three times, then says why not; an answer that is not one is no answer", async () => {
  const answers = (...list) => {
    const urls = [];
    return { urls, get: async (url) => (urls.push(url), list[Math.min(urls.length, list.length) - 1]()) };
  };
  const ok = () => ({ ok: true, json: async () => ({ info: 1 }) });
  const down = () => { throw Object.assign(new TypeError("fetch failed"), { cause: { code: "ENOTFOUND" } }); };
  const refused = () => ({ ok: false, status: 503 });
  const page = () => ({ ok: true, json: async () => JSON.parse("<html>") });

  let a = answers(down, refused, ok);
  assert.deepEqual(await fromPyPI("semgrep", { get: a.get, waitMs: 0 }), { info: 1 });
  assert.deepEqual(a.urls, Array(3).fill("https://pypi.org/pypi/semgrep/json"));
  for (const [answer, why] of [[down, /could not be read \(ENOTFOUND\)$/], [refused, /could not be read \(PyPI answered 503\)$/], [page, /could not be read \(.*JSON/]]) {
    a = answers(answer);
    await assert.rejects(fromPyPI("semgrep", { get: a.get, waitMs: 0 }), why);
    assert.equal(a.urls.length, 3);
  }
});

test("the sandbox workflow runs it on the schedule and by hand only", () => {
  const yml = readFileSync(path.join(ROOT, ".github", "workflows", "sandbox.yml"), "utf8");
  const job = yml.split(/^(?=  [a-z-]+:\n)/m).find((j) => j.startsWith("  held-advisories:"));
  assert.match(job, /^    if: github\.event_name == 'schedule' \|\| github\.event_name == 'workflow_dispatch'$/m);
  assert.match(job, /^      - run: node scripts\/check-held-advisories\.mjs$/m);
  assert.doesNotMatch(job, /continue-on-error/);
});
