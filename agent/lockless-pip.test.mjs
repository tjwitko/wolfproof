import test from "node:test";
import assert from "node:assert/strict";
import { symlinkSync, mkdtempSync, writeFileSync, mkdirSync, rmSync } from "fs";
import { tmpdir } from "os";
import path from "path";

import { lowestPep440, requirementsToCheck } from "./lockless-pip.mjs";

function inDir(files, fn) {
  const dir = mkdtempSync(path.join(tmpdir(), "lockless-pip-"));
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    writeFileSync(path.join(dir, rel), text);
  }
  try {
    return fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

// A word in the place a token has: the test is that it is not printed.
const MARK = "zq7madeup0123456789abcdef";

test("the lowest version a requirement's specifiers allow", () => {
  for (const [spec, want] of [
    [">=0.1", { version: "0.1" }],
    ["~=1.4.2", { version: "1.4.2" }],
    ["==1.4.*", { version: "1.4" }],
    [">0.1", { version: "0.1.1" }],
    [">1.2.3", { version: "1.2.4" }],
    [">=1.0,<2", { version: "1.0" }],
    ["<2,>=1.5,>=1.2", { version: "1.5" }],
    [">=1.0, !=1.3", { version: "1.0" }],
    ["(>=2.0)", { version: "2.0" }],
    ["==1.2.3", { pinned: "1.2.3" }],
    ["===2.4.1", { pinned: "2.4.1" }],
    ["", { none: "no version" }],
    ["<2", { none: "no lower bound" }],
    ["!=1.0", { none: "no lower bound" }],
    [">=0", { none: "no lower bound" }],
    [">=0.0,<2", { none: "no lower bound" }],
    [">0", { none: "no lower bound" }],
    ["==0.*", { none: "no lower bound" }],
    [">=0,>=1.2", { version: "1.2" }],
    [">=0.0.1", { version: "0.0.1" }],
    [">=abc", { none: "a version this check does not read" }],
  ]) assert.deepEqual(lowestPep440(spec), want, spec);
});

test("every requirements file, its -r includes and -c pins, markers and extras", () => {
  const files = {
    "requirements.txt": "flask>=0.1\njinja2\n",
    "svc/requirements-dev.txt": `-r base.txt\n-c constraints.txt\nrequests>0.1 ; python_version >= "3"\nwerkzeug[watchdog]~=0.5\nidna<2\nlib @ git+https://${["u", MARK].join(":")}@github.com/corp/lib.git@v1\n-e .\nsix==1.16.0\n`,
    "svc/base.txt": "urllib3>=1.0\n",
    "svc/constraints.txt": "requests==2.0.0\n",
    "notes.txt": "flask>=0.1\n",
  };
  const got = inDir(files, requirementsToCheck);
  assert.deepEqual(got.map((e) => e.manifest), ["requirements.txt", "svc/requirements-dev.txt", "svc/base.txt"]);
  assert.deepEqual(got[0], { manifest: "requirements.txt", checked: [{ name: "flask", version: "0.1", constrained: false }], unresolved: ["jinja2"], pinned: 0, unpinned: ["flask>=0.1", "jinja2"] });
  // The -c pin is the version checked; the marker and the extras are read as the requirement's.
  assert.deepEqual(got[1].checked, [{ name: "requests", version: "2.0.0", constrained: true }, { name: "werkzeug", version: "0.5", constrained: false }]);
  assert.deepEqual(got[1].unresolved, ["idna<2", "lib @ git+https://github.com/corp/lib.git@v1", "-e ."]);
  assert.equal(got[1].pinned, 1);
  assert.ok(!JSON.stringify(got).includes(MARK));
  // The file -r names is read under its own path.
  assert.deepEqual(got[2].checked, [{ name: "urllib3", version: "1.0", constrained: false }]);
});

test("a requirements file that cannot be read, or a -r that names nothing, is named", () => {
  const got = inDir({ "requirements.txt": "-r missing.txt\nflask>=2\n", "requirements-dev.txt": "--frobnicate\nflask\n", "requirements-up.txt": "-r ../outside.txt\n" }, requirementsToCheck);
  assert.deepEqual(got.filter((e) => e.unread).map((e) => [e.manifest, e.unread]), [
    ["requirements-dev.txt", "line 1: an option this rule does not read: --frobnicate"],
    ["../outside.txt", "named by requirements-up.txt with -r, and outside the project"],
    ["missing.txt", "named by requirements.txt with -r, and not found"],
  ]);
});

// From the reviewer's comment on 824c860: pip applies a constraint to the whole install.
test("a constraint applies to every file the same install reads, and a file read on its own is checked so too", () => {
  const at = (files, manifest) => inDir(files, requirementsToCheck).find((e) => e.manifest === manifest);
  const U = (version, constrained) => ({ name: "urllib3", version, constrained });
  const constraints = { "constraints.txt": "urllib3==1.26.18\n" };
  // Named by the root, for a file the root includes; through two includes; and the other way up.
  assert.deepEqual(at({ ...constraints, "requirements.txt": "-r base.txt\n-c constraints.txt\n", "base.txt": "urllib3>=1.0\n" }, "base.txt").checked, [U("1.26.18", true)]);
  assert.deepEqual(at({ ...constraints, "requirements.txt": "-r a.txt\n-c constraints.txt\n", "a.txt": "-r b.txt\n", "b.txt": "urllib3\n" }, "b.txt"), { manifest: "b.txt", checked: [U("1.26.18", true)], unresolved: [], pinned: 0, unpinned: [] });
  assert.deepEqual(at({ ...constraints, "requirements.txt": "-r base.txt\nurllib3>=1.0\n", "base.txt": "-c constraints.txt\n" }, "requirements.txt").checked, [U("1.26.18", true)]);
  // Installed under a constraint by one file, and without it by another or on its own: both.
  assert.deepEqual(at({ ...constraints, "requirements-dev.txt": "-r requirements.txt\n-c constraints.txt\n", "requirements.txt": "urllib3>=1.0\n" }, "requirements.txt").checked.map((c) => c.version).sort(), ["1.0", "1.26.18"]);
  const both = at({ ...constraints, "requirements-a.txt": "-r base.txt\n-c constraints.txt\n", "requirements-b.txt": "-r base.txt\n", "base.txt": "urllib3\n" }, "base.txt");
  assert.deepEqual([both.checked, both.unresolved], [[U("1.26.18", true)], ["urllib3"]]);
  // Pinned only where every install that reads the file pins it.
  assert.deepEqual(both.unpinned, ["urllib3"]);
  // Files that name each other are each read once.
  assert.deepEqual(inDir({ "requirements.txt": "-r base.txt\nflask>=1\n", "base.txt": "-r requirements.txt\nurllib3>=1.0\n" }, requirementsToCheck).map((e) => e.manifest), ["requirements.txt", "base.txt"]);
});

// From the reviewer's comments on 792ea71.
test("an include or a constraints file that was not read is named, by its path in the project and without credentials", () => {
  const url = (p) => `https://${["u", MARK].join(":")}@host.example/${p}?token=${MARK}`;
  const unread = (files) => inDir(files, requirementsToCheck).filter((e) => e.unread).map((e) => [e.manifest, e.unread]);
  for (const [flag, name] of [["-r ", "-r"], ["--requirement=", "-r"], ["-c ", "-c"], ["--constraint ", "-c"]]) {
    const got = unread({ "requirements.txt": `${flag}${url("reqs.txt")}\nflask>=1\n` });
    assert.deepEqual(got, [["https://host.example/reqs.txt", `named by requirements.txt with ${name}, and a URL, which is not read`]], flag);
  }
  assert.deepEqual(unread({ "svc/requirements.txt": "-r base.txt\n-c pins.txt\n-c ../../out.txt\nflask>=1\n" }), [
    ["svc/base.txt", "named by svc/requirements.txt with -r, and not found"],
    ["svc/pins.txt", "named by svc/requirements.txt with -c, and not found"],
    ["../../out.txt", "named by svc/requirements.txt with -c, and outside the project"],
  ]);
  const bad = unread({ "requirements.txt": "-c pins.txt\nflask>=1\n", "pins.txt": "--frobnicate\nflask==2.0\n" });
  assert.deepEqual(bad, [["pins.txt", "named by requirements.txt with -c, and line 1 is not one this rule reads"]]);
  // Once, though two installs read the file that names it.
  assert.equal(unread({ "requirements.txt": "-c gone.txt\nflask>=1\n", "requirements-dev.txt": "-r requirements.txt\n" }).length, 1);
});

// From the reviewer's comment on afe95c0.
test("an include or a constraints file that is a link out of the project is not read, and nothing of it is printed", () => {
  const outside = mkdtempSync(path.join(tmpdir(), "outside-"));
  try {
    writeFileSync(path.join(outside, "host.txt"), `${MARK} a line of a file of the machine's\n`);
    writeFileSync(path.join(outside, "pins.txt"), "flask==0.5\n");
    for (const [line, link, to, shown, flag] of [
      ["-r link.txt", "link.txt", "host.txt", "link.txt", "-r"],
      ["-c link.txt", "link.txt", "host.txt", "link.txt", "-c"],
      ["-c link.txt", "link.txt", "pins.txt", "link.txt", "-c"],
      ["-r sub/host.txt", "sub", "", "sub/host.txt", "-r"],
    ]) {
      const got = inDir({ "requirements.txt": `${line}\nflask>=0.1\n` }, (dir) => {
        symlinkSync(path.join(outside, to), path.join(dir, link));
        return requirementsToCheck(dir);
      });
      assert.ok(!JSON.stringify(got).includes(MARK), line);
      assert.deepEqual(got.filter((e) => e.unread).map((e) => [e.manifest, e.unread]), [[shown, `named by requirements.txt with ${flag}, and outside the project`]], line);
      assert.deepEqual(got[0].checked, [{ name: "flask", version: "0.1", constrained: false }], line);
    }
    // Nor one of the project's own that is no requirements file, or a line of one this does not read.
    for (const [line, name, text, why] of [
      ["-r .env", ".env", `VALUE=${MARK}\n`, "not read: it is not a .txt, .in or .pip file"],
      ["-c .env", ".env", `VALUE=${MARK}\n`, "not read: it is not a .txt, .in or .pip file"],
      ["-r notes.txt", "notes.txt", `some ${MARK}, in words\n`, null],
      ["-c notes.txt", "notes.txt", `--option ${MARK}\n`, "line 1 is not one this rule reads"],
    ]) {
      const got = inDir({ "requirements.txt": `${line}\nflask>=0.1\n`, [name]: text }, requirementsToCheck);
      assert.ok(!JSON.stringify(got).includes(MARK), line);
      const [e] = got.filter((x) => x.unread);
      assert.equal(e.manifest, name);
      assert.ok(why === null ? e.unread === "line 1 is not one this rule reads" : e.unread.endsWith(`, and ${why}`), e.unread);
    }
    // One that stays inside is read.
    const inside = inDir({ "requirements.txt": "-r link.txt\n", "base.txt": "flask>=1\n" }, (dir) => {
      symlinkSync("base.txt", path.join(dir, "link.txt"));
      return requirementsToCheck(dir);
    });
    assert.deepEqual(inside[1].checked, [{ name: "flask", version: "1", constrained: false }]);
  } finally {
    rmSync(outside, { recursive: true, force: true });
  }
});

test("an editable install is unpinned by what it names", () => {
  const unpinned = (line) => inDir({ "requirements.txt": `${line}\n` }, requirementsToCheck)[0].unpinned.length;
  for (const l of ["-e git+https://github.com/o/r.git@main#egg=x", "-e git+https://github.com/o/r.git#egg=x", "git+https://github.com/o/r.git@main#egg=x"]) assert.equal(unpinned(l), 1, l);
  for (const l of ["-e .", "-e ./local", `-e git+https://github.com/o/r.git@${"a".repeat(40)}#egg=x`, `git+https://github.com/o/r.git@${"a".repeat(40)}#egg=x`]) assert.equal(unpinned(l), 0, l);
});
