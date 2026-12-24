import test from "node:test";
import assert from "node:assert/strict";
import fsModule, { symlinkSync, mkdtempSync, writeFileSync, mkdirSync, rmSync, readdirSync } from "fs";
import { syncBuiltinESMExports } from "module";
import { tmpdir } from "os";
import path from "path";

import { lowestPep440, requirementsToCheck, sameVersion, scanUnpinnedRequirements, unpinnedRequirementsFiles } from "./lockless-pip.mjs";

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
    [">=abc", { none: "a version this check does not read", unparsed: true }],
    // A pin, whatever follows: a local version, an epoch, a pre-release in each spelling PEP 440 allows.
    ...["2.1.0+cu118", "1!2.0", "2.0.0-rc1", "1.0.0.rc1", "1.0alpha1", "2004d", "1.0-1", "1.0.post1", "v1.0"].map((v) => [`==${v}`, { pinned: v }]),
    ["== 2.1.0+cu118", { pinned: "2.1.0+cu118" }],
    [">=1.0,==2.1.0+cu118", { pinned: "2.1.0+cu118" }],
    ["(==2.4.1)", { pinned: "2.4.1" }],
    ["===2004d", { pinned: "2004d" }],
    // Not one: a wildcard, a variable, a lower bound.
    ["==1.*", { version: "1" }],
    ["==2.0.0-rc1.*", { none: "a version this check does not read", unparsed: true }],
    ["==${VERSION}", { none: "a version this check does not read", unparsed: true }],
    ["===1.*", { none: "a version this check does not read", unparsed: true }],
    ["=word", { none: "a version this check does not read", unparsed: true }],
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
  assert.deepEqual(got[0], { manifest: "requirements.txt", checked: [{ name: "flask", version: "0.1", constrained: false }], unresolved: ["jinja2"], pinned: 0, pins: [], exact: [], unpinned: [{ name: "flask", shown: "flask>=0.1" }, { name: "jinja2", shown: "jinja2" }] });
  // The -c pin is the version checked; the marker and the extras are read as the requirement's.
  assert.deepEqual(got[1].checked, [{ name: "requests", version: "2.0.0", constrained: true }, { name: "werkzeug", version: "0.5", constrained: false }]);
  assert.deepEqual(got[1].unresolved, ["idna<2", "lib @ git+https://github.com/corp/lib.git@v1"]);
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
  assert.deepEqual(at({ ...constraints, "requirements.txt": "-r a.txt\n-c constraints.txt\n", "a.txt": "-r b.txt\n", "b.txt": "urllib3\n" }, "b.txt"), { manifest: "b.txt", checked: [U("1.26.18", true)], unresolved: [], pinned: 0, pins: [], exact: [], unpinned: [] });
  assert.deepEqual(at({ ...constraints, "requirements.txt": "-r base.txt\nurllib3>=1.0\n", "base.txt": "-c constraints.txt\n" }, "requirements.txt").checked, [U("1.26.18", true)]);
  // Installed under a constraint by one file, and without it by another or on its own: both.
  assert.deepEqual(at({ ...constraints, "requirements-dev.txt": "-r requirements.txt\n-c constraints.txt\n", "requirements.txt": "urllib3>=1.0\n" }, "requirements.txt").checked.map((c) => c.version).sort(), ["1.0", "1.26.18"]);
  const both = at({ ...constraints, "requirements-a.txt": "-r base.txt\n-c constraints.txt\n", "requirements-b.txt": "-r base.txt\n", "base.txt": "urllib3\n" }, "base.txt");
  assert.deepEqual([both.checked, both.unresolved], [[U("1.26.18", true)], ["urllib3"]]);
  // Pinned only where every install that reads the file pins it.
  assert.deepEqual(both.unpinned.map((u) => u.shown), ["urllib3"]);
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

// From the first review of this branch: a link to a file that is not one of requirements; a version that
// is not one; lines that are not read; a requirements.txt that is a link; what osv-scanner resolves.
const linked = (files, links, fn = requirementsToCheck) =>
  inDir(files, (dir) => {
    for (const [from, to] of Object.entries(links)) {
      mkdirSync(path.dirname(path.join(dir, from)), { recursive: true });
      symlinkSync(to, path.join(dir, from));
    }
    return fn(dir);
  });

test("nothing of a file that is not one of requirements is printed, nor of what is not a version", () => {
  const env = { ".env": `VALUE=${MARK}\n${MARK}\n` };
  for (const [files, links, name, why] of [
    [{ ...env, "requirements.txt": "-r l.txt\nflask>=0.1\n" }, { "l.txt": ".env" }, "l.txt", "named by requirements.txt with -r, and not read: it is a link to a file that is not a .txt, .in or .pip file"],
    [{ ...env, "requirements.txt": "-c l.txt\nflask>=0.1\n" }, { "l.txt": ".env" }, "l.txt", "named by requirements.txt with -c, and not read: it is a link to a file that is not a .txt, .in or .pip file"],
    [{ ...env, "requirements.txt": "-r d/l.txt\nflask>=0.1\n" }, { "d/l.txt": "m.txt", "d/m.txt": "../.env" }, "d/l.txt", "named by requirements.txt with -r, and not read: it is a link to a file that is not a .txt, .in or .pip file"],
    [{ ...env, "a.txt": "x\n" }, { "requirements.txt": ".env" }, "requirements.txt", "a link to a file that is not a .txt, .in or .pip file, which is not read"],
  ]) {
    const got = linked(files, links);
    assert.ok(!JSON.stringify(got).includes(MARK), JSON.stringify(files));
    assert.deepEqual(got.filter((e) => e.unread).map((e) => [e.manifest, e.unread]), [[name, why]]);
  }
  for (const [line, shown] of [
    [`password=${MARK}`, "password"],
    [`password = ${MARK}`, "password"],
    [`password>=${MARK}`, "password"],
    [`password<2,>=${MARK}`, "password"],
    [`password[x]=${MARK}`, "password"],
    [`password===\${${MARK}}`, "password"],
    [`lib @ https://host.example/a.whl ${MARK}`, "lib @ https://host.example/a.whl"],
    [`https://host.example/a.whl ${MARK}`, "https://host.example/a.whl"],
    // Those that are, are printed.
    ["idna<2", "idna<2"],
    ["idna[x] < 2 , != 1.0", "idna[x]<2,!=1.0"],
  ]) {
    const [e] = inDir({ "requirements.txt": `${line}\n` }, requirementsToCheck);
    assert.deepEqual([e.unresolved, e.unread], [[shown], undefined], line);
    assert.ok(!JSON.stringify(e).includes(MARK), line);
  }
  for (const [line, why] of [
    [`password: ${MARK}`, "line 1: a requirement this rule does not read"],
    [`--password ${MARK}`, "line 1: an option this rule does not read: --password"],
    // From the reviewer's comment on c44c35e: a value may follow an option's name with nothing between.
    [`-p${MARK}`, "line 1: an option this rule does not read: -p"],
    [`-pghpABCDEFabcdef ${MARK}`, "line 1: an option this rule does not read: -p"],
    [`-p ${MARK}`, "line 1: an option this rule does not read: -p"],
    [`-p=${MARK}`, "line 1: an option this rule does not read: -p"],
    [`--password=${MARK}`, "line 1: an option this rule does not read: --password"],
    [`--pass_word=${MARK}`, "line 1: an option this rule does not read"],
    [`--password${MARK}`, "line 1: an option this rule does not read"],
    [`--passwordABCDEF ${MARK}`, "line 1: an option this rule does not read"],
    [`-----BEGIN ${MARK}`, "line 1: an option this rule does not read"],
    [`-e :${MARK}`, "line 1: an editable requirement this rule does not read"],
  ]) {
    const [e] = inDir({ "requirements.txt": `${line}\n` }, requirementsToCheck);
    assert.equal(e.unread, why, line);
    assert.ok(!JSON.stringify(e).includes(MARK) && !/ABCDEF/.test(JSON.stringify(e)), line);
  }
});

test("a line that is not read is named, and the rest of the file is judged", () => {
  const one = (text, files = {}) => inDir({ "requirements.txt": text, ...files }, requirementsToCheck);
  const [prose] = one("flask>=0.1\nthis is prose\njinja2\nsix==1.16.0\n");
  assert.deepEqual([prose.checked, prose.unresolved, prose.pinned, prose.unread], [[{ name: "flask", version: "0.1", constrained: false }], ["jinja2"], 1, "line 2: a requirement this rule does not read"]);
  assert.equal(one("flask>=0.1\nlib is prose\n", { "lib/a.py": "" })[0].unread, "line 2: a requirement this rule does not read");
  const [many] = one("flask>=0.1\n" + "this is prose\n".repeat(5));
  assert.match(many.unread, /^line 2: .*; line 3: .*; line 4: .*; \+2 more$/);
  // pip takes a short option's value with nothing between.
  for (const [opt, flag] of [["-rbase.txt", "-r"], ["-cbase.txt", "-c"]]) {
    const got = one(`flask>=0.1\n${opt}\n`, { "base.txt": "flask==0.5\nurllib3>=1.0\n" });
    assert.deepEqual(got.filter((e) => e.unread), [], opt);
    assert.deepEqual(got[0].checked, [{ name: "flask", version: flag === "-c" ? "0.5" : "0.1", constrained: flag === "-c" }], opt);
    assert.equal(got.length, flag === "-r" ? 2 : 1);
  }
  assert.match(one("-rgone.txt\n").find((e) => e.manifest === "gone.txt").unread, /named by requirements\.txt with -r, and not found/);
  assert.deepEqual(one("-e.\n-ihttps://host.example/simple\n-fhttps://host.example/links\nflask>=0.1\n").map((e) => [e.unread, e.unresolved]), [[undefined, []]]);
  // Some other text, in a directory of that name.
  const notes = (text) => inDir({ "requirements/notes.txt": text }, requirementsToCheck)[0];
  assert.deepEqual([notes("These are\nnotes about it\nInstallation\n").unresolved, notes("These are\nnotes about it\nInstallation\n").unread], [[], "line 1: a requirement this rule does not read; line 2: a requirement this rule does not read"]);
  assert.deepEqual([notes("flask\njinja2\nthis is prose\n").unresolved, notes("flask\njinja2\nthis is prose\n").unread], [["flask", "jinja2"], "line 3: a requirement this rule does not read"]);
});

test("a directory of the project is its own code, and another path, a URL and a VCS reference are not checked", () => {
  const unresolved = (line, at = "requirements.txt") => linked({ [at]: `${line}\n`, "lib/setup.py": "", "svc/pkg/setup.py": "", "wheels/a-1.0.whl": "" }, { out: tmpdir() }).find((e) => e.manifest === at);
  for (const line of ["-e .", "-e .[dev]", ".", ".[dev]", "./lib", "-e ./lib", "-e lib/", "lib/", ".[dev] ; python_version >= '3'", "--editable=./lib", "lib @ file:./lib", "file:lib", "-e file:./lib#egg=lib", "./lib ; python_version >= '3'"]) {
    const e = unresolved(line);
    assert.deepEqual([e.unresolved, e.unread], [[], undefined], line);
  }
  for (const line of ["-e .", "./pkg", "-e ..", "../lib", "./svc/pkg"]) assert.deepEqual(unresolved(line, "svc/requirements.txt").unresolved, [], line);
  for (const line of ["../elsewhere", "-e ..", "./gone", "./out", "/tmp", "./wheels/a-1.0.whl", "-e git+https://host.example/x.git@main#egg=x", "x @ https://host.example/x.whl", "git+https://host.example/x.git"]) {
    const e = unresolved(line);
    assert.equal(e.unresolved.length, 1, line);
    assert.equal(e.unread, undefined, line);
  }
});

test("a requirements.txt that is a link is read where it leads into the project, and named where not", () => {
  const got = linked({ "real/deps.txt": "jinja2==2.4.1\nflask>=0.1\nidna\n" }, { "requirements.txt": "real/deps.txt" });
  assert.deepEqual(got, [{ manifest: "requirements.txt", checked: [{ name: "flask", version: "0.1", constrained: false }], pins: [{ name: "jinja2", version: "2.4.1" }], exact: [{ name: "jinja2", version: "2.4.1" }], unresolved: ["idna"], pinned: 1, unpinned: [{ name: "flask", shown: "flask>=0.1" }, { name: "idna", shown: "idna" }] }]);
  // What it names is beside the link, as pip reads it.
  const named = linked({ "real/deps.txt": "-r base.txt\n", "base.txt": "flask>=1\n", "real/base.txt": "flask>=9\n" }, { "requirements.txt": "real/deps.txt" });
  assert.deepEqual(named.map((e) => [e.manifest, e.checked.map((c) => c.version)]), [["requirements.txt", []], ["base.txt", ["1"]]]);
  // One that leads to a file read under its own name is read once.
  assert.deepEqual(linked({ "requirements/base.txt": "flask>=1\n" }, { "requirements.txt": "requirements/base.txt" }).map((e) => e.manifest), ["requirements/base.txt"]);
  for (const [to, why] of [["gone.txt", "a link to nothing"], [path.join(tmpdir(), "elsewhere-requirements.txt"), "a link to nothing"], [tmpdir(), "a link out of the project, which is not read"]]) {
    assert.deepEqual(linked({ "a.py": "" }, { "requirements.txt": to }).map((e) => [e.manifest, e.unread]), [["requirements.txt", why]], to);
  }
});

test("a pin osv-scanner does not read is checked at the pin, and one it reads is left to it", () => {
  const pins = (files) => inDir(files, requirementsToCheck).map((e) => [e.manifest, e.pins.map((p) => p.version), e.pinned]);
  for (const at of ["requirements.txt", "requirements-dev.txt", "svc/my_requirements_x.txt"]) assert.deepEqual(pins({ [at]: "jinja2==2.4.1\n" }), [[at, [], 1]], at);
  for (const at of ["requirements/dev.txt", "Requirements.txt"]) assert.deepEqual(pins({ [at]: "jinja2==2.4.1\njinja2==2.4.1\n" }), [[at, ["2.4.1"], 2]], at);
  assert.deepEqual(pins({ "requirements.txt": "jinja2 (==2.4.1)\nflask==0.1\n" }), [["requirements.txt", ["2.4.1"], 2]]);
  assert.deepEqual(pins({ "requirements.txt": "--requirement=base.txt\n", "base.txt": "jinja2==2.4.1\n" })[1], ["base.txt", ["2.4.1"], 1]);
});

test("only what a file requires is reported, at the version it is checked at", () => {
  for (const [a, b] of [["0.1", "0.1.0"], ["1.0-rc1", "1.0rc1"], ["1.0alpha1", "1.0a1"], ["v2.0", "2"], ["1.0.0.rc1", "1.0c1"], ["2.1.0+cu118", "2.1.0+cu118"], ["1!2.0", "1!2"], ["2004d", "2004d"]]) assert.ok(sameVersion(a, b), `${a} ${b}`);
  for (const [a, b] of [["0.1", "0.10"], ["1.0rc1", "1.0"], ["1!2.0", "2.0"], ["2.1.0+cu118", "2.1.0"], ["1.0", "1.0.1"]]) assert.ok(!sameVersion(a, b), `${a} ${b}`);
  // What osv-scanner resolves from them as well, at the oldest versions that satisfy them.
  const summarize = (x) => ({ high: x.results.flatMap((y) => y.packages) });
  const run = (cmd, args) => {
    const locks = args.filter((x, i) => args[i - 1] === "-L");
    const at = (name, version) => ({ package: name, version, id: `${name}-${version}` });
    return { status: 1, stdout: JSON.stringify({ results: locks.map((l) => ({ source: { path: l }, packages: [at("sphinx", "4.0.0"), at("Jinja2", "2.9.6"), at("requests", "2.9.2"), at("my-lib", "2.4.1"), at("sphinx", "3")] })) }) };
  };
  const scan = (files) => inDir(files, (dir) => scanUnpinnedRequirements(dir, { summarize, run }).scanned.map((s) => [s.manifest, s.findings.map((f) => f.id), s.pinFindings.map((f) => f.id)]));
  assert.deepEqual(scan({ "requirements.txt": "sphinx>=4\n" }), [["requirements.txt", ["sphinx-4.0.0"], []]]);
  assert.deepEqual(scan({ "requirements.txt": "sphinx>=4\njinja2>=2.9.6\n" }), [["requirements.txt", ["sphinx-4.0.0", "Jinja2-2.9.6"], []]]);
  assert.deepEqual(scan({ "requirements/dev.txt": "sphinx>=4\nMy_Lib==2.4.1\n" }), [["requirements/dev.txt", ["sphinx-4.0.0"], ["my-lib-2.4.1"]]]);
});

test("a requirements file of any shape is read in no time", () => {
  const n = 200_000;
  for (const line of [`a${" ".repeat(n)}x`, `a${" ".repeat(n)};x`, `a [x]${" ".repeat(n)}x`, `a==1${" ".repeat(n)}--hash`, `-e${" ".repeat(n)}x`, `./a${" ".repeat(n)}x`, `x${"\t \t".repeat(n / 4)}#`, "a.".repeat(n / 2), `a>=${"1.".repeat(n / 2)}`, `https://${"a://".repeat(n / 4)}`, `a @ git+https://${"@/".repeat(n / 2)}`, `-r${" ".repeat(n)}x`, "==,".repeat(n / 3), `a${"[".repeat(n)}`, `a ${"(".repeat(n)}`, `a${" --hash=x".repeat(n / 10)}`]) {
    const started = Date.now();
    inDir({ "requirements.txt": `${line}\n` }, requirementsToCheck);
    assert.ok(Date.now() - started < 2000, `${line.slice(0, 30)}: ${Date.now() - started} ms`);
  }
  // Files that each name every one.
  const all = Array.from({ length: 60 }, (_, i) => `requirements-${i}.txt`);
  const files = Object.fromEntries(all.map((f, i) => [f, `${all.map((x) => `-r ${x}\n-c ${x}\n`).join("")}p${i}>=1\np${i + 100}==2\n`]));
  const started = Date.now();
  const got = inDir(files, requirementsToCheck);
  assert.equal(got.length, 60);
  assert.ok(Date.now() - started < 5000, `${Date.now() - started} ms`);
});

test("an editable install is unpinned by what it names", () => {
  const unpinned = (line) => inDir({ "requirements.txt": `${line}\n` }, requirementsToCheck)[0].unpinned.length;
  for (const l of ["-e git+https://github.com/o/r.git@main#egg=x", "-e git+https://github.com/o/r.git#egg=x", "git+https://github.com/o/r.git@main#egg=x"]) assert.equal(unpinned(l), 1, l);
  for (const l of ["-e .", "-e ./local", `-e git+https://github.com/o/r.git@${"a".repeat(40)}#egg=x`, `git+https://github.com/o/r.git@${"a".repeat(40)}#egg=x`]) assert.equal(unpinned(l), 0, l);
});

// From the first review of this branch.
test("a pin is one whatever follows it, and a line that is not read does not take its file out", () => {
  const files = (text, more = {}) => inDir({ "requirements.txt": text, ...more }, (dir) => unpinnedRequirementsFiles(dir, requirementsToCheck(dir)).map((u) => [u.manifest, u.unpinned]));
  assert.deepEqual(files("torch==2.1.0+cu118\na==1!2.0\nb==2.0.0-rc1\nc==2004d\n-e .\n./lib\n", { "lib/a.py": "" }), []);
  assert.deepEqual(files("torch==2.1.*\na==${V}\n"), [["requirements.txt", ["torch==2.1.*", "a"]]]);
  for (const line of ["this is prose", "--frobnicate", "-rbase.txt", "-cpins.txt"]) assert.deepEqual(files(`flask>=0.1\n${line}\n`, { "base.txt": "six==1.16.0\n", "pins.txt": "six==1.16.0\n" }), [["requirements.txt", ["flask>=0.1"]]], line);
  assert.deepEqual(files("flask==0.1\nthis is prose\n"), []);
  assert.deepEqual(files("flask>=0.1\n-cpins.txt\n", { "pins.txt": "flask==0.1\n" }), []);
  assert.deepEqual(linked({ "real/deps.txt": "flask>=0.1\n" }, { "requirements.txt": "real/deps.txt" }, (dir) => unpinnedRequirementsFiles(dir, requirementsToCheck(dir)).map((u) => u.manifest)), ["requirements.txt"]);
});

test("a lockfile covers a requirements file when it holds every name the file does not pin", () => {
  const blocks = (files) => inDir({ "requirements.txt": "flask>=0.1\n", "pyproject.toml": "", Pipfile: "", ...files }, (dir) => unpinnedRequirementsFiles(dir, requirementsToCheck(dir)).length);
  const own = 'version = 1\n\n[[package]]\nname = "app"\nversion = "0.1.0"\nsource = { virtual = "." }\n';
  for (const [name, text] of [
    ["uv.lock", ""],
    ["uv.lock", 'version = 1\nrequires-python = ">=3.12"\n'],
    ["uv.lock", own],
    ["uv.lock", own.replace("virtual", "editable")],
    ["uv.lock", '# [[package]]\n# name = "flask"\n'],
    ["uv.lock", "\u0000\u0001"],
    ["poetry.lock", 'package = []\n\n[metadata]\nlock-version = "2.0"\n'],
    ["pdm.lock", "[metadata]\n"],
    ["Pipfile.lock", ""],
    ["Pipfile.lock", '{"_meta": {}, "default": {}, "develop": {}}'],
    ["Pipfile.lock", "null"],
    ["pylock.toml", 'lock-version = "1.0"\npackages = []\n'],
    ["pylock.dev.toml", ""],
    ["svc/uv.lock", '[[package]]\nname = "flask"\n'],
    // One that locks something else, or names it only as what something else requires.
    ["uv.lock", '[[package]]\nname = "six"\nversion = "1.16.0"\nsource = { registry = "https://pypi.org/simple" }\n'],
    ["uv.lock", '[[package]]\nname = "six"\nversion = "1.16.0"\ndependencies = [\n    { name = "flask" },\n]\n'],
    ["poetry.lock", '[[package]]\nname = "six"\nversion = "1"\n\n[package.dependencies]\nname = "flask"\n'],
    ["poetry.lock", '[[package]]\nversion = "1"\n\n[package.source]\nname = "flask"\n'],
    ["pylock.toml", '[[packages]]\nname = "flask-login"\nversion = "1"\n'],
    ["Pipfile.lock", '{"_meta": {"flask": {}}, "default": {"six": {"version": "==1.16.0"}}}'],
    ["Pipfile.lock", '{"default": ["flask"]}'],
  ]) assert.equal(blocks({ [name]: text }), 1, `${name}: ${text}`);
  for (const [name, text] of [
    ["uv.lock", `${own}\n[[package]]\nname = "flask"\nversion = "3.0.0"\nsource = { registry = "https://pypi.org/simple" }\n`],
    ["poetry.lock", '[[package]]\nname = "flask"\nversion = "3.0.0"\n'],
    ["pdm.lock", '[[package]]\r\nname = "flask"\r\nversion = "3.0.0"\r\n'],
    ["Pipfile.lock", '{"default": {"flask": {"version": "==3.0.0"}}}'],
    ["Pipfile.lock", '{"develop": {"flask": {"version": "==3.0.0"}}}'],
    ["pylock.toml", '[[packages]]\nname = "flask"\nversion = "3.0.0"\n'],
    ["pylock.dev.toml", '[[packages]]\nname = "flask"\nversion = "3.0.0"\n'],
  ]) assert.equal(blocks({ [name]: text }), 0, `${name}: ${text}`);
});

test("a lockfile counts only beside the manifest its tool installs from", () => {
  const blocks = (files) => inDir(files, (dir) => unpinnedRequirementsFiles(dir, requirementsToCheck(dir)).map((u) => u.manifest).join());
  const lock = '[[package]]\nname = "flask"\nversion = "3.0.0"\n';
  const R = { "requirements.txt": "flask>=0.1\n" };
  for (const [name, text, manifest, other] of [
    ["uv.lock", lock, "pyproject.toml", "Pipfile"],
    ["poetry.lock", lock, "pyproject.toml", "Pipfile"],
    ["pdm.lock", lock, "pyproject.toml", "Pipfile"],
    ["Pipfile.lock", '{"default": {"flask": {"version": "==3.0.0"}}}', "Pipfile", "pyproject.toml"],
  ]) {
    const files = { ...R, [name]: text };
    assert.equal(blocks({ ...files, [manifest]: "" }), "", name);
    assert.equal(blocks(files), "requirements.txt", `${name} alone`);
    assert.equal(blocks({ ...files, [other]: "" }), "requirements.txt", `${name} beside ${other}`);
    assert.equal(blocks({ ...files, Dockerfile: "FROM python:3.13\nRUN pip install -r requirements.txt\n" }), "requirements.txt", `${name} and a Dockerfile`);
    // In the same directory, and a file.
    assert.equal(blocks({ ...files, [`sub/${manifest}`]: "" }), "requirements.txt", `${name}, its manifest below`);
    assert.equal(blocks({ "svc/requirements.txt": "flask>=0.1\n", [`svc/${name}`]: text, [manifest]: "" }), "svc/requirements.txt", `${name}, its manifest above`);
    assert.equal(blocks({ ...files, [`${manifest}/x`]: "" }), "requirements.txt", `${name}, a directory of the name`);
    assert.equal(blocks({ "svc/requirements.txt": "flask>=0.1\n", [`svc/${name}`]: text, [`svc/${manifest}`]: "" }), "", `svc/${name}`);
  }
  // pip installs from these.
  for (const name of ["pylock.toml", "pylock.dev.toml"]) assert.equal(blocks({ ...R, [name]: '[[packages]]\nname = "flask"\nversion = "3.0.0"\n' }), "", name);
});

test("the names a lockfile does not hold are the ones reported", () => {
  const left = (text, locks) => inDir({ "requirements.txt": text, "pyproject.toml": "", ...locks }, (dir) => unpinnedRequirementsFiles(dir, requirementsToCheck(dir)).flatMap((u) => u.unpinned));
  const lock = (...names) => names.map((n) => `[[package]]\nname = "${n}"\nversion = "1.0"\n`).join("\n");
  const text = "flask>=0.1\njinja2\nsix==1.16.0\n";
  assert.deepEqual(left(text, { "uv.lock": lock("flask", "jinja2") }), []);
  assert.deepEqual(left(text, { "uv.lock": lock("flask") }), ["jinja2"]);
  assert.deepEqual(left(text, { "uv.lock": lock("six") }), ["flask>=0.1", "jinja2"]);
  // By one lockfile, and not by some of each: an install takes one.
  assert.deepEqual(left(text, { "uv.lock": lock("flask"), "poetry.lock": lock("jinja2") }), ["flask>=0.1"]);
  assert.deepEqual(left(text, { "uv.lock": lock("flask"), "poetry.lock": lock("jinja2", "flask") }), []);
  // Names are compared as PyPI folds them.
  assert.deepEqual(left("Flask_Login[x]>=1\nzope.interface\n", { "uv.lock": lock("flask-login", "zope-interface") }), []);
  // A VCS reference, by the name it installs.
  const vcs = "git+https://github.com/o/r.git@main#egg=mylib\nlib @ git+https://github.com/o/lib.git\n";
  assert.deepEqual(left(vcs, { "uv.lock": lock("mylib", "lib") }), []);
  assert.deepEqual(left(vcs, { "uv.lock": lock("lib") }), ["git+https://github.com/o/r.git@main#egg=mylib"]);
  // What a constraint pins in one install and not another is still not pinned.
  assert.deepEqual(left("-c pins.txt\nflask\njinja2\n", { "pins.txt": "flask==0.1\n", "uv.lock": lock("jinja2") }), []);
});

// From the second review of this branch.
test("prose is not judged by its one-word lines, and one bad line does not make a file prose", () => {
  const read = (text, at = "requirements.txt") => inDir({ [at]: text, "base.txt": "six==1.16.0\n", "my dir/pkg/setup.py": "" }, (dir) => {
    const entries = requirementsToCheck(dir);
    const e = entries.find((x) => x.manifest === at);
    return { blocks: unpinnedRequirementsFiles(dir, entries).flatMap((u) => u.unpinned), named: [...e.unresolved, ...e.checked.map((c) => c.name)], unread: e.unread };
  });
  for (const at of ["requirements.txt", "docs/requirements.txt", "requirements/overview.txt"]) {
    for (const text of [
      "The system shall respond in 2 s.\nUsers must log in.\nlogging\n",
      "Functional\nThe system shall respond in 2 s.\nSecurity\nUsers must log in.\n",
      "Requirements\n\nFunctional\nThe system shall respond in 2 s.\n\nSecurity\nUsers must log in.\n",
      "# Overview\nlogging\nUsers must log in.\n",
      "The service needs Python.\nIt logs each call.\nEach call is timed.\nPython>=3.9\n",
      // With a "/" in it, prose is still prose.
      "Read and/or write.\nUse a/b.\nlogging\n",
      "Overview:\nDetails:\nlogging\n",
    ]) {
      const p = read(text, at);
      assert.deepEqual([p.blocks, p.named], [[], []], `${at}: ${text}`);
      assert.match(p.unread, /^line \d+: a requirement this rule does not read/, `${at}: ${text}`);
    }
    for (const [text, want] of [
      ["flask>=0.1\njinja2\nthis is prose\n", ["flask>=0.1", "jinja2"]],
      ["flask\njinja2\nthis is prose\n", ["flask", "jinja2"]],
      ["flask>=0.1\nthis is prose\n", ["flask>=0.1"]],
      ["flask>=0.1\njinja2\nthis is prose\nand so is this\n", ["flask>=0.1", "jinja2"]],
      ["flask\njinja2\nsix==1.16.0\nthis is prose\nand so is this\n", ["flask", "jinja2"]],
      // Lines pip may read and this does not are not prose: an option, a requirement with one.
      ["flask>=0.1\n--new-option a\n--other-option b\n", ["flask>=0.1"]],
      ["jinja2\n--new-option a\n--other-option b\n", ["jinja2"]],
      ["jinja2\n{{ name }}==1.0\n{{ other }}>=2\n", ["jinja2"]],
      ["-i https://host.example/simple\njinja2\nthis is prose\n", ["jinja2"]],
      // From the third review: a variable, an option of one requirement's, and a Windows path.
      ["django\nrequests\n${PKG}\n${OTHER}\n", ["django", "requests"]],
      ["django\nrequests\n$PKG and more\n$OTHER and more\n", ["django", "requests"]],
      ["django\nrequests\nflask --global-option='a b'\nsix --global-option='a b'\n", ["django", "requests"]],
      ['django\nrequests\nflask --hash="a b c"\nsix --config-settings="x y z"\n', ["django", "requests"]],
      ["django\nrequests\nlib\\x\n..\\lib\\y\n", ["django", "requests"]],
      ["django\n-e lib\\x\n-e lib\\y\n", ["django"]],
      // pip takes a dash and a space, and installs the rest.
      ["flask>=0.1\n- fast\n- cheap\n", ["flask>=0.1"]],
      ["flask\n- fast and/or cheap\n- read/write access\nsix\n", ["flask", "six"]],
      // A path: to an archive, or to a directory that is not there or has a space in its name.
      ["flask>=0.1\nlibs/a.whl\nvendor/b.tar.gz\n", ["flask>=0.1"]],
      ["flask\njinja2\nlibs/a.whl\nlibs/b.whl\n", ["flask", "jinja2"]],
      ["flask\nmy libs/a.whl\nmy libs/b-1.0.zip ; python_version > '3'\n", ["flask"]],
      ["flask\nlibs/a.whl[x]\nlibs/b.tar.xz # c\n", ["flask"]],
      ["flask\nlib/x\nlib/y ; python_version > '3'\n", ["flask"]],
      ["flask\n~/a\n~me/b c\n", ["flask"]],
      ["flask\nmy dir/pkg\nmy dir/pkg\n", ["flask"]],
      ["flask\n-e lib/x\n-e my dir/y\n", ["flask"]],
    ]) {
      const p = read(text, at);
      assert.deepEqual(p.blocks, want, `${at}: ${text}`);
    }
  }
});

// TMPDIR, for the length of fn, a regular file, so that no temporary directory can be made under it;
// or with `full`, a directory of the test's own where fs[full.name] fails with ENOSPC for a path
// through a directory whose name starts with full.prefix: a disk that fills once the directory is made.
function underTmpdir({ full = null } = {}, fn) {
  const own = mkdtempSync(path.join(tmpdir(), "tmpdir-test-"));
  const at = full ? own : path.join(own, "tmp");
  if (!full) writeFileSync(at, "a file, not a directory\n");
  const saved = process.env.TMPDIR;
  const real = full && fsModule[full.name];
  if (full) {
    fsModule[full.name] = (...args) => {
      if (args.some((a) => typeof a === "string" && a.split(path.sep).some((part) => part.startsWith(full.prefix)))) {
        throw Object.assign(new Error("ENOSPC: no space left on device"), { code: "ENOSPC" });
      }
      return real(...args);
    };
    syncBuiltinESMExports();
  }
  process.env.TMPDIR = at;
  const done = () => {
    if (saved === undefined) delete process.env.TMPDIR;
    else process.env.TMPDIR = saved;
    if (full) {
      fsModule[full.name] = real;
      syncBuiltinESMExports();
    }
    rmSync(own, { recursive: true, force: true });
  };
  let r;
  try {
    r = fn(at);
  } catch (e) {
    done();
    throw e;
  }
  if (r && typeof r.then === "function") return r.finally(done);
  done();
  return r;
}

// A temporary directory for the requirements that cannot be made, or written in, is an error naming
// it. What the files declare is returned with it, as with any error: it is read without the scan.
test("with no temporary directory for the requirements, the scan is an error naming it, with what the files declare", () => {
  inDir({ "requirements.txt": "flask>=2.0\njinja2\n" }, (dir) => {
    let ran = 0;
    const run = () => (ran++, { status: 0, stdout: JSON.stringify({ results: [] }) });
    const summarize = () => ({ high: [] });
    const declared = (r) => r.scanned.map((s) => [s.manifest, s.checked.map((c) => `${c.name}@${c.version}`), s.unresolved]);
    const want = [["requirements.txt", ["flask@2.0"], ["jinja2"]]];
    underTmpdir({}, (file) => {
      const r = scanUnpinnedRequirements(dir, { summarize, run });
      assert.equal(r.error, `could not make a temporary directory under ${file} (ENOTDIR)`);
      assert.deepEqual(declared(r), want);
    });
    for (const name of ["mkdirSync", "writeFileSync"]) {
      underTmpdir({ full: { name, prefix: "wolfproof-lockless-pip-" } }, (own) => {
        const r = scanUnpinnedRequirements(dir, { summarize, run });
        assert.equal(r.error, `could not write a file in a temporary directory under ${own} (ENOSPC)`, name);
        assert.deepEqual(declared(r), want, name);
        assert.deepEqual(readdirSync(own), [], name);
      });
    }
    assert.equal(ran, 0, "osv-scanner is not run");
    const r = scanUnpinnedRequirements(dir, { summarize, run });
    assert.equal(r.error, undefined, "with a directory, it scans");
    assert.equal(ran, 1);
  });
});
