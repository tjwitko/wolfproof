// wolfproof sandbox with the real image, on projects made here. Skipped unless WOLFPROOF_TEST_SANDBOX_IMAGE
// names an image on this machine: the sandbox workflow sets it, on Linux, where a bind mount keeps the
// owner and mode of each file. Docker Desktop on macOS does not, so what these check there is less.
import test from "node:test";
import assert from "node:assert/strict";
import { chmodSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "fs";
import { spawnSync } from "child_process";
import { randomBytes } from "crypto";
import { tmpdir, userInfo } from "os";
import path from "path";
import { fileURLToPath } from "url";

import { SANDBOX_MARKER } from "../lib/gate-core.mjs";

const VALIDATE = path.join(path.dirname(fileURLToPath(import.meta.url)), "validate.mjs");
const IMAGE = process.env.WOLFPROOF_TEST_SANDBOX_IMAGE;
const skip = IMAGE ? false : "WOLFPROOF_TEST_SANDBOX_IMAGE names no image";
// As root the container's user is another one, and cannot read a file that is only its owner's.
const skipAsRoot = skip || (process.getuid?.() === 0 && "root's files are not the container's user's");

function project(files, fn) {
  const d = realpathSync(mkdtempSync(path.join(tmpdir(), "sandbox-image-")));
  try {
    for (const [rel, text] of Object.entries(files)) {
      mkdirSync(path.dirname(path.join(d, rel)), { recursive: true });
      writeFileSync(path.join(d, rel), text);
    }
    const git = (...args) => assert.equal(spawnSync("git", ["-C", d, "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "core.hooksPath=/dev/null", ...args]).status, 0, args[0]);
    git("init", "-q");
    git("add", "-A");
    git("commit", "-q", "-m", "x");
    const run = (...task) => {
      const r = spawnSync(process.execPath, [VALIDATE, "sandbox", d, ...task, `--image=${IMAGE}`, "--json"], { encoding: "utf8", timeout: 300_000 });
      return { status: r.status, doc: JSON.parse(r.stdout) };
    };
    return fn(d, run);
  } finally {
    rmSync(d, { recursive: true, force: true });
  }
}

test("files only their owner can read, in a directory only its owner can enter, are read and judged", { skip: skipAsRoot }, () => {
  // The shape of a GitHub token, made up for each run.
  const token = `ghp_${randomBytes(18).toString("hex")}`;
  project({ "app.py": "x = 1\n", "conf/.env": `GITHUB_TOKEN=${token}\n` }, (d, run) => {
    chmodSync(path.join(d, "conf", ".env"), 0o600);
    chmodSync(path.join(d, "conf"), 0o700);
    chmodSync(d, 0o700);
    const { status, doc } = run();
    assert.equal(status, 1, JSON.stringify(doc.couldNotRun));
    assert.deepEqual(doc.couldNotRun, []);
    assert.ok(doc.findings.some((f) => /conf\/\.env/.test(f.message)), "the secret in the owner's own file is found");
  });
});

// Each way a project's own code asks who it is, as it would outside, where there is always an answer.
const WHO_NODE = {
  "who.js": `const os = require("os"), cp = require("child_process");
const say = (...argv) => cp.execFileSync(argv[0], argv.slice(1), { encoding: "utf8" }).trim();
exports.who = () => ({ ...os.userInfo(), whoami: say("whoami"), group: say("id", "-gn"), home: os.homedir() });
`,
  "who.test.js": `const test = require("node:test"), assert = require("node:assert"), { who } = require("./who.js");
test("who", () => {
  const u = who();
  assert.equal(u.uid, process.getuid());
  assert.equal(u.gid, process.getgid());
  assert.ok(u.username && u.group);
  assert.equal(u.whoami, u.username);
  assert.equal(u.homedir, u.home);
});
`,
};
const WHO_PYTHON = {
  "who.py": `import getpass
import grp
import os
import pwd


def who():
    me = pwd.getpwuid(os.getuid())
    return me, getpass.getuser(), grp.getgrgid(os.getgid()).gr_name, os.path.expanduser("~")
`,
  "test_who.py": `import os
import pwd

from who import who


def test_who():
    me, user, group, home = who()
    assert me.pw_name == user
    assert pwd.getpwnam(user).pw_uid == os.getuid()
    assert group
    assert os.path.isdir(home)
    assert pwd.getpwnam("root").pw_uid == 0
`,
};

test("a project whose tests ask who they run as passes, in Node and in Python", { skip }, () => {
  for (const files of [
    { "package.json": '{ "name": "who", "version": "1.0.0", "private": true, "scripts": { "test": "node --test" } }\n', ...WHO_NODE },
    WHO_PYTHON,
  ]) {
    project({ ...files, "TASK.txt": "Write the tests for this and run them.\n" }, (d, run) => {
      const { status, doc } = run(path.join(d, "TASK.txt"));
      const said = JSON.stringify([doc.findings, doc.couldNotRun, doc.advisories.filter((a) => /^tests/.test(a.message ?? a))]);
      assert.equal(status, 0, said);
      assert.match(said, /1 of 1 passed|1 passed/, "the tests ran");
      assert.ok(!said.includes(userInfo().username), "the login of whoever runs this is not in the report");
    });
  }
});

test("a file nobody can read is exit 3 naming it, on Linux", { skip: skipAsRoot || (process.platform !== "linux" && "the mount keeps no modes here") }, () => {
  project({ "app.py": "x = 1\n", "locked.txt": "x\n" }, (d, run) => {
    chmodSync(path.join(d, "locked.txt"), 0o000);
    const { status, doc } = run();
    assert.equal(status, 3);
    assert.ok(doc.couldNotRun[0].includes(`uid ${process.getuid()}, cannot read all of it`), doc.couldNotRun[0]);
    assert.ok(doc.couldNotRun[0].includes(path.join(d, "locked.txt")), doc.couldNotRun[0]);
  });
});

test("the image's own go builds a project, known by a file that only root can write", { skip }, () => {
  const marker = JSON.stringify(SANDBOX_MARKER);
  project({
    "go.mod": "module example.com/x\n\ngo 1.22\n",
    "main.go": "package main\n\nfunc main() {}\n",
    "package.json": '{ "name": "x", "private": true, "type": "module", "scripts": { "test": "node --test" } }\n',
    "marker.js": `import { statSync } from "node:fs";\nexport const marker = () => statSync(${marker});\nexport const dir = () => statSync("/etc");\n`,
    "marker.test.js": 'import test from "node:test";\nimport assert from "node:assert/strict";\nimport { marker, dir } from "./marker.js";\ntest("root\'s", () => { assert.notEqual(process.getuid(), 0); for (const s of [marker(), dir()]) { assert.equal(s.uid, 0); assert.equal(s.mode & 0o022, 0); } });\n',
  }, (d, run) => {
    const { status, doc } = run();
    assert.deepEqual(doc.couldNotRun.filter((l) => /\bGo\b/.test(l)), []);
    assert.ok(!doc.findings.some((f) => /BUILD ERRORS|marker\.test|test suite/i.test(f.message)), JSON.stringify(doc.findings));
    assert.notEqual(status, 1, JSON.stringify(doc.findings));
  });
});
