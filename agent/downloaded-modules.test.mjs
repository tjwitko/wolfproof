// build_check reads the project's own files under .external_modules/ and .terraform/, and not what a
// tool downloaded there. Docker and ruff are shims, so no test needs either; the ones that run the
// real ruff are skipped without it.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, mkdirSync, rmSync, chmodSync, existsSync, readFileSync, realpathSync } from "fs";
import { spawnSync } from "child_process";
import { tmpdir } from "os";
import path from "path";

import { localTools, UNAVAILABLE } from "./agent-loop.mjs";
import { downloadedPaths, downloadedLine, foldPath, trackedDownloads } from "./downloaded-modules.mjs";

const RUFF = spawnSync("ruff", ["--version"]).status === 0;
const M = ".external_modules/github.com/acme/mod/0123abc";
const GIT_ENV = ["GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_PREFIX", "GIT_COMMON_DIR", "GIT_NAMESPACE"];

/** `tracked` is committed, `files` are written after the commit; no repository when `repo` is false. */
function project({ tracked = {}, files = {}, repo = true, dirName = "proj" }, fn) {
  const top = realpathSync(mkdtempSync(path.join(tmpdir(), "downloaded-")));
  const dir = path.join(top, dirName);
  const bin = path.join(top, "bin");
  const env = { ...process.env };
  for (const k of GIT_ENV) delete env[k];
  const git = (...a) => {
    const r = spawnSync("git", ["-C", dir, "-c", "user.email=t@example.invalid", "-c", "user.name=t", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", ...a], { encoding: "utf8", env });
    assert.equal(r.status, 0, r.stderr);
  };
  const write = (o) => {
    for (const [rel, text] of Object.entries(o)) {
      mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
      writeFileSync(path.join(dir, rel), text);
    }
  };
  const before = process.env.PATH;
  try {
    mkdirSync(dir);
    mkdirSync(bin);
    write({ "app.py": "x = 1\n", "app.js": "export const x = 1;\n", ...tracked });
    if (repo) {
      git("init", "-q");
      git("add", "-A", "-f");
      git("commit", "-qm", "x");
    }
    write(files);
    // A shim records its arguments; docker also fails, so no image is pulled.
    const shim = (name, status) => {
      writeFileSync(path.join(bin, name), `#!/bin/sh\nfor a in "$@"; do printf '%s\\n' "$a"; done >> "${path.join(top, `${name}.args`)}"\nexit ${status}\n`);
      chmodSync(path.join(bin, name), 0o755);
      process.env.PATH = `${bin}${path.delimiter}${before}`;
    };
    shim("docker", 1);
    const args = (name) => (existsSync(path.join(top, `${name}.args`)) ? readFileSync(path.join(top, `${name}.args`), "utf8").split("\n") : null);
    return fn(dir, { top, shim, args });
  } finally {
    process.env.PATH = before;
    rmSync(top, { recursive: true, force: true });
  }
}
const buildCheck = (dir) => String(localTools(dir, null).build_check.run({}));
const rel = (dir) => [...downloadedPaths(dir)].map(([p, kind]) => `${kind} ${path.relative(dir, p)}`).sort();

const BAD = { [`${M}/a.py`]: "def (:\n", [`${M}/b.js`]: "const = ;\n", [`${M}/main.go`]: "package main\n" };

for (const repo of [true, false]) {
  test(`a downloaded module's Python, JavaScript and Go are not the project's (${repo ? "untracked" : "no repository"})`, () => {
    project({ files: BAD, repo }, (dir, { shim, args }) => {
      shim("ruff", 0);
      const out = buildCheck(dir);
      assert.match(out, /python syntax: OK \(1 files\)/);
      assert.match(out, /javascript syntax: OK \(1 files\)/);
      assert.equal(args("docker"), null, "the Go build started for a downloaded .go file");
      assert.deepEqual(args("ruff").filter((a) => a.includes(".external_modules")), [path.join(dir, ".external_modules")]);
    });
  });
}

test("a file the project commits there is read as its own", () => {
  project({ tracked: BAD }, (dir, { shim, args }) => {
    shim("ruff", 0);
    const out = buildCheck(dir);
    assert.match(out, /python SYNTAX ERRORS[\s\S]*a\.py/);
    assert.match(out, /javascript SYNTAX ERRORS:\n.*b\.js/);
    assert.deepEqual(args("docker").slice(0, 2), ["image", "inspect"], "the Go build started: it looks for its image first");
    assert.ok(args("docker").includes("pull"), "an image this machine does not have is pulled");
    assert.ok(!args("ruff").some((a) => a.includes(".external_modules")), "ruff was told to leave out a committed file");
  });
});

test("a committed file beside downloaded ones: the committed one is read, the others are not", () => {
  project({ tracked: { [`${M}/own.js`]: "const = ;\n" }, files: { [`${M}/other.js`]: "let = ;\n", [`${M}/deep/third.js`]: "var = ;\n", ".external_modules/zz/fourth.js": "if\n" } }, (dir, { shim }) => {
    shim("ruff", 0);
    assert.deepEqual(rel(dir), [`dir ${M}/deep`, "dir .external_modules/zz", `file ${M}/other.js`]);
    const out = buildCheck(dir);
    assert.match(out, /own\.js/);
    assert.doesNotMatch(out, /other\.js|third\.js|fourth\.js/);
  });
});

test("a staged file counts as the project's, and a directory of downloads below the root is left out", () => {
  project({ files: { [`infra/${M}/b.js`]: "const = ;\n" } }, (dir) => {
    assert.deepEqual(rel(dir), ["dir infra/.external_modules"]);
    spawnSync("git", ["-C", dir, "add", "-f", `infra/${M}/b.js`]);
    assert.deepEqual(rel(dir), []);
  });
});

test("a file committed in a download directory inside another is the project's own", () => {
  project({ tracked: { ".external_modules/a/.external_modules/b/own.js": "const = ;\n" }, files: { ".external_modules/a/.external_modules/c/other.js": "let = ;\n" } }, (dir, { shim }) => {
    shim("ruff", 0);
    const out = buildCheck(dir);
    assert.match(out, /own\.js/);
    assert.doesNotMatch(out, /other\.js/);
  });
});

test("a file committed in a submodule is the project's own, in a submodule there and in one elsewhere", () => {
  project({}, (dir, { top, shim }) => {
    const env = { ...process.env };
    for (const k of GIT_ENV) delete env[k];
    const git = (cwd, ...a) => {
      const r = spawnSync("git", ["-C", cwd, "-c", "user.email=t@example.invalid", "-c", "user.name=t", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", "-c", "protocol.file.allow=always", ...a], { encoding: "utf8", env });
      assert.equal(r.status, 0, r.stderr);
    };
    const mod = path.join(top, "mod");
    mkdirSync(path.join(mod, M), { recursive: true });
    writeFileSync(path.join(mod, "top.js"), "const = ;\n");
    writeFileSync(path.join(mod, M, "deep.js"), "const = ;\n");
    git(mod, "init", "-q");
    git(mod, "add", "-A", "-f");
    git(mod, "commit", "-qm", "x");
    git(dir, "submodule", "--quiet", "add", mod, ".external_modules/sub");
    git(dir, "submodule", "--quiet", "add", mod, "vendor/mod");
    git(dir, "commit", "-qm", "submodules");
    writeFileSync(path.join(dir, ".external_modules/sub/untracked.js"), "let = ;\n");
    shim("ruff", 0);
    const out = buildCheck(dir);
    assert.match(out, /\.external_modules\/sub\/top\.js/);
    assert.deepEqual(rel(dir), ["file .external_modules/sub/untracked.js"]);
    // One that is not checked out is listed as its directory alone; what stands there is still read.
    const clone = path.join(top, "clone");
    git(top, "clone", "-q", dir, clone);
    assert.deepEqual([...trackedDownloads(clone)], [foldPath(path.join(clone, ".external_modules/sub"))]);
    writeFileSync(path.join(clone, ".external_modules/sub/b.js"), "const = ;\n");
    assert.deepEqual(rel(clone), []);
  });
});

test("git's pathspec variables do not change which files are the project's", () => {
  project({ tracked: { [`${M}/b.js`]: "const = ;\n" } }, (dir) => {
    for (const k of ["GIT_LITERAL_PATHSPECS", "GIT_NOGLOB_PATHSPECS", "GIT_GLOB_PATHSPECS", "GIT_ICASE_PATHSPECS"]) {
      const was = process.env[k];
      process.env[k] = "1";
      try {
        assert.deepEqual([...trackedDownloads(dir)], [foldPath(path.join(dir, M, "b.js"))], k);
      } finally {
        if (was === undefined) delete process.env[k];
        else process.env[k] = was;
      }
    }
  });
});

test("git's environment in a hook for another repository does not change whose files these are", () => {
  project({ tracked: { [`${M}/b.js`]: "const = ;\n" } }, (dir, { top }) => {
    const other = path.join(top, "other");
    spawnSync("git", ["init", "-q", other]);
    const saved = Object.fromEntries(["GIT_DIR", "GIT_INDEX_FILE"].map((k) => [k, process.env[k]]));
    process.env.GIT_DIR = path.join(other, ".git");
    process.env.GIT_INDEX_FILE = path.join(other, ".git", "index");
    try {
      assert.deepEqual([...trackedDownloads(dir)], [foldPath(path.join(dir, M, "b.js"))]);
    } finally {
      for (const [k, v] of Object.entries(saved)) if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  });
});

test("a repository git will not answer for leaves nothing out", () => {
  project({ files: BAD }, (dir, { shim }) => {
    shim("git", 128);
    assert.equal(trackedDownloads(dir), null);
    assert.equal(downloadedPaths(dir).size, 0);
    assert.match(buildCheck(dir), /javascript SYNTAX ERRORS/);
  });
});

test("ruff reads the project's files and not the downloaded ones, in .terraform too", { skip: !RUFF && "ruff is not installed" }, () => {
  const F401 = "import os\n";
  for (const d of [M, ".terraform/modules/m"]) {
    project({ files: { [`${d}/a.py`]: F401 } }, (dir) => {
      const out = buildCheck(dir);
      assert.match(out, /python static check \(ruff F\): OK/, out);
      assert.ok(!out.includes(UNAVAILABLE), out);
    });
    project({ tracked: { [`${d}/a.py`]: F401 }, files: { [`${d}/b.py`]: "import sys\n" } }, (dir) => {
      const out = buildCheck(dir);
      assert.match(out, /STATIC ERRORS[\s\S]*a\.py/, out);
      assert.doesNotMatch(out, /\bsys\b/);
    });
  }
  // A glob character in a downloaded directory's name does not take its committed neighbours too, and
  // one in the project's own path does not stop the exclusion.
  project({ tracked: { ".external_modules/own/a.py": F401 }, files: { ".external_modules/*/b.py": "import sys\n" }, dirName: "p[1]{x}" }, (dir) => {
    const out = buildCheck(dir);
    assert.match(out, /STATIC ERRORS[\s\S]*own\/a\.py/, out);
    assert.doesNotMatch(out, /\bsys\b/, out);
  });
  // ruff splits the option at a comma: a path with one is read rather than split into another pattern.
  project({ tracked: { ".external_modules/own/a.py": "x = 1\n" }, files: { ".external_modules/a,app.py/b.py": F401 } }, (dir) => {
    assert.match(buildCheck(dir), /STATIC ERRORS/);
  });
});

test("what was left out is named, and only what would have been read", () => {
  const files = { ...BAD, [`infra/${M}/x.py`]: "x = 1\n", [`${M}/README.md`]: "x\n", ".terraform/modules/m/a.py": "x = 1\n", ".terraform/modules/m/a.js": "x\n" };
  project({ files }, (dir) => {
    assert.match(downloadedLine(dir), /^build check: 5 file\(s\) under \.external_modules, \.terraform, infra\/\.external_modules were not read: git does not track them/);
  });
  project({ files, repo: false }, (dir) => assert.match(downloadedLine(dir), /^build check: 5 file\(s\) under .* this is not a git repository/));
  project({ tracked: files }, (dir) => assert.equal(downloadedLine(dir), null));
  project({ files: { [`${M}/README.md`]: "x\n" } }, (dir) => assert.equal(downloadedLine(dir), null));
  // One new file beside committed ones.
  project({ tracked: { [`${M}/own.js`]: "const x = 1;\n" }, files: { [`${M}/new.js`]: "const = ;\n" } }, (dir) => assert.match(downloadedLine(dir), /^build check: 1 file\(s\) under \.external_modules were/));
});

// On macOS a committed file can be on disk under another case or Unicode form than git lists, with a
// clean git status. Where names are told apart, the two are two files and both are read.
test("a committed file whose name on disk differs in case or Unicode form is the project's own", () => {
  const E = "\u00e9";
  for (const [committed, onDisk] of [
    [`${M}/Own.js`, `${M}/own.js`],
    [`.external_modules/${E.normalize("NFC")}/own.js`, `.external_modules/${E.normalize("NFD")}/own.js`],
    [`.external_modules/${E.normalize("NFD")}/own.js`, `.external_modules/${E.normalize("NFC")}/own.js`],
    ["App/.External_Modules/own.js", "app/.external_modules/own.js"],
  ]) {
    project({ tracked: { [committed]: "const = ;\n" } }, (dir, { shim }) => {
      shim("ruff", 0);
      const text = readFileSync(path.join(dir, committed), "utf8");
      rmSync(path.join(dir, committed.split("/")[0]), { recursive: true });
      mkdirSync(path.dirname(path.join(dir, onDisk)), { recursive: true });
      writeFileSync(path.join(dir, onDisk), text);
      assert.match(buildCheck(dir), /javascript SYNTAX ERRORS:\n.*own\.js/, committed);
      assert.equal(downloadedLine(dir), null, committed);
    });
  }
});
