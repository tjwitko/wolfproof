import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync, chmodSync, symlinkSync } from "fs";
import { tmpdir } from "os";
import { spawnSync } from "child_process";
import path from "path";

import { sourceCoverage, coverageLine, skippedCodeLine, skippedFilesLine, literalsLine, unreadDirsLine, ignoredDirsLine, ignoredByGit } from "./coverage.mjs";
import { markerSteps } from "./fixture-markers.mjs";

function cov(files) {
  const dir = mkdtempSync(path.join(tmpdir(), "coverage-"));
  try {
    for (const [rel, body] of Object.entries(files)) {
      mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
      writeFileSync(path.join(dir, rel), body);
    }
    return sourceCoverage(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

// The probe: a Rust project exited 0, and the only sign none of its code was read was one advisory
// among several.
test("a project written in a language nothing reads says so, loudly", () => {
  // Rust is read now (agent/sast-rules/rust.yaml), and PHP (php.yaml); Swift is the example of a
  // language nothing reads.
  const c = cov({ "Package.swift": "\n", "Sources/App/main.swift": "\n", "Sources/App/routes.swift": "\n" });
  assert.deepEqual(c.unread, [{ language: "Swift", files: 3 }]);
  assert.equal(c.mostlyUnread, true);
  assert.match(coverageLine(c), /^MOST OF THIS PROJECT'S SOURCE WAS NOT READ: 3 Swift file\(s\), against 0/);
});

test("a minority of unread files is still named, without the capitals", () => {
  const c = cov({ "app.py": "\n", "server.py": "\n", "jobs/Main.scala": "\n" });
  assert.equal(c.mostlyUnread, false);
  assert.match(coverageLine(c), /^1 Scala file\(s\) were not read/);
});

test("a project entirely in languages the checks read gets no line", () => {
  assert.equal(coverageLine(cov({ "index.js": "\n", "app.py": "\n", "main.tf": "\n", "run.sh": "\n" })), null);
});

test("installed dependencies are not the project's source; vendored code is", () => {
  const c = cov({ "index.js": "\n", "node_modules/native/binding.swift": "\n", "vendor/x.swift": "\n" });
  assert.deepEqual(c.unread, [{ language: "Swift", files: 1 }]);
});

test("languages the injection rules read are not called unread", () => {
  const c = cov({ "main.rs": "\n", "Program.cs": "\n", "server.c": "\n", "lib.cpp": "\n", "App.jsx": "\n", "index.php": "\n", "Main.kt": "\n" });
  assert.deepEqual(c.unread, []);
  assert.equal(coverageLine(c), null);
});

// A 545 KB server.js with two open admin routes: the checks that read source skipped it, four of
// them said the project had no source files, and the gate passed. The limit is each walker's; this
// is where it is said. A code file is the gate's could-not-run entry (skippedCodeLine), not a line.
test("a code file over the size limit, or one that cannot be read, is named as skipped code", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "coverage-"));
  try {
    writeFileSync(path.join(dir, "index.js"), "\n");
    writeFileSync(path.join(dir, "big.js"), Buffer.alloc(600 * 1024, 0x20));
    writeFileSync(path.join(dir, "notes.md"), Buffer.alloc(600 * 1024, 0x20));
    const root = process.getuid?.() === 0;
    if (!root) {
      writeFileSync(path.join(dir, "secret.py"), "\n");
      chmodSync(path.join(dir, "secret.py"), 0o000);
    }
    const c = sourceCoverage(dir);
    assert.deepEqual(c.skipped, [
      { file: "big.js", bytes: 600 * 1024, why: "over the 512 KB limit", code: true, readBy: "injection" },
      ...(root ? [] : [{ file: "secret.py", bytes: 1, why: "not readable (EACCES)", code: true, readBy: null }]),
    ]);
    // Not counted as read, and a file no check reads is not counted at all.
    assert.equal(c.readFiles, 1);
    assert.deepEqual(c.unread, []);
    // Code is not the line above the verdict; it is the could-not-run entry.
    assert.equal(coverageLine(c), null);
    assert.equal(skippedFilesLine(c), null);
    const line = skippedCodeLine(c);
    assert.match(line, /^\d code file\(s\) were not read by the checks that read their language: big\.js \(600 KB, over the 512 KB limit; within injection's 1 MB\)/);
    if (!root) assert.match(line, /secret\.py \(not readable \(EACCES\)\)/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// "Every check that reads source skipped them" was the sentence, and between 512 KB and 1 MB it was
// untrue: injection reads to 1 MB. The sentence names who stops where, and each file says whether
// injection read it.
test("the sentence says which checks skipped a file, and which read it", () => {
  const c = cov({
    "between.js": Buffer.alloc(600 * 1024, 0x20),
    "beyond.js": Buffer.alloc(1100 * 1024, 0x20),
    "view.jsx": Buffer.alloc(600 * 1024, 0x20),
  });
  assert.deepEqual(c.skipped.map((s) => [s.file, s.why, s.readBy]), [
    ["between.js", "over the 512 KB limit", "injection"],
    ["beyond.js", "over the 512 KB limit", null],
    ["view.jsx", "over the 512 KB limit", "injection"],
  ]);
  const line = skippedCodeLine(c);
  assert.match(line, /between\.js \(600 KB, over the 512 KB limit; within injection's 1 MB\)/);
  assert.match(line, /beyond\.js \(1100 KB, over the 512 KB limit\)/);
  assert.match(line, /Authentication, code quality, immutability, retention, secret rotation, the manifest contract and the test check stop at 512 KB; injection reads up to 1 MB and is the only check that reads C and C\+\+\./);
  assert.doesNotMatch(line, /Every check/);
});

// Papercut-SMTP: building the service wrote its Angular bundle into a directory git did not ignore,
// and a commit holding the 564 KB main-*.js was exit 3. It stays exit 3; the line says what to do
// about build output, and what that does and does not change.
test("the sentence for a skipped file says build output goes in .gitignore, and that a built tree still holds it", () => {
  const line = skippedCodeLine(cov({ "Web/Assets/main-abc.js": Buffer.alloc(600 * 1024, 0x20) }));
  assert.match(line, /If it is build output, add the directory the build writes it to to \.gitignore and take the file out of git \(git rm --cached\)/);
  assert.match(line, /a fresh checkout, such as CI's, then does not hold it, though a working tree that has built it still does/);
  assert.ok(line.endsWith(`move it under dist/ or build/. ${markerSteps(["Web/Assets/main-abc.js"])}`), line);
});

// Injection is the only check that reads C and C++, and it reads to 1 MB: a 700 KB C file was read
// by everything that reads C. The first version of the list named it as skipped.
// A data module: over 512 KB only for its string literal. Before, every source check skipped it and
// the run exited 3, and no documented way out fitted.
test("a code file over the limit only for its string literals is read, and named above the verdict", () => {
  const b64 = (n) => "QUJDRGVm".repeat(Math.ceil(n / 8)).slice(0, n);
  const c = cov({
    "src/appscsv64.ts": `export const appsCsv64 = "${b64(2 * 1024 * 1024)}";\n`,
    "src/data.py": `DATA = """${b64(700 * 1024)}"""\n`,
    "src/ok.js": "module.exports = 1;\n",
  });
  assert.deepEqual(c.skipped, []);
  assert.deepEqual(c.literals, [
    { file: "src/appscsv64.ts", bytes: 2 * 1024 * 1024 + 29, literals: 1 },
    { file: "src/data.py", bytes: 700 * 1024 + 14, literals: 1 },
  ]);
  assert.equal(c.readFiles, 3);
  assert.equal(skippedCodeLine(c), null);
  const line = literalsLine(c);
  assert.equal(
    line,
    "2 code file(s) over 512 KB were read without their string contents: src/appscsv64.ts (2048 KB, 1 string literal), src/data.py (700 KB, 1 string literal). " +
      "The checks read their code, with the text of their longest base64 or hex literals replaced on the same lines, so line numbers hold; " +
      "what those strings hold was not read, except by the secret scan, which reads every file whole."
  );
  assert.ok(coverageLine(c).includes(line));
});

// Read only when what is left fits: code over the limit is skipped code, as before, with or without a
// literal, and so is a language whose strings are not read.
test("a file still over the limit without its literals, or in a language whose strings are not read, is skipped code", () => {
  const b64 = (n) => "QUJDRGVm".repeat(Math.ceil(n / 8)).slice(0, n);
  const c = cov({
    "big.js": `${"x = f(1);\n".repeat(62_000)}const s = "${b64(1024 * 1024)}";\n`,
    "main.go": `package main\nvar s = "${b64(600 * 1024)}"\n`,
    "broken.ts": `const s = "${b64(600 * 1024)}\n`,
  });
  assert.deepEqual(c.literals, []);
  assert.deepEqual(c.skipped.map((s) => [s.file, s.code]), [["big.js", true], ["broken.ts", true], ["main.go", true]]);
  assert.match(skippedCodeLine(c), /^3 code file\(s\) were not read/);
  assert.equal(literalsLine(c), null);
});

test("a C file is skipped only over injection's limit, the one limit that applies to it", () => {
  const c = cov({ "ok.c": Buffer.alloc(700 * 1024, 0x20), "ok.hpp": Buffer.alloc(900 * 1024, 0x20), "huge.c": Buffer.alloc(1100 * 1024, 0x20) });
  assert.deepEqual(c.skipped, [{ file: "huge.c", bytes: 1100 * 1024, why: "over the 1 MB limit", code: true, readBy: null }]);
  assert.equal(c.readFiles, 2);
  assert.match(skippedCodeLine(c), /huge\.c \(1100 KB, over the 1 MB limit\)/);
});

// The review's repro: a 624 KB pnpm-lock.yaml was "of a kind the checks read ... the verdict says
// nothing about that code", and factory mode exited 3 on every run. The dependency scanner reads
// that file, at any size.
test("a lockfile the dependency scanner reads is not listed, whatever its size", () => {
  const c = cov({
    "package.json": "{}\n",
    "pnpm-lock.yaml": Buffer.alloc(624 * 1024, 0x20),
    "web/pnpm-lock.yaml": Buffer.alloc(2 * 1024 * 1024, 0x20),
  });
  assert.deepEqual(c.skipped, []);
  assert.equal(coverageLine(c), null);
  assert.equal(skippedCodeLine(c), null);
  // Its name is what exempts it, not its extension: another YAML file that size is still named.
  const other = cov({ "pnpm-lock.yaml": Buffer.alloc(624 * 1024, 0x20), "pnpm-lock.backup.yaml": Buffer.alloc(624 * 1024, 0x20) });
  assert.deepEqual(other.skipped.map((s) => s.file), ["pnpm-lock.backup.yaml"]);
});

test("data and configuration over the limit stay a line above the verdict, and are not code", () => {
  const c = cov({
    "index.js": "\n",
    "k8s/values.yaml": Buffer.alloc(600 * 1024, 0x20),
    "db/seed.sql": Buffer.alloc(700 * 1024, 0x20),
    "infra/big.tf": Buffer.alloc(600 * 1024, 0x20),
  });
  assert.deepEqual(c.skipped.map((s) => [s.file, s.code, s.readBy]), [
    ["db/seed.sql", false, null],
    ["infra/big.tf", false, null],
    ["k8s/values.yaml", false, null],
  ]);
  assert.equal(skippedCodeLine(c), null);
  const line = coverageLine(c);
  assert.match(line, /^3 file\(s\) of a kind the checks read were not read: db\/seed\.sql \(700 KB, over the 512 KB limit\), infra\/big\.tf \(600 KB, over the 512 KB limit\), k8s\/values\.yaml \(600 KB, over the 512 KB limit\)\./);
  assert.match(line, /Immutability, retention, the Kubernetes manifest check and the IAM and manifest contracts read YAML, SQL and Terraform up to 512 KB/);
  assert.doesNotMatch(line, /Every check|that code/);
});

// Mastodon's public/sw.js: a link to a file the build writes. A walker that follows links met it
// and moved on, so it is named; there is no code behind it, so it is not could-not-run.
test("a link to a file that is not there is named, and is not code that went unread", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "coverage-"));
  try {
    writeFileSync(path.join(dir, "index.js"), "\n");
    symlinkSync(path.join(dir, "packs", "sw.js"), path.join(dir, "sw.js"));
    const c = sourceCoverage(dir);
    assert.deepEqual(c.skipped, [{ file: "sw.js", bytes: null, why: "a symbolic link to a file that is not there", code: false, readBy: null }]);
    assert.equal(skippedCodeLine(c), null);
    assert.match(coverageLine(c), /^1 file\(s\) of a kind the checks read were not read: sw\.js \(a symbolic link to a file that is not there\)\./);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a project whose files are all under the limit has nothing skipped", () => {
  const c = cov({ "index.js": "\n", "app.py": "\n" });
  assert.deepEqual(c.skipped, []);
  assert.equal(coverageLine(c), null);
});

// A directory no walker could list read as an empty one. A project whose only Python file had a
// syntax error, under a directory that could be listed and not entered, exited 0 with nothing said.
test("a directory that cannot be listed is named, and the sentence says no check read it", { skip: process.getuid?.() === 0 && "root reads every directory" }, () => {
  const dir = mkdtempSync(path.join(tmpdir(), "coverage-"));
  const write = (rel, body) => {
    mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    writeFileSync(path.join(dir, rel), body);
  };
  const chmodded = (rel, mode) => {
    chmodSync(path.join(dir, rel), mode);
    try {
      return sourceCoverage(dir);
    } finally {
      chmodSync(path.join(dir, rel), 0o755);
    }
  };
  try {
    write("a.py", "\n");
    write("lib/secret/b.py", "\n");
    write("node_modules/x/index.js", "\n");
    const expected = [{ dir: "lib/secret", why: "not readable (EACCES)", ignored: false }];
    // It cannot be listed; its parent can be listed and not entered.
    assert.deepEqual(chmodded("lib/secret", 0o311).unreadDirs, expected);
    assert.deepEqual(chmodded("lib", 0o644).unreadDirs, expected);
    assert.equal(
      unreadDirsLine(chmodded("lib/secret", 0o311)),
      '1 directory could not be listed, so no check read the files in it: lib/secret/, not readable (EACCES). A check that cannot list a directory says nothing about the code in it, and says "no source files" when that was the only code. Make it readable by the user the gate runs as, or remove it.'
    );
    // A directory every check skips is not read either way, so it is not named.
    assert.deepEqual(chmodded("node_modules", 0o311).unreadDirs, []);
    assert.deepEqual(sourceCoverage(dir).unreadDirs, []);
    assert.equal(unreadDirsLine(sourceCoverage(dir)), null);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// A docker-compose bind mount (./data/postgres, the container's user's, mode 700, ignored) made
// every run of its project exit 3, with sudo chmod the only way out. A directory git ignores and
// tracks nothing under is said above the verdict; one git tracks, or any outside a repository, is not.
test("a directory that cannot be listed is a line above the verdict only when git ignores it and tracks nothing there", { skip: process.getuid?.() === 0 && "root reads every directory" }, () => {
  const dir = mkdtempSync(path.join(tmpdir(), "coverage-"));
  const write = (rel, body) => {
    mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    writeFileSync(path.join(dir, rel), body);
  };
  const git = (...args) => spawnSync("git", ["-c", "user.email=t@example.invalid", "-c", "user.name=t", ...args], { cwd: dir, encoding: "utf8" });
  const locked = ["data/postgres", "lib/secret", "logs/keep"];
  try {
    write("a.py", "\n");
    write("data/postgres/pg.py", "\n");
    write("lib/secret/b.py", "\n");
    write("logs/keep/c.py", "\n");
    write(".gitignore", "data/\nlogs/\n");
    // Outside a repository nothing is ignored, whatever .gitignore says.
    for (const d of locked) chmodSync(path.join(dir, d), 0o000);
    try {
      assert.deepEqual(sourceCoverage(dir).unreadDirs.map((d) => [d.dir, d.ignored]), [["data/postgres", false], ["lib/secret", false], ["logs/keep", false]]);
      assert.equal(ignoredByGit(dir, "data/postgres"), false);
    } finally {
      for (const d of locked) chmodSync(path.join(dir, d), 0o755);
    }
    git("init", "-q");
    git("add", "-A");
    git("add", "-f", "logs/keep/c.py");
    git("commit", "-q", "-m", "a");
    for (const d of locked) chmodSync(path.join(dir, d), 0o000);
    try {
      const c = sourceCoverage(dir);
      // Ignored, nothing tracked: the line. Tracked: could-not-run. Ignored with a file force-added
      // under it: tracked, so could-not-run.
      assert.deepEqual(c.unreadDirs.map((d) => [d.dir, d.ignored]), [["data/postgres", true], ["lib/secret", false], ["logs/keep", false]]);
      assert.equal(
        ignoredDirsLine(c),
        "1 directory git ignores could not be listed, so no check read the files in it: data/postgres/, not readable (EACCES). Git tracks nothing there, so none of it is in the project's history; a container's bind mount looks like this."
      );
      assert.match(coverageLine(c), /^1 directory git ignores could not be listed/);
      assert.match(unreadDirsLine(c), /^2 directories could not be listed, so no check read the files in them: lib\/secret\/, not readable \(EACCES\); logs\/keep\/, not readable \(EACCES\)\./);
      // The project directory itself is never ignored.
      assert.equal(ignoredByGit(dir, "."), false);
    } finally {
      for (const d of locked) chmodSync(path.join(dir, d), 0o755);
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// `git check-ignore -- dir/` exits 0 both when git ignores the directory and when the rules ignore
// only what is in it, where git still descends and a negation can take a file back out. Measured
// with git 2.50.1 on `*`, `!vendor_src/`, `!*.js`: the trailing-slash form exits 0, the form
// without it reports the negation, and `git status` lists vendor_src/v.js. Both forms are asked.
test("ignoredByGit: a directory is ignored only when git ignores the directory itself, not just what is in it", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "coverage-"));
  const git = (...args) => spawnSync("git", ["-c", "user.email=t@example.invalid", "-c", "user.name=t", ...args], { cwd: dir, encoding: "utf8" });
  try {
    git("init", "-q");
    mkdirSync(path.join(dir, "vendor_src"));
    writeFileSync(path.join(dir, "vendor_src", "v.js"), "\n");
    const withRules = (rules) => {
      writeFileSync(path.join(dir, ".gitignore"), rules);
      return ignoredByGit(dir, "vendor_src");
    };
    // The directory itself is ignored: git does not descend.
    assert.equal(withRules("vendor_src/\n"), true);
    assert.equal(withRules("vendor_src\n"), true);
    assert.equal(withRules("*\n!*.js\n!.gitignore\n"), true);
    // Only what is in it is ignored: git descends, and v.js is untracked in the first.
    assert.equal(withRules("*\n!vendor_src/\n!*.js\n!.gitignore\n"), false);
    assert.equal(withRules("*\n!vendor_src/\n!.gitignore\n"), false);
    assert.equal(withRules("vendor_src/*\n"), false);
    assert.equal(withRules("vendor_src/**\n"), false);
    assert.equal(withRules("vendor_src/*\n!vendor_src/*.js\n"), false);
    // Not ignored at all.
    assert.equal(withRules("*\n!*/\n!*.js\n!.gitignore\n"), false);
    assert.equal(withRules("*.log\n"), false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
