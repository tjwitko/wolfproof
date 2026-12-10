import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, mkdirSync, rmSync, readFileSync, chmodSync, existsSync } from "fs";
import { tmpdir } from "os";
import path from "path";

import { goBuildImage, newestGoLine, goLines, compareGo } from "./go-image.mjs";
import { localTools, unavailableCheckers, UNAVAILABLE } from "./agent-loop.mjs";
import { EOL } from "./eol-data.mjs";

function project(files, fn) {
  const dir = mkdtempSync(path.join(tmpdir(), "goimage-"));
  for (const [rel, contents] of Object.entries(files)) {
    const full = path.join(dir, rel);
    mkdirSync(path.dirname(full), { recursive: true });
    writeFileSync(full, contents);
  }
  try {
    return fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

const MAIN = "package main\n\nfunc main() {}\n";
const LINES = { golang: [{ cycle: "1.26" }, { cycle: "1.27" }, { cycle: "1.25" }] };
const image = (files) => project(files, (dir) => goBuildImage(dir, { eol: LINES }));

test("a go line older than the newest release line builds on the newest", () => {
  // golang:1.22 is the image every project got; Go 1.22 reached end of life in 2025-02.
  assert.deepEqual(image({ "go.mod": "module x\n\ngo 1.22\n" }), { image: "golang:1.27", required: "1.22" });
  assert.equal(image({ "go.mod": "module x\n\ngo 1.21.0\n" }).image, "golang:1.27");
  assert.equal(image({ "go.mod": "module x\n\ngo 1.27\n" }).image, "golang:1.27");
});

test("a go line on or past the newest release line names its own image", () => {
  // "go.mod requires go >= 1.27.1 (running go 1.22.12)" was the study's stop.
  assert.equal(image({ "go.mod": "module x\n\ngo 1.27.1\n" }).image, "golang:1.27.1");
  assert.equal(image({ "go.mod": "module x\n\ngo 1.28\n" }).image, "golang:1.28");
  assert.equal(image({ "go.mod": "module x\n\ngo 1.28.2 // a comment\n" }).image, "golang:1.28.2");
});

test("no go.mod, or one with no go line, builds on the newest", () => {
  assert.equal(image({}).image, "golang:1.27");
  assert.equal(image({ "go.mod": "module x\n" }).image, "golang:1.27");
});

test("go.work's go line counts with go.mod's, and the higher wins", () => {
  assert.equal(image({ "go.mod": "module x\n\ngo 1.26\n", "go.work": "go 1.28.1\n\nuse .\n" }).image, "golang:1.28.1");
  assert.equal(image({ "go.mod": "module x\n\ngo 1.28.1\n", "go.work": "go 1.26\n\nuse .\n" }).image, "golang:1.28.1");
});

test("a toolchain line does not choose the image", () => {
  // It is a preference: with GOTOOLCHAIN=local the go command builds on any Go the go line allows.
  assert.equal(image({ "go.mod": "module x\n\ngo 1.25\n\ntoolchain go1.29.0\n" }).image, "golang:1.27");
});

test("a go line that is not a release number chooses no image", () => {
  // go.mod is the project's text, and the tag is built from it.
  for (const v of ["1.28rc1", "latest", "1.27:evil", "1.27@sha256:00", "../../x", "1", "1.27.1.1", "v1.27"]) {
    const r = image({ "go.mod": `module x\n\ngo ${v}\n` });
    assert.equal(r.image, undefined, v);
    assert.match(r.error, /not a Go release number/, v);
  }
});

test("only the tag comes from the project, never the repository", () => {
  for (const v of ["1.22", "1.27.1", "1.30"]) assert.match(image({ "go.mod": `module x\n\ngo ${v}\n` }).image, /^golang:\d+\.\d+(\.\d+)?$/);
});

test("the newest release line is read from the end-of-life data, by number not by order", () => {
  assert.equal(newestGoLine(LINES), "1.27");
  assert.equal(newestGoLine({ golang: [{ cycle: "1.9" }, { cycle: "1.10" }] }), "1.10");
  assert.equal(newestGoLine({}), null);
  assert.match(project({}, (dir) => goBuildImage(dir, { eol: {} })).error, /names no Go release/);
  // The generated data has Go in it; without it every Go build would be could-not-run.
  assert.match(newestGoLine(EOL), /^\d+\.\d+$/);
  assert.ok(compareGo(newestGoLine(EOL), "1.22") > 0);
});

test("go lines are read the way go.mod writes them", () => {
  assert.deepEqual(goLines("module x\n\ngo 1.22\n"), ["1.22"]);
  assert.deepEqual(goLines("module x\n\tgo 1.22 // c\n"), ["1.22"]);
  assert.deepEqual(goLines("module x\n// go 1.30\ntoolchain go1.29\n"), []);
});

// The image goes to the real check. A fake `docker` on PATH records every call it gets, and has no
// image, so the check looks for it and then pulls it.
function withRecordingDocker(fn) {
  const bin = mkdtempSync(path.join(tmpdir(), "recdocker-"));
  const log = path.join(bin, "calls");
  writeFileSync(path.join(bin, "docker"), `#!/bin/sh\nprintf '%s\\n' "$*" >> '${log}'\n[ "$1" = image ] && exit 1\nexit 0\n`);
  chmodSync(path.join(bin, "docker"), 0o755);
  const saved = process.env.PATH;
  process.env.PATH = `${bin}${path.delimiter}${saved}`;
  try {
    return fn(() => (existsSync(log) ? readFileSync(log, "utf8").trim().split("\n") : []));
  } finally {
    process.env.PATH = saved;
    rmSync(bin, { recursive: true, force: true });
  }
}

const buildCheck = (dir) => String(localTools(dir, null).build_check.run({}));
const newest = newestGoLine(EOL);

test("build_check pulls and builds in the image the go.mod asks for", () => {
  project({ "go.mod": "module x\n\ngo 1.22\n", "main.go": MAIN }, (dir) =>
    withRecordingDocker((calls) => {
      assert.match(buildCheck(dir), /go build: OK/);
      const [inspect, pull, run] = calls();
      assert.equal(inspect, `image inspect --format {{.Id}} golang:${newest}`);
      assert.equal(pull, `pull -q golang:${newest}`);
      assert.ok(run.includes(` golang:${newest} `), run);
      assert.doesNotMatch(calls().join("\n"), /golang:1\.22\b/);
    })
  );
  project({ "go.mod": "module x\n\ngo 9.1.2\n", "main.go": MAIN }, (dir) =>
    withRecordingDocker((calls) => {
      buildCheck(dir);
      assert.equal(calls()[1], "pull -q golang:9.1.2");
    })
  );
});

test("build_check mounts the project read-only and builds a copy", () => {
  // Mounted read-write, `go mod tidy` wrote a require and a go.sum into the project, and
  // `go build ./...` left the binary of a lone main package there.
  project({ "go.mod": "module x\n\ngo 1.27\n", "main.go": MAIN }, (dir) =>
    withRecordingDocker((calls) => {
      buildCheck(dir);
      const run = calls().find((c) => c.startsWith("run "));
      assert.ok(run.includes(`-v ${dir}:/src:ro `), run);
      assert.doesNotMatch(run, /-w \/src\b/);
      // Every step of the copy succeeds or the build does not start: no pipe, and no `;` before the build.
      assert.match(run, /\{ mkdir \/work && tar -C \/src .* -cf \/tmp\/project\.tar \. && tar -C \/work -xf \/tmp\/project\.tar && .*cd \/work; \} \|\| \{ .*exit 97; \}; /);
      assert.doesNotMatch(run, /\| tar/);
    })
  );
});

test("a go line no image can be chosen for is could-not-run, and docker is not called", () => {
  project({ "go.mod": "module x\n\ngo 1.27:evil\n", "main.go": MAIN }, (dir) =>
    withRecordingDocker((calls) => {
      const out = buildCheck(dir);
      assert.ok(out.includes(UNAVAILABLE), out);
      assert.match(unavailableCheckers(out)[0], /go line in go\.mod names "1\.27:evil".*so the Go build did not run/);
      assert.doesNotMatch(out, /BUILD ERRORS/);
      assert.deepEqual(calls(), []);
    })
  );
});

test("a version with no image is could-not-run, not build errors", () => {
  // A go line for a Go not yet released names a tag that does not exist.
  project({ "go.mod": "module x\n\ngo 9.1\n", "main.go": MAIN }, (dir) => {
    const bin = mkdtempSync(path.join(tmpdir(), "nopull-"));
    writeFileSync(path.join(bin, "docker"), '#!/bin/sh\n[ "$1" = image ] && exit 1\n[ "$1" = pull ] && { echo "manifest for golang:9.1 not found" >&2; exit 1; }\nexit 0\n');
    chmodSync(path.join(bin, "docker"), 0o755);
    const saved = process.env.PATH;
    process.env.PATH = `${bin}${path.delimiter}${saved}`;
    try {
      const out = buildCheck(dir);
      assert.match(unavailableCheckers(out)[0], /could not obtain golang:9\.1.*not found/);
      assert.doesNotMatch(out, /BUILD ERRORS/);
    } finally {
      process.env.PATH = saved;
      rmSync(bin, { recursive: true, force: true });
    }
  });
});

// The container's script, run for real: a fake `docker` runs the `sh -c` script it is given here,
// with /src the mounted project, /work and /tmp in a directory of its own, and its working directory
// standing in for the image's /go, which holds no module. A fake `go` builds a directory holding a
// go.mod, fails on one holding broken.go, and in a directory with no go.mod fails as the real one does.
const RUNNING_DOCKER = `#!/usr/bin/env node
const fs = require("fs"), path = require("path"), os = require("os"), cp = require("child_process");
const a = process.argv.slice(2);
if (a[0] !== "run") process.exit(0);
const src = a[a.indexOf("-v") + 1].replace(/:\\/src:ro$/, "");
const root = fs.mkdtempSync(path.join(os.tmpdir(), "ctr-"));
const work = process.env.FAKE_NO_WORK ? path.join(root, "missing", "work") : path.join(root, "work");
fs.mkdirSync(path.join(root, "tmp"));
const script = a[a.length - 1].split("/tmp/").join(path.join(root, "tmp") + "/").split("/work").join(work).split("/src").join(src);
const r = cp.spawnSync("sh", ["-c", script], { cwd: root, stdio: "inherit" });
cp.spawnSync("chmod", ["-R", "u+rwx", root]);
try { fs.rmSync(root, { recursive: true, force: true }); } catch {}
process.exit(r.status ?? 1);
`;
// Under a go.work, as the real one: -mod=mod is refused, ./... names no module when the root has no
// go.mod, \`go list -m\` prints each module the go.work uses, and a module's directory/... builds it.
// As the real one, a build with no -o of one module that is one main package writes a binary named for
// the module path's last element, and fails before compiling when a directory of that name is there.
const FAKE_GO = `#!/bin/sh
has_o=0; for a in "$@"; do [ "$a" = -o ] && has_o=1; done
collides() {
  [ "$has_o" = 1 ] && return 1
  [ "$(find "$1" -name '*.go' | sed 's|/[^/]*$||' | sort -u | wc -l | tr -d ' ')" = 1 ] || return 1
  grep -qs '^package main' "$1"/*.go || return 1
  m=$(sed -n 's/^module[[:space:]]*//p' "$1/go.mod"); n="\${m##*/}"
  [ -d "$n" ] || return 1
  echo "go: build output \\"$n\\" already exists and is a directory" >&2
}
uses() { sed -n 's/^[[:space:]]*\\(use[[:space:]]\\{1,\\}\\)\\{0,1\\}"\\{0,1\\}\\(\\.\\/[^"]*[^"[:space:]]\\)"\\{0,1\\}[[:space:]]*$/\\2/p' go.work; }
case "$1" in
  mod) exit 0 ;;
  list)
    if [ -f go.work ] && [ "$2" = -m ]; then
      uses | while IFS= read -r d; do [ -f "$d/go.mod" ] || { echo "go: cannot load module $d listed in go.work file: open $d/go.mod: no such file or directory" >&2; exit 1; }; done || exit 1
      # A go.work with no use lists one module with no directory, as the real one does.
      [ -n "$(uses)" ] || { case "$4" in *"{{if .Dir}}"*) ;; *) echo "/..." ;; esac; exit 0; }
      uses | while IFS= read -r d; do echo "$PWD/\${d#./}/..."; done
      exit 0
    fi
    exit 1 ;;
  build)
    [ -n "$FAKE_GO_LOG" ] && printf '%s\\n' "$@" >> "$FAKE_GO_LOG"
    [ -n "$FAKE_GO_EXIT" ] && { echo "a build step exited $FAKE_GO_EXIT" >&2; exit "$FAKE_GO_EXIT"; }
    if [ -f go.work ]; then
      case "$GOFLAGS" in *-mod=mod*) echo 'go: -mod may only be set to readonly or vendor when in workspace mode, but it is set to "mod"' >&2; exit 1 ;; esac
      built=0
      [ "$(printf '%s\\n' "$@" | grep -c '/[.][.][.]$')" = 1 ] && for a in "$@"; do
        case "$a" in */...) d="\${a%/...}"; [ -n "$d" ] && [ "$d" != . ] && collides "$d" && exit 1 ;; esac
      done
      for a in "$@"; do
        case "$a" in
          ./...) [ -f go.mod ] || { echo "pattern ./...: directory prefix . does not contain modules listed in go.work or their selected dependencies" >&2; exit 1; } ;;
          /...) echo "pattern /...: directory prefix / does not contain modules listed in go.work or their selected dependencies" >&2; exit 1 ;;
          */...) d="\${a%/...}"; [ -f "$d/go.mod" ] || { echo "no module in $d" >&2; exit 1; }
                 [ -f "$d/broken.go" ] && { echo "$d/broken.go:3:1: syntax error: unexpected }" >&2; exit 1; }
                 built=1 ;;
        esac
      done
      [ "$built" = 1 ] || [ -f go.mod ] || { echo "no packages to build" >&2; exit 1; }
      exit 0
    fi
    [ -n "$FAKE_GO_LOG" ] && printf 'in %s\\n' "$PWD" >> "$FAKE_GO_LOG"
    [ -f go.mod ] || { echo "go: directory prefix . does not contain main module or its selected dependencies" >&2; exit 1; }
    collides . && exit 1
    [ -f broken.go ] && { echo "./broken.go:3:1: syntax error: unexpected }" >&2; exit 1; }
    exit 0 ;;
esac
exit 0
`;
function withRunningDocker(env, fn) {
  const bin = mkdtempSync(path.join(tmpdir(), "rundocker-"));
  writeFileSync(path.join(bin, "docker"), RUNNING_DOCKER, { mode: 0o755 });
  writeFileSync(path.join(bin, "go"), FAKE_GO, { mode: 0o755 });
  const names = ["FAKE_NO_WORK", "FAKE_GO_EXIT", "FAKE_GO_LOG"];
  const saved = { PATH: process.env.PATH, ...Object.fromEntries(names.map((n) => [n, process.env[n]])) };
  process.env.PATH = `${bin}${path.delimiter}${saved.PATH}`;
  for (const n of names) if (env[n] !== undefined) process.env[n] = String(env[n]);
  try {
    return fn();
  } finally {
    process.env.PATH = saved.PATH;
    for (const n of names) {
      if (saved[n] === undefined) delete process.env[n];
      else process.env[n] = saved[n];
    }
    rmSync(bin, { recursive: true, force: true });
  }
}
const GOMOD = "module example.com/x\n\ngo 1.27\n";

test("the container's script builds a copy, and a build error in it is still build errors", () => {
  project({ "go.mod": GOMOD, "main.go": MAIN }, (dir) => withRunningDocker({}, () => assert.match(buildCheck(dir), /^go build: OK$/m)));
  project({ "go.mod": GOMOD, "main.go": MAIN, "broken.go": "package main\n\n}\n" }, (dir) =>
    withRunningDocker({}, () => {
      const out = buildCheck(dir);
      assert.match(out, /go BUILD ERRORS:\n.*broken\.go:3:1: syntax error/);
      assert.ok(!out.includes(UNAVAILABLE), out);
    })
  );
});

test("a project the container could not copy whole is could-not-run, not a pass of what was copied", (t) => {
  if (process.getuid?.() === 0) return t.skip("root reads a directory with no permissions");
  // tar cannot read the directory, and the copy is partial: a build of it said nothing of what is in there.
  project({ "go.mod": GOMOD, "main.go": MAIN, "locked/l.go": "package locked\n" }, (dir) => {
    chmodSync(path.join(dir, "locked"), 0o000);
    try {
      withRunningDocker({}, () => {
        const out = buildCheck(dir);
        assert.doesNotMatch(out, /go build: OK/);
        assert.doesNotMatch(out, /BUILD ERRORS/);
        assert.ok(unavailableCheckers(out).some((l) => /the project could not be copied into the Go container, so the Go build did not run/.test(l)), out);
      });
    } finally {
      chmodSync(path.join(dir, "locked"), 0o755);
    }
  });
});

test("a copy step that fails before the build is could-not-run, not build errors from another directory", () => {
  // mkdir /work fails: the build must not go on in the image's own directory, where it fails as the
  // project's build errors.
  project({ "go.mod": GOMOD, "main.go": MAIN }, (dir) =>
    withRunningDocker({ FAKE_NO_WORK: 1 }, () => {
      const out = buildCheck(dir);
      assert.doesNotMatch(out, /BUILD ERRORS|does not contain main module/);
      assert.ok(unavailableCheckers(out).some((l) => /the project could not be copied into the Go container, so the Go build did not run/.test(l)), out);
    })
  );
});

test("a build that exits 97 without the copy's line is build errors, not a copy that failed", () => {
  // The code alone does not make a copy failure: a build step that exits 97 stays the project's.
  project({ "go.mod": GOMOD, "main.go": MAIN }, (dir) =>
    withRunningDocker({ FAKE_GO_EXIT: 97 }, () => {
      const out = buildCheck(dir);
      assert.match(out, /go BUILD ERRORS:\n.*a build step exited 97/);
      assert.doesNotMatch(out, /could not be copied/);
      assert.ok(!out.includes(UNAVAILABLE), out);
    })
  );
});

// A go.work: two modules, one importing the other, and no go.sum. Under it, go refuses -mod=mod, and with
// no go.mod at the root ./... names nothing; each module the go.work uses is built.
const WORKSPACE = {
  "go.work": "go 1.27\n\nuse (\n\t./a\n\t./b\n)\n",
  "a/go.mod": "module example.com/a\n\ngo 1.27\n",
  "a/main.go": 'package main\n\nimport "example.com/b"\n\nfunc main() { b.F() }\n',
  "b/go.mod": "module example.com/b\n\ngo 1.27\n",
  "b/b.go": "package b\n\nfunc F() {}\n",
};

// The build_check output, and the module directories the go builds were given, relative to the copy:
// "go build: OK" alone cannot tell a build of every module from a build of one.
function buildWithArgs(dir) {
  const logDir = mkdtempSync(path.join(tmpdir(), "goargs-"));
  const log = path.join(logDir, "args");
  try {
    return withRunningDocker({ FAKE_GO_LOG: log }, () => {
      const out = buildCheck(dir);
      const lines = existsSync(log) ? readFileSync(log, "utf8").split("\n") : [];
      const built = lines.map((l) => l.match(/\/work\/(.+)\/\.\.\.$/)?.[1]).filter(Boolean).sort();
      return { out, built };
    });
  } finally {
    rmSync(logDir, { recursive: true, force: true });
  }
}

test("a go.work project builds each module it uses, with no -mod flag and no go.sum", () => {
  project(WORKSPACE, (dir) => {
    const { out, built } = buildWithArgs(dir);
    assert.match(out, /^go build: OK$/m, out);
    assert.doesNotMatch(out, /BUILD ERRORS|-mod may only be set/);
    assert.deepEqual(built, ["a", "b"]);
  });
  // One `use` line, the form without brackets.
  project({ ...WORKSPACE, "go.work": "go 1.27\n\nuse ./a\nuse ./b\n" }, (dir) => {
    const { out, built } = buildWithArgs(dir);
    assert.match(out, /^go build: OK$/m);
    assert.deepEqual(built, ["a", "b"]);
  });
});

test("a build error in a module a go.work uses is still build errors", () => {
  project({ ...WORKSPACE, "b/broken.go": "package b\n\n}\n" }, (dir) => withRunningDocker({}, () => {
    const out = buildCheck(dir);
    assert.match(out, /go BUILD ERRORS:\n.*b\/broken\.go:3:1: syntax error/);
    assert.ok(!out.includes(UNAVAILABLE), out);
  }));
});

test("a go.work go does not accept is build errors, not a build of nothing", () => {
  // go list -m fails: nothing is built, and that is not OK.
  project({ ...WORKSPACE, "go.work": "go 1.27\n" }, (dir) => withRunningDocker({}, () => {
    const out = buildCheck(dir);
    assert.doesNotMatch(out, /go build: OK/);
    assert.match(out, /go BUILD ERRORS/);
  }));
});

test("a go.work go list rejects, or one that lists no module, is never a build that passed", () => {
  // go list fails on a `use` directory with no go.mod: its status is kept, so nothing is called built.
  project({ ...WORKSPACE, "go.work": "go 1.27\n\nuse (\n\t./a\n\t./missing\n)\n" }, (dir) => withRunningDocker({}, () => {
    const out = buildCheck(dir);
    assert.doesNotMatch(out, /go build: OK/);
    assert.match(out, /go BUILD ERRORS:\n.*cannot load module \.\/missing/);
  }));
  project({ ...WORKSPACE, "go.work": "go 1.27\n" }, (dir) => withRunningDocker({}, () => {
    const out = buildCheck(dir);
    assert.doesNotMatch(out, /go build: OK/);
    assert.match(out, /go BUILD ERRORS:\n.*wolfproof: the go\.work lists no modules/);
  }));
});

test("a module directory with a space in its name is one directory to the build", () => {
  const files = {
    "go.work": 'go 1.27\n\nuse (\n\t"./my app"\n\t./b\n)\n',
    "my app/go.mod": "module example.com/a\n\ngo 1.27\n",
    "my app/main.go": WORKSPACE["a/main.go"],
    "b/go.mod": WORKSPACE["b/go.mod"],
    "b/b.go": WORKSPACE["b/b.go"],
  };
  project(files, (dir) => {
    const { out, built } = buildWithArgs(dir);
    assert.match(out, /^go build: OK$/m);
    assert.deepEqual(built, ["b", "my app"]);
  });
});

test("a go.work module that is one main package builds, and a compile error in it is still named", () => {
  // `use ./a`, module example.com/a, one main package: with no -o, go writes the binary "a" where the
  // directory a is, and fails on that before it compiles anything.
  const files = {
    "go.work": "go 1.27\n\nuse ./a\n",
    "a/go.mod": "module example.com/a\n\ngo 1.27\n",
    "a/main.go": "package main\n\nfunc main() {}\n",
  };
  project(files, (dir) => withRunningDocker({}, () => assert.match(buildCheck(dir), /^go build: OK$/m)));
  project({ ...files, "a/broken.go": "package main\n\n}\n" }, (dir) => withRunningDocker({}, () => {
    const out = buildCheck(dir);
    assert.match(out, /go BUILD ERRORS:\n.*a\/broken\.go:3:1: syntax error/);
    assert.doesNotMatch(out, /already exists/);
  }));
});

test("a module that is one main package builds beside a directory of its own name", () => {
  // module example.com/app, main.go at the root, and an app/ directory with no Go in it.
  const files = { "go.mod": "module example.com/app\n\ngo 1.27\n", "main.go": MAIN, "app/README": "notes\n" };
  project(files, (dir) => withRunningDocker({}, () => assert.match(buildCheck(dir), /^go build: OK$/m)));
  project({ ...files, "broken.go": "package main\n\n}\n" }, (dir) => withRunningDocker({}, () => {
    const out = buildCheck(dir);
    assert.match(out, /go BUILD ERRORS:\n.*broken\.go:3:1: syntax error/);
    assert.doesNotMatch(out, /already exists/);
  }));
});

// No go.mod and no go.work at the root, and modules below it: crAPI's Go service is
// services/community, beside a Java one, and `go build ./...` at the top failed with "directory prefix .
// does not contain main module". Each module is built in its own directory.
function builtIn(dir) {
  const logDir = mkdtempSync(path.join(tmpdir(), "gocwd-"));
  const log = path.join(logDir, "args");
  try {
    return withRunningDocker({ FAKE_GO_LOG: log }, () => {
      const out = buildCheck(dir);
      const lines = existsSync(log) ? readFileSync(log, "utf8").split("\n") : [];
      const dirs = lines.map((l) => l.match(/^in .*\/work(?:\/(.+))?$/)).filter(Boolean).map((m) => m[1] || ".").sort();
      return { out, dirs };
    });
  } finally {
    rmSync(logDir, { recursive: true, force: true });
  }
}

const COMMUNITY = {
  "services/community/go.mod": "module example.com/community\n\ngo 1.27\n",
  "services/community/main.go": MAIN,
  "services/community/api/api.go": "package api\n",
  "services/identity/src/main/java/App.java": "class App {}\n",
};

test("modules below a root with no go.mod are each built in their own directory", () => {
  project(COMMUNITY, (dir) => {
    const { out, dirs } = builtIn(dir);
    assert.match(out, /^go build: OK$/m, out);
    assert.ok(!out.includes(UNAVAILABLE), out);
    assert.deepEqual(dirs, ["services/community"]);
  });
  // Two modules, the first broken: both are built, and the errors say whose they are.
  project({ ...COMMUNITY, "lib/go.mod": "module example.com/lib\n\ngo 1.27\n", "lib/broken.go": "package main\n\n}\n" }, (dir) => {
    const { out, dirs } = builtIn(dir);
    assert.deepEqual(dirs, ["lib", "services/community"]);
    assert.match(out, /go BUILD ERRORS:\nin lib:\n\.\/broken\.go:3:1: syntax error/);
    assert.doesNotMatch(out, /in services\/community:/);
  });
});

test("Go files in no module are named and not built, and a go.mod under vendor/ is no module", () => {
  project({ ...COMMUNITY, "scripts/gen.go": MAIN, "services/community/vendor/example.com/dep/go.mod": "module example.com/dep\n", "services/community/vendor/example.com/dep/d.go": "package dep\n" }, (dir) => {
    const { out, dirs } = builtIn(dir);
    assert.deepEqual(dirs, ["services/community"]);
    assert.match(out, /^go build: OK$/m);
    assert.deepEqual(unavailableCheckers(out).filter((l) => /in no module/.test(l)).length, 1, out);
    assert.match(out, /1 Go file\(s\) are in no module, with no go\.mod in their directory or above it, so they were not built: scripts\/gen\.go\./);
    // And says what to do, since the project is what changes: a reader unsure whose the line is
    // otherwise guesses.
    assert.match(out, /scripts\/gen\.go\. Move each into the module it belongs to, or give its directory a go\.mod; if they are not meant to be built, move them under testdata\/ or a directory whose name starts with _, which go skips\./);
  });
});

test("a go.mod, or Go files, under _examples/, .cache/ or testdata/ are neither built nor named: go build ./... does not enter them", () => {
  for (const at of ["_examples/demo", ".cache/mod", "services/community/testdata/golden"]) {
    project({ ...COMMUNITY, [`${at}/go.mod`]: "module example.com/x\n", [`${at}/broken.go`]: "package main\n\n}\n", [`${at}/loose/gen.go`]: MAIN }, (dir) => {
      const { out, dirs } = builtIn(dir);
      assert.deepEqual(dirs, ["services/community"], at);
      assert.match(out, /^go build: OK$/m, `${at}\n${out}`);
      assert.ok(!/in no module/.test(out), `${at}\n${out}`);
    });
  }
  // A Go file whose own name starts with _ is not read by go either.
  project({ ...COMMUNITY, "scripts/_gen.go": MAIN }, (dir) => assert.ok(!/in no module/.test(builtIn(dir).out)));
});

test("a module directory whose name starts with - is a directory to the build, and each module's errors are its own", () => {
  // -svc builds; lib after it is broken; ok after that builds. Only lib's errors are shown, under lib.
  project(
    {
      "-svc/go.mod": "module example.com/svc\n\ngo 1.27\n",
      "-svc/main.go": MAIN,
      "lib/go.mod": "module example.com/lib\n\ngo 1.27\n",
      "lib/broken.go": "package main\n\n}\n",
      "ok/go.mod": "module example.com/ok\n\ngo 1.27\n",
      "ok/main.go": MAIN,
    },
    (dir) => {
      const { out, dirs } = builtIn(dir);
      assert.deepEqual(dirs, ["-svc", "lib", "ok"], out);
      assert.match(out, /go BUILD ERRORS:\nin lib:\n\.\/broken\.go:3:1: syntax error/);
      assert.doesNotMatch(out, /in -svc:|in ok:/, out);
    }
  );
});

test("a module directory with a space or a quote in its name is one directory to the build", () => {
  project({ "it's my app/go.mod": "module example.com/a\n\ngo 1.27\n", "it's my app/main.go": MAIN }, (dir) => {
    const { out, dirs } = builtIn(dir);
    assert.match(out, /^go build: OK$/m, out);
    assert.deepEqual(dirs, ["it's my app"]);
  });
});

test("a module below the root asks for its own Go", () => {
  project({ ...COMMUNITY, "services/community/go.mod": "module example.com/community\n\ngo 9.1.2\n" }, (dir) =>
    withRecordingDocker((calls) => {
      buildCheck(dir);
      assert.equal(calls()[1], "pull -q golang:9.1.2");
    })
  );
  const LINES2 = { golang: [{ cycle: "1.27" }] };
  project({ "svc/go.mod": "module x\n\ngo 1.28.1\n" }, (dir) => {
    assert.equal(goBuildImage(dir, { eol: LINES2 }).image, "golang:1.27");
    assert.equal(goBuildImage(dir, { eol: LINES2, modules: ["svc"] }).image, "golang:1.28.1");
  });
});
