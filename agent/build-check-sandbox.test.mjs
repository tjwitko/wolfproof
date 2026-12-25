// The Go build inside the sandbox image (WOLFPROOF_SANDBOX=1 and the image's marker file), which has no Docker and one Go.
// These run the real check against a fake `go` on PATH, and a `docker` that records any call: in the
// sandbox the build must never reach for Docker.
import test from "node:test";
import assert from "node:assert/strict";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "fs";
import { tmpdir } from "os";
import path from "path";
import { fileURLToPath } from "url";

import { localTools, unavailableCheckers, UNAVAILABLE } from "./agent-loop.mjs";
import { readGoErrors, SANDBOX_MARKER } from "../lib/gate-core.mjs";

const GO_PROJECT = { "go.mod": "module example.com/x\n\ngo 1.22\n", "main.go": "package main\n\nfunc main() {}\n" };

// What go 1.27.2 printed for modules made for this, with no network but for the last two.
const DIAL = "dial tcp: lookup proxy.golang.org on 192.168.65.7:53: dial udp 192.168.65.7:53: connect: network is unreachable";
const FETCH = `main.go:3:8: github.com/google/uuid@v1.6.0: Get "https://proxy.golang.org/github.com/google/uuid/@v/v1.6.0.zip": ${DIAL}`;
const LIST = `main.go:4:2: module github.com/google/uuid: Get "https://proxy.golang.org/github.com/google/uuid/@v/list": ${DIAL}`;
const QUOTED = '# example.com/x\n./main.go:4:14: cannot use "m@v1.0.0: Get \\"https://proxy.golang.org/x\\": dial tcp: no such host" (untyped string constant) as int value in variable declaration';
// Raw strings, which go prints as they are written: one with a place in it, and one over several lines.
const RAW = '# example.com/x\n./main.go:4:14: cannot use `a.go:1:2: example.com/m@v1.0.0: Get "https://proxy.golang.org/x": dial tcp: no such host` (untyped string constant "a.go:1:2: example.com/m@v1.0.0: Get \\"https://proxy.golang.org/x\\": ...) as int value in variable declaration';
const RAW_LINES = '# example.com/x\n./main.go:4:14: cannot use `one\ngo: example.com/m@v1.0.0: Get "https://proxy.golang.org/x": dial tcp: no such host\nlast` (untyped string constant "one\\ngo: example.com/m@v1.0.0: Get \\"https://proxy.golang.org/x\\": d...) as int value in variable declaration';
const NOT_STD = "main.go:5:2: package nosuch/std is not in std (/opt/go/src/nosuch/std)";
const NO_HOST = 'main.go:3:8: cannot find module providing package nohost.invalid/pkg: unrecognized import path "nohost.invalid/pkg": https fetch: Get "https://nohost.invalid/pkg?go-get=1": dial tcp: lookup nohost.invalid on 192.168.65.7:53: no such host';

// mode: ok | errors | fetch, or `says`, what a build prints by its directory's name. `go env GOVERSION` answers `go<version>`, or fails when version is "".
function withSandbox({ version = "1.27.2", mode = "ok", sandbox = "1", says = {} } = {}, fn) {
  const bin = mkdtempSync(path.join(tmpdir(), "fakego-"));
  for (const [dir, text] of Object.entries(says)) writeFileSync(path.join(bin, `says-${dir}`), text + "\n");
  const log = path.join(bin, "calls");
  writeFileSync(
    path.join(bin, "go"),
    "#!/bin/sh\n" +
      `echo "go $* | GOTOOLCHAIN=$GOTOOLCHAIN | $(pwd)" >> '${log}'\n` +
      'case "$1" in\n' +
      `  env) [ -n '${version}' ] || { echo 'go: broken' >&2; exit 2; }; echo 'go${version}'; exit 0 ;;\n` +
      // What stands beside the copy as go lists the modules: the list is being written there.
      `  list) ls .. | sed 's/^/beside the copy: /' >> '${log}'; echo "$(pwd)/a/..."; exit 0 ;;\n` +
      // tidy writes go.sum where it runs, as the real one does.
      "  mod) : > go.sum; exit 0 ;;\n" +
      "  build)\n" +
      `    said='${bin}'/says-$(basename "$(pwd)"); [ ! -f "$said" ] || { cat "$said" >&2; exit 1; }\n` +
      `    case '${mode}' in\n` +
      "      ok) exit 0 ;;\n" +
      "      errors) echo './main.go:3:1: syntax error: non-declaration statement outside function body' >&2; exit 1 ;;\n" +
      `      fetch) echo 'go: example.com/m@v1.0.0: Get "https://proxy.golang.org/example.com/m/@v/v1.0.0.mod": dial tcp: lookup proxy.golang.org: no such host' >&2; exit 1 ;;\n` +
      "    esac ;;\n" +
      "esac\nexit 0\n"
  );
  writeFileSync(path.join(bin, "docker"), `#!/bin/sh\necho "docker $*" >> '${log}'\nexit 1\n`);
  writeFileSync(path.join(bin, "cat"), `#!/bin/sh\necho "cat $*" >> '${log}'\nexec /bin/cat "$@"\n`);
  for (const f of ["go", "cat"]) chmodSync(path.join(bin, f), 0o755);
  chmodSync(path.join(bin, "docker"), 0o755);
  const saved = { PATH: process.env.PATH, S: process.env.WOLFPROOF_SANDBOX };
  process.env.PATH = `${bin}${path.delimiter}${process.env.PATH}`;
  if (sandbox === null) delete process.env.WOLFPROOF_SANDBOX;
  else process.env.WOLFPROOF_SANDBOX = sandbox;
  try {
    return fn(() => (existsSync(log) ? readFileSync(log, "utf8") : ""));
  } finally {
    process.env.PATH = saved.PATH;
    if (saved.S === undefined) delete process.env.WOLFPROOF_SANDBOX;
    else process.env.WOLFPROOF_SANDBOX = saved.S;
    rmSync(bin, { recursive: true, force: true });
  }
}

function project(files, fn) {
  const dir = mkdtempSync(path.join(tmpdir(), "sandbox go-"));
  for (const [rel, contents] of Object.entries(files)) {
    mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    writeFileSync(path.join(dir, rel), contents);
  }
  try {
    return fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

// A file there is, in place of the one the image has: this one.
const MARKER = fileURLToPath(import.meta.url);
const buildCheck = (dir, sandboxMarker = MARKER) => String(localTools(dir, null, { sandboxMarker }).build_check.run({}));

test("in the sandbox the Go build runs the image's go on a copy, with GOTOOLCHAIN=local, and never docker", () => {
  project(GO_PROJECT, (dir) =>
    withSandbox({}, (calls) => {
      const out = buildCheck(dir);
      assert.match(out, /^go build: OK$/m, out);
      const log = calls();
      assert.doesNotMatch(log, /^docker /m);
      assert.match(log, /^go build -buildvcs=false -o \/dev\/null \.\/\.\.\. \| GOTOOLCHAIN=local \| /m);
      // On a copy: tidy's go.sum is not written into the project judged.
      const where = log.match(/^go build .*\| (.+)$/m)[1];
      assert.notEqual(where, dir);
      assert.ok(!existsSync(path.join(dir, "go.sum")), "tidy wrote into the project");
    })
  );
});

test("outside the sandbox the Go build still goes to docker", () => {
  project(GO_PROJECT, (dir) =>
    withSandbox({ sandbox: null }, (calls) => {
      buildCheck(dir);
      assert.match(calls(), /^docker image inspect /m);
      assert.doesNotMatch(calls(), /^go build /m);
    })
  );
});

test("WOLFPROOF_SANDBOX set to anything but 1 is not the sandbox", () => {
  project(GO_PROJECT, (dir) =>
    withSandbox({ sandbox: "true" }, (calls) => {
      buildCheck(dir);
      assert.match(calls(), /^docker /m);
    })
  );
});

test("WOLFPROOF_SANDBOX=1 where the image's file is not: the build goes to docker, and this machine's go is never run", () => {
  for (const files of [GO_PROJECT, { "a/go.mod": GO_PROJECT["go.mod"], "a/main.go": GO_PROJECT["main.go"] }]) {
    project(files, (dir) =>
      withSandbox({}, (calls) => {
        const out = buildCheck(dir, path.join(dir, "no such file"));
        assert.match(calls(), /^docker image inspect /m);
        assert.doesNotMatch(calls(), /^go /m);
        assert.doesNotMatch(out, /go build: OK/);
        assert.equal(unavailableCheckers(out).length, 1, "the docker here fails, so the build did not run");
      })
    );
  }
});

test("the file asked for is the one the Dockerfile puts in the image, in a place of root's, and nothing in the environment names another", () => {
  const dockerfile = readFileSync(new URL("../sandbox/Dockerfile", import.meta.url), "utf8");
  const image = dockerfile.slice(dockerfile.lastIndexOf("\nFROM "));
  assert.ok(image.includes(`\nRUN : > ${SANDBOX_MARKER}\n`), "written in the last stage");
  assert.ok(image.indexOf(SANDBOX_MARKER) < image.indexOf("\nUSER "), "by root");
  assert.match(SANDBOX_MARKER, /^\/etc\/[a-z-]+$/);
  // With nothing passed, it is that file which decides: absent here, unless this runs in the image.
  project(GO_PROJECT, (dir) =>
    withSandbox({}, (calls) => {
      const saved = process.env.WOLFPROOF_SANDBOX_MARKER;
      process.env.WOLFPROOF_SANDBOX_MARKER = MARKER;
      try {
        localTools(dir, null).build_check.run({});
      } finally {
        if (saved === undefined) delete process.env.WOLFPROOF_SANDBOX_MARKER;
        else process.env.WOLFPROOF_SANDBOX_MARKER = saved;
      }
      assert.match(calls(), existsSync(SANDBOX_MARKER) ? /^go build /m : /^docker image inspect /m);
    })
  );
});

test("what the build writes beside the copy is in a directory of the run's own, and gone after it", () => {
  const places = new Set();
  for (let i = 0; i < 2; i++) {
    const mod = GO_PROJECT["go.mod"];
    project({ "a/go.mod": mod, "a/a.go": "package a\n", "b/go.mod": mod, "b/b.go": "package b\n" }, (dir) =>
      withSandbox({ says: { a: "./a.go:1:1: made up" } }, (calls) => {
        assert.match(buildCheck(dir), /^go BUILD ERRORS:\nin a:\n\.\/a\.go:1:1: made up$/m);
        const errors = calls().match(/^cat (\/.*\/errors)$/m)[1];
        places.add(errors);
        assert.notEqual(path.dirname(errors), "/tmp");
        assert.ok(!existsSync(path.dirname(errors)));
      })
    );
  }
  assert.equal(places.size, 2, "one for each run");
  project({ "go.work": "go 1.22\n\nuse ./a\n", "a/go.mod": GO_PROJECT["go.mod"], "a/a.go": "package a\n" }, (dir) =>
    withSandbox({}, (calls) => {
      assert.match(buildCheck(dir), /^go build: OK$/m);
      assert.match(calls(), /^beside the copy: modules$/m);
    })
  );
});

test("build errors from the image's go block, as they do from the container", () => {
  project(GO_PROJECT, (dir) =>
    withSandbox({ mode: "errors" }, () => {
      const out = buildCheck(dir);
      assert.match(out, /^go BUILD ERRORS:\n\.\/main\.go:3:1: syntax error/m);
      assert.deepEqual(unavailableCheckers(out), []);
    })
  );
});

test("modules that could not be downloaded are a build that did not run, not build errors", () => {
  project(GO_PROJECT, (dir) =>
    withSandbox({ mode: "fetch" }, () => {
      const out = buildCheck(dir);
      assert.doesNotMatch(out, /BUILD ERRORS/);
      const [line] = unavailableCheckers(out);
      assert.match(line, /^Go modules could not be downloaded, so whether the project compiles is unknown — go: example\.com\/m@v1\.0\.0: .*no such host/);
    })
  );
});

test("a compile error that quotes a download error's words blocks, and so does a module's own host that is not there", () => {
  // By the place alone, too: go may one day compile with no "# <package>" line.
  assert.deepEqual(readGoErrors(RAW.split("\n")[1], []).fetch, []);
  for (const said of [QUOTED, RAW, RAW_LINES, NO_HOST, NOT_STD, "go: errors parsing go.mod:\ngo.mod:5: unknown directive: bogus"]) {
    assert.deepEqual(readGoErrors(said, []), { errors: said, fetch: [] });
    project(GO_PROJECT, (dir) =>
      withSandbox({ says: { work: said } }, () => {
        const out = buildCheck(dir);
        assert.ok(out.includes(`go BUILD ERRORS:\n${said}`), out);
        assert.deepEqual(unavailableCheckers(out), []);
      })
    );
  }
});

test("each way go says a module could not be downloaded is read as that, and its progress is not an error", () => {
  for (const line of [
    FETCH, LIST,
    `go: example.com/m@v1.0.0: Get "https://proxy.golang.org/example.com/m/@v/v1.0.0.mod": ${DIAL}`,
    `go: example.com/a@v1.0.0 requires\n\texample.com/b@v1.0.0: Get "https://proxy.golang.org/example.com/b/@v/v1.0.0.mod": ${DIAL}`,
    `go: example.com/m@v1.0.0: verifying module: Get "https://sum.golang.org/lookup/example.com/m@v1.0.0": ${DIAL}`,
    `go: downloading github.com/google/uuid v1.6.0\n${FETCH}`,
  ]) {
    const { errors, fetch } = readGoErrors(line + "\n", []);
    assert.equal(errors, "", line);
    assert.equal(fetch.length, 1, line);
  }
});

test("a build error beside a download that failed: both are said, the error as a finding", () => {
  const both = `go: finding module for package github.com/google/uuid\n${LIST}\n${NOT_STD}`;
  project(GO_PROJECT, (dir) =>
    withSandbox({ says: { work: both } }, () => {
      const out = buildCheck(dir);
      assert.ok(out.includes(`go BUILD ERRORS:\n${NOT_STD}\n\n`), out);
      assert.deepEqual(unavailableCheckers(out), [`Go modules could not be downloaded, so whether the project compiles is unknown — ${LIST}`]);
    })
  );
});

test("several modules, one that does not compile and one that could not be downloaded: both are said, by name", () => {
  const main = "package main\n\nfunc main() {}\n";
  const files = Object.fromEntries(["a", "b", "c"].flatMap((d) => [[`${d}/go.mod`, `module example.com/${d}\n\ngo 1.22\n`], [`${d}/main.go`, main]]));
  project(files, (dir) => {
    withSandbox({ says: { a: QUOTED, b: FETCH } }, () => {
      const out = buildCheck(dir);
      assert.ok(out.includes(`go BUILD ERRORS:\nin a:\n${QUOTED}\n\n`), out);
      assert.deepEqual(unavailableCheckers(out), [`Go modules could not be downloaded, so whether b compiles is unknown — ${FETCH}`]);
    });
    withSandbox({ says: { a: FETCH, b: FETCH, c: FETCH } }, () => {
      const out = buildCheck(dir);
      assert.doesNotMatch(out, /BUILD ERRORS/);
      assert.match(unavailableCheckers(out)[0], /so whether the project compiles is unknown/);
    });
  });
});

test("a go.mod asking for a newer Go than the image's: could not run, naming both", () => {
  project({ ...GO_PROJECT, "go.mod": "module example.com/x\n\ngo 1.40.1\n" }, (dir) =>
    withSandbox({}, (calls) => {
      const [line] = unavailableCheckers(buildCheck(dir));
      assert.match(line, /the project asks for Go 1\.40\.1, and the sandbox image has Go 1\.27\.2, so the Go build did not run/);
      assert.doesNotMatch(calls(), /^go build /m);
    })
  );
});

test("a go.mod asking for the image's Go, or an older one, builds", () => {
  for (const want of ["1.27.2", "1.27", "1.21"]) {
    project({ ...GO_PROJECT, "go.mod": `module example.com/x\n\ngo ${want}\n` }, (dir) =>
      withSandbox({}, () => assert.match(buildCheck(dir), /^go build: OK$/m, want))
    );
  }
});

test("an image whose go does not answer: could not run", () => {
  project(GO_PROJECT, (dir) =>
    withSandbox({ version: "" }, () => {
      const [line] = unavailableCheckers(buildCheck(dir));
      assert.match(line, /^the sandbox image's Go could not be started \(go: broken\), so the Go build did not run\.$/);
    })
  );
});

test("modules below a root with none, and a go.work, build in the sandbox too", () => {
  project(
    {
      "svc a/go.mod": "module example.com/a\n\ngo 1.22\n", "svc a/main.go": "package main\n\nfunc main() {}\n",
      "-b/go.mod": "module example.com/b\n\ngo 1.22\n", "-b/main.go": "package main\n\nfunc main() {}\n",
    },
    (dir) =>
      withSandbox({}, (calls) => {
        assert.match(buildCheck(dir), /^go build: OK$/m);
        assert.equal(calls().match(/^go build /gm).length, 2);
      })
  );
});

test("an image whose go names no release number: could not run, since no go.mod can be compared with it", () => {
  project(GO_PROJECT, (dir) =>
    withSandbox({ version: "devel abc123" }, (calls) => {
      const [line] = unavailableCheckers(buildCheck(dir));
      assert.match(line, /^the sandbox image's go names its version "devel abc123", which is not a Go release number a go.mod can be compared with, so the Go build did not run\.$/);
      assert.doesNotMatch(calls(), /^go build /m);
    })
  );
});

test("the image's go is asked its version from outside the project, as the gate's other probes are", () => {
  project(GO_PROJECT, (dir) =>
    withSandbox({}, (calls) => {
      buildCheck(dir);
      const asked = calls().match(/^go env GOVERSION \| GOTOOLCHAIN=local \| (.+)$/m);
      assert.ok(asked, calls());
      assert.equal(asked[1], path.parse(process.execPath).root.replace(/\/$/, "") || "/");
    })
  );
});
