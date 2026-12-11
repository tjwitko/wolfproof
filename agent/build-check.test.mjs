import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, mkdirSync, rmSync } from "fs";
import { tmpdir } from "os";
import path from "path";

import { localTools, validateProject, unavailableCheckers, UNAVAILABLE } from "./agent-loop.mjs";

function project(files, fn) {
  const dir = mkdtempSync(path.join(tmpdir(), "buildcheck-"));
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

/**
 * Runs the real validator with build_check stubbed and every other control absent, then reports
 * only what build_check contributed. validateProject runs the whole suite, so the other validators
 * raise findings of their own about these throwaway directories -- counting all of them would make
 * these assertions depend on checks that are not under test.
 */
async function gate(dir, buildCheckOutput) {
  const registry = new Map();
  registry.set("build_check", { kind: "local", run: () => buildCheckOutput });
  const r = await validateProject(dir, registry, "");
  return {
    ...r,
    buildFailures: r.failures.filter((f) => f.startsWith("build_check:")),
  };
}

const buildCheck = (dir) => String(localTools(dir, null).build_check.run({}));

// The three states a checker can be in. The defect this file exists for is that the middle one did
// not exist: every non-zero exit was read as evidence about the code, and `spawnSync` returns
// status null when the binary is absent -- which is not zero.
test("clean code passes", () => {
  project({ "a.js": "export const x = 1;\n" }, (dir) => {
    const out = buildCheck(dir);
    assert.match(out, /javascript syntax: OK/);
    assert.ok(!out.includes(UNAVAILABLE), out);
  });
});

test("broken code is reported as broken", () => {
  project({ "a.js": "function ( {{{\n" }, (dir) => {
    const out = buildCheck(dir);
    assert.match(out, /javascript SYNTAX ERRORS/);
    assert.ok(!out.includes(UNAVAILABLE), out);
  });
});

test("a checker that could not run is neither a finding nor a pass", async () => {
  await project({ "a.js": "export const x = 1;\n" }, async (dir) => {
    const r = await gate(dir, `${UNAVAILABLE}: ruff is not installed or not on PATH, so the Python static check did not run.`);
    assert.equal(r.buildFailures.length, 0, "must not block on a checker that never read the code");
    assert.equal(r.couldNotRun.length, 1);
    assert.match(r.couldNotRun[0], /ruff is not installed/);
  });
});

// The exact shape of the original defect: an absent ruff produced the word ERRORS with an empty
// body, and the blocking test matched on the word. A project whose code is fine failed on a
// machine that merely lacked a linter.
test("an unavailable checker is not matched by the blocking test", async () => {
  await project({ "a.py": "x = 1\n" }, async (dir) => {
    const r = await gate(dir, [
      "python syntax: OK (1 files)",
      `${UNAVAILABLE}: ruff is not installed or not on PATH, so the Python static check did not run.`,
    ].join("\n"));
    assert.equal(r.buildFailures.length, 0);
    assert.equal(r.couldNotRun.length, 1);
  });
});

// The mirror-image half. A missing Go toolchain used to emit a sentence matching none of the
// blocking patterns, so it read as success -- the silent pass this control set exists to remove.
test("an unavailable toolchain does not read as a pass", async () => {
  await project({ "main.go": "package main\n" }, async (dir) => {
    const r = await gate(dir, `${UNAVAILABLE}: docker is not installed or not on PATH, so the Go build did not run.`);
    assert.equal(r.buildFailures.length, 0);
    assert.ok(r.couldNotRun.length > 0, "must make the run incomplete rather than silently pass");
  });
});

// Real findings and an unavailable checker in the same output: one must not mask the other.
test("a real failure still blocks when another checker could not run", async () => {
  await project({ "a.js": "x(\n" }, async (dir) => {
    const r = await gate(dir, [
      "javascript SYNTAX ERRORS:\na.js: unexpected end of input",
      `${UNAVAILABLE}: ruff is not installed or not on PATH, so the Python static check did not run.`,
    ].join("\n"));
    assert.equal(r.buildFailures.length, 1, "the real defect must still block");
    assert.equal(r.couldNotRun.length, 1, "and the unavailable checker must still be reported");
    assert.ok(!r.buildFailures[0].includes(UNAVAILABLE), "the blocking text must not carry the marker");
  });
});

test("unavailableCheckers reads only its own marker", () => {
  assert.deepEqual(unavailableCheckers("javascript syntax: OK (2 files)"), []);
  assert.deepEqual(
    unavailableCheckers(`${UNAVAILABLE}: ruff missing.\njavascript syntax: OK`),
    ["ruff missing."]
  );
  // A finding that merely mentions the words must not be mistaken for the marker, which is why
  // detection is anchored to the start of the line rather than a substring search.
  assert.deepEqual(unavailableCheckers("python STATIC ERRORS:\n  the test COULD NOT RUN: see above"), []);
});

// --- a toolchain that stops answering ----------------------------------------------------------
//
// A local corpus run sat for thirteen minutes on one fixture: `docker pull golang:1.22` at 0% CPU,
// blocked on Docker Desktop's credential helper, and nothing timed it out. Since `wolfproof init`
// installs a pre-commit hook that runs this check, a Go project on a machine in that state would
// hang every commit, indefinitely, with no message.
//
// These drive the real check against a fake `docker` on PATH that hangs the way the real one did --
// including ignoring SIGTERM. The first version of this fake ran `exec sleep`, which dies on SIGTERM,
// so it passed against a fix that sent SIGTERM and waited: the real docker CLI, blocked on Docker
// Desktop's credential helper, ignores SIGTERM, and that fix bounded nothing. `trap '' TERM` makes
// the fake ignore it too, and an ignored signal stays ignored across exec, so nothing in its tree
// dies of SIGTERM either. Only SIGKILL ends it. The loop sleeps one second at a time so that once
// the shell is killed, the orphaned sleep is gone within a second.

import { chmodSync } from "fs";

const GO_PROJECT = { "go.mod": "module example.com/x\n\ngo 1.22\n", "main.go": "package main\n\nfunc main() {}\n" };

// `timeoutMs` is the docker timeout the check runs under. 1.5s ends a hanging call quickly, and is
// enough when the hanging call is the first one made. When the fake must *answer* a call inside the
// timeout -- hang-run, where `docker pull` has to exit 0 before `docker run` hangs -- a test needs
// more: under the full suite's load, starting that shell script has taken over 1.5s, and the check
// then reported the pull as the call that did not answer, which failed the test for the wrong reason.
function withFakeDocker(mode, fn, timeoutMs = 1500) {
  const bin = mkdtempSync(path.join(tmpdir(), "fakedocker-"));
  const docker = path.join(bin, "docker");
  writeFileSync(
    docker,
    "#!/bin/sh\n" +
      'case "$1" in\n' +
      // `image inspect` says the image is not here unless the mode says it is, so the pull runs.
      `  image) [ "${mode}" = hang-inspect ] && { trap '' TERM; while :; do sleep 1; done; }; [ "${mode}" = cached ] && exit 0; exit 1 ;;\n` +
      `  pull) [ "${mode}" = hang-pull ] || [ "${mode}" = cached ] && { trap '' TERM; while :; do sleep 1; done; }; exit 0 ;;\n` +
      `  run)  [ "${mode}" = hang-run ] && { trap '' TERM; while :; do sleep 1; done; }; exit 0 ;;\n` +
      "esac\nexit 0\n"
  );
  chmodSync(docker, 0o755);
  const saved = { PATH: process.env.PATH, T: process.env.WOLFPROOF_DOCKER_TIMEOUT_MS };
  process.env.PATH = `${bin}${path.delimiter}${process.env.PATH}`;
  process.env.WOLFPROOF_DOCKER_TIMEOUT_MS = String(timeoutMs);
  try {
    return fn();
  } finally {
    process.env.PATH = saved.PATH;
    if (saved.T === undefined) delete process.env.WOLFPROOF_DOCKER_TIMEOUT_MS;
    else process.env.WOLFPROOF_DOCKER_TIMEOUT_MS = saved.T;
    rmSync(bin, { recursive: true, force: true });
  }
}

test("a docker pull that stops answering ends as could-not-run, not a hang", () => {
  project(GO_PROJECT, (dir) =>
    withFakeDocker("hang-pull", () => {
      const started = Date.now();
      const out = buildCheck(dir);
      const took = Date.now() - started;
      assert.ok(took < 10_000, `returned in ${took}ms rather than waiting on docker`);
      assert.ok(out.includes(UNAVAILABLE), "reported as a check that could not run");
      assert.match(out, /did not answer within/);
      assert.equal(unavailableCheckers(out).length > 0, true, "which the gate turns into exit 3");
    })
  );
});

test("an image already on this machine is not pulled again", () => {
  // A pull goes to the registry even for an image that is here, and on Docker Desktop through the
  // credential helper, which can wait on a dialog nobody sees. In "cached" mode the fake has the
  // image and its pull never answers: a build that pulls anyway ends as could-not-run.
  project(GO_PROJECT, (dir) =>
    // Two calls must answer inside the timeout here, the lookup and the build: 6s, as for hang-run,
    // so that a fake slow to start under full-suite load is not taken for a pull that hung. A pull
    // that did run would hang to the timeout and end as could-not-run, which the next lines catch.
    withFakeDocker(
      "cached",
      () => {
        const started = Date.now();
        const out = buildCheck(dir);
        assert.ok(Date.now() - started < 10_000, "waited on a pull it did not need");
        assert.ok(!out.includes(UNAVAILABLE), `the build did not run:\n${out}`);
        assert.doesNotMatch(out, /did not answer within/);
      },
      6000
    )
  );
});

test("a docker that stops answering when asked for the image ends as could-not-run", () => {
  project(GO_PROJECT, (dir) =>
    withFakeDocker("hang-inspect", () => {
      const started = Date.now();
      const out = buildCheck(dir);
      assert.ok(Date.now() - started < 10_000, "waited on docker past its timeout");
      assert.ok(out.includes(UNAVAILABLE));
      assert.match(out, /did not answer within \d+s while looking for golang:[\d.]+ on this machine/);
      assert.equal(unavailableCheckers(out).length > 0, true, "which the gate turns into exit 3");
    })
  );
});

test("a timeout is not reported as docker being missing", () => {
  // The obvious fix -- add a timeout -- lands a timed-out call in the branch that says "docker is
  // not installed or not on PATH", which would send someone to install software they already have.
  project(GO_PROJECT, (dir) =>
    withFakeDocker("hang-pull", () => {
      assert.doesNotMatch(buildCheck(dir), /not installed/);
    })
  );
});

test("a go build that never finishes ends as could-not-run, not as build errors", () => {
  // A build that runs out of time says nothing about whether the code compiles. Reporting it as
  // build errors would block on a verdict nobody reached.
  //
  // The pull that precedes the build answers at once, and must do so inside the timeout for the
  // hang to be the build's: 6s, four times what starting the fake has taken under full-suite load.
  project(GO_PROJECT, (dir) =>
    withFakeDocker(
      "hang-run",
      () => {
        const out = buildCheck(dir);
        assert.ok(out.includes(UNAVAILABLE));
        assert.doesNotMatch(out, /did not answer within/, "the pull, which answers at once, ran out of time before the build hung");
        assert.match(out, /did not finish within/);
        assert.doesNotMatch(out, /BUILD ERRORS/);
      },
      6000
    )
  );
});

test("docker that is genuinely absent is still reported as absent", () => {
  project(GO_PROJECT, (dir) => {
    const empty = mkdtempSync(path.join(tmpdir(), "nodocker-"));
    const saved = process.env.PATH;
    process.env.PATH = empty;
    try {
      assert.match(buildCheck(dir), /not installed or not on PATH/);
    } finally {
      process.env.PATH = saved;
      rmSync(empty, { recursive: true, force: true });
    }
  });
});

// pyload's themes keep Jinja templates named .js under templates/js/, opening with
// `{% autoescape true %}`; node --check fails on every one, and the project blocked as syntax errors.
const JINJA_JS = "{% autoescape true %}\nconst url = \"{{ url_for('api.status') }}\";\n{% if user %}\nshow(user);\n{% endif %}\n{% endautoescape %}\n";

test("a Jinja template named .js under templates/ is named as not syntax-checked, not as a syntax error", async () => {
  await project({ "src/app/themes/modern/templates/js/base.js": JINJA_JS, "src/app/static/app.js": "export const x = 1;\n" }, async (dir) => {
    const out = buildCheck(dir);
    assert.doesNotMatch(out, /SYNTAX ERRORS/);
    assert.match(out, /^javascript syntax: OK \(1 files\)$/m);
    const registry = new Map([["build_check", { kind: "local", run: () => buildCheck(dir) }]]);
    const r = await validateProject(dir, registry, "");
    assert.deepEqual(r.failures.filter((f) => f.startsWith("build_check:")), []);
    assert.ok(!r.couldNotRun.some((l) => l.startsWith("build_check:")), JSON.stringify(r.couldNotRun));
    assert.ok(
      r.advisories.includes(
        "build check: 1 file(s) named .js under a templates/ directory hold template tags ({% … %}), so they were not syntax-checked as JavaScript: src/app/themes/modern/templates/js/base.js."
      ),
      JSON.stringify(r.advisories)
    );
  });
});

test("only a file that fails at a template tag, under templates/, is set aside", () => {
  // The same template anywhere else is a syntax error, as before.
  project({ "static/js/base.js": JINJA_JS }, (dir) => assert.match(buildCheck(dir), /javascript SYNTAX ERRORS:\nstatic\/js\/base\.js/));
  // Under templates/, a file with no template tag that does not parse is a syntax error.
  project({ "templates/js/broken.js": "function ( {{{\n" }, (dir) => assert.match(buildCheck(dir), /javascript SYNTAX ERRORS:\ntemplates\/js\/broken\.js/));
  // A real error beside a template: the error blocks, and only it is named as one.
  project({ "templates/js/base.js": JINJA_JS, "templates/js/broken.js": "function ( {{{\n" }, (dir) => {
    const out = buildCheck(dir);
    assert.match(out, /javascript SYNTAX ERRORS:\ntemplates\/js\/broken\.js/);
    assert.doesNotMatch(out.split("build check:")[0], /base\.js/);
    assert.match(out, /^build check: 1 file\(s\) named \.js under a templates\/ directory hold template tags .*: templates\/js\/base\.js\.$/m);
  });
  // A file that fails somewhere other than at a tag is a syntax error, whatever tags it holds: one in a
  // comment above, one in a comment on the failing line after or before the error, one in a string,
  // one after the error.
  for (const [name, text] of Object.entries({
    "above.js": "// {% if debug %}\nvar a = ;\n",
    "same-line.js": "var a = ; // {% if debug %}\n",
    "before-on-line.js": "/* {% if debug %} */ var a = ;\n",
    "string.js": 'var t = "{% if debug %}";\nvar a = ;\n',
    "after.js": "var a = ;\n{% if debug %}\n",
  })) {
    project({ [`templates/js/${name}`]: text }, (dir) => {
      const out = buildCheck(dir);
      assert.match(out, new RegExp(`javascript SYNTAX ERRORS:\\ntemplates/js/${name.replace(".", "\\.")}`), `${name}\n${out}`);
      assert.doesNotMatch(out, /build check:/, name);
    });
  }
  // A tag in a comment of a file that parses: checked, and passed, as JavaScript.
  project({ "templates/js/ok.js": "// {% if debug %}\nexport const x = 1;\n" }, (dir) => {
    const out = buildCheck(dir);
    assert.match(out, /^javascript syntax: OK \(1 files\)$/m);
    assert.doesNotMatch(out, /build check:/);
  });
});
