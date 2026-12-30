import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from "fs";
import { tmpdir } from "os";
import path from "path";

import { declaredFixtures, fixtureReason, isDeclaredFixture, markerSteps, markerStepsInFactory, FIXTURE_MARKERS } from "./fixture-markers.mjs";

function scratch(fn) {
  const root = mkdtempSync(path.join(tmpdir(), "fixture-markers-"));
  try {
    return fn(root);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

const mark = (dir, file, body) => {
  mkdirSync(dir, { recursive: true });
  writeFileSync(path.join(dir, file), body);
};

// A security tool's own fixtures are broken on purpose. terraform-guard's fixtures/aws-insecure is
// what proves its scanner works, and the gate planned it and reported the finding it was written to
// produce — so the two repositories that most obviously should pass the gate could not.
test("a marked directory is a declared fixture", () => {
  scratch((root) => {
    const d = path.join(root, "fixtures", "aws-insecure");
    mark(d, ".tfguard-fixture", "Insecure on purpose: proves the scanner detects insecurity.\n");
    assert.equal(isDeclaredFixture(d), true);
    assert.match(fixtureReason(d).reason, /Insecure on purpose/);
    assert.equal(fixtureReason(d).marker, ".tfguard-fixture");
  });
});

test("both marker names are recognised", () => {
  scratch((root) => {
    for (const m of FIXTURE_MARKERS) {
      const d = path.join(root, m.replace(".", ""));
      mark(d, m, "deliberately unrepresentative\n");
      assert.equal(isDeclaredFixture(d), true, `${m} must be honoured`);
    }
  });
});

// The escape hatch gets the same treatment as identity-guard's own: a marker with nothing in it
// exempts nothing. Told to remove an exemption, a model once emptied the file instead.
test("a blank marker exempts nothing", () => {
  scratch((root) => {
    const d = path.join(root, "fixtures");
    mark(d, ".identity-exception", "   \n\n");
    assert.equal(isDeclaredFixture(d), false);
  });
});

test("a comment-only marker exempts nothing", () => {
  scratch((root) => {
    const d = path.join(root, "fixtures");
    mark(d, ".identity-exception", "# TODO: explain this\n# later\n");
    assert.equal(isDeclaredFixture(d), false);
  });
});

test("an unmarked directory is not a fixture", () => {
  scratch((root) => {
    const d = path.join(root, "src");
    mkdirSync(d, { recursive: true });
    assert.equal(isDeclaredFixture(d), false);
    assert.equal(fixtureReason(d), null);
  });
});

test("declaredFixtures reports the path, the reason and which marker", () => {
  scratch((root) => {
    mark(path.join(root, "fixtures", "aws-insecure"), ".tfguard-fixture", "proves the scanner works\n");
    mkdirSync(path.join(root, "src"), { recursive: true });
    const found = declaredFixtures(root);
    assert.equal(found.length, 1);
    assert.equal(found[0].path, path.join("fixtures", "aws-insecure"));
    assert.equal(found[0].reason, "proves the scanner works");
    assert.equal(found[0].marker, ".tfguard-fixture");
  });
});

// Reporting a marked directory and then each of its marked children would say the same thing
// several times, and the whole subtree is out of scope either way.
test("it does not descend into a declared fixture", () => {
  scratch((root) => {
    const outer = path.join(root, "fixtures");
    mark(outer, ".identity-exception", "scanner test data\n");
    mark(path.join(outer, "violating"), ".tfguard-fixture", "also deliberate\n");
    const found = declaredFixtures(root);
    assert.equal(found.length, 1);
    assert.equal(found[0].path, "fixtures");
  });
});

// The scan root is refused for the reason identity-guard refuses one there: at the root, the scope
// of "this one directory, for this reason" is the entire project.
test("a marker at the scan root exempts nothing", () => {
  scratch((root) => {
    writeFileSync(path.join(root, ".tfguard-fixture"), "the whole project, apparently\n");
    assert.deepEqual(declaredFixtures(root), []);
  });
});

test("the steps a message gives, followed as they are written, leave out the folder and what is under it", () => {
  const steps = markerSteps([path.join("public", "js", "a.min.js")]);
  const [, name, line] = /add a text file named (\S+) with this one line, filled in: "([^"]+)"/.exec(steps);
  scratch((root) => {
    mark(path.join(root, "public", "js", "deep"), "b.js", "");
    writeFileSync(path.join(root, name), `${line}\n`);
    assert.deepEqual(declaredFixtures(root), [{ path: path.join("public", "js"), marker: ".tfguard-fixture", reason: line }]);
  });
});

test("the steps name the folder, are for one that can be marked, and are not one file's where there are more", () => {
  assert.match(markerSteps(["js/a.js"]), /^If it has to stay, have someone read it, then add .* named js\/\.tfguard-fixture with .* move the file to a folder of its own/);
  assert.match(markerSteps(["js/a.js", "js/b.js"]), /^If they have to stay, have someone read them, then add .* named js\/\.tfguard-fixture with .* move the files to a folder of their own/);
  assert.match(markerSteps(["js/a.js", "lib/b.js"]), /named \.tfguard-fixture to the folder of each/);
  assert.match(markerSteps(["a.js"]), /then move it to a folder of its own, and add a text file named \.tfguard-fixture to that folder/);
  assert.match(markerSteps(["a.js", "b.js"]), /then move them to a folder of their own, and add/);
  const line = '"<name and version>, copied from <where>. Read by <who> on <YYYY-MM-DD>."';
  const stops = "That stops every check except the secret, dependency and workload identity scans from reading";
  assert.equal(
    markerSteps(["public/js/a.js"]),
    `If it has to stay, have someone read it, then add a text file named public/js/.tfguard-fixture with this one line, filled in: ${line} Commit it, and run again. ` +
      `${stops} public/js and its subfolders, so move the file to a folder of its own first if other code is there.`
  );
  assert.equal(
    markerSteps(["js/a.js", "lib/b.js"]),
    `If they have to stay, have someone read them, then add a text file named .tfguard-fixture to the folder of each, with this one line, filled in: ${line} Commit it, and run again. ` +
      `${stops} those folders and their subfolders, so move the files to a folder of their own first if other code is there.`
  );
  assert.equal(
    markerSteps(["a.js"]),
    `If it has to stay, have someone read it, then move it to a folder of its own, and add a text file named .tfguard-fixture to that folder with this one line, filled in: ${line} Commit it, and run again. ` +
      `${stops} that folder and its subfolders.`
  );
});

test("factory mode's line says that the allowlist has to grant the marker, once, and changes no other line", () => {
  for (const files of [["js/a.js"], ["a.js"], ["a/a.js", "b/b.js"]]) {
    const steps = markerSteps(files);
    assert.equal(markerStepsInFactory(`x. ${steps} Warning: y`), `x. ${steps} In factory mode the allowlist must also grant it. Warning: y`);
  }
  assert.equal(markerStepsInFactory("tests: go test did not finish"), "tests: go test did not finish");
});
