// wolfproof sandbox with the real image, on projects made here. Skipped unless WOLFPROOF_TEST_SANDBOX_IMAGE
// names an image on this machine: the sandbox workflow sets it, on Linux, where a bind mount keeps the
// owner and mode of each file. Docker Desktop on macOS does not, so what these check there is less.
import test from "node:test";
import assert from "node:assert/strict";
import { chmodSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "fs";
import { spawnSync } from "child_process";
import { randomBytes } from "crypto";
import { tmpdir } from "os";
import path from "path";
import { fileURLToPath } from "url";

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
    const run = () => {
      const r = spawnSync(process.execPath, [VALIDATE, "sandbox", d, `--image=${IMAGE}`, "--json"], { encoding: "utf8", timeout: 300_000 });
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

test("a file nobody can read is exit 3 naming it, on Linux", { skip: skipAsRoot || (process.platform !== "linux" && "the mount keeps no modes here") }, () => {
  project({ "app.py": "x = 1\n", "locked.txt": "x\n" }, (d, run) => {
    chmodSync(path.join(d, "locked.txt"), 0o000);
    const { status, doc } = run();
    assert.equal(status, 3);
    assert.ok(doc.couldNotRun[0].includes(`uid ${process.getuid()}, cannot read all of it`), doc.couldNotRun[0]);
    assert.ok(doc.couldNotRun[0].includes(path.join(d, "locked.txt")), doc.couldNotRun[0]);
  });
});
