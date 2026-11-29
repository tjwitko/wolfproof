// Through the CLI: a requirements.txt's ranged and unversioned requirements. osv-scanner matches only
// what a requirements file pins, so `flask>=0.1` and `jinja2` were checked against nothing, and the
// run said nothing about either.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, mkdirSync, rmSync, realpathSync } from "fs";
import { tmpdir } from "os";
import path from "path";
import { spawnSync } from "child_process";
import { fileURLToPath } from "url";

const CLI = fileURLToPath(new URL("./validate.mjs", import.meta.url));
const MARK = "zq7madeup0123456789abcdef";

function gate(files) {
  const dir = realpathSync(mkdtempSync(path.join(tmpdir(), "req-lowest-")));
  const git = (...a) => spawnSync("git", ["-C", dir, "-c", "user.email=t@example.invalid", "-c", "user.name=t", "-c", "commit.gpgsign=false", ...a], { encoding: "utf8" });
  try {
    for (const [rel, text] of Object.entries(files)) {
      mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
      writeFileSync(path.join(dir, rel), text);
    }
    git("init", "-q", "-b", "main");
    git("add", "-A");
    git("commit", "-qm", "x");
    const r = spawnSync(process.execPath, [CLI, dir, "--json"], { encoding: "utf8", timeout: 300_000, maxBuffer: 1 << 26 });
    let doc = null;
    try {
      doc = JSON.parse(r.stdout);
    } catch {
      /* the assertions say what came instead */
    }
    const deps = (xs) => (xs || []).map((x) => (typeof x === "string" ? x : x.message)).filter((m) => m.startsWith("check_dependencies"));
    return { out: `${r.stdout}${r.stderr}`, findings: deps(doc?.findings), advisories: deps(doc?.advisories) };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

test("a requirements.txt's range is checked at its lowest version, and a name with none is named, through the CLI", () => {
  for (const at of ["", "svc/"]) {
    const r = gate({ [`${at}requirements.txt`]: "flask>=0.1\njinja2\n", "app.py": "print(1)\n" });
    // What blocks is that the file does not pin (requirements-unpinned.test.mjs), and nothing else.
    assert.ok(r.findings.every((f) => /do not pin every requirement/.test(f)), r.out.slice(0, 600));
    assert.match(r.advisories.join("\n"), new RegExp(`^check_dependencies: \\d+ finding\\(s\\) at or above high severity in requirements a requirements file does not pin, checked at the lowest version each range allows — flask@0\\.1(?:\\.0)? in ${at}requirements\\.txt: `, "m"), at || "root");
    assert.match(r.advisories.join("\n"), new RegExp(`^check_dependencies: 1 requirement\\(s\\) in requirements files have no lowest version, so they were not checked for vulnerabilities — ${at}requirements\\.txt: jinja2\\.`, "m"), at || "root");
  }
});

test("a requirement with no lower bound, and a VCS reference, are named, without the reference's credentials, through the CLI", () => {
  const r = gate({ "requirements.txt": `idna<2\nlib @ git+https://${["u", MARK].join(":")}@github.com/corp/lib.git@v1.0.0\n`, "app.py": "print(1)\n" });
  assert.match(r.advisories.join("\n"), /^check_dependencies: 2 requirement\(s\) in requirements files have no lowest version, so they were not checked for vulnerabilities — requirements\.txt: idna<2, lib @ git\+https:\/\/github\.com\/corp\/lib\.git@v1\.0\.0\./m, r.out.slice(0, 600));
  assert.ok(!r.out.includes(MARK), "the token is printed");
});

test("a file read with a constraint and without it is reported at both versions, each labelled for what it is, and a URL include without its credentials, through the CLI", () => {
  const r = gate({
    "requirements.txt": "jinja2>=2.4.1\n",
    "requirements-dev.txt": `-r requirements.txt\n-c constraints.txt\n-r https://${["u", MARK].join(":")}@host.example/more.txt\n`,
    "constraints.txt": "jinja2==2.10\n",
    "app.py": "print(1)\n",
  });
  const cves = r.advisories.find((a) => /checked at the lowest version each range allows/.test(a)) ?? "";
  assert.match(cves, /jinja2@2\.4\.1 in requirements\.txt: /, r.out.slice(0, 600));
  assert.doesNotMatch(cves, /jinja2@2\.4\.1 in requirements\.txt \(its -c pin\)/);
  assert.match(cves, /jinja2@2\.10(?:\.0)? in requirements\.txt \(its -c pin\): /);
  assert.doesNotMatch(cves, /jinja2@2\.10(?:\.0)? in requirements\.txt: /);
  assert.match(r.advisories.join("\n"), /https:\/\/host\.example\/more\.txt: named by requirements-dev\.txt with -r, and a URL, which is not read/);
  assert.ok(!r.out.includes(MARK), "the token is printed");
});
