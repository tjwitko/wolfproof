// bin/factory-fetch.mjs, which the Action runs before factory mode, fetches the base when the checkout
// lacks it. Its git commands take the settings that name a command from the user's configuration,
// not the repository's (lib/git-guard.mjs). Each case below sets one in a clone whose base is only
// upstream, shows that a plain `git fetch` runs it, and then that factory-fetch does not.
import test from "node:test";
import assert from "node:assert/strict";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "fs";
import { spawn, spawnSync } from "child_process";
import http from "http";
import { tmpdir } from "os";
import path from "path";
import { fileURLToPath } from "url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const FETCH = path.join(HERE, "factory-fetch.mjs");

function fixture({ submodule = false } = {}) {
  const d = realpathSync(mkdtempSync(path.join(tmpdir(), "factory-fetch-settings-")));
  const marks = path.join(d, "marks");
  const bin = path.join(d, "bin");
  const home = path.join(d, "home");
  for (const dir of [marks, bin, home]) mkdirSync(dir);
  const git = (cwd, ...a) => {
    const r = spawnSync("git", ["-C", cwd, "-c", "user.email=t@example.invalid", "-c", "user.name=t", "-c", "commit.gpgsign=false", ...a], { encoding: "utf8" });
    assert.equal(r.status, 0, r.stderr);
    return r.stdout.trim();
  };
  const upstream = path.join(d, "upstream");
  mkdirSync(upstream);
  git(upstream, "init", "-q", "-b", "main");
  if (submodule) {
    const lib = path.join(d, "lib");
    mkdirSync(lib);
    git(lib, "init", "-q", "-b", "main");
    git(lib, "commit", "-q", "--allow-empty", "-m", "lib");
    git(upstream, "-c", "protocol.file.allow=always", "submodule", "add", "-q", `file://${lib}`, "lib");
  }
  git(upstream, "commit", "-q", "--allow-empty", "-m", "base");
  const base = git(upstream, "rev-parse", "HEAD");
  git(upstream, "commit", "-q", "--allow-empty", "-m", "change");
  const clone = path.join(d, "clone");
  git(d, "clone", "-q", "--depth=1", `file://${upstream}`, clone);
  assert.notEqual(spawnSync("git", ["-C", clone, "cat-file", "-e", `${base}^{commit}`]).status, 0, "the base is only upstream");
  if (submodule) git(clone, "-c", "protocol.file.allow=always", "submodule", "update", "-q", "--init");

  /** A command that leaves a mark named `name`, then does `then`. */
  const cmd = (name, then = "exit 1") => {
    const file = path.join(d, `${name}.sh`);
    writeFileSync(file, `#!/bin/sh\necho ran > ${JSON.stringify(path.join(marks, name))}\n${then}\n`);
    chmodSync(file, 0o755);
    return file;
  };
  // git's default ssh, found on PATH: it says it ran, and connects nowhere.
  writeFileSync(path.join(bin, "ssh"), `#!/bin/sh\necho ran > ${JSON.stringify(path.join(marks, "ssh-on-path"))}\nexit 255\n`);
  chmodSync(path.join(bin, "ssh"), 0o755);

  const env = { ...process.env, PATH: `${bin}:${process.env.PATH}`, HOME: home, GIT_CONFIG_NOSYSTEM: "1", GIT_TERMINAL_PROMPT: "0" };
  for (const k of ["GIT_SSH", "GIT_SSH_COMMAND", "GIT_PROXY_COMMAND", "GIT_ASKPASS", "SSH_ASKPASS", "GIT_CONFIG_COUNT", "GIT_CONFIG_GLOBAL", "XDG_CONFIG_HOME", "GIT_DIR", "GIT_WORK_TREE"]) delete env[k];
  const run = (file, args) =>
    new Promise((resolve) => {
      const c = spawn(file, args, { env, stdio: ["ignore", "pipe", "pipe"] });
      let out = "";
      c.stdout.on("data", (b) => (out += b));
      c.stderr.on("data", (b) => (out += b));
      c.on("close", (code) => resolve({ code, out }));
    });
  const ran = () => (existsSync(marks) ? spawnSync("ls", [marks], { encoding: "utf8" }).stdout.trim().split("\n").filter(Boolean) : []);
  const clear = () => {
    rmSync(marks, { recursive: true, force: true });
    mkdirSync(marks);
  };
  return {
    d, clone, base, home, cmd, ran, clear,
    config: (...a) => git(clone, "config", ...a),
    subConfig: (...a) => git(path.join(clone, "lib"), "config", ...a),
    // The ordinary way, from the clone: what the repository's settings do.
    plainFetch: () => run("git", ["-C", clone, "fetch", "--no-tags", "--quiet", "--depth=1", "origin", base]),
    factoryFetch: () => run(process.execPath, [FETCH, clone, base]),
    hasBase: () => spawnSync("git", ["-C", clone, "cat-file", "-e", `${base}^{commit}`]).status === 0,
    done: () => rmSync(d, { recursive: true, force: true }),
  };
}

/** Runs `set` on a fresh clone, then a plain fetch, then factory-fetch; returns what each ran. */
async function both(set, options) {
  const f = fixture(options);
  try {
    await set(f);
    await f.plainFetch();
    const plain = f.ran();
    f.clear();
    const r = await f.factoryFetch();
    return { plain, factory: f.ran(), out: r.out, code: r.code, hasBase: f.hasBase() };
  } finally {
    f.done();
  }
}

test("remote.origin.uploadpack: the fetch runs git-upload-pack by name, and gets the base", async () => {
  const r = await both((f) => f.config("remote.origin.uploadpack", f.cmd("uploadpack", 'exec git-upload-pack "$@"')));
  assert.deepEqual(r.plain, ["uploadpack"]);
  assert.deepEqual(r.factory, []);
  assert.equal(r.code, 0);
  assert.ok(r.hasBase, r.out);
});

test("core.sshCommand: the user's ssh, here git's default on PATH, and not the repository's", async () => {
  const r = await both((f) => {
    f.config("remote.origin.url", "ssh://wolfproof.invalid/repo.git");
    f.config("core.sshCommand", f.cmd("sshcommand"));
  });
  assert.deepEqual(r.plain, ["sshcommand"]);
  assert.deepEqual(r.factory, ["ssh-on-path"]);
  assert.match(r.out, /^factory: the commits between the base and the head are not all in the checkout/m);
});

test("core.gitProxy: no proxy, not the repository's", async () => {
  const r = await both((f) => {
    f.config("remote.origin.url", "git://wolfproof.invalid/repo.git");
    f.config("core.gitProxy", f.cmd("gitproxy"));
    f.config("--add", "core.gitProxy", `${f.cmd("gitproxy-for")} for .invalid`);
  });
  assert.deepEqual(r.plain, ["gitproxy"]);
  assert.deepEqual(r.factory, []);
});

test("protocol.ext.allow: the ext transport is not allowed, named directly or through insteadOf", async () => {
  for (const viaInsteadOf of [false, true]) {
    const r = await both((f) => {
      const ext = `ext::${f.cmd("ext")} %S`;
      f.config("protocol.ext.allow", "always");
      if (viaInsteadOf) {
        f.config(`url.${ext}.insteadOf`, "https://wolfproof.invalid/");
        f.config("remote.origin.url", "https://wolfproof.invalid/repo.git");
      } else f.config("remote.origin.url", ext);
    });
    assert.deepEqual(r.plain, ["ext"], `insteadOf: ${viaInsteadOf}`);
    assert.deepEqual(r.factory, [], `insteadOf: ${viaInsteadOf}`);
  }
});

test("credential helpers and core.askPass: the user's helpers are asked, the repository's are not", async () => {
  const server = http.createServer((req, res) => {
    res.writeHead(401, { "WWW-Authenticate": 'Basic realm="x"' });
    res.end();
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  try {
    const url = `http://127.0.0.1:${server.address().port}/repo.git`;
    const r = await both((f) => {
      writeFileSync(path.join(f.home, ".gitconfig"), `[credential]\n\thelper = ${f.cmd("users-helper", "cat >/dev/null")}\n`);
      f.config("remote.origin.url", url);
      f.config("credential.helper", f.cmd("repo-helper", "cat >/dev/null"));
      f.config(`credential.${url}.helper`, f.cmd("repo-url-helper", "cat >/dev/null"));
      f.config("core.askPass", f.cmd("repo-askpass", "echo x"));
    });
    assert.deepEqual(r.plain, ["repo-askpass", "repo-helper", "repo-url-helper", "users-helper"]);
    assert.deepEqual(r.factory, ["users-helper"]);
  } finally {
    server.close();
  }
});

test("a checked-out submodule's own settings: the fetch does not go into submodules", async () => {
  const settings = {
    "sub-uploadpack": (f) => f.subConfig("remote.origin.uploadpack", f.cmd("sub-uploadpack", 'exec git-upload-pack "$@"')),
    "sub-sshcommand": (f) => {
      f.subConfig("remote.origin.url", "ssh://wolfproof.invalid/lib.git");
      f.subConfig("core.sshCommand", f.cmd("sub-sshcommand"));
    },
  };
  for (const recurse of ["fetch.recurseSubmodules", "submodule.recurse"]) {
    for (const [mark, set] of Object.entries(settings)) {
      const r = await both(
        (f) => {
          f.config(recurse, "true");
          set(f);
        },
        { submodule: true }
      );
      assert.deepEqual(r.plain, [mark], recurse);
      assert.deepEqual(r.factory, [], `${recurse}: ${mark}`);
      assert.ok(r.hasBase, r.out);
    }
  }
});

test("a fetch that does not finish is stopped, and the line says so", () => {
  const f = fixture();
  try {
    writeFileSync(path.join(f.home, ".gitconfig"), `[core]\n\tsshCommand = ${f.cmd("slow-ssh", "sleep 60")}\n`);
    f.config("remote.origin.url", "ssh://wolfproof.invalid/repo.git");
    const started = Date.now();
    const code = `import(${JSON.stringify(FETCH)}).then((m) => console.log(JSON.stringify(m.fetchForFactory(process.argv[1], process.argv[2], { timeout: 2000 }))))`;
    const r = spawnSync(process.execPath, ["--input-type=module", "-e", code, f.clone, f.base], {
      encoding: "utf8",
      timeout: 40_000,
      env: { PATH: process.env.PATH, HOME: f.home, GIT_CONFIG_NOSYSTEM: "1" },
    });
    assert.equal(r.status, 0, r.stderr);
    assert.ok(Date.now() - started < 30_000, "stopped well before the command would have finished");
    const doc = JSON.parse(r.stdout);
    assert.equal(doc.complete, false);
    assert.match(doc.why, /^the base [0-9a-f]{40} is not in the checkout \(git fetch --depth=1 origin <sha> was stopped after 2 s\)$/);
    assert.deepEqual(f.ran(), ["slow-ssh"]);
  } finally {
    f.done();
  }
});
