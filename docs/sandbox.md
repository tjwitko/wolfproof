# Running the gate in a container

```sh
wolfproof sandbox <project-dir> [task-file] [--network=none|full] [--image=<ref>] [--json] [--pre-commit] [--factory --base=<sha>] [--codeql]
```

The gate runs a project's tests and builds it, so a run on someone else's project runs their code on
your machine. `wolfproof sandbox` runs the same gate inside a container built from
[`sandbox/Dockerfile`](../sandbox/Dockerfile). The container has the project read-only, no network unless
you ask for it, no home directory, no Docker socket and none of your environment.

## Build the image once per release

Nothing is published. You build the image, about 1.5 GB, from this repository:

```sh
git clone --depth 1 --branch v<version> https://github.com/tjwitko/wolfproof wolfproof-src
docker build -t wolfproof-sandbox:<version> -f wolfproof-src/sandbox/Dockerfile wolfproof-src
```

Use the tag of the wolfproof you run. Each release looks for the image of its own version, so build it
again after an upgrade; `docker rmi` removes the old one. Building from a checkout of this repository works the same way,
with the checkout as the last argument. The first build downloads the base image, Node, Go, the
scanners and their Python packages. Each download is checked against a checksum in the Dockerfile.

`wolfproof sandbox` never builds or pulls an image. If the image isn't on the machine, it exits 3 and
prints the command that builds it. Because it runs with `--pull=never`, a sandboxed run never contacts a
registry. On Docker Desktop, that means it never waits on the credential helper. Only `docker build`
can.

## What it runs

It prints the `docker run` line first, on stderr, and that line is everything it does:

```sh
docker run --rm --pull=never --name wolfproof-sandbox-<random> --network none \
  --read-only --tmpfs /tmp:rw,exec,size=2g,mode=1777 \
  --tmpfs /wolfproof-work-<random>:rw,exec,size=4g,uid=<your uid>,gid=<your gid>,mode=0700 \
  --tmpfs /run/wolfproof:rw,size=1m,uid=<your uid>,gid=<your gid>,mode=0755 \
  --mount type=bind,src=<project>,dst=/wolfproof-project-<random>,readonly \
  [--mount type=bind,src=<task-file>,dst=/wolfproof-task-<random>/task.txt,readonly] \
  --user <your uid>:<your gid> --cap-drop ALL --security-opt no-new-privileges \
  --pids-limit 512 --memory 4g --memory-swap 4g --cpus 2 \
  -e HOME=/tmp/home -e SANDBOX_WORK=/wolfproof-work-<random> -e SANDBOX_LIMIT_S=3660 [-e WOLFPROOF_...] \
  sha256:<the image's ID> /wolfproof-project-<random> [/wolfproof-task-<random>/task.txt] [gate options]
```

- **The project.** The project is mounted read-only. The image's entrypoint copies it into
  `/wolfproof-work-<random>`, `.git` included, and the gate judges the copy. What the checks write
  (`terraform init`, `go build`, the project's tests) goes to the copy and is gone with the container.
- **The user.** The container runs as your own user and group ID, with no capabilities, so it can read your
  files. On Linux the project's files keep their owner and mode inside the container, and a `.env` is often
  its owner's alone. Run as root, it uses 10001 instead, never root.
  Inside, that ID's account is called `sandbox`, whatever your login is.
- **The image.** It runs by the ID it was inspected by, so what runs is what was looked at.
- **Settings.** Only `WOLFPROOF_TEST_TIMEOUT`, `WOLFPROOF_TODAY`, `WOLFPROOF_REQUIRE_SCANNERS` and
  `WOLFPROOF_DOCKER_TIMEOUT_MS` are passed in. Any other `WOLFPROOF_*` setting names a path or a program on
  your machine, so it's left out, and the run lists the ones it left out.
- **Options.** The gate's options that name a file on your machine (`--baseline`, `--allowlist`,
  `--policy`, `--reviewed`, `--known`) can't be used here, and neither can `--trivy-image`. Each is exit 2.
- **Time.** The run is stopped after `WOLFPROOF_SANDBOX_TIMEOUT` seconds (default 3600), and the
  container is removed. A value that isn't a whole number from 1 to 2147483 is exit 3, and nothing runs.
- **Stopping it.** Ctrl-C, SIGTERM or SIGHUP to `wolfproof sandbox` removes the container, and the run is
  exit 3. A container Docker is still creating is waited for, up to a minute, and removed. If it may still be
  there, the line says so, with the command that removes it. If the command itself is killed (SIGKILL), it can't do that. The container then ends on its own
  limit, 60 seconds after the run's.

## The report and the exit code

The report is the gate's, under one line naming the image and the network:

```
sandbox: wolfproof-sandbox:1.26.0 (sha256:…), network: none
```

- **`--json`.** The gate's document, with one more key, `sandbox: { image, digest, network }`.
- **Paths.** The container's paths are written as the project's and the task file's on your machine. Their
  names are random in each run, so a route such as `/project/:id` is left as it is, and a finding has the
  same ID as outside the sandbox.
- **Control characters.** Control characters from the container are shown as `\xNN`, so a file name or
  tool output can't move the cursor or rewrite what was printed. In `--json` they are JSON's own escapes.
- **Exit codes.** The exit code is the gate's: 0, 1, 2 or 3. Any of these is exit 3, with a line starting
  `sandbox:`:
  - Docker isn't installed or isn't running.
  - The image isn't there.
  - The container didn't start, was killed or ran out of memory.
  - The project has a file the container's user can't read. The line names the first one. Run it as the
    user the files belong to, or on a copy that user can read. With rootless Docker, or Docker Desktop on
    Linux, your user inside the container isn't the one that owns your files, so a file only you can read
    can't be read there.
  - The run didn't finish in time, or was stopped.
  - The report couldn't be read.

  In the pre-commit hook that line blocks, as any could-not-run line does.

## Network

| `--network` | What works | What it costs |
|---|---|---|
| `none` (default) | Every check that reads the project: secrets, injection, authentication, IaC templates, Dockerfiles, manifests, syntax, and the tests and build when they need nothing from outside. | The dependency scan can't look anything up, so it's could-not-run (exit 3). So is `terraform init` for a root with providers, and the Go build for modules not in the project. A `package.json` with no lockfile blocks either way (exit 1), and the finding says its dependencies weren't checked. |
| `full` | The same verdicts as outside the sandbox. | Code the project runs (its tests, its build) can reach any host, your own network and `host.docker.internal` included, and send there whatever is in the container. The run says so when it starts. |

## Go

The image has no Docker, so the Go build uses the image's one Go, with `GOTOOLCHAIN=local`, on a copy.
The gate knows the image by a file in it that only root can write. `WOLFPROOF_SANDBOX=1` set anywhere
else changes nothing: the Go build still runs in its own container, never with that machine's Go.
In two cases the build doesn't run, which is exit 3 and not build errors:

- A `go.mod` asks for a newer Go than the image's. The line names both versions.
- Modules can't be downloaded, as with `--network=none`. If go reports a build error as well, or another
  module has one, that is a finding beside it. go doesn't compile a module it couldn't download the imports
  of, nor, with a `go.work`, the others, so there may be errors it didn't reach.

## Known advisories in the image's Python packages

The image's Python packages are pinned, with their hashes, in `sandbox/requirements/`. wolfproof's own
gate reads those files, and three of the packages have advisories at or above high severity that no
pin can avoid today. They are held in the repository's known-findings snapshot,
`.wolfproof-known.json`, which holds those ten advisories and nothing else. Every run lists them as
known, and any other advisory in these files blocks as before (`lib/sandbox-known.test.mjs`).

| package | needed by | what for | why it is pinned there |
|---|---|---|---|
| ecdsa 0.19.2 | checkov | verifying signatures on external checks, which checkov loads at startup; the gate loads none | no fixed release: 0.19.2 is the newest |
| mcp 1.29.0 | semgrep | the `semgrep mcp` server, imported at startup; the gate runs only `semgrep scan` | semgrep pins `mcp==1.29.0` exactly, up to the newest semgrep (1.190.0); the fixes are in 1.30.0 and 2.2.0 |
| orjson 3.13.0 | checkov, through policy_sentry and rdflib | reading JSON | no fixed release: 3.13.0 is the newest, one fix is an unreleased commit, and one advisory has no fix |

These are the versions the tools get anyway. CI's control tooling installs `checkov==3.3.10` and
`semgrep==1.180.0` with their dependencies unpinned, and today those resolve to the same three
versions. Pinning them made them visible to the scan; it did not add them.

**When a fix ships,** move the pin: run the command at the top of the lock file, with the new tool
version if the fix needs one, and rebuild. The gate then says which snapshot entries match no finding.
Run `wolfproof known .` again, which removes them, and check that it captured nothing new.

**The weekly run of the sandbox workflow asks PyPI whether each reason in the table still stands**
(`node scripts/check-held-advisories.mjs`): that semgrep's newest release still requires exactly that
`mcp`, and that `ecdsa` and `orjson` are still at their newest. It fails, saying what to do, when one
doesn't, and when PyPI can't be asked. It doesn't run for pull requests. It doesn't look at an advisory
itself, so one that is withdrawn, or found not to matter here, is not something it reports.

## What it doesn't protect against

- **A container escape.** A bug in the kernel or the container runtime that gets out of the container
  reaches Docker's Linux VM. On Docker Desktop, that VM shares your home directory by default. With Docker on
  Linux there is no VM: it reaches your machine, and what runs in the container already has your user ID.
- **The container's own time limit, against hostile code.** It's for a `wolfproof sandbox` that was killed.
  It's the container's first process, which code in the container can't stop with a signal, but that code
  runs as the same user. `docker ps` shows a container left running, as `wolfproof-sandbox-<random>`.
- **The project's files.** They're still the untrusted input. The report quotes file names and tool
  output, escaped as above.
- **Resources.** A run can use all of its allowance of CPU, memory, disk and, with `--network=full`,
  your connection.
- **The image.** The digest and the checksums catch a changed download only if they were taken from a
  good copy.

The sandbox keeps the project's code away from your machine. It doesn't change what the gate checks, and it
can't make the verdict on a hostile project trustworthy: the project's tests, build and Terraform
providers run in the same container as the gate, so a project built to interfere with the result can
still do so. Judge such a project's verdict as you would any run of its code.
