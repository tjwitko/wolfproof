# Factory mode

For a pipeline where agents write the change and no person reviews it. New in v1.4.0.

In the default mode every escape hatch is printed for a reader: a fixture marker and its reason, an
opt-out and its reason, the control a project config pointed at. That is the right design where a
person reviews the change, and no protection where nobody does. Measured on v1.3.1, a project with an
unauthenticated purge endpoint, SQL injection and two hardcoded AWS credentials reached exit 0 through
two files an agent can write: a one-line `src/.tfguard-fixture`, and a `.wolfproof.json` pointing
secret-guard at an empty directory. Both were in the report. In a factory, nothing reads the report.

`--factory` compares the change with a base — the commit before it — and refuses what the change
granted itself:

```bash
wolfproof . task.txt --factory --base=origin/main
```

```yaml
      - uses: tjwitko/wolfproof@v1.26.0
        with:
          task-file: task.txt
          factory: true
```

In the Action the base defaults to the pull request's base, or for a push to the commit before it.
The default `fetch-depth: 1` is enough, because the Action fetches what factory mode needs beside the
head ([what the Action fetches](#what-the-action-fetches)): the base commit, and the commits between
it and the head.

## What it refuses

| the change | default mode | factory mode |
|---|---|---|
| overrides a control in `.wolfproof.json` | the project's control runs, and the report says where it came from | the installed control runs, and the override **blocks** |
| adds an exemption, opt-out or ignore entry ([below](#exemptions-it-judges)) | honoured, and listed | **blocks**, unless it existed at the base or the allowlist approves it |
| writes code under an exemption that predates it | not checked | **blocks**, unless the allowlist approves the exemption |
| writes code where the checks do not look ([below](#where-the-checks-do-not-look)) | not checked | **blocks**, unless the allowlist approves the directory |
| moves code to a test name or test directory, which the authentication check skips (including a .NET `*.Tests` project and the JVM's `src/test`) | not checked | **blocks** |
| writes an HTTP server into a test file that code outside the tests runs ([below](#servers-in-test-files)) | not checked | **blocks**, unless the allowlist approves it |
| edits the task file, or a baseline inside the project | checked against the edited text (the pre-commit hook blocks the edit) | checked against the base's text, and the edit **blocks** |
| adds the task file | read | **blocks**: in a factory the requirements predate the change |
| changes a workflow or local action ([below](#workflows)) | not checked | **blocks**, unless the allowlist approves it |
| changes a file that instructs coding agents ([below](#agent-instructions)) | not checked | **blocks**, naming the file, unless the allowlist approves it |
| leaves an advisory meaning "nothing was checked" | an advisory | **blocks** (see [Advisories](#advisories)) |
| adds a probe route that reads, such as `GET /health` | exempt | still exempt, and **named** in the report |
| adds a credential in one commit and removes it in a later one ([below](#credentials-in-the-changes-commits)) | not checked: the tree is clean | **blocks**, naming the commit, the file and the line, unless the allowlist approves the file |
| adds a dependency, takes one from a new source, brings in an install script, or adds a range that takes any version ([below](#dependencies)) | held to its advisories | **blocks**, unless the allowlist approves the package by name |

### Where the checks do not look

`dist/`, `build/`, `venv/`, `node_modules/`, and everything the pinned secret-guard says it does not
read (`gitleaks/unread-paths.json`): third-party trees, images, fonts, Office files, PDFs, `.exe`,
gems, rule files and archives. A change that adds, edits or renames a file to one of those paths
blocks, whatever the file holds, so a real image blocks too. A list that is there and cannot be read
is exit 3.

Factory mode needs secret-guard v1.1.0 or later. It asks the scan what it left unread among the paths
the change wrote, in the tree and in each commit, and a scanner that cannot answer makes the run
**exit 3**, saying so. Findings it did make stay in the report. A change that wrote no file (no commits,
an empty commit, only deletions) asks nothing and does not depend on the version.

The allowlist approves one with the kind `skipped-location`. For a kind skipped for its **name**
(images, fonts, binaries, gems, rule files, archives), the message asks for the file's path. An entry
naming its directory also works, and then covers anything written there later. Nothing reads an
approved path, so a credential in it passes. If a commit moves it to a path the scan does read, the
commit scan reports it there.

A directory named like an unread file is not entered, so `logo.png/config.js` counts too.

The scan also says what it left unread because it took the file for binary, which no name shows. A
change that writes such a file blocks, with the same kind `skipped-location`, and so does one whose
commits wrote it and later replaced or deleted it. A commit's message is text and is always read.

### Servers in test files

A change that writes an HTTP server into a test name or test directory blocks when code outside the
tests runs it — a start script, a Dockerfile `CMD`, a Procfile, an import. A server only the tests
use is an ordinary test.

### Workflows

A change that adds, edits, renames or deletes a file under `.github/workflows/`, or under
`.github/actions/` where local actions live, blocks. A workflow, and a local action it calls,
decides what checks the change and what a passing run then does. A local action kept anywhere else
(`uses: ./tools/deploy`) is not covered.

### Agent instructions

A change that adds, edits, renames or deletes a file that instructs coding agents blocks. Those
files decide what the next agent run in the repository is told, which hooks run around it, which
tools it loads and which commands it may run without asking. A change that edits one has edited its
own supervisor, as a change that edits a workflow has edited its own review. Measured on v1.16.7: a
change that rewrote `AGENTS.md` and added a `.claude/settings.json` allowing every shell command
exited 0 in factory mode.

```text
BLOCKING        : 1
  - factory: 2 file(s) that instruct coding agents changed — .claude/settings.json (added), AGENTS.md (changed). …
```

What counts, at any depth and whatever the letter case:

| file | why |
|---|---|
| `AGENTS.md` | the instructions Codex, Cursor, Copilot, Gemini CLI and Claude Code read, the nearest one to the work first |
| `AGENTS.override.md` | Codex reads it before the `AGENTS.md` beside it |
| `AGENT.md` | the older name of `AGENTS.md`, which agents.md still tells projects to link to it |
| `CLAUDE.md`, `CLAUDE.local.md` | Claude Code's instructions, loaded from the working directory, every directory above it and each subdirectory it works in |
| `GEMINI.md` | Gemini CLI's context file, read from the working directory, its parents and its subdirectories |
| `.mcp.json`, `.vscode/mcp.json` | the MCP servers Claude Code and VS Code start for the project: the tools the agent is given, and commands run to start them |
| everything under `.claude/` | Claude Code's settings (permission rules, hooks, environment), rules, skills, commands, subagents, output styles and workflows |
| everything under `.cursor/`, and `.cursorrules` | Cursor's rules, `hooks.json` and the scripts it runs, `mcp.json` and commands |
| everything under `.gemini/` | Gemini CLI's settings (hooks, MCP servers), commands, a system prompt override and its `.env` |
| everything under `.codex/` | Codex's project configuration |
| everything under `.agents/` | skills that Copilot and Codex load |
| `.github/copilot-instructions.md`, and everything under `.github/instructions/`, `.github/prompts/`, `.github/agents/`, `.github/chatmodes/`, `.github/skills/` and `.github/hooks/` | Copilot's instructions, prompt files, custom agents (and chat modes, their older form), skills and hooks |

Each name was checked against the tool's own documentation on 2026-11-19: Claude Code's memory,
settings and `.claude` directory pages; agents.md; Cursor's rules, hooks and MCP pages; GitHub's
repository instructions page and Copilot customization cheat sheet; VS Code's MCP configuration
reference; Gemini CLI's configuration and custom commands pages; and OpenAI's AGENTS.md guide for
Codex. Two older names are the exception: `.cursorrules`, which Cursor's rules page no longer names,
and `.github/chatmodes/`, which VS Code's custom agents page no longer names. Both are kept because
older projects still carry them and a file there is nothing else.

What decides it:

- **Paths are from the repository's root**, like a workflow's, even when the project is a
  subdirectory: an agent working in `services/api` is told what the `AGENTS.md` above it says.
  `packages/api/CLAUDE.md` counts like the one at the root.
- **Letter case is ignored.** A checkout on a case-insensitive filesystem reads `claude.md` as
  `CLAUDE.md`.
- **A symbolic link counts at both ends.** A link with one of these names blocks when it is added,
  removed or pointed elsewhere. What it points to is an agent file too, a directory included: with
  `CLAUDE.md` linked to `docs/agent-guide.md`, an edit to `docs/agent-guide.md` blocks and is named
  with the link. This holds for a link the base had and for one the change adds. What is under a
  linked directory is read like the agent file that links there: a link inside it is followed in
  turn, and an import in one of its files counts. With `.claude/rules` linked to `notes` and
  `notes/more` linked to `scratch`, a file under `scratch/` is what the agent is told.
- **So does a file imported with `@path`** from one of these files, up to four hops, outside code
  spans and fenced blocks, as Claude Code reads imports. The path is everything up to the first
  space (`@docs/c++/guide.md`), and a backslash keeps a space (`@Design\ Docs/api.md`). It counts
  only when it names a file that is there. A link in the path is followed, so `@notes/more/x.md`,
  with `notes/more` a link to `shared`, is `shared/x.md`, and the finding names that path.
- **What is on disk is judged, whatever the ignore rules say.** An agent file that git does not
  track blocks as "on disk, not tracked by git", whether or not an ignore rule covers it. So does an
  untracked file that an agent file on disk links to or imports: with `@notes/local.md` in
  `CLAUDE.md` and `notes/` ignored, a `notes/local.md` written by the change blocks, though git
  shows no change at all. An ignore
  rule is the change's to write: measured on the first version of this rule, a change that added
  `.claude/` to `.gitignore` and wrote a `.claude/settings.json` allowing every shell command exited
  0. In CI that file is never committed; in a workspace kept between runs it is live for the next
  agent run. So **factory mode expects a fresh checkout**. In a workspace a person or an agent has
  worked in, a `CLAUDE.local.md` or a `.claude/settings.local.json` left there counts as the
  change's, and Claude Code writes the second one itself when an approval is saved. Run the gate on
  a fresh checkout, or approve the path.
- **The machine's own ignore files are not read**: neither `.git/info/exclude` nor the user's global
  excludes file. The same tree gives the same answer on every machine.
- **Dependency and build trees are not searched** for untracked agent files: `node_modules/`,
  `.venv/`, `venv/`, `dist/`, `build/`, `.terraform/` and the rest of what the checks skip. An
  installed `node_modules` holds other projects' `AGENTS.md` files. A tracked file there counts.
  That is the search of the whole tree for agent files by name. Inside an agent directory, and
  under a directory an agent file links to, every directory is read except `.git`, since the agent
  reads all of it: `.claude/skills/build/SKILL.md` counts, and so does `local-rules/dist/x.md`
  with `.claude/rules` linked to `local-rules`. So a `node_modules` installed inside `.claude/`, for
  a hook's dependencies, counts as the change's when git does not track it.
- **A rename has two ends, and the allowlist has to approve each one that is an agent file.**
  `CLAUDE.md` renamed into an approved `.claude/commands/` still blocks, because it takes
  `CLAUDE.md` away; a command renamed out of it to `.claude/rules/` blocks for where it went.

The allowlist approves a file, or a directory of them, kind `agent-instructions`:

```json
{ "exemptions": [
  { "kind": "agent-instructions", "path": ".claude/skills", "reason": "skills are reviewed by the platform team in CODEOWNERS" }
] }
```

An entry approves every later change to that path, so use one only where a person reviews those
files' changes.

**`wolfproof init` writes two of these files**, `AGENTS.md` and `.mcp.json`, and `wolfproof init
--upgrade` rewrites them, so a factory change that carries its output blocks. It blocked before
this rule as well: the stanza it writes in `AGENTS.md` quotes the `identity-guard:allow` comment,
which factory mode reads as an opt-out the change added. Run `wolfproof init` and its upgrades in a
change a person reviews, outside the factory. A pipeline that must carry it approves
`agent-instructions` for `AGENTS.md` and `.mcp.json` and `identity-guard:allow` for `AGENTS.md`,
and removes the entries afterwards.

Left out, each for a reason:

- **Git hook managers** (`.husky/`, `.pre-commit-config.yaml`, `lefthook.yml`). They run for every
  committer, person or agent, and are build tooling like `package.json` scripts and a `Makefile`:
  code the project runs, which the checks read as code. A hook is also not what gates a factory
  change; the pipeline is.
- **`.vscode/settings.json`.** It can hold agent settings, and it is mostly editor settings that
  change for ordinary reasons. Headless agents do not read it.
- **Ignore files for agents** (`.cursorignore`, `.geminiignore`) and `.worktreeinclude`. They narrow
  what an agent reads or copy files that are already on the machine; they do not tell it to do
  anything.
- **A Claude Code plugin's own files**: `.claude-plugin/`, and the `agents/`, `commands/`,
  `skills/` and `hooks/` directories beside it. They instruct agents wherever the plugin is
  installed, not the agents working in this repository, and in a plugin's repository they are the
  deliverable: counting them would block every change to it. The one case where they are live here,
  a repository that installs its own plugin from a local path, is wired in `.claude/settings.json`,
  which is in the list; later edits to the plugin's files are not seen.
- **Other tools' files** (Windsurf, Cline, Roo, Aider, Continue, Amazon Q, Junie, Kiro, opencode,
  Zed). Their documentation was not checked for this list, so they are not in it.

### Probe routes

Probe names are conventional, so a reading probe route stays exempt in factory mode; factory mode
names one the change added. A write method on a probe path (`POST /health`) is not a probe, and is
checked in both modes.

### Credentials in the change's commits

secret-guard scans the working tree. A change can add a credential in one commit and delete it in a
later commit of the same branch: the tree is clean, and the value is in the branch wherever it was
pushed, and in the target branch's history after a merge commit or a rebase merge. Measured on
v1.16.7 with a base, a commit that adds an AWS access key ID and a commit that removes the line:
factory mode exited 0.

Factory mode scans what each commit between the base and the head added. The files a commit
changed are written, as that commit left them, to a temporary directory, and the pipeline's
secret-guard scans it with the same call it makes for the tree, so the rules are the same. A finding
counts unless a parent of the commit already held it, and blocks:

```text
factory commits: 2 between the base and the head, 1 file(s) they changed scanned for credentials, 1 finding(s)
BLOCKING        : 1
  - factory: 1 credential in the commits of this change — commit e75ce0bbb783 config.js:2 (aws-access-token). …
```

`--json` lists each one under `factory.commits.findings`, with `commit`, `path`, `line`, `rule` and
`status`. The value is never printed.

What decides it:

- **A credential still in the tree is reported twice**: by the tree's scan, and here with the commit
  that added it. Removing the line clears the first and not the second.
- **An exemption is judged as it is in the tree.** A `gitleaks:allow` comment or a `.gitleaksignore`
  entry is honoured when it existed at the base or the allowlist approves it
  ([exemptions it judges](#exemptions-it-judges)). One that exists only in a commit of the change
  hides nothing: the line is scanned and the finding blocks.
- **A commit's message is scanned too.** A credential pasted into one is pushed with the commit.
  The finding names the commit and the line of the message. A message has no path, so only an
  approval of the whole project covers it: `{ "kind": "secret-in-commit", "path": "." }`.
- **A finding is the commit's unless a parent already held it**: unless the lines the finding
  spans, first to last, stand together and in the same order in the parent's scanned copy of the
  file. So a credential the base held, moved within the file, is not the commit's; and a private
  key committed with its lines out of order, then put in order by a later commit, is that later
  commit's, though every line of it was already there. It is decided by the text, so no
  `.gitattributes` or diff setting has a say.
- **Every line counts in a file the parent's scan did not read**: a new file, one that was a
  symbolic link, and one renamed out of a directory secret-guard does not scan.
- **A merge commit is read for what it wrote itself**: lines that none of its parents has. Commits
  merged in from the target branch are not the change's when the base holds them.
- **A file a commit wrote where secret-guard does not read** (`vendor/`, `node_modules/`, an image,
  an archive and the [rest of its list](#where-the-checks-do-not-look)) blocks as [code where the checks do not look](#where-the-checks-do-not-look),
  naming the commit, when the tree no longer shows it. The allowlist approves it the same way, kind
  `skipped-location`.
- **The allowlist approves a finding by its file**, kind `secret-in-commit`, path from the project:
  `{ "kind": "secret-in-commit", "path": "test/data", "reason": "generated fixtures, never live keys" }`.
- **Only the project's own files are read**, as in the tree's scan, when the project is a
  subdirectory of the repository.
- **Work that is not committed** is in no commit. The tree's scan reads it.

The remedy for a real credential is to rotate it at the provider, then rewrite the branch so that
no commit carries it. Rewriting alone does not undo the push.

#### What the Action fetches

`actions/checkout` fetches depth 1 by default. For a pull request that is the merge commit and
neither parent's history; for a push it is the pushed head alone. The Action then fetches:

1. **The base commit**, by itself at depth 1 (`git fetch --depth=1 origin <base>`). A push that
   creates a branch has no commit before it, so the base is the head's parent, fetched by deepening
   one level.
2. **The commits between the base and the head**, by deepening the history from where the clone was
   cut: `git fetch --deepen=50 origin <head> <base>`, then 250, then 1250, stopping as soon as no
   commit on either side is one whose parents are missing. Both sides, because the base's own
   history down to the fork point is what tells git where the change starts. Measured on a pull
   request of 4 commits whose base had moved 5 past the fork point, and on a push of 4 commits: both
   were complete after deepening by 6.

The gate does not trust the fetch. It asks whether the commits are all in the checkout, and when
they are not the scan **could not run, exit 3**, with the command to fetch them: never a pass. That
covers a change longer than about 1,500 commits, a fetch that failed, and a run outside the Action
in a shallow clone. `fetch-depth: 0` on `actions/checkout` always works.

Three limits:

- **A file the scanner skips by its name is not read in a commit either**, as it is not in the
  tree. A commit that writes one [blocks for that](#where-the-checks-do-not-look), and a file renamed
  from such a name counts as new, so a key added as `k.png` and renamed to `k.txt` is found. A file
  the scan takes for binary by what it holds is not read either, and [blocks the same way](#where-the-checks-do-not-look).
- **A force-push that rewrites the branch takes the commit out of the range.** The gate reads the
  commits between the base and the head it is given. A credential pushed in a commit that was later
  rewritten away was still pushed, and no later run sees it.
- **A push that creates a branch is compared with the head's parent**, the Action's default base
  for that event, so only its last commit is in the range. Set the `base` input to the branch it
  was cut from.

### Dependencies

Before v1.19.0 a dependency was held to one test, no known high or critical advisory, in both modes.
A package nobody has reported yet passes that, and so does a name an agent made up that someone else
registered, a tarball from any URL, and a package that runs a script when it is installed. Nobody
reads a factory change, so factory mode asks for a person's approval: it compares the dependencies at
the head with those at the base, for npm, Python and Go, and four things block, each its own kind in
the [allowlist](#the-allowlist).

| kind | what blocks |
|---|---|
| `new-dependency` | a name the project did not declare at the base, in any manifest of that ecosystem. A new manifest counts, and so does a workspace member, a nested manifest, a requirements file another includes with `-r`, a file setuptools is told to read dependencies from, `[build-system] requires`, uv's `dev-dependencies` and `extra-build-dependencies`, poetry's `requires-plugins`, and hatch's environments, build targets and build hooks (in `pyproject.toml` or `hatch.toml`). Each name in uv's `dependency-metadata` `requires-dist`, which stands in for what a package declares. An npm alias (`"x": "npm:other@1"`) is the package it installs. In `package-lock.json`, `npm-shrinkwrap.json`, `uv.lock` and `poetry.lock`: a package name new to the project, which is one the base's lockfiles did not hold and its manifests did not declare, and which no manifest declares now. It is excused only where it comes with a dependency new in the manifests, brought in by that dependency itself or through other names new to the project, and that dependency's finding lists it. A name a new dependency reaches only through a package the project already had blocks on its own. So a version move that brings one blocks, and so does a first lockfile that brings one with a name the base declared. Names new to the project do not vouch for each other or for themselves: where one brings another in, the finding is for the one a package the project had brings in, and it lists the rest. In `Pipfile.lock`, which does not record which package brings which, such a name blocks unless the change declares a new dependency, whose finding then lists it. Also an npm entry that nothing brings in; and an npm entry that installs another package under a name (`"node_modules/a": { "name": "other" }`) where no manifest and no package it comes with declares that alias. In Go, a module required for the first time, and one marked `// indirect` when the project's code imports it or a `tool` line runs it. A module the base held only as `// indirect`, which nothing of the base's imported or ran, was another module's dependency and not the project's: it is new when the head lists it without the marker, imports it, or runs it with a `tool` line, as an npm package is that goes from a lockfile entry another package brought to a line in `package.json` |
| `dependency-source` | a dependency the project already had that the head takes from another place than the base took it from. A place is a git repository, a URL's directory, a path, a registry or an index, and the public registry is one like any other, so a name moved onto it counts: a lockfile entry whose `resolved`, index or `[package.source]` changes (npm reads a `resolved` on `registry.npmjs.org` as the registry every name has, not a scope's, and one with no `resolved` as the name's own registry; a plain-http `resolved` is not the registry); a git, URL or path dependency made a range; a range npm resolved to a workspace member that the lockfile now resolves to the registry's package; a uv source, a poetry `source =` or `git =`, or a Pipfile `index =` taken away, or a uv source narrowed by a marker, an extra or a group; an override or a Go `replace` that said where a name comes from, taken away while the name is still installed or no lockfile shows that it is gone; a name moved to a requirements file or a manifest that reads other indexes. It is compared at the record's own position (a manifest's entry, a lockfile's key), then in its file, then anywhere. Every entry of a lockfile is judged: one name and version listed twice in `uv.lock` or `poetry.lock`, from two sources, is two entries, and so is a name in both `default` and `develop` of a `Pipfile.lock`. A git dependency moved from an encrypted scheme (`https`, `ssh`) to one that is not (`git://`, `http://`) is moved, and so is one under an account's home (`ssh://alice@host/~/lib.git`, or `alice@host:lib.git` in the scp form, whose path is under the home when it starts with neither `/` nor `~`) moved to another account's. On a forge the scp form's account is `git` and the path names the repository, so `git@github.com:owner/repo` is the same place as `https://github.com/owner/repo`. A dependency new to the project from somewhere other than its registry (git, a URL, a path outside the project, a Go `replace`), including through an override or a constraint (uv's `override-dependencies`, `constraint-dependencies` and `build-constraint-dependencies`, pdm's `[tool.pdm.resolution.overrides]`); a registry or index the project's files name and the base's did not: `registry=` in `.npmrc`, `--index-url`, `--extra-index-url` or `--find-links` in a requirements file, `[[tool.uv.index]]`, `[tool.uv.pip]`, `[[tool.poetry.source]]`, a Pipfile's `[[source]]`, `uv.toml`; `--trusted-host` in a requirements file; a setting in `.npmrc`, `[tool.uv]`, `[tool.uv.pip]` or `uv.toml` that the base did not have and that changes where packages come from or which server the tool trusts (`proxy`, `https-proxy`, `strict-ssl=false`, `cafile`, `ca`, `replace-registry-host`; uv's `allow-insecure-host`, `native-tls`, a proxy, an `index-strategy` other than `first-index`, a `keyring-provider`, a Python download mirror), or that is on neither that list nor the rule's list of settings known to leave both as they were. `.npmrc` is read as npm reads it, so `"registry"=`, `'registry'=` and `registry[]=` are `registry=`; a registry or index the base named that the head no longer names, or names in a weaker role, so that what the base took from it can come from the public registry: `registry=` or `@scope:registry=` gone from `.npmrc`, `--index-url` removed or made `--extra-index-url`, `--extra-index-url` or `--find-links` removed, `--no-index` removed, a `[[tool.uv.index]]` removed or with `default = true` or `explicit = true` changed, a poetry source's `priority` lowered, uv's indexes or a Pipfile's sources put in another order (the public registry named and then not is no change, and neither is naming it where it already served; named again where the base's settings kept it out, it is a finding). Registries, indexes and settings count where the tool reads them: the `.npmrc` of the directory npm runs in, a requirements file with the files it includes, a `pyproject.toml`'s poetry or pdm sources, a Pipfile's, and for uv the nearest directory up that has a `uv.toml` or a `[tool.uv]` table, where a `uv.toml` hides the table beside it. A directory a uv workspace's root names as a member reads what the root reads, whatever `[tool.uv]` table or `uv.toml` the member has of its own. The member's own file is still judged for the indexes it names and no longer names, though uv does not read them while the directory is a member. A directory the root excludes or does not name, and a project under another project, read their own. A requirements file another one includes is also judged as a file a person installs on its own, with the options it and its own includes give, so an index line belongs in the included file. So one moved to a file the tool does not read for that place is taken away, one the base named for another place is new to this one, and a file that hides another's settings takes away what it hides. Poetry's `[[tool.poetry.source]]` named `PyPI` with no `url` is read as PyPI; a lockfile entry edited in place, its version the same and its integrity, a file's hash, where it resolves, what it depends on or its install-script flag not; and a lockfile entry that downloads from outside its registry, or takes another package's file from it. For npm that is checked on the public registry and on every registry the project's files name, by the package name before `/-/` in the path (scoped names included) and the file's name and version after it, and for a URL a `package.json` gives as well as a lockfile's `resolved`: a URL under a registry the project names is that registry, so it has to be the named package's own file. Under a named registry whose paths have no `/-/` (GitHub's serves `download/<name>/<version>/<hash>`), the package's name has to be in the path, segment for segment. For Python, an entry that comes from an index lists files named for the package, on whatever host: a wheel or sdist named for another package is a finding, in `uv.lock`'s file URLs and in `poetry.lock`'s file names |
| `install-script` | a package new to the lockfile, direct or brought in by another, that runs code when it is installed: `hasInstallScript` in `package-lock.json`, or for Python a package `uv.lock` or `poetry.lock` holds only as a source distribution, which is built on install. Also a package whose versions at the base ran no install script and whose new version does |
| `unpinned-range` | a range that takes any version (`*`, `latest` or another dist-tag, `x`, `>=0`, no version at all, a git dependency on a branch or with no ref), added or changed by the change, where no lockfile pins it. A git ref pins only as a commit or as a version of three parts (`v1.2.3`, `1.2.3-rc.1`): `v2`, `1.x` and `2024` are read as branches. A ref of 7 to 40 hex letters is read as a commit, so a branch named in hex is too. A lockfile pins a range when it covers the manifest and holds the name: a `package-lock.json` in the manifest's own directory, or above it where the manifest is a member of that lockfile's workspace; for Python, a `uv.lock`, `poetry.lock` or `Pipfile.lock` in the manifest's directory or above it. A lockfile this rule does not read (`yarn.lock`, `pnpm-lock.yaml`, `bun.lock`, `pdm.lock`, `pylock.toml`) is taken to cover the manifests under its directory where the base had it in the same place, and not where the change adds it |

What passes: a version move of a dependency the project already had, from the same source (the
same repository, URL directory, path, registry or index), and the
packages it brings with it that the project already had; a control's pin moving from one
tag of its repository to the next is one. Removing a dependency. A dependency moved to the project's
own code, which is in the change and read by the rest of the gate. A dependency on the project's own
code, where the tool resolves it locally: a path inside the project (for npm, `file:./local` or
`./local`, which npm reads as a path and not as GitHub's `owner/repository`), where neither the path
nor a directory above it is a symbolic link, since the rest of the gate does not read what a link
points at; an npm workspace member the
lockfile links, or a `workspace:` range names, where the lockfile is the manifest's own or its root
`package.json` names the manifest's directory in `workspaces` (in one directory npm follows
`npm-shrinkwrap.json`, not `package-lock.json`; a `workspaces` pattern is read as npm's minimatch
reads it, with braces, `*`, `?`, `**` and character classes such as `packages/[yz]`, and an
extglob such as `packages/+(y|z)` is not read, so a dependency on a member only an extglob names
blocks as new, and so is a pattern whose braces would make more than 1,000 patterns, which no
real `workspaces` list comes near); a uv source to a directory or a workspace member
where a `uv.lock` covering the manifest holds the name from there (pip does not read
`[tool.uv.sources]`); a project's own extras (`p[extra]` in `p`); a Go module replaced with its
directory in the requiring module's `go.mod`, or by or through a `go.work` that uses that module, where neither the directory nor one above it is a symbolic link. A name that matches a member, a nested project or
a nested module is not enough: the tool fetches that name from the registry unless something points
it at the directory, so it is a new dependency. A manifest under a declared fixture is not the project's,
so a dependency only a fixture had at the base is new when the project declares it. A manifest moved
or renamed adds nothing by moving, and an addition made in the same change still blocks. Names are
compared as the ecosystem compares them: PyPI takes `Foo_Bar` and `foo-bar` for one package.

A person approves from the finding, so it carries the name and range, the manifest, where the
package resolves from, how many packages it adds to the lockfile, the first six of them by name and
which of them run code when installed, and the allowlist entry that approves it, written out.
`--json` gives every one of those packages, as `brings.packages` on the finding under
`factory.dependencies.findings`:

```
factory: new dependency — npm package @opentelemetry/sdk-node "^0.221.0" in package.json (devDependencies),
from the npm registry. It adds 69 packages to package-lock.json (with it: @opentelemetry/api 1.9.1,
@opentelemetry/semantic-conventions 1.43.0, @opentelemetry/sdk-trace-node 2.10.0,
@opentelemetry/sdk-trace-base 2.10.0, @opentelemetry/sdk-trace 2.10.0, @opentelemetry/resources 2.10.0,
+62 more), and 1 of them runs code when installed (protobufjs). The base did not declare it, and in factory mode a dependency needs a person's approval.
Remove it, or have the pipeline's allowlist approve it:
{"kind":"new-dependency","ecosystem":"npm","package":"@opentelemetry/sdk-node","reason":"<why a person approved it>"}
```

That change, `cc01536` in this repository, also blocks on `install-script` for protobufjs:
approving a name does not approve the script. Over the first-parent history of wolfproof and its four
controls, each change against its parent, 6 of 759 changes block and 14 version moves pass. The six
add a package: the four controls by git URL (each `new-dependency` and `dependency-source`),
`yaml`, the Langfuse and OpenTelemetry packages, the Anthropic SDK, `express` and `supertest` in a
nested `bench/reference/package.json`, and `@aws-sdk/client-sts` in terraform-guard-mcp.

A manifest or lockfile the rule cannot read, at the head or at the base, is exit 3, and the line
names the file: an `.npmrc` whose key is JSON other than a string (`'[1,2,3]'=x`) is one. So is a
`package-lock.json` that npm reads as one from before npm 7, which records no install scripts (npm
reads each package for one and runs it): npm's test is a `lockfileVersion` that is not 2 or more,
whatever sections the file has, and the rule also takes one with no `packages` section. It is exit 3
where the change added or moved packages in it or rewrote it in that format:
whether the change adds a package that runs code when installed is not known.

A manifest or lockfile that is a symbolic link is not opened, and is exit 3 with the file's name: a
link can point outside the project, and the rule quotes what it reads. The same holds for a file
under a directory that is a link, and for a Go source file that is one, where what it imports decides
whether a module marked `// indirect` is the project's. A URL that does not parse, in a lockfile's
entry or as a dependency in a manifest, is exit 3 for the file that gives it, and so is a file's URL
whose path does not decode (`%zz`). An allowlist entry whose `source` starts as a URL and is not one
is exit 3 too, and the line gives the entry.

A change that edits a manifest of an ecosystem this rule does not read is named above the verdict, as
`factory deps   : not checked by this rule: Cargo.toml (crates.io)`. So is a `yarn.lock`,
`pnpm-lock.yaml`, `bun.lock`, `.yarnrc.yml`, `.pnpmfile.cjs`, `setup.py`, `setup.cfg`, `pdm.lock` or
`pylock.toml`, which it does not read either. A manifest or lockfile under a directory the gate's
walks skip (`build`, `dist`, `venv`, `.venv`, `node_modules`, `__pycache__`, `.terraform`,
`.external_modules`) or under a declared fixture is not read by this rule either. A change that
writes one there blocks as a write [where the checks do not look](#where-the-checks-do-not-look),
kind `skipped-location`. Once
a person has approved the place, the file is still named above the verdict:
`factory deps   : not checked by this rule: build/requirements.txt (under build/, a directory this rule does not read)`.

No line this rule prints carries a URL's user, password or token, or its query: `--index-url
https://user:secret@host/simple` is printed as `--index-url https://host/simple`. Two sources are
compared without those parts, so the allowlist entry a line writes out still matches. An ssh URL
keeps its user. A setting whose name says its value is a secret (one with `token`, `auth`,
`password`, `secret` or `key` in it) and which is on neither of the rule's lists is printed with a short hash
in place of the value.

Nothing is looked up: no registry is asked what a package holds or how old it is, so what a new
dependency brings and whether any of it runs code is what the lockfile records
([what it does not do](#what-it-does-not-do)).

### Exemptions it judges

Each of these is confirmed to loosen a check:

- `.tfguard-fixture` and `.identity-exception` — a whole directory out of every source check
- an entry in `.wolfproof-reviewed.json` — one named finding out of the verdict
  ([reviewed findings](configuration.md#reviewed-findings)); a later `expires` on the same finding is a new entry
- an entry in `.wolfproof-known.json` — one named finding out of the verdict, as a
  [known finding](configuration.md#known-findings). The change that writes the first snapshot adds
  every entry in it, and is the only one the allowlist can approve; removing an entry grants nothing
- a package name added to the `declared` list of a `.wolfproof-known.json` entry that was at the
  base (`known-declared`) — the list is what `wolfproof known` reads before it adds a new lockfile's
  findings, so a name written into it has the command add the findings that dependency brings; no
  allowlist entry approves it, and removing a name grants nothing
- `# identity-guard:allow <rule> <reason>`
- `gitleaks:allow` on a line, and `.gitleaksignore` at the project root
- `osv-scanner.toml` beside a lockfile — an `[[IgnoredVulns]]` or `[[PackageOverrides]]` entry
  (one with `ignore = true` took four blocking CVEs to exit 0)
- `# noqa`, and `ruff.toml`, `.ruff.toml` or a `pyproject.toml` `[tool.ruff]` section
- `checkov:skip=` and `.checkov.yaml` — these block only when the pipeline's policy blocks the
  checkov findings they hide (`checkov`, `iac-checkov` or `dockerfile-checkov`, by file type).
  checkov's findings are advisories, and hiding one that cannot block is not itself blocking:
  under the default policy an added skip is listed in the factory notes instead
- an ignore rule over a directory the gate cannot list (`ignored-directory`) — the one place the
  gate honours `.gitignore`. Such a directory is named above the verdict where any other is exit 3
  ([troubleshooting](troubleshooting.md)), so a rule the change writes would take its own run from
  exit 3 to exit 0. Factory mode asks git whether the ignore files as they were at the base already
  ignored the directory, together with `.git/info/exclude` and the user's global excludes, which a
  change cannot carry. If they did, nothing changes. If only the change's rules ignore it, the
  directory is a grant the change added and blocks, naming the directory and the ignore file, line
  and pattern. It is decided by the answer and not by whether the change touched an ignore file:
  an unrelated line added to the same `.gitignore`, or a pattern moved to another ignore file,
  blocks nothing, and a removed negation or a new nested `.gitignore` does block. So does a rule
  over the directory's contents (`data/postgres/*`) replaced by one over the directory
  (`data/postgres/`): the first never ignored the directory. An ignore line
  that is not committed counts like one that is. The allowlist approves the directory by its path

Not judged, because nothing honours them: a project `.gitleaks.toml`, `nosemgrep` and
`.semgrepignore`. A `.gitignore` hides no file from a check; the directory above is the one thing it
decides.

Each one is compared line by line, so the same `gitleaks:allow` on a line whose credential changed is
a new grant.

### Exit codes in factory mode

A base that cannot be resolved — a ref the checkout does not have — is **exit 3**: with nothing to
compare with, nothing self-granted can be told apart. So is a checkout that does not hold every
commit between the base and the head, or a secret-guard that could not scan them: the change's
commits were not all read. So is a manifest or lockfile the [dependency rule](#dependencies) cannot read, at
the head or the base: whether the change adds a dependency is then not known. Everything else factory mode refuses is
**exit 1**, because the change made it and can undo it; exit 3 means "fix the environment", which
would send it to the wrong owner.

## Advisories

Every advisory is classified, and none may leave the verdict clean by meaning nothing was checked:

| class | for example | factory mode |
|---|---|---|
| not-checked | "no HTTP routes were identified" in a project that starts an HTTP server; a retention period the task states and nothing here describes; a YAML file a manifest check did not read, because it is a Helm template or does not parse | blocks |
| could-not-run | a Terraform plan that could not authenticate; checkov killed; code in a language no check reads | exit 3 |
| finding | SQL built from a value of unknown origin; a heuristic workload-identity hit | counted, and dropped |
| info | tests ran and passed; no Kubernetes manifests to read | dropped |

Findings are dropped by default because blocking them is what gets a gate switched off: Gitea, a
clean application in the calibration corpus, draws 100 Go SQL advisories. An advisory factory mode
cannot classify blocks, whatever the policy says. `--json` lists each advisory's id, class and
action under `factory.advisories`.

Some lines open with a name the gate did not choose: a Terraform root's path in `checkov (infra): …`,
the kind of template in `iac templates (CloudFormation): …`, the image in `trivy (app:1): …`. That
label is compared with the names the gate wrote in this run and is never read by its brackets, so a
name cannot change the class of the line under it, whatever characters or words it holds. If one
Terraform root's path is another's followed by `): ` and more, a line can be read as being about
either; when the two readings mean different things it blocks as unclassified, and names both roots.

## The allowlist and the policy

Both are JSON files the pipeline supplies, and both must live outside the project — one the change
can edit approves whatever the change likes, so the gate refuses it (exit 2). In the Action they are
inputs, written outside the workspace.

### The allowlist

```json
{ "exemptions": [
  { "kind": "fixture-marker", "path": "test/fixtures", "reason": "deliberately insecure samples for the rule tests" },
  { "kind": "skipped-location", "path": "dist", "reason": "the published build, generated by CI" }
] }
```

An entry approves its `kind` at its `path` or anywhere under it, and needs a `reason`; one without
is ignored and reported. The kinds are the exemptions above plus `changed-under-exemption`,
`skipped-location`, `moved-to-unchecked`, `server-in-test`, `reviewed-finding`, `known-finding`, `ignored-directory`, `agent-instructions` and `workflow-change`, which covers both
`.github/workflows/` and `.github/actions/`. `known-declared` is the one exemption above with no
kind here: an entry naming it is ignored and reported.

A [dependency](#dependencies) is approved by name, not by path, with the kinds `new-dependency`,
`dependency-source`, `install-script` and `unpinned-range`:

```json
{ "exemptions": [
  { "kind": "new-dependency", "ecosystem": "npm", "package": "yaml", "reason": "YAML parser, read by the platform team" },
  { "kind": "dependency-source", "ecosystem": "npm", "package": "@tjwitko/secret-guard-mcp",
    "source": "git+https://github.com/tjwitko/secret-guard-mcp.git", "reason": "our own control, by tag" },
  { "kind": "install-script", "ecosystem": "npm", "package": "esbuild", "path": "web", "reason": "downloads its own binary" }
] }
```

`ecosystem` is `npm`, `PyPI` or `Go`, so approving `yaml` on npm does not approve `yaml` on PyPI.
`package` names one package exactly, compared as its ecosystem compares names; an entry with a
pattern in it is ignored and reported. So is an entry whose `ecosystem` is none of the three. An approved name covers later versions, so an update is not a
person's job. `path`, which may be left out, narrows the entry to a manifest or a directory: it
approves the manifests under that path and no other, so a name added in two directories needs each
of them under some entry's path. Each kind
is its own entry: approving a name does not approve its source or its install script. A
`dependency-source` entry names the source without its ref, so a move to another tag of the same
repository passes and another repository needs an entry of its own. For a registry or index the
project's files name, `source` is its URL, and `package` is the npm scope it is for or is left out.
For a dependency moved to a registry or index, `source` is that registry's or index's URL
(`"https://registry.npmjs.org/"`, `"https://pypi.org/simple/"`), and for a Go module that comes
from its own path again, the module's path; the finding writes the entry out.
For one taken away, `source` is `no longer` and what the base named, as the finding writes it
(`"no longer registry=https://npm.corp.example/"`): approving a registry as a source does not
approve taking it away.
A `*` entry approves none of the four: the point is that a person read the name.

A `workflow-change` path is from the repository root, where GitHub reads workflows, even when the
project is a subdirectory:

```json
{ "exemptions": [
  { "kind": "workflow-change", "path": ".github/workflows/release.yml", "reason": "release job maintained by the platform team" }
] }
```

A `reviewed-finding` entry approves every entry a change adds to `.wolfproof-reviewed.json`, so use it
only where a person reviews that file's changes — a CODEOWNERS rule on it, for instance:

```json
{ "exemptions": [
  { "kind": "reviewed-finding", "path": ".wolfproof-reviewed.json", "reason": "the security team owns this file in CODEOWNERS" }
] }
```

Otherwise leave the project's file unapproved and pass reviews from the pipeline's own list,
`--reviewed=<file>`, which the change cannot edit ([Reviewed findings](configuration.md#reviewed-findings)).

The snapshot of known findings is approved differently. A `known-finding` entry for
`.wolfproof-known.json` lets the change that writes the first snapshot through, and nothing else:
once the snapshot exists at the base, an entry a change adds is that change setting its own finding
aside, and blocks whatever the allowlist says, a `*` entry included. The approval can stay in place.
That includes the entries `wolfproof known` adds once when a lockfile is committed for a
`package.json` the snapshot held as having none, so in factory mode that change blocks too. So
does a name a change adds to the `declared` list of that `package.json`'s entry: the command adds a
lockfile's findings only while the `package.json` declares nothing the list does not hold, and it
reads the list from the file the change can write. The pipeline can instead keep the snapshot
itself, `--known=<file>` or the Action's `known` input, which avoids both.

### The policy

```json
{ "advisories": { "sast:sql-string-built": "block", "retention-shorter": "block", "unread-code": "drop" } }
```

The policy maps an advisory id, an id family (`sast` for every `sast:<category>`), or a class name to
`block`, `drop` or `incomplete`, most specific first. The lines the default mode prints above the
verdict are advisories here. Two are could-not-run, so the run exits 3 until the policy accepts
them: `unread-code` for code in a language nothing reads, and `skipped-files` for YAML, SQL and
Terraform files the checks that read them skipped — over 512 KB, unreadable, or a symbolic link to
a file that is not there, whatever the link is named. They have separate ids so an oversized data
file can be accepted without accepting a language unread.

`read-without-literals` is information and is dropped by default: a JavaScript, TypeScript or Python
file over 512 KB only for strings of base64 or hex that decode to an image, a font, a PDF, audio or
video, which every check read without those strings' text. Factory mode replaces no other string: a
file over 512 KB for base64 or hex of anything else, a CSV say, is skipped and the run exits 3, as
before, where default mode reads it without them.

`unread-ignored-dirs` is information too and is dropped by default. It names directories
git ignores that could not be listed, a container's bind mount for one. Git tracks nothing under
such a directory, so a change carries nothing from it, and the line still prints above the verdict.
A pipeline that wants such a directory to hold a run names it:
`{ "advisories": { "unread-ignored-dirs": "incomplete" } }` for exit 3, or `"block"` for exit 1. A
rule for the `could-not-run` class does not reach it. That is for a directory the base already
ignored. One that only the change's own ignore rules ignore blocks as an `ignored-directory` grant
([exemptions it judges](#exemptions-it-judges)), and no policy entry drops that: the allowlist
approves it by path. A code file the
checks for its language skipped is not an advisory and no policy entry reaches it: it is in
could-not-run in both modes, and the run exits 3 until the file is split, moved under `dist/` or
`build/`, or its directory is declared a fixture, each of the last two a grant the allowlist
approves by path.

## What it does not do

- **Look a dependency up.** The [dependency rule](#dependencies) asks no registry what a package holds,
  who publishes it or how old it is; a rule on a package's age was considered and left out for that
  reason. What a new dependency brings, and whether any of it runs code when installed, is what the
  lockfile records. With no lockfile that is not known, and the finding says so. `Pipfile.lock` and
  requirements files do not record which package brings which, and only `uv.lock` and `poetry.lock`
  say whether a Python package is built from source. For npm, an install script is what
  `hasInstallScript` in `package-lock.json` says: npm writes it from the package, and with it removed
  by hand, `npm ci`, `npm install` and `npm rebuild` (npm 11.17.0) did not run the script. yarn,
  pnpm and bun do not read `package-lock.json`, and their lockfiles are not read here.
- **Read every ecosystem's dependencies.** npm, Python and Go are read. A change to Cargo, Bundler,
  Composer, Maven, Gradle, NuGet or another ecosystem's manifest is named above the verdict as not
  checked by this rule, and its new dependencies are held only to their advisories.
- **Measure behaviour.** Whether the software does what its user needs is scenario validation —
  end-to-end checks kept where the agents cannot read them — and wolfproof sits beside it, not in
  place of it. Factory mode answers a narrower question: did the change narrow its own checks?
- **See a commit that is no longer in the branch.** The scan of the change's commits reads the
  commits between the base and the head. A force-push that rewrites the branch takes a commit out of
  that range, though the credential in it was still pushed.
- **Block a reading route renamed to a probe name.** A `GET /health` is exempt by name in either mode,
  whatever it returns; factory mode names one the change added.
- **Judge a server in a test file that nothing in the project runs.** A server written as
  `server.test.js` blocks once a start script, a Dockerfile, a Procfile or application code refers to
  it; one that is run only by something outside the repository looks like any other test.
- **Follow an agent's instructions into the code they run.** A change to `.claude/settings.json`
  blocks; a change to a script one of its hooks runs, or to a local MCP server that `.mcp.json`
  starts, does not, unless the script is under one of the [listed paths](#agent-instructions). The
  same holds for a local action kept outside `.github/actions/`. Nor does it see instructions kept
  outside the repository: a user's own `~/.claude`, an organisation's managed settings.
- **Protect its own invocation.** A change that edits `.github/workflows/` blocks, but only in a run
  that is in factory mode — and a pull request's workflows run as the pull request wrote them, so a
  change that removes `factory: true` is judged in the default mode, which does not check workflows.
  Run the gate from a workflow the change cannot edit — an organisation ruleset's required workflow —
  and the block covers every other workflow, its own invocation included.
- **Hide its rules, or test the running service.** Every rule is open source and documented, blind
  spots included, so an agent iterating against the gate can read what it does not see. And every
  check reads source code: a defect written in a shape no pattern recognises passes, however the
  service behaves.

  The direction chosen for that is a *behavioural holdout*, and it is not built yet. Where a static
  check reads the code, a behavioural holdout runs it: it starts the change's service in a sandbox
  and attacks it from outside, the way a caller would. It sends a request with no credentials to
  every route and expects a 401 or 403; puts injection payloads in each parameter; asks for a path
  containing `../`; and gives every URL parameter the address of a canary that records any
  connection made to it. It judges what the service does — the status code, the data that comes
  back, whether the canary was reached — not what the code looks like, so it catches the defect
  however the code is written. The attacks are held by the pipeline, outside the repository, where
  the agents cannot read them, so there is nothing to tune the code to. It is the security
  counterpart of the scenario validation above, and it would keep this gate's exit contract: a
  service that cannot be started is a check that could not run (exit 3), never a pass.

  A private rule pack — the gate's own rules kept from the agents — was considered and rejected. It
  works against an open-source gate, and it leaks anyway: every finding names its rule and where it
  fired, so an agent that iterates long enough learns the pack one finding at a time.

## The scan-root rule, in both modes

A control that reports scanning less than the project's root — a subdirectory, as in the
`.wolfproof.json` redirect above — is a scan that did not run, in either mode. A result from
secret-guard, identity-guard or dep-audit that names no scan root could not be judged (exit 3):
every release of each reports one. Factory mode refuses the redirect itself, whatever the control
then does.

History: the default mode has caught the secret-guard redirect since v1.4.0. dep-audit always
reported the directory it scanned, but until v1.4.1 the gate did not read it, so the same redirect
aimed at dep-audit hid four high or critical lodash advisories at exit 0. Also since v1.4.1,
`POST /health` running `DELETE FROM users` is checked, and blocks, in both modes.
