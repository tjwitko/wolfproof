# Troubleshooting

Each entry starts with what you see in the output.

**`exit 3` and "a control could not be reached"** — a control server did not resolve. The message
names which one and what to set. Usually the install did not complete, or an override points
somewhere stale. See [Configuration](configuration.md#where-the-controls-come-from).

**`exit 3` and "COULD NOT RUN"** — a scanner is missing from `PATH`. The message names the binary.
Install it and re-run; the verdict before it was installed proves nothing about your code.

**`exit 3` and "… could not resolve this project's dependencies, which this check never
downloads"** — the tests run offline, and the job did not install the project's dependencies. Add the
step the message names before the gate: `mvn -B test-compile`, `gradle testClasses`, `dotnet
restore`, `cargo fetch` or `bundle install`. Maven's `dependency:go-offline` alone is often not
enough: it can miss the JUnit provider the test run needs.

**`exit 3` and "under pytest, N test(s) could not run here: they import …"** — a package the project
declares is not installed in the `python3` the gate ran. Install the project's requirements in the
same job before the gate, as the message says (`python3 -m pip install -r requirements.txt`, or
`python3 -m pip install -e .` for a `pyproject.toml`).

**`exit 3` and "the tests are Java and Maven is not installed here"** (or Gradle, the .NET SDK,
cargo, php, bundle) — the toolchain is not on `PATH` in the job. Install it there, for example with
`actions/setup-java`, `actions/setup-dotnet` or `ruby/setup-ruby`.

**`exit 3` and "there is no pom.xml or build.gradle"** (or "composer.json declares neither
phpunit/phpunit nor pestphp/pest", "package.json declares no test runner", "there is no Cargo.toml",
"there is no go.mod", "there is no .sln, .slnx or .csproj") — the project has tests and nothing that
says how to run them. Add the build file, or declare the runner as a dev dependency, so that anyone —
the gate included — can run the suite as delivered.

A suite below the root is found from the build file above its tests, so these name the directory
when the tests are in one: "in services/identity, there is no pom.xml or build.gradle".

**`exit 3` and "gradle test failed before any test ran …, and this project's Gradle wrapper names
Gradle 8.1, and the Gradle on PATH here is 9.8.2"** — the `tests` check runs the `gradle` on `PATH`,
never `./gradlew`, which downloads Gradle. Under another major version the build's plugins can fail to
load before any test runs. Only such a failure is read this way: a compile error in the project's code
blocks under any Gradle. Put the major version the wrapper names on `PATH` in the job, for example
with `gradle/actions/setup-gradle` and its `gradle-version` input.

**`exit 3` and "the suite is written for karma, which runs the tests in a browser"** — karma starts a
browser, which the `tests` check does not. The suite is reported as not run, beside the verdicts of the
suites that did run.

**`exit 3` and "N Go file(s) are in no module"** — the root has no `go.mod` or `go.work`, the modules
below it were built, and these Go files are in none of them. Add a `go.mod` above them, or move them
into a module.

**`exit 3` and "… exited 0 and reported no test summary"** — the runner ran and named no test, so
nothing is known to have run. For `dotnet test` the usual cause is packages that were never restored:
without them a test project is not recognised as one. Run `dotnet restore` first.

**`exit 3` and "did not finish within 120s and was killed"** — the `tests` check stopped your suite
at its limit. If the suite is simply slow, set `WOLFPROOF_TEST_TIMEOUT` to a number of seconds it
finishes in; if it hangs, a longer limit only makes the wait longer. A run that passes says how long
the suite took (`passed in 41s (limit 120s)`), which is the number to set the limit from.

**`exit 3` and "semgrep did not finish within 5 minutes on N file(s)", or "semgrep was not run on N
file(s)"** — the injection check gives Semgrep the files in batches of 400 and stops a call at 5
minutes. A batch it stops is split in half and tried again, down to 25 files, the batches after it are
made as small as its halves, and the results of every batch that finished are kept and reported. These lines name what was left: files that did not finish
even in a batch of 25 or fewer, and files not reached because the calls that timed out and the retries
after them had used their 15 minutes. Injection in the named files was not checked, so the run is
incomplete whatever else it found. If the files are generated or minified, move them under `dist/` or
`build/`, which no check reads, or stop committing them; a bundle built from code in the project is
checked as that code. If they are your own code and the machine was busy, run the gate again when it
is not: a batch that times out under load usually finishes once split, and the lines say what did not.
A line that says "semgrep was stopped by SIGKILL" (or another signal) "and not by the gate's time limit"
means something else ended Semgrep, usually the system's out-of-memory killer: the batch was split and
retried like a slow one, and these files were still stopped alone. Give the run more memory.

**`exit 3` and "FILE was not fully checked for injection", or "calls to project helpers in FILE were
not all checked"** — Semgrep ran out of time or reached a limit of its own on that file, or stopped
reading a function in it before its end. The gate then
scans the file again by itself, with its rules in smaller groups or, for JavaScript that takes too
long to read, as TypeScript, which Semgrep reads with another parser. What that finds is reported at
the file's own name and line. The line is what was still not checked after it: the file, the reason,
the kinds of injection that may be missed and what each would allow. Read the file first, whatever it
looks like: treat it as suspicious until someone has. Then, if it is your own code, split its longest
function or expression, or move that to a file of its own. If the file is generated or minified, stop
committing it, and install it as a package or build it in CI, or, once someone has read it, [skip its
folder on purpose](configuration.md#skipping-a-folder-on-purpose). A run on a machine that still has
the file reads it, ignored by git or not. If the machine was busy, run the gate again when it is not.
All such files together get 5 minutes for their second scan, and the line says when a file got none,
or not enough.

**`exit 3` and "could not make a temporary directory under DIR", "could not write a file in a
temporary directory under DIR", or "semgrep could not use a temporary file of its own under DIR"** —
a check that works in a temporary directory under `TMPDIR` (`/tmp` when it is not set) could not
make one there, or could not write in the one it made: the error in brackets says why, `ENOTDIR`
when `TMPDIR` names a file, `EACCES` when it is not writable, `ENOSPC` when the disk is full. The
checks that do are the injection check (the rules of its helper pass, and copies of code files over
1 MB without their base64 and hex literals), the scans of a package.json with no lockfile and of a
requirements file that does not pin (`check_dependencies`), the NuGet scan, `--trivy-image` (the
empty directory Trivy runs in), `--codeql` (the copy of the source it analyses), and in factory mode
the base, the base's ignore files and the scan of each commit for credentials. Semgrep writes
temporary files of its own there for some rules, JavaScript's, TypeScript's and PHP's among them, and
a file it could not check for that is named in a line of its own, with semgrep's error (`Not a
directory`, `Permission denied`); a file semgrep failed with any other operating system error, a
write that failed after the file was opened among them, is named with the whole error ("semgrep
failed with an operating system error (No space left on device)"). Each line says what was left out:
injection through project helpers, the files it names, the image, the source, or for the base each
thing factory mode judges against it, the scan of each commit for credentials included. What no
line names was checked, and its findings are reported; the run is exit 3, and the local hook blocks on it as CI does. Point `TMPDIR` at a
directory the gate can write to, with room in it, or unset it, and run again. `--codeql` also names
a path whose copy is too long for the temporary directory (`ENAMETOOLONG`): point `TMPDIR` at a
shorter path. A directory of the project it could not list (`EACCES`) is named the same way.

**`exit 3` and "the project could not be copied into the Go container, so the Go build did not run"**
— the Go build copies the project inside its container and builds the copy, and the copy failed, so
nothing was built. tar's own message follows. Two causes are common. A file or directory the container
cannot read (`Permission denied`, `Cannot stat`): fix its permissions, or keep it out of the project.
A file that changed while it was copied (`file changed as we read it`), as when an editor saves or a
watcher writes during the run: run the gate again once nothing is writing to the tree. A partial copy
is never built, so neither passes.

**`exit 3` and "docker is not installed or not on PATH, so the Go build did not run"** — the Go build
compiles the project inside a `golang` container, at the Go release its `go.mod` asks for, and does
not use a Go installed on the machine. With no `docker` command, nothing Go was built; every other
check still ran. Install Docker (Docker Desktop, or Colima and the `docker` CLI on a Mac), or put the
directory that holds `docker` on the PATH the gate runs with: a pre-commit hook started by an editor
or a git GUI often has a shorter PATH than your shell, without `/usr/local/bin` or `/opt/homebrew/bin`.
GitHub's Ubuntu runners have Docker, so in CI the build runs. The pre-commit hook lets a commit through
with a warning when this line, or another part of the gate the machine lacks, is the only thing that
could not run; anything else that could not run still blocks the commit. The gate prints "on this
machine, not in the project" under this line, and `couldNotRunAdvice` in the JSON says the same.

**`exit 3` and "could not obtain golang:… — Cannot connect to the Docker daemon", or "docker did not
answer within 300s while obtaining golang:…" or "…while looking for golang:… on this machine"** —
`docker` is installed, but the image could not be found or pulled, so nothing Go was built. The first
means the daemon is not running: start Docker Desktop, or `colima start`. The others mean Docker
stopped answering. The gate pulls the image only when this machine does not have it, so the pull,
and the credential helper it goes through, comes once per Go version. On a Mac a pull that stops
answering is usually the credential helper waiting on a keychain or permission dialog that nobody
has seen: look for the dialog, or restart Docker. If the link is only slow, the first pull of a Go
image is several hundred megabytes; pull it once by hand (`docker pull golang:<version>`, the image
the line names) or raise `WOLFPROOF_DOCKER_TIMEOUT_MS`. Pulling by hand is also how to move a tag
such as `golang:1.27` to its newest patch release on this machine. Both lines block the pre-commit hook, as they do in CI.

**`exit 3` and "sandbox: the image wolfproof-sandbox:… is not on this machine"** — `wolfproof sandbox`
never builds or pulls its image. Run the `docker build` command the line gives, once per wolfproof
release: after an upgrade it looks for the new version's image. See [Running it in a
container](sandbox.md#build-the-image-once-per-release).

**`exit 3` from `wolfproof sandbox`, and "check_dependencies: dep-audit could not scan"** — the
container has no network, and the dependency scan has to look advisories up. `terraform init` for a root
with providers, and the Go build for modules not in the project, could not run for the same reason. The
other checks ran, and their findings stand. `--network=full` runs these too, and lets the project's code
reach the network. See [Network](sandbox.md#network).

**`exit 3` and any other line starting `sandbox:`** — the container did not start or did not finish, so
the project was not fully checked. The line says which: Docker is not running, the project has a file
the container's user cannot read, the run used its memory or its time (`WOLFPROOF_SANDBOX_TIMEOUT`, in
seconds), or it was stopped. See [the exit code](sandbox.md#the-report-and-the-exit-code).

**`go BUILD ERRORS`: "cannot load module … listed in go.work file", or "the go.work lists no
modules"** — with a `go.work` at the root, the Go build builds each module it uses, as `go list -m`
lists them, inside a copy of the project. The gate builds only what is inside the project: a `use`
that points outside it (`use ../shared`) names a directory the copy does not have (`cannot load module
/shared listed in go.work file`), and fails though the project builds on a machine that has the sibling. Bring the module into the project, or run the gate
from the directory that holds both. A `go.work` with no `use` builds nothing, and is not a build that
passed.

**Every test file fails in CI, but passes locally** — the workflow did not install the project's own
dependencies, so the suite could not load its imports. Add `npm ci` (or your language's equivalent)
before the gate step.

**"builds on a base image past end of life"** — the release in a `FROM` line no longer gets security
fixes. The finding names the line, the date it ended and the supported releases. Every stage counts:
a build stage on an unsupported compiler ships its unpatched standard library in the binary. Floating
tags (`node:lts`, `python:3`) and other publishers' images (`bitnami/node`) are not judged; the
dates are refreshed with each release, so a release newer than the table is simply not judged yet.

**`sast: command injection` / `SQL injection` / `code injection`** — data from an HTTP request reaches
a shell, a SQL statement or an evaluator. The finding names each line and the fix.

**A `sast` finding that ends `(via injectableQuery() at …)`** — the request value is passed to a
function of your project's that does the injecting: the line named is the call, and the chain after
`via` is the helper, then the helper it calls, if any, ending where the value is used. Fix it in the
helper — a parameterised query, an argument list instead of a shell string — which fixes every caller
at once, or convert the value at the call (`int(...)`, `Integer.parseInt(...)`) if the helper is not
yours to change. A helper that validates its argument before using it is not reported.

**The same, as an advisory: "the call is through an object whose type is not known here…"** — the
call might reach that helper or another function with the same name: a method called on an object
(`repo.find(x)`), a name defined more than once, a call into another Go package, or a JavaScript
helper called through its module (`db.findUser(x)`). Such calls are never blocking. Read the helper
the advisory names; if the call really reaches it, fix it as above. Some of these come from Semgrep
assuming that a function's result carries its argument's taint — a query built with bindings from a
value, an Arel predicate — and are not injections at all. One you have read and accept can be marked
reviewed by its ID ([Reviewed findings](configuration.md#reviewed-findings)).

**A finding you have read and accept** — an admin-only endpoint that writes where the admin says, a
webhook whose signature is checked in a helper it calls — `wolfproof review .` lists each injection and authentication
finding with its ID — the report's `reviewable` line points there ([Finding a finding's
ID](configuration.md#finding-a-findings-id)) — and `wolfproof review . <id> --reason "..."` records it. It is then listed as
`reviewed` on every run instead of blocking, until the line it names changes.

**"review: … matches no finding"** — the code a review named has changed, or the finding is gone. If
the finding came back with a new ID, review it again; otherwise delete the entry.

**"were not read" or "MOST OF THIS PROJECT'S SOURCE WAS NOT READ" above the verdict** — part of the
project is in a language no language-aware check reads (Swift, Scala, Elixir, Dart, Lua, Perl, Vue,
Svelte). The verdict says nothing about that code: only the project-wide scans —
secrets, dependencies, infrastructure — apply to it, and a requirement like "include unit tests"
cannot be enforced on it.

**"source_files: N code file(s) were not read by the checks that read their language", exit 3** — the
files named are over 512 KB (1 MB for C and C++), or could not be opened. Authentication, code
quality, immutability, retention, secret rotation, the manifest contract and the test check skipped
them, and say "no source files" when these were the only ones; injection reads up to 1 MB, and a file
it had within its limit is marked. A file that size is rarely hand-written code. When it is build
output committed by mistake, such as an Angular build written into the service's own directory, add
the directory the build writes to to `.gitignore` and take the file out of git with `git rm --cached`.
A fresh checkout, which is what CI gates, then does not hold it. A working tree where it was built
still does, and is still exit 3 there: the gate reads the files that are there, ignored or not.
Otherwise move a generated or vendored bundle under `dist/` or `build/`, which every check skips,
[skip its folder on purpose](configuration.md#skipping-a-folder-on-purpose), or split it. In factory
mode the first two need an allowlist entry, and no policy entry drops the message.

**"N code file(s) over 512 KB were read without their string contents" above the verdict** — a
JavaScript, TypeScript or Python file is over 512 KB because of strings of base64 or hex. Every
check read its code with the text of its longest such literals replaced, on the same lines, so
findings name the right line; injection reads the same copy past its own 1 MB. What those strings
hold was read only by the secret scan, which reads every file whole. Only a string of base64 or hex,
one run of it to a line and at least 4 KB long, is replaced, so a route's path or a variable's name
never is. Any other string may be code, such as a development bundle's
`eval("...")` modules or `new Function("return process.env.X")`, and CSV cannot be told from code by
its characters, so neither is: a file still over 512 KB without its base64 and hex is the
`source_files` entry above. To have the file read whole, keep the data in a file that is not code (`.b64`, `.txt`)
and load it at build or run time. `--json` lists these files under `readWithoutLiterals`; in factory
mode the line is the `read-without-literals` advisory, information.

In factory mode only base64 or hex that decodes to an image, a font, a PDF, audio or video is
replaced. A module over 512 KB for base64 or hex of anything else, a CSV say, is the `source_files`
entry there, exit 3, ending "factory mode reads a file without them only when they decode to images,
fonts, PDF, audio or video". The same way out applies: keep the data in a file that is not code.

**"source_files: N directory(ies) could not be listed, so no check read the files in it", exit 3**
— the gate runs as a user who cannot list the directories named, or cannot enter their parent
(`chmod 644` on a directory lets it be listed and not entered). Every check skips such a directory,
so the build check, the dependency search and the secret scan say so too. Make it readable by that
user, or remove it. `node_modules/`, `dist/`, `build/` and the other directories every check skips are not named.
A directory git ignores is not this entry; see the next one. One git tracks anything under, and
any directory outside a git repository, is.

**"N directory(ies) git ignores could not be listed" above the verdict** — most often a
container's bind mount, such as `./data/postgres` in a docker-compose project, owned by the
container's user with mode 700 and listed in `.gitignore`. Nothing in it is in the project's
history, so the gate says it did not read it and the verdict does not change. The exception holds
only inside a git repository, only for a directory `git check-ignore` reports as ignored, and only
while git tracks no file under it. The directory itself has to be ignored: `data/postgres/`. A
rule over what is in it (`data/postgres/*`), or the directory negated after a wider rule (`*`
then `!data/postgres/`), leaves it exit 3, because git still descends into it and a negation can
take a file back out. The project's own ignore rules decide it: `.gitignore`,
`.git/info/exclude` and the user's global excludes. So one ignore line is what moves such a
directory from exit 3 to this line, and code under it that was never committed is not read. Read a
new ignore entry for a directory the gate cannot list as you would a new exemption. In factory
mode the line is the `unread-ignored-dirs` advisory. It is information, so the run does not exit 3
for it and the line still prints above the verdict. A policy entry
`{ "advisories": { "unread-ignored-dirs": "incomplete" } }` makes such a directory exit 3 again, and
`"block"` makes it exit 1.

Nobody reads a new ignore entry in factory mode, so factory mode judges it. That holds only for a
directory the ignore files already ignored at the base, counting `.git/info/exclude` and the
user's global excludes with them. When the change's own ignore rules are what ignore it, the run
is **exit 1**: "N ignored-directory grant(s) this change added", naming the directory and the
ignore file, line and pattern. Remove the rule and make the directory readable, or have the
pipeline's allowlist approve the directory:
`{ "exemptions": [{ "kind": "ignored-directory", "path": "data/postgres", "reason": "…" }] }`.
A change that adds an unrelated line to the same `.gitignore`, or moves the pattern to another
ignore file, is not affected.

**"scan_path: secret-guard could not scan all of the project — it did not read …", exit 3** — the
secret scan reads every file, and the user the gate runs as is not permitted to read the ones
named: a file of mode 000 or another user's, a directory that cannot be entered. It does not matter
whether git ignores the path (an `.env` nobody else may read is still on the disk the scan is
asked about), and it reaches under `dist/` and `build/`, which the other checks skip. Make each
path readable by that user, or remove it. Only one kind of path is set aside: the directory in the
entry above, which git ignores and the gate could not list. A directory that can be listed and not
entered (`chmod 644`) is not that one, because the gate lists it. "the scan stopped before it
finished" in the same entry is gitleaks reaching secret-guard's 120-second limit.

**"file(s) of a kind the checks read were not read" above the verdict** — a YAML, SQL or Terraform
file is over 512 KB, or could not be opened, so immutability, retention, the Kubernetes manifest
check and the IAM and manifest contracts say nothing about it. A symbolic link to a file that is
not there is listed here too, whatever it is named. The line leaves the exit code unchanged. In factory mode it
is the `skipped-files` advisory and makes the run incomplete, exit 3, until the file is fixed or
the policy drops it. A lockfile is never listed here.

**"YAML file(s) were not read"** — a manifest check found a Helm or Go template, an ERB template,
or YAML that does not parse, and names each file with the reason. The line leads with two counts:
the files that **may hold** what the check reads, and the files **skipped for a valid reason**.

- **May hold a manifest** (or, for the IAM check, an IRSA role annotation): the file's text names
  one (`kind:` and `apiVersion:`, or `eks.amazonaws.com/role-arn`, a comment included), or it is a
  template one of whose tags could write one when rendered: an output tag where a key goes
  (`{{ .Values.k }}: v`, `<%= k %>: v`), an output tag alone on its line (`{{ include "x" . }}`),
  one over several lines, a tag that does not close, or a value whose tag is not one of the shapes
  known to print one line (below), as `spec: {{ toYaml .Values.pod | nindent 4 }}` or
  `doc: {{ toJson .Values.manifest }}` is not. An ERB control tag that is not a condition, an `end`
  or an assignment may print too (`<% concat(...) %>`), and so may an assignment of anything but one
  of the shapes known to print one line (below), none of which calls anything that writes: a call
  (`File.read(...)`, `Object.const_get(...)`), a method not among those, a second statement, a
  comment, and an assignment to a name starting with `_`, which may be the buffer (`_erbout`,
  `_buf`). Ruby reads a name before its first assignment as a method's, so a local is one only after
  it. Only `<%#` is a comment tag: after `<% #` the comment ends with its line, and the code after
  it is judged. A value inside a quoted string is lost coverage where a quote the value prints would
  end the string with YAML after it: the string is still open at the end of the value's line, whose
  next lines become keys; it is a key (`"{{ .Values.k }}": v`, printing `kind": Pod #`); or it is in
  a flow collection (`{"a": "{{ .Values.c }}"}`, printing `x", "kind": "Pod`). So is a value outside
  quotes in a flow collection (`{a: {{ .Values.c }}}`, printing `x, kind: Pod`). A value that prints
  only a number is neither, as it prints no quote or comma: `Random.rand` given a literal integer or
  range, `ENV["X"].to_i` or `ENV.fetch("X", 5).to_i`, or an expression piped last through `| int`
  with no operator outside brackets. Outside quotes, a value in a key, or anywhere a key could start
  (all but a mapping's value on its key's line, which a colon it prints makes no YAML), is lost
  coverage too where the text before it on its line starts a key a check reads, or holds another
  value: `kind{{ .Values.c }}` printing `: Pod`, `- {{ .Values.c }}` printing `kind: Pod`;
  `- --name={{ .Values.c }}` and `a: kind{{ .Values.c }}` stay skips, and so does a value that
  prints only a number, which prints no colon. That is read with all the tags taken out, and with
  each engine's, a raw block's included, as Go, which has none, renders them. A
  tag ends where Jinja and Go end it, not at a closer inside one of its strings or, for Jinja, its
  brackets. An ERB tag holding `%%>` is lost coverage, since ERB reads that as `%>` and reads on to
  the next. A tag holding another kind of tag is lost coverage, since the engine that reads the
  inner one prints it (`<% %>` holding `{{` or `{%`, any other tag holding `<%`, a `{% %}` or
  `{# #}` holding `{{`), and so is an `{% endraw %}` inside a tag, and locals set from each other in
  a chain too long to follow in eight passes over the file. Where Jinja may render the file (it has
  a `{% %}` or `{# #}` tag, or no `{{ }}` tag Jinja cannot parse), every `{{ }}` prints, Go's
  control words included: to Jinja `end`, `if` and `nil` are names it may have bound to anything.
  Then the keys as YAML reads them, however they are spelled (`? kind`, an escaped or tagged key, an
  alias): a `kind` or `apiVersion` key anywhere (for the IAM check, the role annotation) makes the
  file lost coverage, a template's read with its tags taken out, and read again as each engine would
  render it, with only its own tags taken out, since each prints the others' as text; Jinja also
  prints the tags inside a `{% raw %}` block as text. A template that does not parse with its tags
  taken out is lost coverage too, and so is one that does not parse as an engine with a control tag
  in it (an `if`, not a raw block's ends) would render it. Render a template (`helm template`, or
  `erb` for an ERB template) and run the gate over the output; repair a file that does not parse. In
  factory mode this blocks as not-checked.
- **Skipped for a valid reason**: nothing in the file is what the check reads, and no tag in it
  could write it, as in a Rails `config/database.yml` whose ERB tags are control lines and plain
  values. The shapes known to print one line: an ENV read (`ENV["X"]`, `ENV.fetch(...)`,
  `ENV.key?(...)`); `Random.rand` given a literal integer or range; a Go path (`.Values.a.b`, `$x`),
  not through `.Files`; an ERB local or Go `$x` that every assignment in the same file sets to one
  of these; literals, comparisons, `? :`, `||`; and functions, filters and methods that keep a
  scalar (`quote`, `squote`, `default`, `upper`, `lower`, `trim`, `int`, `eq`, `index`, `upcase`,
  `downcase`, `strip`, `to_s`, `to_i`, `include?`, `&.to_json` on an ENV value, and a few more). A
  backslash or a backtick anywhere in the tag takes it out of these shapes, and so does a string
  literal holding YAML structure or a line break (`{ } [ ] : , ? ! & * | > #`), since a literal is
  printed as it stands, and so does a Ruby character literal or symbol (`?:`, `:a`): a ternary's `?`
  and `:` need a space after them. Inside a Go `with` or `range` over anything else, `.` and paths
  from it are not plain; an `else` branch sees the enclosing dot, or what `else with` or
  `else range` rebinds it to. A function's name is the function only where it is piped or given an
  argument as Go writes it: `{{ count }}` alone is a variable, and `{{ quote (m) }}` is a Jinja
  call; `{{ quote (.Values.a) }}` is Go. Jinja reads `{{ quote .x }}` as the attribute `quote.x`, so
  a name given an argument is Go's function only in a file Jinja could not render at all: one with
  no `{% %}` or `{# #}` tag and some `{{ }}` tag Jinja cannot parse, such as one starting with `.`
  or `$`, a `{{/* */}}` comment, or two operands side by side (`default "a" .x`). A Helm template
  made only of tags like `{{ quote .Values.a }}` or `{{- if .Values.a }}` is lost coverage. A Go
  `$x` is plain only if every assignment to it in the file is, since a branch or a loop's next pass
  can print any of them. A Jinja variable may hold a dict, which prints as a mapping, so a value
  using one must be that variable, its attributes and indexes, then filters ending in one that gives
  a scalar whatever it is given: `int`, `float`, `bool`, `length`, `count`, `wordcount` or `quote`.
  Filters bind tighter than operators, so `{{ a ~ b | int }}` prints `a` as it is and is not that
  shape; `{{ (a ~ b) | int }}` is. `Rails.env` and `ENV.fetch("X") { … }` with a plain fallback are
  plain; other Rails values, credentials among them, are not. Nothing was missed. When every unread
  file is one of these, the line says so and is information, in factory mode too.

`{{` inside a comment or a string does not make a file a template, but such a value inside a quoted
string, or outside quotes in a flow collection, can keep the file from being read as written. Where
a tag that does not close renders all the same, the file is read with that tag as text: an ERB `<%`,
whose text ERB prints, or a `{{` inside a `{% raw %}` block. In a file GitHub reads (under
`.github/workflows/` or `.github/actions/`, or one document whose mapping has the keys `on` and
`jobs` in a `.github`, `.gitea` or `.forgejo` directory at any depth), GitHub's `${{ }}` is filled
in after the YAML is read, so it is text: one that starts with a GitHub context and a `.` or `[`
(`${{ secrets.X }}`), or a GitHub function and a `(`, and pipes nothing but `||`. Any other `${{`,
and every `${{` in any other file (`${{ vars.x }}` in an Ansible template), is Go's or Jinja's,
which print the `$`. A file is an ERB template when it does not parse as YAML and does with its `<%
%>` tags taken out, as a Rails `config/database.yml` with `<% if %> … <% else %>` lines does.

**"Rails routing is not read for N route(s)"** — each Rails route is followed to its controller's
`before_action` callbacks, and the routes named here are those whose answer the project's code does
not settle. Each is listed as `METHOD /path (file:line, controller#action): why`. The usual reasons:
the controller inherits from a library's controller (Devise's or Clearance's), whose callbacks are
not in the project; the guard runs only `if:` a condition, or is skipped `if:` one, which this check
does not evaluate; the action begins with Pundit's `authorize`, whose policy may let an anonymous
caller through; a callback refuses, but under a condition not proven to be about the caller, such
as one that rests on a parameter, the body, a header other than `Authorization`, or anything else
read through `request` but the `Authorization` header and the session, or a cookie not read through
`signed` or `encrypted`, or one that reads an instance variable a callback object, or code a callback hands the controller
to, may set; a guard that only tests an `Authorization` header or a sealed cookie is there, rather
than looking it up; an `around_action` that may yield to the action after a refusal that does not
return; the routes file's own app has no controller file for the route (one of the
same name in an engine or `lib/` is not used for it); other
code uses the controller's class outside its own body (a lookup by name such as `const_get` or
`constantize` included), or reaches into the callback chain
(`set_callback :process_action`, `_process_action_callbacks`), which this check does not follow; or
the route is a mounted engine or `devise_for`. Judge those by hand. In factory
mode the advisory blocks until the policy drops `auth-rails-unread`.

**Routes "exempt by name"** — the authentication check leaves probe paths (`/health`, `/ping`,
`/metrics`…) and credential-issuing endpoints (`/login`, `/token`…) open, and lists each one it
skipped. The exemption is by path alone, so check the list: a route with one of those names that
reads input or changes state needs authentication like any other.

**Routes that "count as protected by a check inside the handler"** — nothing outside the route
protects it, and its handler checks the caller itself: a secret compared in constant time, a
credential against configuration, a session or role, refused at the top of the handler
([the rule](checks.md#authentication-checked-inside-the-handler)). Read each one listed: a check that
tests the wrong thing, or refuses with a status the client ignores, reads the same.

**A route reported open whose handler does check the caller** — the check is in a helper the handler
calls, after the work (a branch above it that does something and returns counts), behind a condition that lets some callers through (`!featureOn && !isAdmin`
refuses only while the feature is off), or a session key that does not name the caller
(`session["auth"]` counts, `session["s"]` and `session[KEY]` do not). Move the check to the top of the handler, onto the route
(middleware, an attribute, a dependency), or mark the finding reviewed.

**"declare dependencies that no scanner read"** — `osv-scanner` reads lockfiles, and of manifests
only `requirements*.txt`, `go.mod` and `pom.xml`. A `package.json`, `Cargo.toml`, `pyproject.toml`,
`Pipfile`, `build.gradle`, `Gemfile` or `composer.json` that declares dependencies is scanned through
its lockfile or not at all, so without one this blocks: the alternative is reporting a dependency
check that looked at nothing as one that passed. The message names each manifest and the command
that writes its lockfile. `bun.lockb` does not count — it is binary and the scanner cannot read it;
`bun install --save-text-lockfile` writes `bun.lock`, which it can.

**`check_dependencies` findings that look wrong** — for the three manifests it does read without a
lockfile, `osv-scanner` resolves the dependency graph to minimum-satisfying versions that no real
install produces. Those findings are reported as advisory rather than blocking, and the message says
so. Commit a lockfile to make the result authoritative.

**Terraform findings about credentials** — a plan needs to authenticate to your cloud provider. With
no credentials the plan-based rules cannot run, and the gate says the configuration is UNSCANNED
rather than clean. The credential-free source scan still runs.

**"terraform init could not fetch … from <host>"** — the configuration's modules or providers come
from a registry, mirror or git host this machine could not use: it wants a token, presents a
certificate this machine does not trust, or cannot be reached. No plan-based rule ran, and the run is
exit 3. The configuration is not at fault, so do not edit it. For a token, set `TF_TOKEN_<host>`, with
each period in the host written `_` and each hyphen `__` (`artifactory.example.com` is
`TF_TOKEN_artifactory_example_com`), or add a `credentials "<host>"` block to the Terraform CLI
configuration; for a `git::` source, give git a credential for the host. In CI, set the token as a
secret in the job's environment. Behind a proxy, `HTTPS_PROXY` and `NO_PROXY` reach `terraform`.

**`exit 3` and "terraform_plan(<root>): terraform is not installed or not on PATH"** — terraform-guard
runs `terraform`, and could not start it on this machine, so for each Terraform root, one line each,
it neither planned nor ran its source scan. Install Terraform (`brew install hashicorp/tap/terraform`),
or put it on the `PATH` the gate runs with. The configuration is not at fault, so do not edit it.
The local pre-commit hook warns and lets the commit through when nothing else blocks; CI exits 3.

**A check reports "not checked" and you expected it to run** — the task file did not state that
requirement in a form the check reads. See [The task file](task-file.md).

**Different dependency or `sast` findings on the same commit** — the scanners are part of the
verdict. A semgrep upgrade moves `sast` findings with no wolfproof change, and osv-scanner answers
from a live database, so the same tree and pins can give different dependency findings on different
days. `wolfproof --version` lists the scanner versions on `PATH`.
